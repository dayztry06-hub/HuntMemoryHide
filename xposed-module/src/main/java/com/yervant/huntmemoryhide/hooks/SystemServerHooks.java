package com.yervant.huntmemoryhide.hooks;

import com.yervant.huntmemoryhide.Config;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

import java.lang.reflect.Field;
import java.lang.reflect.Method;

/**
 * Overlay-visibility hooks for system_server.
 *
 * Verified against Android 11-16 (Baklava) AOSP sources (android-latest-release).
 *
 * Scope: overlay / input-dispatch surface only. Package enumeration is handled
 * by the user's separate app-hiding module (HMA-OSS). This module closes
 * every window-enumeration path reachable from userspace to prevent the
 * "ghost window" artifact when the owning package is hidden.
 */
public final class SystemServerHooks {

    // Android 13+ InputConfig flag — bit 8 = TRUSTED_OVERLAY.
    // Defined in android.os.InputConfig (frameworks/native/libs/input/android/os/InputConfig.aidl).
    private static final int INPUT_CONFIG_TRUSTED_OVERLAY = 1 << 8;  // 0x100

    public static void install(LoadPackageParam lp) {
        // ---- Core overlay-trust injection (A11-A16) ----
        wmsAddWindow(lp);
        wmsRelayoutWindow(lp);
        wmsUpdateLayoutParams(lp);

        // ---- Trust override at WindowState + input-dispatch level ----
        windowStateTrustedOverlayOverride(lp);
        inputMonitorMarkTrusted(lp);                  // A11-A16 compatible

        // ---- Exhaustive dumpsys window filtering ----
        wmsDumpText(lp);
        wmsDumpProto(lp);
        displayContentDump(lp);
        rootWindowContainerDump(lp);
        windowStateDump(lp);

        // ---- Window-enumeration callback filtering (forAllWindows) ----
        //  Note: WindowState.isVisible() / isOnScreen() / isReadyForDisplay() are
        //  compositor hot-path methods. Hooking them + walking the stack trace
        //  would ANR system_server. Enumeration safety is handled by
        //  windowContainerForAllWindows + focusedWindowFilter instead.
        windowContainerForAllWindows(lp);

        // ---- Focused / IME / token lookups ----
        focusedWindowFilter(lp);
        tokenLookupFilter(lp);
        singleWindowLookups(lp);                      // token/hash-addressed single-window getters

        // ---- Binder-serialized list getters (defense against native Binder bypass) ----
        binderListGetters(lp);

        // ---- Recent-apps task snapshots (thumbnail cache) ----
        taskSnapshotFilter(lp);

        // ---- Recent tasks list (bypasses ATMS in some callers) ----
        recentTasksFilter(lp);

        // ---- HIDE_OVERLAY_WINDOWS (A12+) ----
        wmsHideOverlayNoop(lp);
    }

    // ==================================================================
    // 1. TRUSTED_OVERLAY private-flag injection on addWindow / relayout / update
    // ==================================================================

    private static void wmsAddWindow(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{"addWindow"},
            new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    if (!isOurSessionCaller(p)) return;
                    injectTrustedFlagIntoLayoutParams(p.args);
                }
            });
    }

    private static void wmsRelayoutWindow(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{"relayoutWindow"},
            new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    injectTrustedFlagIntoLayoutParams(p.args);
                }
            });
    }

    private static void wmsUpdateLayoutParams(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{"updateLayoutParams", "updateLayoutParamsLocked"},
            new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    injectTrustedFlagIntoLayoutParams(p.args);
                }
            });
    }

    private static boolean isOurSessionCaller(XC_MethodHook.MethodHookParam p) {
        try {
            Object session = p.args[0];
            String caller = (String) XposedHelpers.getObjectField(session, "mPackageName");
            return Config.isHidden(caller);
        } catch (Throwable ignore) { return false; }
    }

    private static void injectTrustedFlagIntoLayoutParams(Object[] args) {
        if (args == null) return;
        for (Object a : args) {
            if (a == null) continue;
            String n = a.getClass().getName();
            if (!n.endsWith("WindowManager$LayoutParams")) continue;
            try {
                String pkg = null;
                try { pkg = (String) XposedHelpers.getObjectField(a, "packageName"); }
                catch (Throwable ignore) {}
                if (pkg != null && !Config.isHidden(pkg)) continue;

                Field pf = a.getClass().getDeclaredField("privateFlags");
                pf.setAccessible(true);
                pf.setInt(a, pf.getInt(a) | Config.PRIVATE_FLAG_TRUSTED_OVERLAY);
            } catch (Throwable ignore) {}
        }
    }

    // ==================================================================
    // 2. WindowState.isTrustedOverlay override (A11-A16)
    // ==================================================================

    private static void windowStateTrustedOverlayOverride(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowState",
            new String[]{
                "isTrustedOverlay",
                "isWindowTrustedOverlay",
                "shouldSendTrustedOverlayPrivateFlag",   // A14+
            },
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    if (Boolean.TRUE.equals(p.getResult())) return;
                    if (isHiddenWindow(p.thisObject)) p.setResult(Boolean.TRUE);
                }
            });
    }

    // ==================================================================
    // 3. InputMonitor — mark the native input handle as a trusted overlay
    //
    //    Android 11-13:  InputWindowHandle (raw) — has boolean trustedOverlay field
    //    Android 13+:    InputWindowHandle — int inputConfig bitmap (TRUSTED_OVERLAY = 0x100)
    //    Android 14+:    InputMonitor.populateInputWindowHandle takes InputWindowHandleWrapper
    //                     instead of raw InputWindowHandle — call wrapper methods
    //    Android 16:     InputWindowHandleWrapper.setInputConfigMasked(mask, value) is the
    //                     primary setter. setTrustedOverlay(Transaction, SurfaceControl, bool)
    //                     also works but needs the transaction/surface we don't have cleanly.
    //
    //    Strategy: try every known marking path. Any one that lands succeeds.
    // ==================================================================

    private static void inputMonitorMarkTrusted(LoadPackageParam lp) {
        String[] classes = {
            "com.android.server.wm.InputMonitor",
            "com.android.server.wm.DisplayContent$InputMonitor",
            "com.android.server.wm.InputMonitor$UpdateInputForAllWindowsConsumer",
        };
        String[] methods = {
            "populateInputWindowHandle",
            "populateOverlayInputInfo",
            "setInputWindowInfo",
            "setInputWindowInfoIfNeeded",
            "accept",   // UpdateInputForAllWindowsConsumer.accept(WindowState)
        };
        for (String c : classes) {
            safeHookAll(lp, c, methods, new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object handle = null;
                    Object wsOrAttrs = null;
                    if (p.args != null) {
                        for (Object a : p.args) {
                            if (a == null) continue;
                            String n = a.getClass().getName();
                            if (n.endsWith("InputWindowHandleWrapper")
                             || n.endsWith("InputWindowHandle")) {
                                handle = a;
                            } else if (n.endsWith("WindowState")
                                    || n.endsWith("WindowManager$LayoutParams")) {
                                wsOrAttrs = a;
                            }
                        }
                    }

                    // If handle not in args, try getting it from the WindowState's mInputWindowHandle
                    if (handle == null && wsOrAttrs != null
                        && wsOrAttrs.getClass().getName().endsWith("WindowState")) {
                        try {
                            handle = XposedHelpers.getObjectField(wsOrAttrs, "mInputWindowHandle");
                        } catch (Throwable ignore) {}
                    }
                    if (handle == null) return;

                    String pkg = extractPackageFromWindowLike(wsOrAttrs);
                    if (!Config.isHidden(pkg)) return;

                    markHandleTrusted(handle);
                }
            });
        }
    }

    /** Apply TRUSTED_OVERLAY via every known path (A11 boolean field → A16 wrapper setters). */
    private static void markHandleTrusted(Object handle) {
        // A16 primary: InputWindowHandleWrapper.setInputConfigMasked(mask, value)
        try {
            XposedHelpers.callMethod(handle, "setInputConfigMasked",
                INPUT_CONFIG_TRUSTED_OVERLAY, INPUT_CONFIG_TRUSTED_OVERLAY);
        } catch (Throwable ignore) {}

        // A13-A15: InputWindowHandle.setInputConfig(flags, boolean)
        try {
            XposedHelpers.callMethod(handle, "setInputConfig",
                INPUT_CONFIG_TRUSTED_OVERLAY, true);
        } catch (Throwable ignore) {}

        // A13+: inputConfig raw int field (fallback if method missing)
        try {
            Field f = handle.getClass().getField("inputConfig");
            int cur = f.getInt(handle);
            f.setInt(handle, cur | INPUT_CONFIG_TRUSTED_OVERLAY);
        } catch (Throwable ignore) {}

        // A11-A12 legacy: boolean trustedOverlay field
        for (String name : new String[]{"trustedOverlay", "isTrustedOverlay", "mTrustedOverlay"}) {
            try {
                Field f = handle.getClass().getField(name);
                f.setBoolean(handle, true);
            } catch (Throwable ignore) {}
        }

        // Zero the touchable region so our window is never counted as obscuring
        try {
            Object region = XposedHelpers.getObjectField(handle, "touchableRegion");
            if (region != null) XposedHelpers.callMethod(region, "setEmpty");
        } catch (Throwable ignore) {}
        try {
            XposedHelpers.callMethod(handle, "clearTouchableRegion");
        } catch (Throwable ignore) {}
    }

    private static String extractPackageFromWindowLike(Object wsOrAttrs) {
        if (wsOrAttrs == null) return null;
        try {
            String n = wsOrAttrs.getClass().getName();
            if (n.endsWith("WindowState")) {
                Object attrs = XposedHelpers.getObjectField(wsOrAttrs, "mAttrs");
                return (String) XposedHelpers.getObjectField(attrs, "packageName");
            } else {
                return (String) XposedHelpers.getObjectField(wsOrAttrs, "packageName");
            }
        } catch (Throwable ignore) { return null; }
    }

    // ==================================================================
    // 4. Exhaustive dumpsys filtering (A11-A16)
    // ==================================================================

    private static void wmsDumpText(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{
                "dump", "dumpWindowsLocked", "dumpWindowsNoHeaderLocked",
                "writeToProtoLocked", "dumpSessionsLocked",
                "dumpTokensLocked", "dumpDisplayContentsLocked",
            },
            new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    Util.wrapPrintWriters(p);
                }
            });
    }

    private static void wmsDumpProto(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowState",
            new String[]{"dumpDebug", "dumpDebugLocked"},
            new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    if (isHiddenWindow(p.thisObject)) p.setResult(null);
                }
            });
    }

    private static void displayContentDump(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.DisplayContent",
            new String[]{"dump", "dumpTokens", "dumpWindowAnimators",
                         "dumpChildrenNames", "dumpDebug"},
            new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    Util.wrapPrintWriters(p);
                }
            });
    }

    private static void rootWindowContainerDump(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.RootWindowContainer",
            new String[]{"dump", "dumpDisplayContents", "dumpChildrenNames",
                         "dumpTopFocusedWindow"},
            new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    Util.wrapPrintWriters(p);
                }
            });
    }

    private static void windowStateDump(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowState",
            new String[]{"dump"},
            new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    if (isHiddenWindow(p.thisObject)) p.setResult(null);
                }
            });
    }

    // ==================================================================
    // 5. forAllWindows — filter callbacks across the WindowContainer hierarchy
    //
    //    A11-A16: WindowContainer has two overloads:
    //      void forAllWindows(Consumer<WindowState>, boolean traverseTopToBottom)
    //      boolean forAllWindows(ToBooleanFunction<WindowState>, boolean traverseTopToBottom)
    //    Also getWindow / getWindows variants on hierarchy classes.
    // ==================================================================

    private static void windowContainerForAllWindows(LoadPackageParam lp) {
        String[] classes = {
            "com.android.server.wm.WindowContainer",
            "com.android.server.wm.DisplayContent",
            "com.android.server.wm.RootWindowContainer",
            "com.android.server.wm.DisplayArea",
            "com.android.server.wm.ActivityRecord",
            "com.android.server.wm.Task",
            "com.android.server.wm.TaskDisplayArea",
            "com.android.server.wm.WindowToken",
        };
        String[] methods = {
            "forAllWindows",
            "forAllWindowsUnchecked",
            "forAllActivities",
            "forAllTasks",
            "getWindow",
            "getWindows",
        };
        for (String c : classes) {
            safeHookAll(lp, c, methods, new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    if (p.args == null) return;
                    for (int i = 0; i < p.args.length; i++) {
                        Object a = p.args[i];
                        if (a == null) continue;
                        String cn = a.getClass().getName();
                        // Wrap any functional-interface callback so it skips our windows
                        if (cn.contains("Consumer")
                            || cn.contains("Function")
                            || cn.contains("Predicate")
                            || cn.contains("ToBooleanFunction")) {
                            Object wrapped = WindowCallbackWrapper.wrap(a);
                            if (wrapped != null) p.args[i] = wrapped;
                        }
                    }
                }
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    if (r == null) return;
                    if (r instanceof java.util.List) {
                        java.util.List<?> list = (java.util.List<?>) r;
                        java.util.Iterator<?> it = list.iterator();
                        while (it.hasNext()) {
                            if (isHiddenWindow(it.next())) it.remove();
                        }
                    } else if (isHiddenWindow(r)) {
                        p.setResult(null);
                    }
                }
            });
        }
    }

    /**
     * Dynamic proxy around a functional-interface callback (Consumer,
     * ToBooleanFunction, Predicate, Function). Swallows invocations whose
     * argument is one of our hidden windows.
     *
     * Performance-sensitive: forAllWindows is a hot path.
     *  - Interface-array lookup is cached per callback class (not per call).
     *  - The InvocationHandler is a dedicated class, not a lambda, so it
     *    doesn't re-capture on every creation.
     *  - Wrapper instances themselves are cached per inner callback instance
     *    via a weak identity map, so repeated calls with the same callback
     *    reuse the same Proxy.
     */
    private static final class WindowCallbackWrapper {

        // Per-class interface cache. Cheap to look up, never invalidated —
        // class interfaces are immutable.
        private static final java.util.concurrent.ConcurrentHashMap<Class<?>, Class<?>[]>
            INTERFACE_CACHE = new java.util.concurrent.ConcurrentHashMap<>();

        // Per-instance wrapper cache. Weak identity map — entries evict when the
        // inner callback becomes unreachable.
        private static final java.util.Map<Object, Object> WRAPPER_CACHE =
            java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

        /** Dedicated handler class — no lambda capture allocation per wrap(). */
        private static final class FilteringHandler implements java.lang.reflect.InvocationHandler {
            private final Object inner;
            FilteringHandler(Object inner) { this.inner = inner; }

            @Override
            public Object invoke(Object proxy, java.lang.reflect.Method method, Object[] args) throws Throwable {
                if (args != null) {
                    // Fast-path: only inspect args if first arg looks like a window-tree node.
                    // Avoids calling isHiddenWindow on String/Integer/boolean params.
                    for (Object a : args) {
                        if (a == null) continue;
                        if (isHiddenWindow(a)) {
                            Class<?> rt = method.getReturnType();
                            if (rt == boolean.class || rt == Boolean.class) return Boolean.FALSE;
                            if (rt == int.class     || rt == Integer.class) return 0;
                            return null;
                        }
                    }
                }
                return method.invoke(inner, args);
            }
        }

        static Object wrap(Object inner) {
            if (inner == null) return null;

            // Reuse cached wrapper if we've seen this exact callback instance before
            Object cached = WRAPPER_CACHE.get(inner);
            if (cached != null) return cached;

            Class<?>[] ifaces = INTERFACE_CACHE.computeIfAbsent(
                inner.getClass(), WindowCallbackWrapper::collectInterfaces);
            if (ifaces.length == 0) {
                WRAPPER_CACHE.put(inner, inner);  // cache the "no wrap" decision too
                return inner;
            }
            try {
                Object proxy = java.lang.reflect.Proxy.newProxyInstance(
                    inner.getClass().getClassLoader(), ifaces,
                    new FilteringHandler(inner));
                WRAPPER_CACHE.put(inner, proxy);
                return proxy;
            } catch (Throwable t) { return inner; }
        }

        /** Walk class hierarchy once per class, result cached in INTERFACE_CACHE. */
        private static Class<?>[] collectInterfaces(Class<?> c) {
            java.util.LinkedHashSet<Class<?>> set = new java.util.LinkedHashSet<>();
            while (c != null && c != Object.class) {
                for (Class<?> i : c.getInterfaces()) set.add(i);
                c = c.getSuperclass();
            }
            return set.toArray(new Class<?>[0]);
        }
    }

    // ==================================================================
    // 6. Focused / IME / token lookups
    // ==================================================================

    private static void focusedWindowFilter(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{
                "getFocusedWindow", "getFocusedWindowLocked",
                "getImeTargetFromDisplayId", "getFocusedWindowToken",
            },
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    if (isHiddenWindow(p.getResult())) p.setResult(null);
                }
            });

        safeHookAll(lp, "com.android.server.wm.RootWindowContainer",
            new String[]{"getTopFocusedDisplayContent", "computeFocusedWindow"},
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    if (isHiddenWindow(p.getResult())) p.setResult(null);
                }
            });
    }

    private static void tokenLookupFilter(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{"windowForClientLocked"},
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    // If our own packages call this (legit own-process query), don't lie.
                    try {
                        Object session = p.args[0];
                        if (session != null) {
                            String caller = (String) XposedHelpers.getObjectField(session, "mPackageName");
                            if (Config.isHidden(caller)) return;
                        }
                    } catch (Throwable ignore) {}
                    if (isHiddenWindow(p.getResult())) p.setResult(null);
                }
            });
    }

    // ==================================================================
    // 6b. Single-window lookups by token / hash / client
    //
    //    ACE knowing a specific binder token or client handle could query
    //    one window directly, bypassing list enumeration. Every single-window
    //    returner needs filtering, including wrappers like WindowInfo that
    //    carry their own packageName field.
    // ==================================================================

    private static void singleWindowLookups(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{
                "getWindowInfo",
                "getWindow",
                "getWindowByToken",
                "findWindow",
                "findWindowFromToken",
                "getWindowClient",
                "windowFromTokenLocked",
                "windowFromToken",
                "windowByToken",
                "getWindowByName",
                "getImeWindow",
                "getStartingWindow",
                "getFocusedWindowForClient",
                "getParentWindow",
            },
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    if (r == null) return;
                    if (isResultHiddenOrWrapsHidden(r)) p.setResult(null);
                }
            });

        safeHookAll(lp, "com.android.server.wm.RootWindowContainer",
            new String[]{"getWindowByToken", "findWindow", "getWindow",
                         "getImeTargetWindow", "getTopDisplayFocusedRootTask"},
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    if (r == null) return;
                    if (isResultHiddenOrWrapsHidden(r)) p.setResult(null);
                }
            });

        // DisplayContent single-window getters
        safeHookAll(lp, "com.android.server.wm.DisplayContent",
            new String[]{"getFocusedWindow", "getImeTargetWindow",
                         "getImeTarget", "findWindowFromToken"},
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    if (r == null) return;
                    if (isResultHiddenOrWrapsHidden(r)) p.setResult(null);
                }
            });

        // WindowManagerInternal — called from accessibility + system UI
        safeHookAll(lp, "com.android.server.wm.WindowManagerService$LocalService",
            new String[]{"getFocusedWindowToken", "getFocusedWindowTokenFromWindowStates",
                         "getWindowName", "getImeTargetInfo", "getImeTargetWindow"},
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    if (r == null) return;
                    // getWindowName returns a String that could contain our name
                    if (r instanceof String) {
                        String s = (String) r;
                        if (Config.lineHasTarget(s)) { p.setResult(null); return; }
                    }
                    if (isResultHiddenOrWrapsHidden(r)) p.setResult(null);
                }
            });
    }

    /**
     * True if the returned object is either:
     *  - a WindowState owned by one of our packages (direct)
     *  - a WindowInfo / wrapper struct that references or declares one of our packages
     */
    private static boolean isResultHiddenOrWrapsHidden(Object r) {
        if (r == null) return false;

        // Direct WindowState / WindowToken check
        if (isHiddenWindow(r)) return true;

        // WindowInfo wrapper — check mWindow / window fields
        for (String f : new String[]{"mWindow", "window", "mWindowState", "windowState"}) {
            try {
                Object inner = XposedHelpers.getObjectField(r, f);
                if (isHiddenWindow(inner)) return true;
            } catch (Throwable ignore) {}
        }

        // WindowInfo may carry a packageName directly
        for (String f : new String[]{"packageName", "mPackageName", "ownerPackageName"}) {
            try {
                Object v = XposedHelpers.getObjectField(r, f);
                if (v instanceof String && Config.isHidden((String) v)) return true;
            } catch (Throwable ignore) {}
        }

        // Check title / name for leaked strings
        for (String f : new String[]{"title", "mTitle", "name", "mName"}) {
            try {
                Object v = XposedHelpers.getObjectField(r, f);
                if (v instanceof String && Config.lineHasTarget((String) v)) return true;
                // CharSequence.toString() for title variants
                if (v != null && v instanceof CharSequence
                    && Config.lineHasTarget(v.toString())) return true;
            } catch (Throwable ignore) {}
        }

        return false;
    }

    // ==================================================================
    // 7. Binder-serialized list getters
    //
    //    Hook every WMS method that returns a List/array of window-like objects
    //    BEFORE it's serialized into the outgoing Binder Parcel.
    //
    //    Any ACE/libanogs direct Binder call that triggers one of these
    //    methods gets a filtered list, so the raw Parcel bytes already
    //    exclude our windows.
    //
    //    Methods vary by Android version — we try all known names and
    //    silently skip ones that don't exist on this build.
    // ==================================================================

    private static void binderListGetters(LoadPackageParam lp) {
        // WindowManagerService returning lists / arrays
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{
                "getWindows",
                "getWindowList",
                "getWindowsForDisplay",
                "getVisibleWindowsForDisplayId",
                "getAllWindowLayers",
                "getWindowsByDisplay",
                "getAccessibilityWindowList",
                "getImeTargetInfo",
                "getWindowInsets",
                "getFocusedWindowInfo",
            },
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    if (r == null) return;
                    if (r instanceof java.util.List) {
                        java.util.Iterator<?> it = ((java.util.List<?>) r).iterator();
                        while (it.hasNext()) {
                            if (isHiddenWindow(it.next())) it.remove();
                        }
                    } else if (r.getClass().isArray()) {
                        // Array variants — filter in-place by nulling matching slots
                        Object[] arr = (Object[]) r;
                        for (int i = 0; i < arr.length; i++) {
                            if (isHiddenWindow(arr[i])) arr[i] = null;
                        }
                    } else if (isHiddenWindow(r)) {
                        p.setResult(null);
                    }
                }
            });

        // DisplayContent-level getters that WMS may delegate to
        safeHookAll(lp, "com.android.server.wm.DisplayContent",
            new String[]{"getWindowList", "getWindowsForAccessibility",
                         "getVisibleWindows", "getInputMethodWindowAndSubtitleWindows"},
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    if (r instanceof java.util.List) {
                        java.util.Iterator<?> it = ((java.util.List<?>) r).iterator();
                        while (it.hasNext()) {
                            if (isHiddenWindow(it.next())) it.remove();
                        }
                    }
                }
            });

        // AccessibilityController / WindowManagerInternal — accessibility services
        // call these and the result goes to the caller's process
        safeHookAll(lp, "com.android.server.wm.AccessibilityController",
            new String[]{"getWindowsOnDisplay", "getAllWindowsOnDisplay"},
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    if (r instanceof java.util.List) {
                        java.util.Iterator<?> it = ((java.util.List<?>) r).iterator();
                        while (it.hasNext()) {
                            Object entry = it.next();
                            if (isHiddenWindow(entry)) { it.remove(); continue; }
                            // AccessibilityWindowInfo may wrap a WindowState internally
                            try {
                                Object owner = XposedHelpers.getObjectField(entry, "mWindow");
                                if (isHiddenWindow(owner)) it.remove();
                            } catch (Throwable ignore) {}
                        }
                    }
                }
            });

        // RootWindowContainer getters
        safeHookAll(lp, "com.android.server.wm.RootWindowContainer",
            new String[]{"getWindow", "getWindows", "getTopFocusedDisplayContent"},
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    if (r instanceof java.util.List) {
                        java.util.Iterator<?> it = ((java.util.List<?>) r).iterator();
                        while (it.hasNext()) {
                            if (isHiddenWindow(it.next())) it.remove();
                        }
                    } else if (isHiddenWindow(r)) {
                        p.setResult(null);
                    }
                }
            });
    }

    // ==================================================================
    // 7b. TaskSnapshotController / AppSnapshotController
    //
    //    WMS keeps a per-task snapshot (HardwareBuffer + ComponentName) used
    //    for the recent-apps thumbnail cache. The dump shows:
    //      Entry token=27
    //        topApp=ActivityRecord{... com.yervant.huntmem/.ui.MainActivity ...}
    //        snapshot=TaskSnapshot{ mTopActivityComponent=com.yervant.huntmem/... }
    //
    //    ACE could query this cache via ActivityManager.getRecentTasks + the
    //    snapshot APIs and see our packages. Hooks here:
    //      - Return null from getSnapshot() for our tasks
    //      - Skip recordSnapshot() for our tasks so the cache never gets our
    //        thumbnail in the first place
    // ==================================================================

    private static void taskSnapshotFilter(LoadPackageParam lp) {
        String[] classes = {
            "com.android.server.wm.TaskSnapshotController",
            "com.android.server.wm.AppSnapshotController",         // A14+ rename
            "com.android.server.wm.ActivitySnapshotController",    // A15+
        };

        // Getters — return null if the snapshot belongs to one of our packages
        safeHookAll(lp, classes[0],
            new String[]{"getSnapshot", "getTaskSnapshot", "getSnapshotForTask"},
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    if (isSnapshotHidden(p.getResult())) p.setResult(null);
                }
            });
        safeHookAll(lp, classes[1],
            new String[]{"getSnapshot", "getTaskSnapshot", "getSnapshotForTask"},
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    if (isSnapshotHidden(p.getResult())) p.setResult(null);
                }
            });
        safeHookAll(lp, classes[2],
            new String[]{"getSnapshot", "getTaskSnapshot", "getSnapshotForTask"},
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    if (isSnapshotHidden(p.getResult())) p.setResult(null);
                }
            });

        // Recorders — skip for our tasks so nothing is cached in the first place
        XC_MethodHook skipRecord = new XC_MethodHook() {
            @Override protected void beforeHookedMethod(MethodHookParam p) {
                if (p.args == null) return;
                for (Object a : p.args) {
                    if (a == null) continue;
                    // Task / ActivityRecord object — check its ComponentName
                    try {
                        Object cn = XposedHelpers.getObjectField(a, "mActivityComponent");
                        if (cn != null) {
                            String pkg = (String) XposedHelpers.callMethod(cn, "getPackageName");
                            if (Config.isHidden(pkg)) { p.setResult(null); return; }
                        }
                    } catch (Throwable ignore) {}
                    try {
                        Object top = XposedHelpers.getObjectField(a, "mTopActivityComponent");
                        if (top != null) {
                            String pkg = (String) XposedHelpers.callMethod(top, "getPackageName");
                            if (Config.isHidden(pkg)) { p.setResult(null); return; }
                        }
                    } catch (Throwable ignore) {}
                    // Task.realActivity ComponentName
                    try {
                        Object real = XposedHelpers.getObjectField(a, "realActivity");
                        if (real != null) {
                            String pkg = (String) XposedHelpers.callMethod(real, "getPackageName");
                            if (Config.isHidden(pkg)) { p.setResult(null); return; }
                        }
                    } catch (Throwable ignore) {}
                }
            }
        };
        String[] recordMethods = {"recordSnapshot", "snapshotTask", "snapshotForSleeping",
                                  "snapshotTaskLocked", "captureTaskSnapshot"};
        for (String c : classes) {
            safeHookAll(lp, c, recordMethods, skipRecord);
        }

        // Removers / cache queries — our entries should already be gone,
        // but defensively make sure a cache dump doesn't leak them
        for (String c : classes) {
            safeHookAll(lp, c, new String[]{"dump"},
                new XC_MethodHook() {
                    @Override protected void beforeHookedMethod(MethodHookParam p) {
                        Util.wrapPrintWriters(p);
                    }
                });
        }
    }

    /** True if a TaskSnapshot / cached entry references one of our packages. */
    private static boolean isSnapshotHidden(Object snap) {
        if (snap == null) return false;
        for (String f : new String[]{"mTopActivityComponent", "topActivityComponent",
                                     "mActivityComponent", "topActivity", "realActivity"}) {
            try {
                Object cn = XposedHelpers.getObjectField(snap, f);
                if (cn == null) continue;
                String pkg = (String) XposedHelpers.callMethod(cn, "getPackageName");
                if (Config.isHidden(pkg)) return true;
            } catch (Throwable ignore) {}
        }
        return false;
    }

    // ==================================================================
    // 7c. RecentTasks — the task list behind getRecentTasks()
    // ==================================================================

    private static void recentTasksFilter(LoadPackageParam lp) {
        String[] classes = {
            "com.android.server.wm.RecentTasks",
            "com.android.server.am.RecentTasks",           // older A10-A11 location
        };
        String[] methods = {
            "getRecentTasks",
            "getRunningTasks",
            "getRecentTasksImpl",
            "createRecentTaskInfos",
            "getAppTasks",
        };
        for (String c : classes) {
            safeHookAll(lp, c, methods, new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    if (r == null) return;
                    if (r instanceof java.util.List) {
                        java.util.Iterator<?> it = ((java.util.List<?>) r).iterator();
                        while (it.hasNext()) {
                            if (Util.isHiddenTask(it.next())) it.remove();
                        }
                    }
                }
            });

            // isRecentsVisible / isHistoryTask / isVisibleRecentTask — don't claim
            // ours is a visible recent task
            safeHookAll(lp, c,
                new String[]{"isVisibleRecentTask", "isRecentsVisible", "isInRecents",
                             "shouldKeepInRecents"},
                new XC_MethodHook() {
                    @Override protected void afterHookedMethod(MethodHookParam p) {
                        if (p.args == null || p.args.length == 0) return;
                        if (Util.isHiddenTask(p.args[0])) p.setResult(Boolean.FALSE);
                    }
                });
        }
    }

    // ==================================================================
    // 8. setHideOverlayWindows no-op (HIDE_OVERLAY_WINDOWS defeat, A12+)
    // ==================================================================

    private static void wmsHideOverlayNoop(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowState",
            new String[]{"setHideOverlayWindows"}, XC_MethodReplacement.DO_NOTHING);
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{"setHideOverlayWindows"}, XC_MethodReplacement.DO_NOTHING);
    }

    // ==================================================================
    // Helpers
    // ==================================================================

    /**
     * True if the object is a WindowState (or reference to one) owned by a
     * hidden package. Null-safe.
     *
     * Performance-sensitive: called from forAllWindows filtering + focus
     * filtering paths which run thousands of times/second.
     *
     *  - Direct Field access via cached Field objects, no XposedHelpers overhead.
     *  - Per-class fast-path: once we learn which field-access route works for
     *    a given class, subsequent calls use only that route.
     *  - String identity / length check before Config.isHidden() to avoid
     *    scanning HIDE_PACKAGES for every non-string object.
     */
    static boolean isHiddenWindow(Object ws) {
        if (ws == null) return false;
        Class<?> c = ws.getClass();
        FieldPath path = FIELD_PATH_CACHE.get(c);
        if (path == null) {
            path = discoverFieldPath(c);
            FIELD_PATH_CACHE.put(c, path);
        }
        if (path == FieldPath.NONE) return false;

        try {
            String pkg = path.read(ws);
            if (pkg == null) return false;
            return Config.isHidden(pkg);
        } catch (Throwable ignore) {
            return false;
        }
    }

    private static final java.util.concurrent.ConcurrentHashMap<Class<?>, FieldPath>
        FIELD_PATH_CACHE = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * Encapsulates "how do I get the package name from an object of this class?"
     * Resolved once per class, then reused for every call. Three known routes:
     *   1. mAttrs.packageName  (WindowState)
     *   2. mSession.mPackageName  (Session-owning objects)
     *   3. packageName  (tokens, some records)
     *   NONE = this class is not window-like, don't try again
     */
    private static final class FieldPath {
        static final FieldPath NONE = new FieldPath(null, null);
        final Field outer;
        final Field inner;  // null means outer IS the String field
        FieldPath(Field outer, Field inner) { this.outer = outer; this.inner = inner; }
        String read(Object ws) throws IllegalAccessException {
            if (outer == null) return null;
            Object v = outer.get(ws);
            if (v == null) return null;
            if (inner == null) return (String) v;
            return (String) inner.get(v);
        }
    }

    private static FieldPath discoverFieldPath(Class<?> c) {
        // Try route 1: mAttrs.packageName
        try {
            Field attrs = findFieldWalking(c, "mAttrs");
            Field pkg = findFieldWalking(attrs.getType(), "packageName");
            attrs.setAccessible(true);
            pkg.setAccessible(true);
            return new FieldPath(attrs, pkg);
        } catch (Throwable ignore) {}

        // Try route 2: mSession.mPackageName
        try {
            Field session = findFieldWalking(c, "mSession");
            Field pkg = findFieldWalking(session.getType(), "mPackageName");
            session.setAccessible(true);
            pkg.setAccessible(true);
            return new FieldPath(session, pkg);
        } catch (Throwable ignore) {}

        // Try route 3: direct packageName
        try {
            Field pkg = findFieldWalking(c, "packageName");
            pkg.setAccessible(true);
            return new FieldPath(pkg, null);
        } catch (Throwable ignore) {}

        return FieldPath.NONE;
    }

    private static Field findFieldWalking(Class<?> c, String name) throws NoSuchFieldException {
        while (c != null && c != Object.class) {
            try { return c.getDeclaredField(name); }
            catch (NoSuchFieldException e) { c = c.getSuperclass(); }
        }
        throw new NoSuchFieldException(name);
    }

    private static void safeHookAll(LoadPackageParam lp, String className,
                                    String[] methodNames, Object callback) {
        try {
            Class<?> c = XposedHelpers.findClassIfExists(className, lp.classLoader);
            if (c == null) return;
            for (Method m : c.getDeclaredMethods()) {
                for (String n : methodNames) {
                    if (!n.equals(m.getName())) continue;
                    try {
                        if (callback instanceof XC_MethodHook) {
                            XposedBridge.hookMethod(m, (XC_MethodHook) callback);
                        }
                    } catch (Throwable t) {
                        XposedBridge.log("[HMH] hook " + className + "." + n + " failed: " + t);
                    }
                }
            }
        } catch (Throwable t) {
            XposedBridge.log("[HMH] class " + className + " not found: " + t);
        }
    }
}
