package com.yervant.huntmemoryhide.hooks;

import com.yervant.huntmemoryhide.Config;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

import java.lang.reflect.Method;
import java.util.concurrent.ConcurrentHashMap;

/**
 * v1.6.0: UID-gated overlay hiding.
 *
 * Core principle: NEVER modify LayoutParams or lie to system_server itself.
 * Only lie to queries whose Binder caller is a target game UID.
 *
 *   - Our apps' own queries → real data → app works normally
 *   - SystemUI / Launcher / ActivityManager queries → real data → no breakage
 *   - Game (ACE) queries → filtered data → overlay is invisible
 *
 * Unconditional safe hooks:
 *   - WindowState.isTrustedOverlay() → true for our packages
 *   - InputMonitor native handle TRUST flag (no region tamper)
 *   - setHideOverlayWindows() no-op
 *   - TaskSnapshot/RecentTasks filter (one-way queries)
 *   - Dump filtering (output-only)
 *
 * NEVER modifies LayoutParams.privateFlags → apps keep SYSTEM_ALERT_WINDOW
 * permission and draw normally.
 */
public final class SystemServerHooks {

    private static final int INPUT_CONFIG_TRUSTED_OVERLAY = 1 << 8;  // 0x100

    public static void install(LoadPackageParam lp) {
        // Unconditional, safe
        windowStateTrustedOverlayOverride(lp);
        inputMonitorMarkTrustedNoRegionTamper(lp);
        wmsHideOverlayNoop(lp);

        // Dump filtering (output-only, safe regardless of caller)
        wmsDumpText(lp);
        wmsDumpProto(lp);
        displayContentDump(lp);
        rootWindowContainerDump(lp);
        windowStateDump(lp);

        // UID-gated: only filter when caller is a game package (ACE)
        gatedFocusedWindowFilter(lp);
        gatedSingleWindowLookups(lp);
        gatedBinderListGetters(lp);
        gatedForAllWindows(lp);
        gatedInputDeviceFilter(lp);

        // One-way state queries, safe regardless of caller
        taskSnapshotFilter(lp);
        recentTasksFilter(lp);

        // AMS/ATMS dump filtering — catches `dumpsys activity recents`
        amsAndAtmsDumpFilter(lp);
    }

    private static void amsAndAtmsDumpFilter(LoadPackageParam lp) {
        String[] classes = {
            "com.android.server.wm.ActivityTaskManagerService",
            "com.android.server.wm.RecentTasks",
            "com.android.server.am.ActivityManagerService",
            "com.android.server.am.ActivityManagerShellCommand",
            "com.android.server.wm.ActivityRecord",
            "com.android.server.wm.Task",
            "com.android.server.wm.TaskDisplayArea",
        };
        String[] methods = {
            "dump", "dumpActivity", "dumpActivities", "dumpActivitiesLocked",
            "dumpRecents", "dumpTasks", "dumpTasksLocked", "dumpRecentsLocked",
            "dumpAppsLocked", "dumpProcessesLocked", "dumpRecentTasks",
            "writeToProto",
        };
        for (String c : classes) {
            safeHookAll(lp, c, methods, new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    Util.wrapPrintWriters(p);
                }
            });
        }
    }

    // ==================================================================
    // UID gating infrastructure
    // ==================================================================

    private static final ConcurrentHashMap<Integer, Boolean> IS_GAME_UID =
        new ConcurrentHashMap<>();
    private static volatile Object sIPackageManager;

    /** True ONLY if the current Binder caller belongs to one of our target game packages. */
    static boolean isAceCalling() {
        try {
            int uid = android.os.Binder.getCallingUid();
            if (uid < 10000) return false;                       // system UIDs
            if (uid == android.os.Process.myUid()) return false; // ourselves
            Boolean cached = IS_GAME_UID.get(uid);
            if (cached != null) return cached;
            boolean result = computeIsGameUid(uid);
            IS_GAME_UID.put(uid, result);
            return result;
        } catch (Throwable t) {
            return false;
        }
    }

    private static boolean computeIsGameUid(int uid) {
        try {
            Object pm = getIPackageManager();
            if (pm == null) return false;
            String[] packages = (String[]) XposedHelpers.callMethod(
                pm, "getPackagesForUid", uid);
            if (packages == null) return false;
            for (String pkg : packages) {
                if (Config.isGamePackage(pkg)) return true;
            }
        } catch (Throwable ignore) {}
        return false;
    }

    private static Object getIPackageManager() {
        if (sIPackageManager != null) return sIPackageManager;
        try {
            Class<?> smClass = Class.forName("android.os.ServiceManager");
            Object binder = XposedHelpers.callStaticMethod(
                smClass, "getService", "package");
            if (binder == null) return null;
            Class<?> ipmStub = Class.forName("android.content.pm.IPackageManager$Stub");
            sIPackageManager = XposedHelpers.callStaticMethod(
                ipmStub, "asInterface", binder);
            return sIPackageManager;
        } catch (Throwable t) {
            XposedBridge.log("[HMH] getIPackageManager failed: " + t);
            return null;
        }
    }

    // ==================================================================
    // UNCONDITIONAL SAFE HOOKS (no side effects on app flow)
    // ==================================================================

    /** Returns true from isTrustedOverlay() for our windows. Safe — just a return value. */
    private static void windowStateTrustedOverlayOverride(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowState",
            new String[]{
                "isTrustedOverlay",
                "isWindowTrustedOverlay",
                "shouldSendTrustedOverlayPrivateFlag",
            },
            new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    if (Boolean.TRUE.equals(p.getResult())) return;
                    try {
                        Object attrs = XposedHelpers.getObjectField(p.thisObject, "mAttrs");
                        String pkg = (String) XposedHelpers.getObjectField(attrs, "packageName");
                        if (Config.isHidden(pkg)) p.setResult(Boolean.TRUE);
                    } catch (Throwable ignore) {}
                }
            });
    }

    /** Marks our window's native input handle trusted via setInputConfigMasked.
     *  Does NOT touch touchableRegion — overlay still receives touches. */
    private static void inputMonitorMarkTrustedNoRegionTamper(LoadPackageParam lp) {
        String[] classes = {
            "com.android.server.wm.InputMonitor",
            "com.android.server.wm.DisplayContent$InputMonitor",
        };
        String[] methods = {
            "populateInputWindowHandle",
            "populateOverlayInputInfo",
            "setInputWindowInfo",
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
                             || n.endsWith("InputWindowHandle")) handle = a;
                            else if (n.endsWith("WindowState")
                                  || n.endsWith("WindowManager$LayoutParams")) wsOrAttrs = a;
                        }
                    }
                    if (handle == null) return;
                    String pkg = extractPkg(wsOrAttrs);
                    if (!Config.isHidden(pkg)) return;

                    // Set TRUSTED_OVERLAY flag via every known API path.
                    // DO NOT touch touchableRegion — would break our own overlay's input.
                    try {
                        XposedHelpers.callMethod(handle, "setInputConfigMasked",
                            INPUT_CONFIG_TRUSTED_OVERLAY, INPUT_CONFIG_TRUSTED_OVERLAY);
                    } catch (Throwable ignore) {}
                    try {
                        XposedHelpers.callMethod(handle, "setInputConfig",
                            INPUT_CONFIG_TRUSTED_OVERLAY, true);
                    } catch (Throwable ignore) {}
                    try {
                        java.lang.reflect.Field f = handle.getClass().getField("inputConfig");
                        int cur = f.getInt(handle);
                        f.setInt(handle, cur | INPUT_CONFIG_TRUSTED_OVERLAY);
                    } catch (Throwable ignore) {}
                    for (String name : new String[]{"trustedOverlay", "isTrustedOverlay", "mTrustedOverlay"}) {
                        try {
                            java.lang.reflect.Field f = handle.getClass().getField(name);
                            f.setBoolean(handle, true);
                        } catch (Throwable ignore) {}
                    }
                }
            });
        }
    }

    private static String extractPkg(Object wsOrAttrs) {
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

    /** Defeats HIDE_OVERLAY_WINDOWS. Safe — no-op on a non-critical method. */
    private static void wmsHideOverlayNoop(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowState",
            new String[]{"setHideOverlayWindows"}, XC_MethodReplacement.DO_NOTHING);
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{"setHideOverlayWindows"}, XC_MethodReplacement.DO_NOTHING);
    }

    // ==================================================================
    // DUMP FILTERING (output-only, safe regardless of caller)
    // ==================================================================

    private static void wmsDumpText(LoadPackageParam lp) {
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{"dump", "dumpWindowsLocked", "dumpWindowsNoHeaderLocked",
                         "writeToProtoLocked", "dumpSessionsLocked",
                         "dumpTokensLocked", "dumpDisplayContentsLocked"},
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
                    try {
                        Object attrs = XposedHelpers.getObjectField(p.thisObject, "mAttrs");
                        String pkg = (String) XposedHelpers.getObjectField(attrs, "packageName");
                        if (Config.isHidden(pkg)) p.setResult(null);
                    } catch (Throwable ignore) {}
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
                    try {
                        Object attrs = XposedHelpers.getObjectField(p.thisObject, "mAttrs");
                        String pkg = (String) XposedHelpers.getObjectField(attrs, "packageName");
                        if (Config.isHidden(pkg)) p.setResult(null);
                    } catch (Throwable ignore) {}
                }
            });
    }

    // ==================================================================
    // UID-GATED HOOKS (only lie to ACE)
    // ==================================================================

    private static void gatedFocusedWindowFilter(LoadPackageParam lp) {
        XC_MethodHook h = new XC_MethodHook() {
            @Override protected void afterHookedMethod(MethodHookParam p) {
                if (!isAceCalling()) return;
                if (isHiddenWindow(p.getResult())) p.setResult(null);
            }
        };
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{"getFocusedWindow", "getFocusedWindowLocked",
                         "getImeTargetFromDisplayId", "getFocusedWindowToken"}, h);
        safeHookAll(lp, "com.android.server.wm.RootWindowContainer",
            new String[]{"getTopFocusedDisplayContent", "computeFocusedWindow"}, h);
    }

    private static void gatedSingleWindowLookups(LoadPackageParam lp) {
        XC_MethodHook h = new XC_MethodHook() {
            @Override protected void afterHookedMethod(MethodHookParam p) {
                if (!isAceCalling()) return;
                if (isResultHiddenOrWrapsHidden(p.getResult())) p.setResult(null);
            }
        };
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{"getWindowInfo", "getWindow", "getWindowByToken",
                         "findWindow", "findWindowFromToken", "getWindowClient",
                         "windowFromTokenLocked", "windowFromToken", "windowByToken",
                         "getWindowByName", "getImeWindow", "getStartingWindow",
                         "getFocusedWindowForClient", "getParentWindow",
                         "windowForClientLocked"}, h);
    }

    private static void gatedBinderListGetters(LoadPackageParam lp) {
        XC_MethodHook h = new XC_MethodHook() {
            @Override protected void afterHookedMethod(MethodHookParam p) {
                if (!isAceCalling()) return;
                Object r = p.getResult();
                if (r instanceof java.util.List) {
                    java.util.Iterator<?> it = ((java.util.List<?>) r).iterator();
                    while (it.hasNext()) {
                        if (isHiddenWindow(it.next())) it.remove();
                    }
                }
            }
        };
        safeHookAll(lp, "com.android.server.wm.WindowManagerService",
            new String[]{"getWindows", "getWindowList", "getWindowsForDisplay",
                         "getVisibleWindowsForDisplayId", "getAllWindowLayers",
                         "getAccessibilityWindowList"}, h);
        safeHookAll(lp, "com.android.server.wm.DisplayContent",
            new String[]{"getWindowList", "getWindowsForAccessibility",
                         "getVisibleWindows"}, h);
    }

    private static void gatedForAllWindows(LoadPackageParam lp) {
        XC_MethodHook h = new XC_MethodHook() {
            @Override protected void beforeHookedMethod(MethodHookParam p) {
                if (!isAceCalling()) return;   // system_server internals always get real data
                if (p.args == null) return;
                for (int i = 0; i < p.args.length; i++) {
                    Object a = p.args[i];
                    if (a == null) continue;
                    String cn = a.getClass().getName();
                    if (cn.contains("Consumer") || cn.contains("Function")
                        || cn.contains("Predicate") || cn.contains("ToBooleanFunction")) {
                        p.args[i] = wrapCallback(a);
                    }
                }
            }
        };
        String[] classes = {
            "com.android.server.wm.WindowContainer",
            "com.android.server.wm.DisplayContent",
            "com.android.server.wm.RootWindowContainer",
        };
        for (String c : classes) {
            safeHookAll(lp, c, new String[]{"forAllWindows"}, h);
        }
    }

    private static Object wrapCallback(Object inner) {
        try {
            Class<?>[] ifaces = inner.getClass().getInterfaces();
            if (ifaces.length == 0) return inner;
            return java.lang.reflect.Proxy.newProxyInstance(
                inner.getClass().getClassLoader(), ifaces,
                (proxy, method, args) -> {
                    if (args != null) {
                        for (Object a : args) {
                            if (isHiddenWindow(a)) {
                                Class<?> rt = method.getReturnType();
                                if (rt == boolean.class) return Boolean.FALSE;
                                if (rt == int.class)     return 0;
                                return null;
                            }
                        }
                    }
                    return method.invoke(inner, args);
                });
        } catch (Throwable t) { return inner; }
    }

    // ==================================================================
    // Safe one-way state filters
    // ==================================================================

    private static void taskSnapshotFilter(LoadPackageParam lp) {
        XC_MethodHook h = new XC_MethodHook() {
            @Override protected void afterHookedMethod(MethodHookParam p) {
                if (!isAceCalling()) return;
                if (isSnapshotHidden(p.getResult())) p.setResult(null);
            }
        };
        for (String c : new String[]{
            "com.android.server.wm.TaskSnapshotController",
            "com.android.server.wm.AppSnapshotController",
            "com.android.server.wm.ActivitySnapshotController"}) {
            safeHookAll(lp, c,
                new String[]{"getSnapshot", "getTaskSnapshot", "getSnapshotForTask"}, h);
        }
    }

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

    private static void recentTasksFilter(LoadPackageParam lp) {
        XC_MethodHook h = new XC_MethodHook() {
            @Override protected void afterHookedMethod(MethodHookParam p) {
                if (!isAceCalling()) return;
                Object r = p.getResult();
                if (r instanceof java.util.List) {
                    java.util.Iterator<?> it = ((java.util.List<?>) r).iterator();
                    while (it.hasNext()) {
                        if (Util.isHiddenTask(it.next())) it.remove();
                    }
                }
            }
        };
        for (String c : new String[]{"com.android.server.wm.RecentTasks",
                                     "com.android.server.am.RecentTasks"}) {
            safeHookAll(lp, c,
                new String[]{"getRecentTasks", "getRunningTasks", "getRecentTasksImpl",
                             "createRecentTaskInfos", "getAppTasks"}, h);
        }
    }

    // ==================================================================
    // Helpers
    // ==================================================================

    static boolean isHiddenWindow(Object ws) {
        if (ws == null) return false;
        try {
            Object attrs = XposedHelpers.getObjectField(ws, "mAttrs");
            if (attrs != null) {
                String pkg = (String) XposedHelpers.getObjectField(attrs, "packageName");
                if (Config.isHidden(pkg)) return true;
            }
        } catch (Throwable ignore) {}
        try {
            Object session = XposedHelpers.getObjectField(ws, "mSession");
            if (session != null) {
                String pkg = (String) XposedHelpers.getObjectField(session, "mPackageName");
                if (Config.isHidden(pkg)) return true;
            }
        } catch (Throwable ignore) {}
        return false;
    }

    private static boolean isResultHiddenOrWrapsHidden(Object r) {
        if (r == null) return false;
        if (isHiddenWindow(r)) return true;
        for (String f : new String[]{"mWindow", "window", "mWindowState", "windowState"}) {
            try {
                Object inner = XposedHelpers.getObjectField(r, f);
                if (isHiddenWindow(inner)) return true;
            } catch (Throwable ignore) {}
        }
        for (String f : new String[]{"packageName", "mPackageName", "ownerPackageName"}) {
            try {
                Object v = XposedHelpers.getObjectField(r, f);
                if (v instanceof String && Config.isHidden((String) v)) return true;
            } catch (Throwable ignore) {}
        }
        return false;
    }

    // ==================================================================
    // Input device enumeration filter (UID-gated).
    //
    // v1.7.2 (current): CONSISTENT-NULL hide.
    //   - Y700 Gen 3 native hardware occupies ids -1..8. Anything above
    //     is a plugged-in peripheral (keyboard/mouse) or a mapper's UHID
    //     device. User wants them completely invisible to ACE.
    //   - getInputDeviceIds() → filtered to ids ≤ MAX
    //   - getInputDevice(id > MAX) → null, ALWAYS
    //   - No gap: sequential queries 9, 10, 11, ... all return null
    //     consistently. ACE's view of the world ends cleanly at id=MAX.
    //
    // Known residual (Vector B): MotionEvent.getDeviceId() returned to the
    // app still carries the real mapper device id. If ACE reads that id
    // off an incoming event and queries getInputDevice(id), it gets null
    // → mismatch leak. Closing this requires rewriting the deviceId at
    // dispatch time, which is native C++ (NativeInputManagerService) or
    // kernel-level (KPM). Not fixable from android-scope Xposed alone.
    //
    // History:
    //   v1.7.0: null for id > MAX (this code again)
    //   v1.7.1: clone touchscreen for id > MAX — reverted: created
    //           phantom touchscreens on legit hardware slots and showed
    //           a gap + resolvable high ID pattern.
    // ==================================================================

    private static void gatedInputDeviceFilter(LoadPackageParam lp) {
        try {
            Class<?> ims = XposedHelpers.findClassIfExists(
                "com.android.server.input.InputManagerService", lp.classLoader);
            if (ims == null) {
                XposedBridge.log("[HMH] InputManagerService class not found");
                return;
            }

            final int MAX = Config.INPUT_DEVICE_MAX_VISIBLE_ID;
            int hooked = 0;

            for (Method m : ims.getDeclaredMethods()) {
                String name = m.getName();

                // getInputDeviceIds() → filter int[] above MAX.
                if ("getInputDeviceIds".equals(name) && m.getParameterCount() == 0) {
                    try {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override protected void afterHookedMethod(MethodHookParam p) {
                                if (!isAceCalling()) return;
                                Object r = p.getResult();
                                if (!(r instanceof int[])) return;
                                int[] orig = (int[]) r;
                                int keep = 0;
                                for (int id : orig) if (id <= MAX) keep++;
                                if (keep == orig.length) return;
                                int[] out = new int[keep];
                                int j = 0;
                                for (int id : orig) if (id <= MAX) out[j++] = id;
                                p.setResult(out);
                            }
                        });
                        hooked++;
                    } catch (Throwable t) {
                        XposedBridge.log("[HMH] hook IMS.getInputDeviceIds failed: " + t);
                    }
                    continue;
                }

                // getInputDevice(int) → null for every id > MAX, consistently.
                if ("getInputDevice".equals(name)
                        && m.getParameterCount() == 1
                        && m.getParameterTypes()[0] == int.class) {
                    try {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override protected void beforeHookedMethod(MethodHookParam p) {
                                if (!isAceCalling()) return;
                                Object a0 = p.args[0];
                                if (!(a0 instanceof Integer)) return;
                                int id = (Integer) a0;
                                if (id > MAX) p.setResult(null);
                            }
                        });
                        hooked++;
                    } catch (Throwable t) {
                        XposedBridge.log("[HMH] hook IMS.getInputDevice(int) failed: " + t);
                    }
                }
            }

            XposedBridge.log("[HMH] gatedInputDeviceFilter installed (max_id=" + MAX +
                ", hooked=" + hooked + ")");
        } catch (Throwable t) {
            XposedBridge.log("[HMH] gatedInputDeviceFilter failed: " + t);
        }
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
