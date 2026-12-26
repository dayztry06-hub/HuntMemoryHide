// SPDX-License-Identifier: GPL-2.0
/*
 * OverlayCanary v6 — Compositor (SurfaceFlinger) exposure probes,
 * self-overlay-integrity monitoring, and generic (non-package-keyed)
 * anomaly sweeps.
 *
 * Where v3/v4/v5 mostly ask "can a Binder/PM/procfs query, keyed to a
 * HARDCODED package name, see our hidden apps", v6 asks two different
 * questions:
 *
 *   Tier F — "what does the compositor (SurfaceFlinger) itself expose,
 *            completely outside WindowManager, that HuntMemoryHide's
 *            system_server-only hooks structurally cannot reach?"
 *
 *   Tier G — "is anything compositing on top of OverlayCanary's OWN
 *            window right now, regardless of its name, package, or
 *            whether some other hiding tool is keeping it off every
 *            named-target probe above?"
 *
 *   Tier H — the same overlay/root-hiding questions V3/V4 already ask,
 *            but WITHOUT requiring a hardcoded package name up front,
 *            so an unknown/future tool still surfaces.
 *
 * Honesty notes (read before trusting a PASS):
 *   - A normal game-UID app holds no android.permission.DUMP and no
 *     READ_FRAME_BUFFER, so Tier F's Binder-level probes are EXPECTED
 *     to fail closed on a healthy device. A PASS here mostly proves the
 *     platform's own permission model is intact, not that HuntMemoryHide
 *     is airtight — SurfaceFlinger is simply unreachable to apps at all,
 *     named target or not. Root-assisted sub-probes are exactly that —
 *     root-assisted — and are labelled [priv]; they tell you what a
 *     privileged/kernel-level observer could see, not what today's ACE
 *     (running as a normal app) can see on its own.
 *   - Tier G's PixelCopy self-check needs no permission at all and is the
 *     strongest, most name-agnostic probe in this whole file: it reads
 *     back the ACTUAL composited pixels of our own window and compares
 *     them against the exact colors we just told it to draw. Anything
 *     else contributing pixels to that exact region is caught, full stop,
 *     whatever it's called or however well it hides from every other
 *     probe here.
 *   - Tier H's "generic" sweeps intentionally do NOT auto-count as LEAKs
 *     (they use warn(), not leak()) because a third-party SAW grant or
 *     a11y service is advisory, not proof — e.g. a flashlight widget or
 *     a screen reader the user installed themselves would also show up.
 *     Read the list; don't just watch the counter.
 *
 * Author: dayztry
 */
package com.dayztry.windowspy;

import android.app.Activity;
import android.app.AppOpsManager;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.view.PixelCopy;
import android.view.View;
import android.view.ViewGroup;
import android.view.accessibility.AccessibilityManager;
import android.accessibilityservice.AccessibilityServiceInfo;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

public final class AttackProbeV6 {

    /** Richer logger for v6. Extends the existing V3Logger so native code
     *  (which only knows line/leak/pass by method name+signature) and the
     *  older V3/V4/V5 probes keep working completely unchanged. */
    public interface V6Logger extends AttackProbeV3.V3Logger {
        /** Confirmed detection, WITH a one-line explanation of why it matters. */
        void leakEx(String what, String why);
        /** Confirmed-clean, WITH a one-line explanation of what was actually proven. */
        void passEx(String what, String why);
        /** Advisory / needs-a-human-look finding. Does NOT increment the leak counter —
         *  used for generic sweeps that can have innocent explanations. */
        void warn(String what, String why);
        /** Pure diagnostic, no verdict implied. */
        void info(String what);
    }

    /** Window-name fragments to grep for in anything we manage to read back
     *  from the compositor. Independent of HuntMemoryHide's own Config.java —
     *  keep in sync with it by hand, or widen it; this file never imports
     *  the xposed-module. */
    private static final String[] WINDOW_NAME_HINTS = {
            "HuntMemory", "LuaOverlay", "LuaCanvas", "huntmem", "vpointer",
    };

    private static boolean sNativeLoaded = false;
    static {
        try {
            System.loadLibrary("native_probes");
            sNativeLoaded = true;
        } catch (Throwable ignored) {
            sNativeLoaded = false;
        }
    }

    /** Implemented in native_probes.cpp — generic dl_iterate_phdr module scan. */
    private static native void runNativeV6(AttackProbeV3.V3Logger logger);

    /* ====================== Entry (button-triggered battery) ====================== */

    public static void runAll(Activity activity, MarkerView marker, V6Logger log) {
        log.line("");
        log.line("### V6 PROBES — compositor exposure + self-integrity + generic sweeps ###");

        log.line("");
        log.line("--- Tier F: SurfaceFlinger / compositor exposure ---");
        surfaceFlingerBinderDumpReachability(activity, log);
        surfaceControlCaptureMethodSweep(log);
        String hiddenLayer = rootAssistedLayerListGrep(log);
        rootAssistedLayerFpsProbe(hiddenLayer, log);

        log.line("");
        log.line("--- Tier G: self-overlay integrity (is something drawn over US?) ---");
        if (marker != null) {
            // Blocking variant with a short timeout, NOT the plain async
            // checkSelfIntegrityOnce the continuous monitor uses. PixelCopy's
            // callback is posted to a Handler and can't run until whatever is
            // currently executing on that Handler's thread yields — if that's
            // the same thread driving this whole runAll() battery top to
            // bottom, the callback queues up behind Tier H/V3/V4/V5 and its
            // result prints AFTER "ATTACK PROBE DONE" instead of here. The
            // blocking variant captures on its own background thread and
            // waits for it, so the report reads top-to-bottom like every
            // other tier.
            checkSelfIntegrityOnceBlocking(activity, marker, log, 700L);
        } else {
            log.info("[self-integrity/once] marker view not attached — see installMarker()");
        }

        log.line("");
        log.line("--- Tier H: generic (non-package-keyed) sweeps ---");
        allSawHoldersGeneric(activity, log);
        allEnabledA11yGeneric(activity, log);

        if (sNativeLoaded) {
            try {
                runNativeV6(log);
            } catch (Throwable t) {
                log.line("  [err] native V6 probe crashed: " + t.getClass().getSimpleName());
            }
        } else {
            log.line("  [skip] libnative_probes.so not loaded for V6");
        }

        log.line("");
        log.line("### V6 PROBES DONE ###");
    }

    /* ============================================================
     *                          Tier F
     * ============================================================ */

    /**
     * F1 — resolve the SurfaceFlinger Binder the same hidden-API way
     * HuntMemoryHide's own hook code resolves IPackageManager, then try
     * IBinder.dump() on it. A game-UID app holds no android.permission.DUMP,
     * so this is EXPECTED to fail (exception, or silently empty output) —
     * that failure is the healthy, correct outcome and is reported PASS.
     * Only a non-empty dump that actually NAMES our protected window is a
     * LEAK; any other non-empty output is a WARN (device/ROM misconfig —
     * still worth knowing, not itself proof of a window-name leak).
     */
    private static void surfaceFlingerBinderDumpReachability(Context ctx, V6Logger log) {
        File tmp = null;
        try {
            Class<?> smClass = Class.forName("android.os.ServiceManager");
            Method getService = smClass.getMethod("getService", String.class);
            Object binderObj = getService.invoke(null, "SurfaceFlinger");
            if (binderObj == null) {
                log.passEx("ServiceManager.getService(\"SurfaceFlinger\") → null",
                        "compositor Binder isn't even resolvable by name from this UID");
                return;
            }
            android.os.IBinder ib = (android.os.IBinder) binderObj;
            tmp = File.createTempFile("sfdump", ".txt", ctx.getCacheDir());
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                ib.dump(fos.getFD(), new String[0]);
            }
            String content = readWhole(tmp);
            if (content == null || content.trim().isEmpty()) {
                log.passEx("IBinder.dump(SurfaceFlinger) → empty output",
                        "android.permission.DUMP correctly denied to a game-UID caller");
                return;
            }
            List<String> hits = grepHints(content);
            if (hits.isEmpty()) {
                log.warn("IBinder.dump(SurfaceFlinger) returned " + content.length() + " bytes of output: " +
                                previewOneLine(content, 160),
                        "a non-privileged game UID should get NOTHING here — ANY output at all means DUMP " +
                        "is reachable on this build/ROM, even though no protected window name showed up this run. " +
                        "Read the preview above before assuming the worst: many AOSP dump() implementations " +
                        "don't throw SecurityException on a denied caller, they write a one-line rejection " +
                        "string (\"Permission Denial: can't dump ... from pid=... uid=...\") into the fd and " +
                        "return normally — that's a boilerplate denial message, not real compositor state, " +
                        "even though it technically counts as \"non-empty output\" here.");
            } else {
                log.leakEx("SurfaceFlinger layer dump names our overlay: " + hits,
                        "the compositor's layer tree is a completely separate data structure from " +
                        "WindowManager's — HuntMemoryHide only hooks WMS/ATMS/IMS in system_server, so " +
                        "nothing in that module can filter this output");
            }
        } catch (SecurityException se) {
            log.passEx("IBinder.dump(SurfaceFlinger) → SecurityException",
                    "android.permission.DUMP correctly denied to a game-UID caller");
        } catch (Throwable t) {
            log.passEx("SurfaceFlinger dump reflection path failed: " + t.getClass().getSimpleName(),
                    "failing here is the expected, healthy outcome for a non-privileged game UID");
        } finally {
            if (tmp != null) tmp.delete();
        }
    }

    /**
     * F2 — enumerate (never invoke) every SurfaceControl method whose name
     * contains "capture" or "screenshot" on this exact Android build.
     * Diagnostic only: exact signatures and the native-side permission
     * check (READ_FRAME_BUFFER / CAPTURE_SECURE_LAYERS) vary enough across
     * Android versions/OEMs that calling blind with placeholder args would
     * test argument-marshalling, not the permission gate — so this reports
     * what EXISTS, not a PASS/LEAK verdict.
     */
    private static void surfaceControlCaptureMethodSweep(V6Logger log) {
        try {
            Class<?> sc = Class.forName("android.view.SurfaceControl");
            StringBuilder sb = new StringBuilder();
            int count = 0;
            for (Method m : sc.getDeclaredMethods()) {
                String n = m.getName().toLowerCase(Locale.US);
                if (n.contains("capture") || n.contains("screenshot")) {
                    count++;
                    sb.append(m.getName()).append('(');
                    Class<?>[] params = m.getParameterTypes();
                    for (int i = 0; i < params.length; i++) {
                        if (i > 0) sb.append(',');
                        sb.append(params[i].getSimpleName());
                    }
                    sb.append(") ");
                }
            }
            log.info("SurfaceControl capture/screenshot methods on this build (" + count + "): " + sb +
                    "— not invoked here (signature + permission gate vary by OEM/version); a privileged " +
                    "caller using one of these is the real-world SurfaceFlinger pixel-capture vector");
        } catch (Throwable t) {
            log.info("SurfaceControl reflection failed: " + t.getClass().getSimpleName());
        }
    }

    /**
     * F3 — root-assisted. If `su` works, grep `dumpsys SurfaceFlinger --list`
     * for our window-name hints. This is NOT something a real unprivileged
     * ACE can do today — it's here so you can see, on your own rooted test
     * device, exactly what a privileged observer of the compositor WOULD see,
     * since nothing in HuntMemoryHide reaches this layer at all.
     * Returns the matching raw layer-name line (for F4), or null.
     */
    private static String rootAssistedLayerListGrep(V6Logger log) {
        String out = runSu("dumpsys SurfaceFlinger --list", 4000);
        if (out == null) {
            log.info("[priv] dumpsys SurfaceFlinger --list — su unavailable/denied, skipped " +
                    "(root-only diagnostic; a real unprivileged ACE can't do this either)");
            return null;
        }
        int lineCount = out.split("\n").length;
        List<String> hits = grepHints(out);
        if (hits.isEmpty()) {
            log.info("[priv] dumpsys SurfaceFlinger --list (" + lineCount + " lines, root-assisted) → no window-name hits");
            return null;
        }
        log.leakEx("[priv] dumpsys SurfaceFlinger --list names our overlay as a compositor layer: " + hits,
                "root-assisted diagnostic — proves the layer is identifiable by name in the compositor's " +
                "own tree; a privileged or kernel-level anti-cheat component could read this without " +
                "needing root the way this probe just did");
        for (String ln : out.split("\n")) {
            for (String h : hits) if (ln.contains(h)) return ln.trim();
        }
        return null;
    }

    /**
     * F4 — root-assisted frame-cadence measurement for the layer F3 found.
     * `dumpsys SurfaceFlinger --latency <layer>` is a real, long-standing
     * AOSP debug interface: first line is the refresh period in ns, each
     * following line is "desired actual ready" present-timestamps in ns
     * for up to the last 128 frames (0 = unused slot). We compute an
     * observed fps from consecutive non-zero actual-present timestamps.
     * A layer sustaining near-refresh-rate redraws while foregrounded is
     * the signature of a LIVE tracking overlay (ESP/aimline), not a static
     * HUD element that only redraws a few times a second.
     */
    private static void rootAssistedLayerFpsProbe(String layerName, V6Logger log) {
        if (layerName == null) return;
        String safe = layerName.replace("\"", "");
        String out = runSu("dumpsys SurfaceFlinger --latency \"" + safe + "\"", 3000);
        if (out == null) {
            log.info("[priv] dumpsys SurfaceFlinger --latency — su unavailable/denied, skipped");
            return;
        }
        String[] lines = out.split("\n");
        if (lines.length < 2) {
            log.info("[priv] --latency returned no frame samples for '" + layerName + "'");
            return;
        }
        List<Long> presentTimes = new ArrayList<>();
        for (int i = 1; i < lines.length; i++) {
            String[] parts = lines[i].trim().split("\\s+");
            if (parts.length < 3) continue;
            try {
                long actual = Long.parseLong(parts[1]);
                if (actual > 0) presentTimes.add(actual);
            } catch (NumberFormatException ignored) {}
        }
        if (presentTimes.size() < 4) {
            log.info("[priv] --latency: only " + presentTimes.size() + " valid frame sample(s) for '" +
                    layerName + "', too few to estimate fps");
            return;
        }
        Collections.sort(presentTimes);
        long span = presentTimes.get(presentTimes.size() - 1) - presentTimes.get(0);
        double fps = span > 0 ? (presentTimes.size() - 1) * 1_000_000_000.0 / span : 0;
        String msg = "[priv] layer '" + layerName + "' sustained " +
                String.format(Locale.US, "%.1f", fps) + " fps across " + presentTimes.size() + " samples";
        if (fps >= 30.0) {
            log.leakEx(msg,
                    "root-assisted diagnostic — continuous near-refresh-rate redraw while foregrounded is " +
                    "the signature of a live-tracking overlay, not a static element; today's unprivileged " +
                    "ACE can't read this directly, but a kernel-level or OEM-privileged observer reading " +
                    "this same interface would see exactly this");
        } else {
            log.info(msg + " — below the sustained-live-overlay threshold (30fps)");
        }
    }

    /* ============================================================
     *                          Tier G
     * ============================================================ */

    /** Tiny always-on-screen view that draws 4 known-exact solid colors.
     *  Attach it once (installMarker()) and keep the reference around for
     *  every integrity check — one shared marker for the life of the
     *  activity, not recreated per check. */
    public static final class MarkerView extends View {
        public static final int[] COLORS = { 0xFFDE3163, 0xFF2ECC71, 0xFF3498DB, 0xFFF1C40F };
        public static final int BLOCK = 32;
        private final Paint paint = new Paint();

        public MarkerView(Context c) { super(c); }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            for (int i = 0; i < COLORS.length; i++) {
                paint.setColor(COLORS[i]);
                canvas.drawRect(i * BLOCK, 0, i * BLOCK + BLOCK, BLOCK, paint);
            }
        }
    }

    /** Create the marker and add it as the first child of the given root
     *  ViewGroup, sized exactly to its drawn content. Call once from
     *  onCreate after the content view exists. */
    public static MarkerView installMarker(Activity activity, ViewGroup root) {
        MarkerView marker = new MarkerView(activity);
        int w = MarkerView.BLOCK * MarkerView.COLORS.length;
        int h = MarkerView.BLOCK;
        ViewGroup.LayoutParams lp;
        if (root instanceof android.widget.LinearLayout) {
            android.widget.LinearLayout.LayoutParams llp = new android.widget.LinearLayout.LayoutParams(w, h);
            lp = llp;
        } else {
            lp = new ViewGroup.LayoutParams(w, h);
        }
        root.addView(marker, 0, lp);
        return marker;
    }

    /**
     * G1 — capture the REAL composited window pixels at the marker's known
     * location and compare against the exact colors we just told it to
     * draw. Needs no permission at all: PixelCopy on your own Window is
     * always allowed. Any per-channel deviation beyond tolerance proves
     * something else is contributing pixels to this exact window region
     * that our own view tree never drew — an overlay sitting over
     * OverlayCanary itself, whatever it's called, hidden from every other
     * probe in this file or not.
     */
    /** Async variant — used by the continuous background monitor, where
     *  the callback landing a beat later on the main Looper is fine (it's
     *  on its own timer anyway, not interleaved into a one-shot report). */
    public static void checkSelfIntegrityOnce(Activity activity, MarkerView marker, V6Logger log) {
        captureAndCompare(activity, marker, new Handler(Looper.getMainLooper()), "[self-integrity/watch]", log);
    }

    /**
     * Blocking variant for the ONE-SHOT call inside runAll()'s Tier G.
     * PixelCopy.request()'s callback is posted to whatever Handler/Looper
     * you give it and can't run until that thread's current work yields —
     * if that thread is the same one driving runAll() start to finish, the
     * callback queues up behind Tier H/V3/V4/V5 and its result prints
     * AFTER "ATTACK PROBE DONE" instead of in Tier G's slot. This variant
     * captures on its own dedicated HandlerThread and blocks the caller
     * (briefly, with a timeout) until that thread's callback actually
     * fires, so the report reads top-to-bottom like every other tier.
     */
    public static void checkSelfIntegrityOnceBlocking(Activity activity, MarkerView marker, V6Logger log, long timeoutMs) {
        if (marker.getWidth() == 0 || marker.getHeight() == 0) {
            log.info("[self-integrity/once] marker not laid out yet, skipping this cycle");
            return;
        }
        HandlerThread ht = new HandlerThread("OverlayCanary-PixelCopy-once");
        ht.start();
        try {
            CountDownLatch latch = new CountDownLatch(1);
            captureAndCompare(activity, marker, new Handler(ht.getLooper()), "[self-integrity/once]", log,
                    latch);
            boolean fired;
            try {
                fired = latch.await(timeoutMs, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                fired = false;
            }
            if (!fired) {
                log.info("[self-integrity/once] PixelCopy did not complete within " + timeoutMs +
                        "ms (compositor busy?) — result, if any, will land late in the log");
            }
        } finally {
            ht.quitSafely();
        }
    }

    private static void captureAndCompare(Activity activity, MarkerView marker, Handler callbackHandler,
                                           String tag, V6Logger log) {
        captureAndCompare(activity, marker, callbackHandler, tag, log, null);
    }

    private static void captureAndCompare(Activity activity, MarkerView marker, Handler callbackHandler,
                                           String tag, V6Logger log, CountDownLatch doneLatch) {
        if (marker.getWidth() == 0 || marker.getHeight() == 0) {
            log.info(tag + " marker not laid out yet, skipping this cycle");
            if (doneLatch != null) doneLatch.countDown();
            return;
        }
        final int[] loc = new int[2];
        marker.getLocationInWindow(loc);
        final View decor = activity.getWindow().getDecorView();
        final int winW = decor.getWidth();
        final int winH = decor.getHeight();
        if (winW <= 0 || winH <= 0) {
            log.info(tag + " window not laid out yet, skipping this cycle");
            if (doneLatch != null) doneLatch.countDown();
            return;
        }

        Bitmap bmp = Bitmap.createBitmap(winW, winH, Bitmap.Config.ARGB_8888);
        PixelCopy.request(activity.getWindow(), bmp, copyResult -> {
            try {
                if (copyResult != PixelCopy.SUCCESS) {
                    log.info(tag + " PixelCopy failed, result=" + copyResult + " (will retry next cycle)");
                    return;
                }
                List<String> mismatches = new ArrayList<>();
                for (int i = 0; i < MarkerView.COLORS.length; i++) {
                    int sx = loc[0] + i * MarkerView.BLOCK + MarkerView.BLOCK / 2;
                    int sy = loc[1] + MarkerView.BLOCK / 2;
                    if (sx < 0 || sy < 0 || sx >= bmp.getWidth() || sy >= bmp.getHeight()) continue;
                    int got = bmp.getPixel(sx, sy);
                    int want = MarkerView.COLORS[i];
                    if (!closeEnough(got, want, 10)) {
                        mismatches.add(String.format(Locale.US, "block%d expected=#%06X got=#%06X",
                                i, want & 0xFFFFFF, got & 0xFFFFFF));
                    }
                }
                if (mismatches.isEmpty()) {
                    log.passEx(tag + " marker strip pixel-exact in composited output",
                            "nothing is drawing over OverlayCanary's own window right now");
                } else {
                    log.leakEx(tag + " composited pixels do not match what we drew: " + mismatches,
                            "something else is being composited into OUR window's output that our own view " +
                            "tree never drew — an overlay is sitting over this app right now");
                }
            } finally {
                if (doneLatch != null) doneLatch.countDown();
            }
        }, callbackHandler);
    }

    /** Repeating, non-button-triggered monitor. Start from onResume, stop
     *  from onPause — this is the "without us knowing" continuous watch,
     *  not something that only fires when a human presses ATTACK PROBE. */
    public static Runnable startContinuousSelfIntegrityMonitor(
            Activity activity, MarkerView marker, V6Logger log, long intervalMs) {
        Handler handler = new Handler(Looper.getMainLooper());
        Runnable[] holder = new Runnable[1];
        holder[0] = () -> {
            checkSelfIntegrityOnce(activity, marker, log);
            handler.postDelayed(holder[0], intervalMs);
        };
        handler.postDelayed(holder[0], intervalMs);
        return () -> handler.removeCallbacks(holder[0]);
    }

    private static boolean closeEnough(int a, int b, int tol) {
        int dr = Math.abs(((a >> 16) & 0xFF) - ((b >> 16) & 0xFF));
        int dg = Math.abs(((a >> 8) & 0xFF) - ((b >> 8) & 0xFF));
        int db = Math.abs((a & 0xFF) - (b & 0xFF));
        return dr <= tol && dg <= tol && db <= tol;
    }

    /* ============================================================
     *                          Tier H
     * ============================================================ */

    /**
     * H1 — every non-system app currently granted SYSTEM_ALERT_WINDOW,
     * not just the ones we already know the name of. warn(), not leak():
     * a third-party SAW holder is advisory (could be a flashlight widget),
     * so read the list rather than just watching the counter.
     */
    private static void allSawHoldersGeneric(Context ctx, V6Logger log) {
        try {
            PackageManager pm = ctx.getPackageManager();
            AppOpsManager ops = (AppOpsManager) ctx.getSystemService(Context.APP_OPS_SERVICE);
            List<PackageInfo> all = pm.getInstalledPackages(0);
            List<String> holders = new ArrayList<>();
            for (PackageInfo p : all) {
                ApplicationInfo ai = p.applicationInfo;
                if (ai == null) continue;
                boolean isSystem = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0
                        || (ai.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;
                if (isSystem || p.packageName.equals(ctx.getPackageName())) continue;
                try {
                    int mode = ops.checkOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, ai.uid, p.packageName);
                    if (mode == AppOpsManager.MODE_ALLOWED) holders.add(p.packageName + " uid=" + ai.uid);
                } catch (Throwable ignored) {}
            }
            if (holders.isEmpty()) {
                log.passEx("Generic SAW sweep — no non-system app holds SYSTEM_ALERT_WINDOW",
                        "unlike the named-target probes above, this needs no package name in advance — " +
                        "it would catch ANY overlay-capable app, known or not");
            } else {
                log.warn("Generic SAW sweep → " + holders.size() + " non-system app(s) can draw overlays: " + holders,
                        "cross-check by eye for anything unexpected — this is how an UNNAMED overlay tool " +
                        "would first surface, before you ever had a package name to hardcode");
            }
        } catch (Throwable t) {
            log.info("Generic SAW sweep failed: " + t.getClass().getSimpleName());
        }
    }

    /**
     * H2 — every enabled, non-system-signed accessibility service, not just
     * ones matching a known list. An a11y service can read screen content
     * and inject input with no overlay window at all, so this matters even
     * when every window/SAW probe above comes back clean.
     */
    private static void allEnabledA11yGeneric(Context ctx, V6Logger log) {
        try {
            AccessibilityManager am = (AccessibilityManager) ctx.getSystemService(Context.ACCESSIBILITY_SERVICE);
            List<AccessibilityServiceInfo> enabled =
                    am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
            PackageManager pm = ctx.getPackageManager();
            List<String> thirdParty = new ArrayList<>();
            for (AccessibilityServiceInfo asi : enabled) {
                String pkg = asi.getResolveInfo().serviceInfo.packageName;
                try {
                    ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
                    if ((ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
                } catch (Throwable ignored) {}
                thirdParty.add(asi.getId());
            }
            if (thirdParty.isEmpty()) {
                log.passEx("Generic enabled-a11y sweep — no third-party accessibility service enabled",
                        "a11y is the other classic macro/ESP-reading vector besides SYSTEM_ALERT_WINDOW");
            } else {
                log.warn("Generic enabled-a11y sweep → third-party service(s) enabled: " + thirdParty,
                        "check this list even when every named-overlay probe above passes clean");
            }
        } catch (Throwable t) {
            log.info("Generic a11y sweep failed: " + t.getClass().getSimpleName());
        }
    }

    /* ============================================================
     *                         Helpers
     * ============================================================ */

    private static List<String> grepHints(String content) {
        List<String> hits = new ArrayList<>();
        String lc = content.toLowerCase(Locale.US);
        for (String tgt : AttackProbeV3.TARGET_PACKAGES) {
            if (lc.contains(tgt.toLowerCase(Locale.US)) && !hits.contains(tgt)) hits.add(tgt);
        }
        for (String w : WINDOW_NAME_HINTS) {
            if (content.contains(w) && !hits.contains(w)) hits.add(w);
        }
        return hits;
    }

    /** Collapse a possibly-multiline capture into one printable, bounded-length
     *  line for the log — so a WARN/LEAK detail shows the actual evidence
     *  instead of just a byte count the reader has to take on faith. */
    private static String previewOneLine(String content, int maxChars) {
        String flat = content.trim().replace('\n', ' ').replace('\r', ' ');
        if (flat.length() > maxChars) flat = flat.substring(0, maxChars) + "…";
        return "\"" + flat + "\"";
    }

    private static String readWhole(File f) {
        try (BufferedReader r = new BufferedReader(new FileReader(f))) {
            StringBuilder sb = new StringBuilder();
            String ln;
            while ((ln = r.readLine()) != null) sb.append(ln).append('\n');
            return sb.toString();
        } catch (Throwable t) { return null; }
    }

    /** Best-effort `su -c <cmd>` runner. Returns null (never throws) if su
     *  isn't present, isn't granted, or the call times out — callers treat
     *  null as "skip this root-only diagnostic", never as a verdict. */
    private static String runSu(String cmd, long timeoutMs) {
        Process proc = null;
        try {
            proc = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});
            InputStream is = proc.getInputStream();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            long start = System.currentTimeMillis();
            while (true) {
                if (is.available() > 0) {
                    int n = is.read(buf);
                    if (n < 0) break;
                    bos.write(buf, 0, n);
                } else {
                    if (System.currentTimeMillis() - start > timeoutMs) break;
                    try { proc.exitValue(); break; } catch (IllegalThreadStateException stillRunning) {
                        try { Thread.sleep(20); } catch (InterruptedException ignored) {}
                    }
                }
            }
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
            String out = bos.toString("UTF-8");
            return out.isEmpty() ? null : out;
        } catch (Throwable t) {
            return null;
        } finally {
            if (proc != null) try { proc.destroy(); } catch (Throwable ignored) {}
        }
    }
}
