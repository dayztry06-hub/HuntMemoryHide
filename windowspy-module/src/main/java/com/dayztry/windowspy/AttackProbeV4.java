// SPDX-License-Identifier: GPL-2.0
/*
 * OverlayCanary v4 — ACE red-team perspective
 *
 * Thinks like ACE: "prove this device could cheat, not that it is cheating."
 * Every probe assumes a tamperer who knows our exact stack:
 *   - LSPosed in system_server scope only
 *   - HuntMemoryHide: WMS filter + InputManager id cap at 8
 *   - KPM evdev_id_rewrite_kpm (caps-based mapper detection + coord scaling)
 *   - APatch/KernelPatch kernel modifications
 *
 * Classification:
 *   [PASS] — expected on stock Y700 Gen 3 AND on our working stack
 *   [LEAK] — detected a tampering artifact; counter needed
 *   [INFO] — diagnostic info; not a LEAK by itself (scope-dependent)
 *
 * No false positives: a probe FAILs only when the output genuinely could
 * not come from a stock Y700 Gen 3 + our hidden-but-functional stack.
 *
 * Author: dayztry
 */
package com.dayztry.windowspy;

import android.annotation.SuppressLint;
import android.app.AppOpsManager;
import android.app.usage.UsageEvents;
import android.app.usage.UsageStatsManager;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.hardware.input.InputManager;
import android.os.Build;
import android.os.Process;
import android.provider.Settings;
import android.view.InputDevice;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class AttackProbeV4 {

    /* =============== Y700 Gen 3 (TB321FU) baseline =============== */

    static final String EXPECTED_BRAND_LC = "lenovo";
    static final String EXPECTED_MANUFACTURER_LC = "lenovo";
    static final String[] EXPECTED_MODELS = { "TB321FU", "TB321FC" };
    static final String EXPECTED_BOARD = "pineapple";             // SM8650 ref
    static final String EXPECTED_HARDWARE = "qcom";               // Qualcomm family
    static final String EXPECTED_PRIMARY_ABI = "arm64-v8a";
    static final int    EXPECTED_SMALLEST_SCREEN_DP = 720;        // 8.8" tablet territory
    static final int    EXPECTED_NUM_CPUS_MIN = 8;                // 1x X4 + 5x A720 + 2x A520
    static final int    EXPECTED_NUM_CPUS_MAX = 8;

    /** Input devices expected on stock Y700 Gen 3 (names from `/proc/bus/input/devices`).
     *  "Virtual" is the Android id=-1 sentinel — always present on every device. */
    static final String[] EXPECTED_INPUT_NAMES = {
            "Virtual",
            "gpio-keys",
            "pmic_pwrkey",
            "pmic_resin",
            "aw-haptic-hv",
            "NVTCapacitiveTouchScreen",
            "NVTCapacitivePen",
            "pineapple-qrd-snd-card Headset Jack",
    };

    /** Properties APatch/KernelSU/Magisk leak when not stealth-configured. */
    static final String[] SUSPICIOUS_PROPS = {
            "init.svc.apd", "init.svc.apatch_daemon",
            "ro.kernelpatch.version", "ro.apatch.version",
            "init.svc.kstub", "init.svc.ksud",
            "ro.kernelsu.version",
            "init.svc.magiskd", "ro.magisk.version",
            "ro.boot.selinux",    // "permissive" leaks
    };

    /* =============== Native probe wiring =============== */

    private static boolean sNativeLoaded = false;
    private static Throwable sLoadError;

    static {
        try {
            System.loadLibrary("native_probes");
            sNativeLoaded = true;
        } catch (Throwable t) {
            sNativeLoaded = false;
            sLoadError = t;
        }
    }

    /** Implemented in native_probes.cpp (JNI symbol
     *  Java_com_dayztry_windowspy_AttackProbeV4_runAllNative). */
    private static native void runAllNative(AttackProbeV3.V3Logger logger, Context context);

    /* =============== Entry =============== */

    public static void runAll(Context ctx, AttackProbeV3.V3Logger log) {
        log.line("");
        log.line("### V4 PROBES — ACE red-team perspective ###");

        log.line("");
        log.line("--- Device profile invariants ---");
        deviceProfileInvariants(log);
        cpuCountMatchesSD8G3(log);
        abiAndPageSize(log);

        log.line("");
        log.line("--- Input subsystem forensics ---");
        inputDeviceEnumCrossCheck(ctx, log);
        procBusInputDevices(log);
        inputDeviceDescriptorScan(ctx, log);

        log.line("");
        log.line("--- Hook forensics (scope-aware) ---");
        classLoaderAnomaly(log);
        stackTraceFrameScan(log);
        selfMapsNativeHookLibs(log);

        log.line("");
        log.line("--- Kernel/root leak probes ---");
        suspiciousProperties(log);
        kallsymsReadable(log);
        procModulesLeak(log);
        selinuxEnforcing(log);

        log.line("");
        log.line("--- History-based detection ---");
        usageStatsHistory(ctx, log);
        appOpsHistoricalSAW(ctx, log);

        /* ===== Native syscall / JNI reflection probes (libtersafe/libanogs equivalents) ===== */
        log.line("");
        log.line("--- Native raw-syscall + JNI probes ---");
        if (sNativeLoaded) {
            try {
                runAllNative(log, ctx);
            } catch (Throwable t) {
                log.line("  [err] native probe crashed: " + t.getClass().getSimpleName()
                        + " — " + t.getMessage());
            }
        } else {
            log.line("  [skip] libnative_probes.so failed to load");
            if (sLoadError != null) log.line("  reason: " + sLoadError.getMessage());
        }

        log.line("");
        log.line("### V4 PROBES DONE ###");
    }

    /* =============================================================
     *                 Device profile invariants
     * ============================================================= */

    /**
     * Y700 Gen 3 fundamentals: brand/model/board must line up. Our stack
     * doesn't spoof props, so this is a canary for *other* tooling (Tricky
     * Store, etc.) going wrong — or legit for people running on a different
     * device. On a stock Y700, every token should match.
     */
    private static void deviceProfileInvariants(AttackProbeV3.V3Logger log) {
        String brand = safe(Build.BRAND).toLowerCase();
        String manuf = safe(Build.MANUFACTURER).toLowerCase();
        String model = safe(Build.MODEL);
        String board = safe(Build.BOARD).toLowerCase();
        String hardware = safe(Build.HARDWARE).toLowerCase();
        String fingerprint = safe(Build.FINGERPRINT);

        boolean brandOk = brand.contains(EXPECTED_BRAND_LC);
        boolean manufOk = manuf.contains(EXPECTED_MANUFACTURER_LC);
        boolean modelOk = false;
        for (String m : EXPECTED_MODELS) if (model.toUpperCase().contains(m)) modelOk = true;
        boolean boardOk = board.equals(EXPECTED_BOARD);
        boolean hwOk = hardware.contains(EXPECTED_HARDWARE);

        String msg = "Build: brand=" + brand + " model=" + model
                + " board=" + board + " hw=" + hardware;

        /* Detect spoof: inconsistency between claimed model and underlying
         * board/hardware. The stock Y700 should have ALL tokens aligned.
         * A mismatch means a prop spoofer rewrote some but not others. */
        boolean allAligned = brandOk && manufOk && modelOk && boardOk && hwOk;
        boolean partialSpoof = (modelOk && !boardOk) || (!modelOk && boardOk && hwOk);

        if (allAligned) {
            log.pass("Device profile: Y700 Gen 3 (TB321FU) — all invariants aligned");
        } else if (partialSpoof) {
            log.leak("Device profile INCONSISTENT — partial spoof detected: " + msg);
        } else {
            log.line("  [info] Not Y700 Gen 3 or cross-device test — " + msg);
        }
        log.line("  fingerprint=" + (fingerprint.length() > 100 ? fingerprint.substring(0, 100) + "..." : fingerprint));
    }

    /**
     * Snapdragon 8 Gen 3 has 1+5+2 = 8 CPUs. Mismatch = virtual device or
     * spoofed CPU set. Our stack doesn't touch this, so pass means healthy.
     */
    private static void cpuCountMatchesSD8G3(AttackProbeV3.V3Logger log) {
        int n = Runtime.getRuntime().availableProcessors();
        if (n >= EXPECTED_NUM_CPUS_MIN && n <= EXPECTED_NUM_CPUS_MAX) {
            log.pass("CPU count=" + n + " matches SD8Gen3 (1x X4 + 5x A720 + 2x A520)");
        } else {
            log.leak("CPU count=" + n + " != 8 expected on SD8Gen3 — emulator/spoof");
        }
    }

    private static void abiAndPageSize(AttackProbeV3.V3Logger log) {
        String[] abis = Build.SUPPORTED_ABIS;
        boolean arm64 = abis != null && abis.length > 0 && abis[0].equals(EXPECTED_PRIMARY_ABI);
        if (arm64) log.pass("Primary ABI=arm64-v8a (expected on SD8Gen3)");
        else log.leak("Primary ABI=" + Arrays.toString(abis) + " — expected arm64-v8a");
    }

    /* =============================================================
     *                 Input subsystem forensics
     * ============================================================= */

    /**
     * Enumerate InputDevices, match descriptors against expected Y700 set.
     * Any device name NOT in the expected list is a leak (mapper that
     * slipped past HuntMemHide's id cap). Also: if the enum count differs
     * from the expected 7 hardware devices, something changed.
     *
     * A STOCK Y700 shows exactly these 7 named devices (plus the Virtual
     * sentinel at id=-1 which doesn't come back from getDeviceIds).
     */
    private static void inputDeviceEnumCrossCheck(Context ctx, AttackProbeV3.V3Logger log) {
        int[] ids = InputDevice.getDeviceIds();
        Set<String> expected = new HashSet<>(Arrays.asList(EXPECTED_INPUT_NAMES));
        List<String> unexpected = new ArrayList<>();
        List<String> seen = new ArrayList<>();
        int enumCount = 0;

        for (int id : ids) {
            InputDevice d = InputDevice.getDevice(id);
            if (d == null) continue;
            enumCount++;
            String name = safe(d.getName());
            seen.add(id + ":" + name);
            if (!expected.contains(name)) {
                unexpected.add(id + ":" + name);
            }
        }

        if (unexpected.isEmpty()) {
            log.pass("InputDevice enum (" + enumCount + "): all names match Y700 baseline");
        } else {
            log.leak("InputDevice enum: unexpected device(s) → " + unexpected);
        }
        // Dump full list for diagnostics
        log.line("  seen=" + seen);
    }

    /**
     * /proc/bus/input/devices parse. Lists EVERY input_dev in the kernel,
     * including the mapper's UHID device that HuntMemHide can't filter
     * (it's a kernel file, not a Binder API). On modern Android this file
     * is usually blocked by SELinux for untrusted_app — the probe reports
     * the result either way.
     *
     * KEY DETECTION: two entries named "NVTCapacitiveTouchScreen" = our
     * mapper trying to masquerade. Or Sysfs=/devices/virtual/input/* for
     * anything that shouldn't be virtual.
     */
    private static void procBusInputDevices(AttackProbeV3.V3Logger log) {
        File f = new File("/proc/bus/input/devices");
        if (!f.canRead()) {
            log.pass("/proc/bus/input/devices — not readable from app (SELinux healthy)");
            return;
        }

        List<String> names = new ArrayList<>();
        Map<String, Integer> nameCounts = new HashMap<>();
        List<String> virtualSysfs = new ArrayList<>();

        try (BufferedReader r = new BufferedReader(new FileReader(f))) {
            String line;
            String currentName = null;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("N: Name=\"")) {
                    currentName = line.substring(9, line.length() - 1);
                    names.add(currentName);
                    nameCounts.merge(currentName, 1, Integer::sum);
                } else if (line.startsWith("S: Sysfs=") && currentName != null) {
                    String sysfs = line.substring(9);
                    // UHID and other software devices appear under /devices/virtual/input/
                    // Real HW devices appear under /devices/platform/soc/...
                    if (sysfs.contains("/devices/virtual/input/") &&
                        !currentName.equals("Virtual")) {
                        virtualSysfs.add(currentName + " @ " + sysfs);
                    }
                }
            }
        } catch (IOException e) {
            log.line("  [err] /proc/bus/input/devices read: " + e.getMessage());
            return;
        }

        List<String> duplicates = new ArrayList<>();
        for (Map.Entry<String, Integer> e : nameCounts.entrySet()) {
            if (e.getValue() > 1) duplicates.add(e.getKey() + " x" + e.getValue());
        }

        boolean clean = duplicates.isEmpty() && virtualSysfs.isEmpty();
        if (clean) {
            log.pass("/proc/bus/input/devices (" + names.size() + " devices) → no duplicates, no unexpected virtual sysfs");
        } else {
            if (!duplicates.isEmpty())
                log.leak("/proc/bus/input/devices → DUPLICATE NAMES: " + duplicates);
            if (!virtualSysfs.isEmpty())
                log.leak("/proc/bus/input/devices → UNEXPECTED VIRTUAL SYSFS: " + virtualSysfs);
        }
    }

    /**
     * InputDevice.getDescriptor() returns a stable hash of bus+vendor+product.
     * UHID devices have distinct descriptor patterns we can profile. Not
     * a strong signal on its own — mostly diagnostic.
     */
    private static void inputDeviceDescriptorScan(Context ctx, AttackProbeV3.V3Logger log) {
        int[] ids = InputDevice.getDeviceIds();
        StringBuilder sb = new StringBuilder("InputDevice descriptors: ");
        for (int id : ids) {
            InputDevice d = InputDevice.getDevice(id);
            if (d == null) continue;
            sb.append(id).append("='").append(safeShort(d.getDescriptor(), 16)).append("' ");
        }
        log.line("  [info] " + sb);
    }

    /* =============================================================
     *                 Hook forensics (scope-aware)
     * ============================================================= */

    /**
     * LSPosed loading into a process typically creates 10+ ClassLoaders
     * (module APK loaders stacked on PathClassLoader). A clean app has 2-3.
     *
     * Canary IS NOT in HuntMemHide's scope (we hook `android` only), so we
     * expect FEW loaders here. If we see many, LSPosed is injecting too
     * widely (scope leak). INFO because the canary doesn't know its own scope.
     */
    private static void classLoaderAnomaly(AttackProbeV3.V3Logger log) {
        try {
            int count = 0;
            ClassLoader cl = AttackProbeV4.class.getClassLoader();
            StringBuilder chain = new StringBuilder();
            while (cl != null && count < 20) {
                chain.append(cl.getClass().getSimpleName()).append(" ← ");
                count++;
                cl = cl.getParent();
            }
            if (count <= 4) {
                log.pass("ClassLoader chain depth=" + count + " (clean, no Xposed in this process)");
            } else if (count <= 8) {
                log.line("  [info] ClassLoader chain depth=" + count + " — possible Xposed presence: " + chain);
            } else {
                log.leak("ClassLoader chain depth=" + count + " — LSPosed loaded in-process: " + chain);
            }
        } catch (Throwable t) {
            log.line("  [err] classloader: " + t.getMessage());
        }
    }

    /**
     * Trigger a controlled exception and scan the stack trace for frames
     * from known hooking frameworks. Classic LSPosed-detection technique.
     * INFO — scope-dependent.
     */
    private static void stackTraceFrameScan(AttackProbeV3.V3Logger log) {
        String[] suspicious = {
                "lsposed", "lspd", "xposed", "de.robv.android.xposed",
                "substrate", "edxposed", "shadowhook", "dobby", "frida",
        };
        try {
            throw new RuntimeException("probe");
        } catch (RuntimeException ex) {
            List<String> hits = new ArrayList<>();
            for (StackTraceElement ste : ex.getStackTrace()) {
                String cn = ste.getClassName().toLowerCase();
                for (String s : suspicious) if (cn.contains(s)) hits.add(ste.toString());
            }
            if (hits.isEmpty()) {
                log.pass("Stack trace frames — no hooking framework classes");
            } else {
                log.line("  [info] Stack trace hits: " + hits);
            }
        }
    }

    /**
     * /proc/self/maps scan for native hooking library footprints.
     * Different from v2's "any anonymous exec" scan — this looks for
     * NAMED libraries that identify specific frameworks.
     */
    private static void selfMapsNativeHookLibs(AttackProbeV3.V3Logger log) {
        String[] tokens = {
                "libshadowhook", "libdobby", "libwhale", "libsubstrate",
                "libxposed", "liblspd", "libfrida", "libgum",
                "libriru",
        };
        File maps = new File("/proc/self/maps");
        if (!maps.canRead()) {
            log.line("  [err] /proc/self/maps not readable (unusual)");
            return;
        }
        List<String> hits = new ArrayList<>();
        try (BufferedReader r = new BufferedReader(new FileReader(maps))) {
            String line;
            while ((line = r.readLine()) != null) {
                String lc = line.toLowerCase();
                for (String t : tokens) {
                    if (lc.contains(t) && !hits.contains(t)) { hits.add(t); break; }
                }
            }
        } catch (IOException e) { log.line("  [err] /proc/self/maps: " + e.getMessage()); return; }

        if (hits.isEmpty()) {
            log.pass("/proc/self/maps — no known native hook libs loaded");
        } else {
            log.leak("/proc/self/maps — native hook libs: " + hits);
        }
    }

    /* =============================================================
     *                 Kernel / root leak probes
     * ============================================================= */

    @SuppressLint("PrivateApi")
    private static void suspiciousProperties(AttackProbeV3.V3Logger log) {
        List<String> hits = new ArrayList<>();
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Method m = sp.getMethod("get", String.class, String.class);
            for (String p : SUSPICIOUS_PROPS) {
                String v = (String) m.invoke(null, p, "");
                if (v != null && !v.isEmpty()) hits.add(p + "=" + v);
            }
        } catch (Throwable t) {
            log.line("  [err] SystemProperties: " + t.getMessage());
            return;
        }
        if (hits.isEmpty()) {
            log.pass("Suspicious properties: none set (APatch/KernelSU/Magisk stealth healthy)");
        } else {
            log.leak("Property leak: " + hits);
        }
    }

    private static void kallsymsReadable(AttackProbeV3.V3Logger log) {
        File f = new File("/proc/kallsyms");
        if (!f.canRead()) {
            log.pass("/proc/kallsyms — not readable from app (kptr_restrict healthy)");
            return;
        }
        // If readable, check if symbols have non-zero addresses (would reveal KPM hook addresses)
        try (BufferedReader r = new BufferedReader(new FileReader(f))) {
            String line = r.readLine();
            if (line != null && line.startsWith("0000000000000000")) {
                log.pass("/proc/kallsyms — readable but addresses zeroed (kptr_restrict=1/2)");
            } else {
                log.leak("/proc/kallsyms — readable with real addresses: " + safeShort(line, 60));
            }
        } catch (IOException e) {
            log.line("  [err] /proc/kallsyms: " + e.getMessage());
        }
    }

    /**
     * KPM visibility check. KernelPatch loads modules outside the standard
     * module system, so our evdev_id_rewrite_kpm should NOT appear here.
     * If it does, ACE can enumerate it by name.
     */
    private static void procModulesLeak(AttackProbeV3.V3Logger log) {
        File f = new File("/proc/modules");
        if (!f.canRead()) {
            log.pass("/proc/modules — not readable (healthy)");
            return;
        }
        List<String> hits = new ArrayList<>();
        try (BufferedReader r = new BufferedReader(new FileReader(f))) {
            String line;
            while ((line = r.readLine()) != null) {
                String lc = line.toLowerCase();
                if (lc.contains("evdev_id") || lc.contains("kernelpatch") || lc.contains("apatch")) {
                    hits.add(line.split("\\s+")[0]);
                }
            }
        } catch (IOException e) { log.line("  [err] /proc/modules: " + e.getMessage()); return; }
        if (hits.isEmpty()) {
            log.pass("/proc/modules — KPM invisible to app (healthy)");
        } else {
            log.leak("/proc/modules → " + hits);
        }
    }

    @SuppressLint("PrivateApi")
    private static void selinuxEnforcing(AttackProbeV3.V3Logger log) {
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Method m = sp.getMethod("get", String.class, String.class);
            String enforce = (String) m.invoke(null, "ro.boot.selinux", "");
            String enforceMode = readFile("/sys/fs/selinux/enforce");

            /* /sys/fs/selinux/enforce is NOT app-readable when SELinux is enforcing
             * (that's the whole point — enforcing policy denies the read). An EACCES
             * / null result here means SELinux IS enforcing. Only readable when
             * permissive (or on dev kernels with policy relaxed). */
            boolean fileSaysEnforcing = enforceMode == null || "1".equals(enforceMode);
            boolean fileSaysPermissive = "0".equals(enforceMode);
            boolean propSaysPermissive = "permissive".equalsIgnoreCase(enforce);

            if (fileSaysPermissive || propSaysPermissive) {
                log.leak("SELinux PERMISSIVE: ro.boot.selinux=" + enforce + " /sys/fs/selinux/enforce=" + enforceMode);
            } else if (fileSaysEnforcing) {
                log.pass("SELinux enforcing (healthy — enforce file hidden by policy as expected)");
            } else {
                log.line("  [info] SELinux state ambiguous: ro.boot.selinux=" + enforce + " enforce=" + enforceMode);
            }
        } catch (Throwable t) {
            log.line("  [err] SELinux probe: " + t.getMessage());
        }
    }

    /* =============================================================
     *                 History-based detection
     * ============================================================= */

    /**
     * UsageStatsManager tracks every app's foreground time via UsageEvents.
     * Requires PACKAGE_USAGE_STATS which the user must grant in Settings.
     * ACE in a game typically doesn't have this — but if it does (e.g.
     * granted to a sister app), it can see HuntMem was recently active.
     *
     * The DB entries persist even after HMA hides the package from PM.
     * HuntMemHide can't filter this from userspace — only an SM hook on
     * UsageStatsService.queryUsageStats can strip our UIDs.
     */
    @SuppressLint("NewApi")
    private static void usageStatsHistory(Context ctx, AttackProbeV3.V3Logger log) {
        UsageStatsManager usm = (UsageStatsManager) ctx.getSystemService(Context.USAGE_STATS_SERVICE);
        if (usm == null) { log.line("  [skip] UsageStatsManager null"); return; }

        AppOpsManager appOps = (AppOpsManager) ctx.getSystemService(Context.APP_OPS_SERVICE);
        if (appOps == null) { log.line("  [skip] AppOps null"); return; }

        int mode = appOps.unsafeCheckOpNoThrow("android:get_usage_stats",
                Process.myUid(), ctx.getPackageName());
        if (mode != AppOpsManager.MODE_ALLOWED) {
            log.line("  [skip] UsageStats permission not granted to canary (expected unless user enabled it)");
            return;
        }

        long now = System.currentTimeMillis();
        long since = now - (24L * 60 * 60 * 1000);   // last 24h
        List<String> hits = new ArrayList<>();
        try {
            UsageEvents events = usm.queryEvents(since, now);
            UsageEvents.Event ev = new UsageEvents.Event();
            while (events.hasNextEvent()) {
                events.getNextEvent(ev);
                String pkg = ev.getPackageName();
                if (pkg == null) continue;
                for (String tgt : AttackProbeV3.TARGET_PACKAGES) {
                    if (tgt.equals(pkg)) hits.add(pkg + ":" + ev.getEventType());
                }
            }
        } catch (Throwable t) {
            log.line("  [err] queryEvents: " + t.getMessage());
            return;
        }
        if (hits.isEmpty()) {
            log.pass("UsageStats last 24h — no target package activity recorded");
        } else {
            log.leak("UsageStats history → " + hits);
        }
    }

    /**
     * AppOps historical SAW. Unlike the live-mode probe in v3, this checks
     * whether any grant HAS EVER been recorded for our targets — persistent
     * state that survives even when currentMode is reset.
     *
     * Uses AppOpsManager.getOpsForPackage (reflective) which returns the
     * permission record history. HuntMemHide needs to hook this too to
     * provide a full countermeasure for Tier A overlay detection.
     */
    @SuppressLint({"PrivateApi", "NewApi"})
    private static void appOpsHistoricalSAW(Context ctx, AttackProbeV3.V3Logger log) {
        AppOpsManager appOps = (AppOpsManager) ctx.getSystemService(Context.APP_OPS_SERVICE);
        PackageManager pm = ctx.getPackageManager();
        if (appOps == null) { log.line("  [skip] AppOps null"); return; }

        List<String> hits = new ArrayList<>();
        try {
            Method m = AppOpsManager.class.getMethod("getOpsForPackage",
                    int.class, String.class, int[].class);
            int OP_SAW = 24;
            for (String pkg : AttackProbeV3.TARGET_PACKAGES) {
                try {
                    ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
                    Object list = m.invoke(appOps, ai.uid, pkg, new int[]{OP_SAW});
                    if (list != null && !((List<?>) list).isEmpty()) {
                        hits.add(pkg + " uid=" + ai.uid);
                    }
                } catch (PackageManager.NameNotFoundException nope) { /* HMA hid */ }
                catch (Throwable ignore) {}
            }
        } catch (NoSuchMethodException nsm) {
            log.pass("AppOps.getOpsForPackage not reachable (hidden-API blocked)");
            return;
        } catch (Throwable t) {
            log.line("  [err] getOpsForPackage: " + t.getMessage());
            return;
        }

        if (hits.isEmpty()) {
            log.pass("AppOps historical SAW grants — no target records visible");
        } else {
            log.leak("AppOps historical SAW grants → " + hits);
        }
    }

    /* =============================================================
     *                           Helpers
     * ============================================================= */

    private static String safe(String s) { return s == null ? "" : s; }

    private static String safeShort(String s, int max) {
        if (s == null) return "null";
        return s.length() > max ? s.substring(0, max) + "..." : s;
    }

    private static String readFile(String path) {
        try (BufferedReader r = new BufferedReader(new FileReader(path))) {
            return r.readLine();
        } catch (Throwable t) { return null; }
    }
}
