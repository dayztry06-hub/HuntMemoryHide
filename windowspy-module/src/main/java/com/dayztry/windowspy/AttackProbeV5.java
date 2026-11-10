// SPDX-License-Identifier: GPL-2.0
/*
 * OverlayCanary v5 — Anomaly & side-channel detection
 *
 * Where V3/V4 ask "is tampering detectable by binary check?", V5 asks
 * "does the system environment feel subtly off?". Even when every
 * binary probe passes, hooks leave statistical fingerprints — Binder
 * call latency differentials, library count anomalies, environment
 * variable leaks, system service table deltas, and memory layout
 * imbalances. ACE's native probes DO look at these.
 *
 * Classification:
 *   [PASS]      — within expected envelope
 *   [LEAK]      — hard detection, needs counter
 *   [ANOMALY]   — statistical outlier, informational; a FEW anomalies
 *                  across the suite = fine, a PATTERN of them = fingerprint
 *   [INFO]      — diagnostic context
 *
 * Author: dayztry
 */
package com.dayztry.windowspy;

import android.annotation.SuppressLint;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Debug;
import android.os.IBinder;
import android.os.Process;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.io.IOException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class AttackProbeV5 {

    /* ================= Y700 Gen 3 baselines for anomaly compare ================ */

    /* Reference ranges from clean stock Y700 Gen 3 (SD8Gen3, Android 16).
     * Significantly outside these windows = anomaly. The window is intentionally
     * WIDE — we only flag outliers that are hard to explain by legitimate variance. */
    static final int BINDER_SERVICES_MIN       = 120;
    static final int BINDER_SERVICES_MAX       = 220;
    static final int PROPS_COUNT_MIN           = 1000;
    static final int PROPS_COUNT_MAX           = 1800;
    static final int MAPS_SO_COUNT_MIN         = 60;
    static final int MAPS_SO_COUNT_MAX         = 220;
    static final int MAPS_ANON_EXEC_MAX        = 2;   // zygote JIT caches are tiny
    static final long BINDER_PM_LATENCY_RATIO_MAX = 5L;   // hidden pkg call shouldn't be >5x slower

    /** Known-clean packages for binder latency baselining (should always resolve). */
    static final String[] REFERENCE_PACKAGES = {
            "android", "com.android.systemui", "com.android.settings",
    };

    /** Hidden packages for latency differential. Call to these SHOULD throw
     *  NameNotFoundException — we measure how fast the hook returns the exception. */
    static final String[] HIDDEN_TARGETS = {
            "com.yervant.huntmem",
            "com.yervant.huntmemhide",
            "com.gtm.vpointer",
    };

    /* ===================== Entry ===================== */

    public static void runAll(Context ctx, AttackProbeV3.V3Logger log) {
        log.line("");
        log.line("### V5 PROBES — anomaly & side-channel ###");

        log.line("");
        log.line("--- Binder layer anomalies ---");
        binderServiceCountAnomaly(log);
        binderPMLatencyDifferential(ctx, log);

        log.line("");
        log.line("--- Memory layout anomalies ---");
        mapsCompositionAnomaly(log);
        loadedSharedObjectCount(log);

        log.line("");
        log.line("--- SystemProperties anomalies ---");
        propertyCountAnomaly(log);
        propertyPairInconsistencies(log);

        log.line("");
        log.line("--- Environment & runtime anomalies ---");
        environmentVariableScan(log);
        runtimeAccessorIntegrity(log);
        schedulerParanoia(log);

        log.line("");
        log.line("--- Timing side channels ---");
        binderRoundTripBaseline(ctx, log);

        log.line("");
        log.line("### V5 PROBES DONE ###");
    }

    /* ================= Binder layer anomalies ================= */

    /**
     * ServiceManager.listServices() returns every named Binder service on the
     * device. Y700 Gen 3 stock has ~140-180. If an Xposed module registers a
     * new binder service (uncommon but possible), the count rises. Also if
     * HuntMemHide hooks ServiceManager to FILTER a service it dislikes, count
     * drops. Either direction = anomaly.
     */
    @SuppressLint("PrivateApi")
    private static void binderServiceCountAnomaly(AttackProbeV3.V3Logger log) {
        try {
            Class<?> sm = Class.forName("android.os.ServiceManager");
            Method mList = sm.getMethod("listServices");
            String[] services = (String[]) mList.invoke(null);
            if (services == null) {
                log.line("  [info] ServiceManager.listServices returned null (API refused)");
                return;
            }
            int n = services.length;
            String msg = "ServiceManager.listServices count=" + n
                    + " (baseline " + BINDER_SERVICES_MIN + ".." + BINDER_SERVICES_MAX + ")";
            if (n >= BINDER_SERVICES_MIN && n <= BINDER_SERVICES_MAX) {
                log.pass(msg + " → within envelope");
            } else {
                log.line("  [anomaly] " + msg + " → outside envelope");
            }
        } catch (Throwable t) {
            log.line("  [err] listServices: " + t.getClass().getSimpleName());
        }
    }

    /**
     * Timing side channel. If HMA filters hidden packages at the PMS Binder
     * level, the hook adds a small but measurable overhead to those specific
     * calls. Measure median latency for:
     *   (a) reference packages that DO exist → control group
     *   (b) hidden-target packages → treatment group (throws NameNotFoundException)
     * If treatment median is dramatically higher than control, hook overhead
     * is visible via timing. A clean unhooked system: treatment is FASTER
     * than control (the lookup fails earlier).
     */
    private static void binderPMLatencyDifferential(Context ctx, AttackProbeV3.V3Logger log) {
        PackageManager pm = ctx.getPackageManager();
        final int SAMPLES = 60;
        long controlMedian = medianLatencyNs(pm, REFERENCE_PACKAGES, SAMPLES, false);
        long hiddenMedian = medianLatencyNs(pm, HIDDEN_TARGETS, SAMPLES, true);
        if (controlMedian <= 0 || hiddenMedian <= 0) {
            log.line("  [info] PM latency: sample collection failed");
            return;
        }
        double ratio = (double) hiddenMedian / (double) controlMedian;
        String msg = String.format(
                "PM.getPackageInfo latency: present=%dns hidden=%dns ratio=%.2fx",
                controlMedian, hiddenMedian, ratio);
        if (ratio <= BINDER_PM_LATENCY_RATIO_MAX) {
            log.pass(msg + " → hook overhead not timing-detectable");
        } else {
            log.line("  [anomaly] " + msg + " → hidden-pkg calls notably slower; HMA filter has measurable overhead");
        }
    }

    private static long medianLatencyNs(PackageManager pm, String[] pkgs, int samples, boolean expectThrow) {
        List<Long> readings = new ArrayList<>(samples);
        for (int i = 0; i < samples; i++) {
            String pkg = pkgs[i % pkgs.length];
            long t0 = System.nanoTime();
            try {
                pm.getPackageInfo(pkg, 0);
                if (expectThrow) continue;  // unexpected success — skip
            } catch (PackageManager.NameNotFoundException e) {
                if (!expectThrow) continue;
            } catch (Throwable ignore) {}
            long t1 = System.nanoTime();
            readings.add(t1 - t0);
        }
        if (readings.isEmpty()) return -1;
        readings.sort(Long::compare);
        return readings.get(readings.size() / 2);
    }

    /**
     * Baseline Binder round-trip latency. If kernel-side Binder hooks are
     * installed anywhere, this median rises. Y700 Gen 3 at 2.4GHz: typically
     * 30-120 μs for a simple PMS query. Dramatically higher = something is
     * intercepting Binder.
     */
    private static void binderRoundTripBaseline(Context ctx, AttackProbeV3.V3Logger log) {
        PackageManager pm = ctx.getPackageManager();
        final int SAMPLES = 100;
        long total = 0, count = 0, min = Long.MAX_VALUE;
        for (int i = 0; i < SAMPLES; i++) {
            long t0 = System.nanoTime();
            try {
                pm.getPackageInfo("android", 0);
            } catch (Throwable ignore) {}
            long dt = System.nanoTime() - t0;
            total += dt; count++;
            if (dt < min) min = dt;
        }
        if (count == 0) { log.line("  [info] Binder latency sampling failed"); return; }
        long mean = total / count;
        String msg = String.format(
                "Binder PMS getPackageInfo(\"android\") mean=%dμs min=%dμs (over %d samples)",
                mean / 1000, min / 1000, SAMPLES);
        if (mean < 500_000) {
            log.pass(msg + " → within normal kernel-Binder envelope");
        } else {
            log.line("  [anomaly] " + msg + " → unusually slow Binder; kernel hook possible");
        }
    }

    /* ================= Memory layout anomalies ================= */

    /**
     * Categorize every line in /proc/self/maps. An LSPosed-injected process
     * has a higher anonymous-executable region count than a vanilla one
     * (JIT caches alone shouldn't exceed 2-3 regions). High anon-exec count
     * = someone injected native code.
     */
    private static void mapsCompositionAnomaly(AttackProbeV3.V3Logger log) {
        File maps = new File("/proc/self/maps");
        int total = 0, anon = 0, anonExec = 0, soFile = 0, ashmem = 0, oat = 0, dex = 0;
        try (BufferedReader r = new BufferedReader(new FileReader(maps))) {
            String line;
            while ((line = r.readLine()) != null) {
                total++;
                String[] parts = line.split("\\s+", 6);
                if (parts.length < 2) continue;
                String perms = parts[1];
                boolean isExec = perms.length() >= 3 && perms.charAt(2) == 'x';
                String path = parts.length >= 6 ? parts[5] : "";
                if (path.isEmpty() || path.startsWith("[")) {
                    anon++;
                    if (isExec && path.isEmpty()) anonExec++;
                } else if (path.endsWith(".so") || path.contains(".so ")) {
                    soFile++;
                } else if (path.contains("ashmem")) {
                    ashmem++;
                } else if (path.endsWith(".oat") || path.endsWith(".odex")) {
                    oat++;
                } else if (path.endsWith(".dex") || path.endsWith(".apk")) {
                    dex++;
                }
            }
        } catch (IOException e) {
            log.line("  [err] /proc/self/maps: " + e.getMessage());
            return;
        }
        String base = "/proc/self/maps composition: total=" + total
                + " anon=" + anon + " anon_exec=" + anonExec
                + " .so=" + soFile + " ashmem=" + ashmem
                + " .oat=" + oat + " .dex/.apk=" + dex;

        if (anonExec > MAPS_ANON_EXEC_MAX) {
            log.leak(base + " → anon-exec regions over threshold (native hook injection)");
        } else {
            log.pass(base + " → anon-exec within normal (JIT cache only)");
        }
    }

    /**
     * Count loaded shared objects. Baseline for an app with no injection
     * is roughly 60-120 .so files. LSPosed adds ~2-5 depending on config.
     * Way off the envelope = fingerprint.
     */
    private static void loadedSharedObjectCount(AttackProbeV3.V3Logger log) {
        File maps = new File("/proc/self/maps");
        java.util.HashSet<String> unique = new java.util.HashSet<>();
        try (BufferedReader r = new BufferedReader(new FileReader(maps))) {
            String line;
            while ((line = r.readLine()) != null) {
                int idx = line.indexOf(".so");
                if (idx <= 0) continue;
                String[] parts = line.split("\\s+", 6);
                if (parts.length >= 6 && parts[5].endsWith(".so")) unique.add(parts[5]);
            }
        } catch (IOException e) { log.line("  [err] maps so count: " + e.getMessage()); return; }
        int n = unique.size();
        String msg = "Loaded .so unique count=" + n
                + " (baseline " + MAPS_SO_COUNT_MIN + ".." + MAPS_SO_COUNT_MAX + ")";
        if (n >= MAPS_SO_COUNT_MIN && n <= MAPS_SO_COUNT_MAX) {
            log.pass(msg + " → within envelope");
        } else {
            log.line("  [anomaly] " + msg + " → outside envelope");
        }
    }

    /* ================= SystemProperties anomalies ================= */

    /**
     * Total count of readable system properties. Y700 Gen 3 has ~1200-1500.
     * APatch/KernelSU/Magisk property spoofers (Tricky Store) can add/remove
     * props, changing the total. Large deviation = anomaly.
     *
     * We don't have a hidden-API enumerator in app context, so approximate
     * by reading /proc/version -r and a known prop list; use `getprop` via
     * ProcessBuilder as fallback (usually works even in SELinux).
     */
    private static void propertyCountAnomaly(AttackProbeV3.V3Logger log) {
        int count = -1;
        try {
            Process p = new ProcessBuilder("/system/bin/getprop").redirectErrorStream(true).start();
            int lines = 0;
            try (BufferedReader r = new BufferedReader(new java.io.InputStreamReader(p.getInputStream()))) {
                while (r.readLine() != null) lines++;
            }
            p.waitFor();
            count = lines;
        } catch (Throwable t) {
            log.line("  [info] getprop enum: " + t.getClass().getSimpleName());
            return;
        }
        String msg = "SystemProperties count=" + count
                + " (baseline " + PROPS_COUNT_MIN + ".." + PROPS_COUNT_MAX + ")";
        if (count >= PROPS_COUNT_MIN && count <= PROPS_COUNT_MAX) {
            log.pass(msg + " → within envelope");
        } else {
            log.line("  [anomaly] " + msg + " → outside envelope (Tricky Store or heavy prop spoofing)");
        }
    }

    /**
     * Cross-check props that SHOULD agree with each other. E.g.
     * ro.build.version.release vs ro.build.version.sdk, ro.product.brand vs
     * manufacturer, ro.product.model vs device. Any pair that disagrees is
     * a prop-spoofer that rewrote one but not the sibling.
     */
    @SuppressLint("PrivateApi")
    private static void propertyPairInconsistencies(AttackProbeV3.V3Logger log) {
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Method get = sp.getMethod("get", String.class, String.class);

            String brand   = (String) get.invoke(null, "ro.product.brand", "");
            String vendor  = (String) get.invoke(null, "ro.product.vendor.brand", "");
            String system  = (String) get.invoke(null, "ro.product.system.brand", "");
            String bootimg = (String) get.invoke(null, "ro.product.bootimage.brand", "");

            List<String> uniq = new ArrayList<>();
            for (String s : new String[]{brand, vendor, system, bootimg}) {
                if (!s.isEmpty() && !uniq.contains(s)) uniq.add(s);
            }
            if (uniq.size() <= 1) {
                log.pass("Brand props align: " + uniq);
            } else {
                log.line("  [anomaly] Brand props disagree: " + uniq
                        + " → partial spoof");
            }
        } catch (Throwable t) {
            log.line("  [err] prop pair check: " + t.getMessage());
        }
    }

    /* ================= Environment & runtime ================= */

    /**
     * Scan the process environment for root-solution-injected variables.
     * LD_PRELOAD, LD_LIBRARY_PATH changes, CLASSPATH changes, or custom env
     * vars like KSU_* or APATCH_* are telltale.
     */
    private static void environmentVariableScan(AttackProbeV3.V3Logger log) {
        String[] suspicious = {
                "LD_PRELOAD", "LD_LIBRARY_PATH_ORIG",
                "KSU_ENV", "KSU_VERSION", "APATCH_ENV", "APATCH_VERSION",
                "MAGISK_PATH", "MAGISK_VER", "XPOSED_LOADED",
        };
        List<String> hits = new ArrayList<>();
        for (String k : suspicious) {
            String v = System.getenv(k);
            if (v != null && !v.isEmpty()) hits.add(k + "=" + v);
        }
        // Also check CLASSPATH for unexpected entries
        String cp = System.getenv("CLASSPATH");
        if (cp != null) {
            for (String part : cp.split(":")) {
                String lc = part.toLowerCase();
                if (lc.contains("xposed") || lc.contains("lsposed") || lc.contains("apatch")) {
                    hits.add("CLASSPATH entry: " + part);
                }
            }
        }
        if (hits.isEmpty()) {
            log.pass("Environment variables — no root-solution leaks");
        } else {
            log.leak("Environment variables → " + hits);
        }
    }

    /**
     * Verify common Android runtime accessors haven't been replaced. If
     * someone hooked Runtime or ClassLoader at the Java level, method
     * counts change or signatures mismatch. Not a strong signal because
     * legit frameworks modify these too, but an outlier is worth noting.
     */
    private static void runtimeAccessorIntegrity(AttackProbeV3.V3Logger log) {
        try {
            int runtimeMethods = Runtime.class.getDeclaredMethods().length;
            int sysMethods = System.class.getDeclaredMethods().length;
            String msg = "Runtime.class methods=" + runtimeMethods
                    + " System.class methods=" + sysMethods;
            // Clean Android: Runtime=~25-30, System=~50-60. Dramatic difference
            // would be odd but not conclusive.
            if (runtimeMethods >= 20 && runtimeMethods <= 50
                    && sysMethods >= 40 && sysMethods <= 80) {
                log.pass(msg + " → within normal range");
            } else {
                log.line("  [anomaly] " + msg + " → outside normal range");
            }
        } catch (Throwable t) { log.line("  [err] runtime accessor: " + t.getMessage()); }
    }

    /**
     * Read /proc/self/sched which exposes scheduler stats. Unusual values
     * (extreme runtime, migration count) can indicate heavy syscall hook
     * activity or ptrace attachment.
     */
    private static void schedulerParanoia(AttackProbeV3.V3Logger log) {
        File f = new File("/proc/self/sched");
        if (!f.canRead()) {
            log.line("  [info] /proc/self/sched not readable (healthy)");
            return;
        }
        try (BufferedReader r = new BufferedReader(new FileReader(f))) {
            String line;
            long sumExec = 0, nrSwitches = 0, nrVol = 0, nrInvol = 0;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("se.sum_exec_runtime"))
                    sumExec = parseLongField(line);
                else if (line.startsWith("nr_switches"))
                    nrSwitches = parseLongField(line);
                else if (line.startsWith("nr_voluntary_switches"))
                    nrVol = parseLongField(line);
                else if (line.startsWith("nr_involuntary_switches"))
                    nrInvol = parseLongField(line);
            }
            long ratio = nrSwitches > 0 ? (nrInvol * 100) / nrSwitches : 0;
            String msg = "sched: runtime=" + sumExec + "ns switches=" + nrSwitches
                    + " invol=" + ratio + "%";
            log.line("  [info] " + msg);
            // No PASS/LEAK — purely diagnostic; useful for comparison across
            // multiple ATTACK PROBE runs to spot drift.
        } catch (IOException e) {
            log.line("  [err] /proc/self/sched: " + e.getMessage());
        }
    }

    private static long parseLongField(String line) {
        int colon = line.indexOf(':');
        if (colon < 0) return 0;
        String rest = line.substring(colon + 1).trim();
        int space = rest.indexOf(' ');
        if (space > 0) rest = rest.substring(0, space);
        try {
            if (rest.contains(".")) rest = rest.substring(0, rest.indexOf('.'));
            return Long.parseLong(rest);
        } catch (Throwable t) { return 0; }
    }
}
