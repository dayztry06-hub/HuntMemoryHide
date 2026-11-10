// SPDX-License-Identifier: GPL-2.0
/*
 * OverlayCanary v5 — Focused anomaly detection for HuntMemory + Go Touch Mapper ONLY
 *
 * V3 and V4 cover binary detection paths. V5's job is narrower: detect if
 * HMA's hiding of HuntMem (com.yervant.huntmem) or the KPM's handling of
 * GTM (com.gtm.vpointer) leaves statistical/timing fingerprints an attacker
 * could use to re-identify them after the binary probes come back clean.
 *
 * NOT in V5 scope: APatch/KernelSU/Magisk visibility, SELinux state, build
 * prop spoofing, generic kernel surface. Those are APatch's domain.
 *
 * Author: dayztry
 */
package com.dayztry.windowspy;

import android.content.Context;
import android.content.pm.PackageManager;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class AttackProbeV5 {

    /** Our only targets. V5 probes nothing else. */
    static final String[] TARGET_PACKAGES = {
            "com.yervant.huntmem",
            "com.gtm.vpointer",
    };

    /** Control group: packages guaranteed-not-installed on any device.
     *  Used to baseline NameNotFoundException throw latency — a clean
     *  reference against which HMA's hidden-package throw latency is
     *  compared for hook overhead. */
    static final String[] CONTROL_NONEXISTENT = {
            "com.never.exists.aaa.zzz.probe",
            "com.never.exists.bbb.zzz.probe",
            "com.never.exists.ccc.zzz.probe",
    };

    /** HMA hook overhead ceiling. If HMA throws NameNotFoundException more
     *  than 3x slower than the kernel does naturally, the hook is
     *  timing-detectable. Under 3x = indistinguishable from "not installed". */
    static final double LATENCY_RATIO_MAX = 3.0;

    /** Real NVT touchscreen name on Y700 Gen 3. A duplicate line in
     *  /proc/bus/input/devices with this name = GTM's UHID masquerading. */
    static final String REAL_TOUCHSCREEN_NAME = "NVTCapacitiveTouchScreen";

    /* ====================== Entry ====================== */

    public static void runAll(Context ctx, AttackProbeV3.V3Logger log) {
        log.line("");
        log.line("### V5 PROBES — HuntMem + GTM anomaly detection ###");

        log.line("");
        log.line("--- HMA timing fingerprint ---");
        pmLatencyPerTarget(ctx, log);

        log.line("");
        log.line("--- GTM mapper kernel residue ---");
        procBusInputDevicesDuplicateNVT(log);
        devInputDeviceCount(log);

        log.line("");
        log.line("### V5 PROBES DONE ###");
    }

    /* ====================== HMA timing fingerprint ====================== */

    /**
     * For each target package, measure the median latency of
     * NameNotFoundException throws and compare against the same measurement
     * for a nonexistent control package.
     *
     * Clean system: target is not installed → PMS throws at the same layer
     * as the control → ratio ≈ 1.0.
     *
     * HMA-hooked system: target IS installed but HMA's hook intercepts and
     * throws. If the hook path adds work (reading HIDE_PACKAGES, UID gating,
     * extra Binder parcel), ratio > 1.0.
     *
     * Ratio ≥ 3x = ACE could use timing to re-identify HMA-hidden packages
     * even though every name-based probe comes back empty.
     */
    private static void pmLatencyPerTarget(Context ctx, AttackProbeV3.V3Logger log) {
        PackageManager pm = ctx.getPackageManager();
        final int SAMPLES = 100;

        // Warm up — JIT the throw path for both control and each target
        for (int i = 0; i < 10; i++) {
            try { pm.getPackageInfo(CONTROL_NONEXISTENT[0], 0); } catch (Throwable ignore) {}
            for (String t : TARGET_PACKAGES) {
                try { pm.getPackageInfo(t, 0); } catch (Throwable ignore) {}
            }
        }

        long controlMedian = medianExceptionLatencyNs(pm, CONTROL_NONEXISTENT, SAMPLES);
        if (controlMedian <= 0) {
            log.line("  [info] Control latency: no exception samples collected");
            return;
        }
        log.line("  [info] Control exception latency (nonexistent pkg): " + controlMedian + "ns");

        for (String target : TARGET_PACKAGES) {
            long targetMedian = medianExceptionLatencyNs(pm, new String[]{target}, SAMPLES);
            if (targetMedian <= 0) {
                log.line("  [info] " + target + ": no exception samples (lookup unexpectedly succeeded — HMA not hiding?)");
                continue;
            }
            double ratio = (double) targetMedian / (double) controlMedian;
            String msg = String.format(
                    "%s NameNotFoundException: %dns (vs control %dns) ratio=%.2fx",
                    target, targetMedian, controlMedian, ratio);
            if (ratio <= LATENCY_RATIO_MAX) {
                log.pass(msg + " → HMA indistinguishable from \"not installed\"");
            } else {
                log.line("  [anomaly] " + msg + " → HMA hook adds measurable overhead");
            }
        }
    }

    private static long medianExceptionLatencyNs(PackageManager pm, String[] pkgs, int samples) {
        List<Long> readings = new ArrayList<>(samples);
        for (int i = 0; i < samples; i++) {
            String pkg = pkgs[i % pkgs.length];
            long t0 = System.nanoTime();
            boolean threw = false;
            try {
                pm.getPackageInfo(pkg, 0);
            } catch (PackageManager.NameNotFoundException e) {
                threw = true;
            } catch (Throwable ignore) {}
            long t1 = System.nanoTime();
            if (threw) readings.add(t1 - t0);
        }
        if (readings.isEmpty()) return -1;
        readings.sort(Long::compare);
        return readings.get(readings.size() / 2);
    }

    /* ====================== GTM mapper kernel residue ====================== */

    /**
     * /proc/bus/input/devices lists every input_dev in the kernel. HMA
     * can't filter this — it's a kernel-exposed procfs file. If GTM's
     * UHID device masquerades as another NVTCapacitiveTouchScreen, we'll
     * see TWO entries with the same name. A real Y700 Gen 3 has exactly
     * ONE. Two = mapper detectable by ACE reading this file.
     *
     * On modern Android, untrusted_app SELinux policy typically denies
     * read access. If so, PASS. If readable, the count tells all.
     */
    private static void procBusInputDevicesDuplicateNVT(AttackProbeV3.V3Logger log) {
        File f = new File("/proc/bus/input/devices");
        if (!f.canRead()) {
            log.pass("/proc/bus/input/devices not readable from app (SELinux healthy)");
            return;
        }
        Map<String, Integer> nameCounts = new HashMap<>();
        try (BufferedReader r = new BufferedReader(new FileReader(f))) {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("N: Name=\"")) {
                    String name = line.substring(9, line.length() - 1);
                    nameCounts.merge(name, 1, Integer::sum);
                }
            }
        } catch (IOException e) {
            log.line("  [err] /proc/bus/input/devices: " + e.getMessage());
            return;
        }

        Integer nvtCount = nameCounts.get(REAL_TOUCHSCREEN_NAME);
        if (nvtCount == null) {
            log.line("  [info] /proc/bus/input/devices: " + REAL_TOUCHSCREEN_NAME + " not listed (unexpected)");
        } else if (nvtCount == 1) {
            log.pass("/proc/bus/input/devices: exactly 1 '" + REAL_TOUCHSCREEN_NAME + "' (GTM UHID not visible)");
        } else {
            log.leak("/proc/bus/input/devices: " + nvtCount + " copies of '" + REAL_TOUCHSCREEN_NAME + "' → GTM UHID detectable");
        }
    }

    /**
     * Count visible /dev/input/eventN entries. Apps can list the directory
     * even when they can't open the devices. A clean Y700 Gen 3 has a
     * specific number of event nodes (8 input devices + id=-1 virtual).
     * An extra event node = GTM's UHID, visible to directory listing even
     * if its name/descriptor is hidden elsewhere.
     *
     * Stock expected count: usually 7-10 depending on which devices create
     * event nodes. We report the count rather than hard-flag, because the
     * exact baseline varies across firmware revisions.
     */
    private static void devInputDeviceCount(AttackProbeV3.V3Logger log) {
        File dir = new File("/dev/input");
        if (!dir.canRead()) {
            log.pass("/dev/input not listable (SELinux healthy)");
            return;
        }
        String[] children = dir.list();
        if (children == null) {
            log.pass("/dev/input list returned null (healthy)");
            return;
        }
        int eventCount = 0;
        List<String> events = new ArrayList<>();
        for (String c : children) {
            if (c.startsWith("event")) { eventCount++; events.add(c); }
        }
        log.line("  [info] /dev/input eventN count=" + eventCount + " entries=" + events
                + " — compare to stock baseline; an extra entry = GTM UHID visible to ls");
    }
}
