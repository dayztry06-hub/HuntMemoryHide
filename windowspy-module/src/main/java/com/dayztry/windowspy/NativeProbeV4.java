// SPDX-License-Identifier: GPL-2.0
/*
 * OverlayCanary v4 — Native probe wrapper
 *
 * Loads libnative_probes.so and invokes its JNI entry. The native module
 * uses raw ARM64 svc #0 syscalls to bypass libc PLT/GOT hooks, exactly
 * like ACE's libtersafe.so / libanogs.so do.
 *
 * Author: dayztry
 */
package com.dayztry.windowspy;

import android.content.Context;

public final class NativeProbeV4 {

    private static boolean sLoaded = false;
    private static Throwable sLoadError;

    static {
        try {
            System.loadLibrary("native_probes");
            sLoaded = true;
        } catch (Throwable t) {
            sLoaded = false;
            sLoadError = t;
        }
    }

    /**
     * Runs all native probes. Output is routed through the Java V3Logger
     * callback so counters and scroll updates happen through the existing
     * UI path.
     */
    public static void runAll(Context ctx, AttackProbeV3.V3Logger log) {
        if (!sLoaded) {
            log.line("");
            log.line("### NATIVE PROBES — SKIPPED (libnative_probes.so failed to load) ###");
            log.line("  reason: " + (sLoadError == null ? "unknown" : sLoadError.getMessage()));
            log.line("  hint: ensure build.gradle has externalNativeBuild{cmake{...}} and NDK installed");
            return;
        }
        try {
            runAllNative(log, ctx);
        } catch (Throwable t) {
            log.line("  [err] native probe crashed: " + t.getClass().getSimpleName()
                    + " — " + t.getMessage());
        }
    }

    /** Entry point implemented in native_probes.cpp. */
    private static native void runAllNative(AttackProbeV3.V3Logger logger, Context context);
}
