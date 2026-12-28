package com.yervant.installerguard;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * InstallerGuard hide list.
 *
 * Rebuilt from your own HMA-OSS "Select apps" screenshots, checked state
 * read directly off the package name shown under each app, not guessed.
 * Two apps that were checked in those screenshots are deliberately left
 * OUT, on your own correction: Duck Detector (com.eltavine.duckdetector)
 * and Native Detector (com.reveny.nativecheck). Both are prober/detector
 * apps themselves, same reasoning as last time — if either one runs its
 * own existence check against its own package as a positive control, this
 * list must not be the thing that makes that check come back "missing."
 *
 * Not carried over from the previous version, because they weren't
 * confirmed in these screenshots: com.k2tap.master, com.yervant.huntmem.alt,
 * just.yervant.kpmmanager. Not dropped on purpose, just unconfirmed right
 * now — say if any of those still need to be on here and they go back in.
 */
public final class Config {

    private Config() {}

    public static final String[] HIDE_PACKAGES = {
        "org.telegram.messenger",   // Telegram
        "com.termux",               // Termux
        "com.gtm.vpointer",         // vPointer
        "org.frknkrc44.hma_oss",    // HMA-OSS
        "com.yervant.huntmem",      // Hunt Memory
        "com.yervant.huntmemoryhide", // HuntMemory Hide
        "me.weishu.kernelsu",       // KernelSU
        "yervant.kpm.manager",      // KPM-Manager
        "bin.mt.plus.canary",       // MT Manager
        "com.dayztry.windowspy",    // OverlayCanary
        "ch.protonvpn.android",     // Proton VPN
        "com.rk.taskmanager",       // TaskManager
    };

    private static final Set<String> HIDE_SET =
            new HashSet<>(Arrays.asList(HIDE_PACKAGES));

    public static boolean isHidden(String pkg) {
        return pkg != null && HIDE_SET.contains(pkg);
    }
}
