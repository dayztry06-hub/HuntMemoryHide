package com.yervant.installerguard;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * InstallerGuard hide list.
 *
 * Rebuilt again from fresh HMA-OSS "Select apps" screenshots. MT Manager
 * (bin.mt.plus.canary) is gone, uninstalled, no longer listed at all.
 * Replaced in your actual checked set by Material Files
 * (me.zhanghai.android.files), your new file/root manager. InstallerGuard's
 * own package (com.yervant.installerguard) is now in here too, same reason
 * HuntMemoryHide hides itself. Duck Detector and Native Detector are not in
 * this screenshot batch at all, so they're not here either, same as before.
 */
public final class Config {

    private Config() {}

    public static final String[] HIDE_PACKAGES = {
        "org.frknkrc44.hma_oss",      // HMA-OSS
        "com.yervant.huntmem",        // Hunt Memory
        "com.yervant.huntmemoryhide", // HuntMemory Hide
        "com.yervant.installerguard", // InstallerGuard (this module itself)
        "me.weishu.kernelsu",         // KernelSU
        "yervant.kpm.manager",        // KPM-Manager
        "me.zhanghai.android.files",  // Material Files
        "com.dayztry.windowspy",      // OverlayCanary
        "ch.protonvpn.android",       // Proton VPN
        "com.rk.taskmanager",         // TaskManager
        "org.telegram.messenger",     // Telegram
        "com.termux",                 // Termux
        "com.gtm.vpointer",           // vPointer
    };

    private static final Set<String> HIDE_SET =
            new HashSet<>(Arrays.asList(HIDE_PACKAGES));

    public static boolean isHidden(String pkg) {
        return pkg != null && HIDE_SET.contains(pkg);
    }
}
