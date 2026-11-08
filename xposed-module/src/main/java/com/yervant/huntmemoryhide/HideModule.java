package com.yervant.huntmemoryhide;

import com.yervant.huntmemoryhide.hooks.SystemServerHooks;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

/**
 * Entry point. System_server scope only — we never inject into game processes.
 */
public class HideModule implements IXposedHookLoadPackage {

    @Override
    public void handleLoadPackage(final LoadPackageParam lp) {
        if (!"android".equals(lp.packageName)) return;
        try {
            SystemServerHooks.install(lp);
            XposedBridge.log("[HMH] system_server hooks loaded");
        } catch (Throwable t) {
            XposedBridge.log("[HMH] install failed: " + t);
        }
    }
}
