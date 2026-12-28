package com.yervant.installerguard;

import com.yervant.installerguard.hooks.SessionValidationHook;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

/**
 * Entry point. System_server scope only, same as HuntMemoryHide, but a
 * fully separate module/process footprint. Independent on purpose: if
 * either module is disabled, removed, or crashes, the other keeps working.
 */
public class InstallerGuardModule implements IXposedHookLoadPackage {

    @Override
    public void handleLoadPackage(final LoadPackageParam lp) {
        if (!"android".equals(lp.packageName)) return;
        try {
            SessionValidationHook.install(lp);
            XposedBridge.log("[IGUARD] system_server hook loaded");
        } catch (Throwable t) {
            XposedBridge.log("[IGUARD] install failed: " + t);
        }
    }
}
