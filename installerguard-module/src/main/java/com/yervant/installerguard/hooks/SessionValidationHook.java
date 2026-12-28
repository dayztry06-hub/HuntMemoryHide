package com.yervant.installerguard.hooks;

import com.yervant.installerguard.Config;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;

/**
 * Closes the PackageInstaller MODE_INHERIT_EXISTING existence side-channel.
 *
 * Ground truth, measured directly from AOSP services/core/java/com/android
 * /server/pm/PackageInstallerSession.java (frameworks/base, current main):
 *
 *   private PackageLite validateApkInstallLocked() throws PackageManagerException {
 *       ...
 *       final PackageInfo pkgInfo = mPm.snapshotComputer().getPackageInfo(
 *               params.appPackageName, ..., userId);
 *       if (params.mode == SessionParams.MODE_INHERIT_EXISTING
 *               && (pkgInfo == null || pkgInfo.applicationInfo == null)) {
 *           throw new PackageManagerException(INSTALL_FAILED_INVALID_APK,
 *                   "Missing existing base package");
 *       }
 *       ...
 *   }
 *
 * `params` is a package-private final field directly on PackageInstallerSession
 * (confirmed field name, line ~417 of that file). `PackageManagerException` is
 * `com.android.server.pm.PackageManagerException`, a public class in the same
 * package with a public (int, String) constructor (confirmed by the exact
 * throw-site above). Both are internal/hidden framework classes, not on the
 * app SDK, but system_server's own classloader (which this hook runs inside,
 * scope=android) loads and uses them natively, so no hidden-API bypass is
 * needed to reach them.
 *
 * Target-package list (Config.HIDE_PACKAGES), no caller gate. Anything not
 * on the list is never touched by this hook at all — the real method runs
 * unmodified and gives the real answer, so Play Store, Chrome, Duck
 * Detector's own package, and everything else stay fully consistent with
 * what ordinary PackageManager queries already say about them. Only the
 * listed packages get the forced "Missing existing base package" result,
 * and that's applied for every caller, not just known game/ACE UIDs — the
 * technique is closed for anyone who tries it against those specific
 * packages, not gated by who's asking.
 *
 * No caller-side gate at all means on-demand split/feature-module installs
 * for the listed packages specifically would also fail if any of them ever
 * legitimately used MODE_INHERIT_EXISTING (unlikely for these, since none
 * are Play-published apps using Play Feature Delivery), and every other
 * app on the device is completely unaffected, since this hook never fires
 * for a package that isn't in Config.HIDE_PACKAGES.
 *
 * Unverified: whether setThrowable() here reproduces the exact downstream
 * EXTRA_STATUS / EXTRA_STATUS_MESSAGE broadcast content byte-for-byte on this
 * device's exact build. The Xposed contract makes the hooked method throw
 * this exact object as if it threw it natively, and the real method's own
 * throw site is the one being mirrored, so it should match — confirm with a
 * real probe run and logcat before treating this as proven in-game.
 */
public final class SessionValidationHook {

    private static final String TAG = "InstallerGuard";
    private static final String SESSION_CLASS = "com.android.server.pm.PackageInstallerSession";
    private static final String EXCEPTION_CLASS = "com.android.server.pm.PackageManagerException";
    private static final String MISSING_BASE_PACKAGE_MESSAGE = "Missing existing base package";

    // android.content.pm.PackageManager.INSTALL_FAILED_INVALID_APK — public SDK constant.
    private static final int INSTALL_FAILED_INVALID_APK = -2;

    private static volatile Constructor<?> sExceptionCtor;
    private static volatile boolean sCtorResolveAttempted = false;

    private SessionValidationHook() {}

    public static void install(LoadPackageParam lp) {
        Class<?> sessionClass = XposedHelpers.findClassIfExists(SESSION_CLASS, lp.classLoader);
        if (sessionClass == null) {
            XposedBridge.log("[IGUARD] " + SESSION_CLASS + " not found");
            return;
        }

        int hooked = 0;
        for (Method m : sessionClass.getDeclaredMethods()) {
            if (!"validateApkInstallLocked".equals(m.getName())) continue;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        guard(param, lp.classLoader);
                    }
                });
                hooked++;
            } catch (Throwable t) {
                XposedBridge.log("[IGUARD] hook validateApkInstallLocked failed: " + t);
            }
        }
        XposedBridge.log("[IGUARD] installed, hooked=" + hooked);
    }

    private static void guard(XC_MethodHook.MethodHookParam param, ClassLoader cl) {
        try {
            Object session = param.thisObject;
            Object params = XposedHelpers.getObjectField(session, "params");
            if (params == null) return;

            int mode = XposedHelpers.getIntField(params, "mode");
            // android.content.pm.PackageInstaller.SessionParams.MODE_INHERIT_EXISTING
            final int MODE_INHERIT_EXISTING = 2;
            if (mode != MODE_INHERIT_EXISTING) return;

            String appPackageName = (String) XposedHelpers.getObjectField(params, "appPackageName");
            if (!Config.isHidden(appPackageName)) return; // not one of ours — let the real check run, real answer stands

            Throwable forced = buildForcedException(cl);
            if (forced == null) return; // couldn't resolve the real exception type — fail open, never crash a real install

            XposedBridge.log("[IGUARD] blocked inherit-existing probe against " + appPackageName);
            param.setThrowable(forced);
        } catch (Throwable ignore) {
            // Never let a reflection miss here break a real install session.
        }
    }

    private static Throwable buildForcedException(ClassLoader cl) {
        Constructor<?> ctor = sExceptionCtor;
        if (ctor == null && !sCtorResolveAttempted) {
            synchronized (SessionValidationHook.class) {
                if (sExceptionCtor == null && !sCtorResolveAttempted) {
                    sCtorResolveAttempted = true;
                    try {
                        Class<?> exClass = XposedHelpers.findClassIfExists(EXCEPTION_CLASS, cl);
                        if (exClass != null) {
                            sExceptionCtor = exClass.getConstructor(int.class, String.class);
                        } else {
                            XposedBridge.log("[IGUARD] " + EXCEPTION_CLASS + " not found");
                        }
                    } catch (Throwable t) {
                        XposedBridge.log("[IGUARD] resolving " + EXCEPTION_CLASS + " ctor failed: " + t);
                    }
                }
                ctor = sExceptionCtor;
            }
        }
        if (ctor == null) return null;
        try {
            return (Throwable) ctor.newInstance(INSTALL_FAILED_INVALID_APK, MISSING_BASE_PACKAGE_MESSAGE);
        } catch (Throwable t) {
            XposedBridge.log("[IGUARD] constructing forced exception failed: " + t);
            return null;
        }
    }
}
