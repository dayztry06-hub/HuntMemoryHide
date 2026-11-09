// SPDX-License-Identifier: GPL-2.0
/*
 * OverlayCanary v3 — Modern ACE detection probes
 *
 * Plugs into MainActivity's existing line/leak/pass logging via the
 * V3Logger interface so counter updates and scroll-to-bottom behavior
 * are inherited from the v2 UI with ZERO extra plumbing.
 *
 * Covers 2026-era vectors that bypass WMS/PM-only hiding, with focus
 * on the overlay/companion-app attack surface:
 *   Tier A — AppOps SAW, Accessibility, Notification listeners, FG svc
 *   Tier B — role / permission / IME holder enum
 *   Tier C — settings / build props
 *   Tier D — kernel-layer visibility
 *   Tier E — display state
 *
 * Author: dayztry
 */
package com.dayztry.windowspy;

import android.annotation.SuppressLint;
import android.app.ActivityManager;
import android.app.AppOpsManager;
import android.app.admin.DevicePolicyManager;
import android.app.role.RoleManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.hardware.display.DisplayManager;
import android.os.Build;
import android.provider.Settings;
import android.view.Display;
import android.view.accessibility.AccessibilityManager;
import android.view.inputmethod.InputMethodInfo;
import android.view.inputmethod.InputMethodManager;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;

public final class AttackProbeV3 {

    /** Minimal interface the MainActivity already satisfies — same method
     *  names as existing helpers. Pass `this::line, this::leak, this::pass`
     *  from MainActivity via an anonymous impl. */
    public interface V3Logger {
        void line(String s);
        void leak(String s);
        void pass(String s);
    }

    /** Packages we flag as "cheat tooling" if spotted. Add more as needed. */
    public static final String[] TARGET_PACKAGES = new String[] {
            "com.yervant.huntmem",
            "com.yervant.huntmemhide",
            "com.gtm.vpointer",
            "com.chaozhuo.gameassistant",   // Octopus
            "com.chaozhuo.keymapper",
            "com.panda.mouse.pro",
            "me.mantis.gamepad",
            "me.weishu.exp",                 // LSPosed
            "org.lsposed.manager",
            "org.lsposed.lspd",
            "me.bmax.apatch",
            "me.weishu.kernelsu",
            "com.topjohnwu.magisk",
    };

    public static void runAll(Context ctx, V3Logger log) {
        log.line("");
        log.line("### V3 PROBES — modern vectors ###");

        log.line("");
        log.line("--- Tier A: overlay/companion vectors ---");
        appOpsPerPackage(ctx, log);
        appOpsGetPackagesForOps(ctx, log);
        packagesHoldingPermission(ctx, log, android.Manifest.permission.SYSTEM_ALERT_WINDOW, "SAW");
        accessibilityServices(ctx, log);
        notificationListeners(ctx, log);
        runningServicesCheck(ctx, log);

        log.line("");
        log.line("--- Tier B: role / permission / IME ---");
        packagesHoldingPermission(ctx, log, "android.permission.BIND_ACCESSIBILITY_SERVICE", "BIND_ACC");
        packagesHoldingPermission(ctx, log, "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE", "BIND_NLS");
        inputMethods(ctx, log);
        roleHolders(ctx, log);
        deviceAdmins(ctx, log);

        log.line("");
        log.line("--- Tier C: settings / build props ---");
        adbState(ctx, log);
        buildProps(log);

        log.line("");
        log.line("--- Tier D: kernel-layer visibility ---");
        procModules(log);
        sysModule(log);
        apatchSysfs(log);
        kernelVersion(log);

        log.line("");
        log.line("--- Tier E: display state ---");
        virtualDisplays(ctx, log);

        log.line("");
        log.line("### V3 PROBES DONE ###");
    }

    /* ======================= Tier A ======================= */

    /**
     * Iterate target packages and call AppOps checkOpNoThrow for SAW.
     * If any returns MODE_ALLOWED, that package can draw overlays and
     * is visible to a basic ACE probe. HMA-OSS SHOULD hide these.
     */
    @SuppressLint("NewApi")
    private static void appOpsPerPackage(Context ctx, V3Logger log) {
        try {
            AppOpsManager appOps = (AppOpsManager) ctx.getSystemService(Context.APP_OPS_SERVICE);
            PackageManager pm = ctx.getPackageManager();
            if (appOps == null) { log.line("  [skip] AppOps service null"); return; }

            List<String> hits = new ArrayList<>();
            int probed = 0;
            for (String pkg : TARGET_PACKAGES) {
                try {
                    ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
                    int mode = appOps.unsafeCheckOpNoThrow(
                            AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, ai.uid, pkg);
                    probed++;
                    if (mode == AppOpsManager.MODE_ALLOWED) {
                        hits.add(pkg + " uid=" + ai.uid);
                    }
                } catch (PackageManager.NameNotFoundException nope) {
                    /* HMA-OSS hid the package — good */
                }
            }
            if (hits.isEmpty()) {
                log.pass("AppOps.SAW per-package (" + probed + " probed) → no MODE_ALLOWED leak");
            } else {
                log.leak("AppOps.SAW per-package → " + hits);
            }
        } catch (Throwable t) {
            log.line("  [err] appOpsPerPackage: " + t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }

    /**
     * Hidden reflective API getPackagesForOps(int[] ops) returns all
     * packages with the op set. On modern Android often restricted, but
     * if accessible and a target shows up, that's a critical leak.
     */
    @SuppressLint("PrivateApi")
    private static void appOpsGetPackagesForOps(Context ctx, V3Logger log) {
        try {
            AppOpsManager appOps = (AppOpsManager) ctx.getSystemService(Context.APP_OPS_SERVICE);
            if (appOps == null) { log.line("  [skip] AppOps null"); return; }

            int OP_SYSTEM_ALERT_WINDOW = 24;
            Method m = AppOpsManager.class.getMethod("getPackagesForOps", int[].class);
            Object listObj = m.invoke(appOps, (Object) new int[]{OP_SYSTEM_ALERT_WINDOW});

            if (listObj == null) {
                log.pass("AppOps.getPackagesForOps → null (API refused)");
                return;
            }
            List<?> list = (List<?>) listObj;
            List<String> hits = new ArrayList<>();
            for (Object pkgOps : list) {
                try {
                    Method getPkg = pkgOps.getClass().getMethod("getPackageName");
                    String pkg = (String) getPkg.invoke(pkgOps);
                    for (String tgt : TARGET_PACKAGES) if (tgt.equals(pkg)) hits.add(pkg);
                } catch (Throwable ignore) {}
            }
            if (hits.isEmpty()) {
                log.pass("AppOps.getPackagesForOps(SAW) (" + list.size() + ") → no target hits");
            } else {
                log.leak("AppOps.getPackagesForOps(SAW) → " + hits);
            }
        } catch (NoSuchMethodException nsm) {
            log.pass("AppOps.getPackagesForOps not reachable (hidden-API blocked)");
        } catch (Throwable t) {
            log.line("  [err] getPackagesForOps: " + t.getClass().getSimpleName());
        }
    }

    /**
     * PM.getPackagesHoldingPermissions([perm]) — direct API, if HMA-OSS
     * doesn't filter this specific PMS method, leak.
     */
    private static void packagesHoldingPermission(Context ctx, V3Logger log,
                                                   String perm, String shortName) {
        try {
            PackageManager pm = ctx.getPackageManager();
            List<PackageInfo> pkgs = pm.getPackagesHoldingPermissions(new String[]{perm}, 0);
            List<String> hits = new ArrayList<>();
            for (PackageInfo pi : pkgs) {
                for (String tgt : TARGET_PACKAGES) {
                    if (tgt.equals(pi.packageName)) hits.add(pi.packageName);
                }
            }
            String msg = "PM.getPackagesHoldingPermissions(" + shortName + ") (" + pkgs.size() + ")";
            if (hits.isEmpty()) log.pass(msg + " → no target hits");
            else log.leak(msg + " → " + hits);
        } catch (Throwable t) {
            log.line("  [err] getPackagesHoldingPermissions(" + shortName + "): " + t.getMessage());
        }
    }

    private static void accessibilityServices(Context ctx, V3Logger log) {
        try {
            AccessibilityManager am = (AccessibilityManager) ctx.getSystemService(Context.ACCESSIBILITY_SERVICE);
            if (am == null) { log.line("  [skip] AccessibilityManager null"); return; }

            List<android.accessibilityservice.AccessibilityServiceInfo> installed =
                    am.getInstalledAccessibilityServiceList();
            List<android.accessibilityservice.AccessibilityServiceInfo> enabled =
                    am.getEnabledAccessibilityServiceList(
                            android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
            String secStr = Settings.Secure.getString(ctx.getContentResolver(),
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);

            List<String> hitsInstalled = new ArrayList<>();
            for (android.accessibilityservice.AccessibilityServiceInfo asi : installed) {
                String p = asi.getResolveInfo().serviceInfo.packageName;
                for (String tgt : TARGET_PACKAGES) if (tgt.equals(p)) hitsInstalled.add(p);
            }
            List<String> hitsEnabled = new ArrayList<>();
            for (android.accessibilityservice.AccessibilityServiceInfo asi : enabled) {
                String p = asi.getResolveInfo().serviceInfo.packageName;
                for (String tgt : TARGET_PACKAGES) if (tgt.equals(p)) hitsEnabled.add(p);
            }
            List<String> hitsSecure = new ArrayList<>();
            if (secStr != null) {
                for (String tgt : TARGET_PACKAGES) if (secStr.contains(tgt)) hitsSecure.add(tgt);
            }

            boolean clean = hitsInstalled.isEmpty() && hitsEnabled.isEmpty() && hitsSecure.isEmpty();
            String msg = "AccessibilityServices installed=" + installed.size()
                    + " enabled=" + enabled.size();
            if (clean) {
                log.pass(msg + " → no target hits in install/enabled/Settings.Secure");
            } else {
                log.leak(msg + " → install=" + hitsInstalled
                        + " enabled=" + hitsEnabled + " secure=" + hitsSecure);
            }
        } catch (Throwable t) {
            log.line("  [err] accessibilityServices: " + t.getMessage());
        }
    }

    private static void notificationListeners(Context ctx, V3Logger log) {
        try {
            String s = Settings.Secure.getString(ctx.getContentResolver(),
                    "enabled_notification_listeners");
            List<String> hits = new ArrayList<>();
            if (s != null) {
                for (String tgt : TARGET_PACKAGES) if (s.contains(tgt)) hits.add(tgt);
            }
            if (hits.isEmpty()) {
                log.pass("Settings.Secure.enabled_notification_listeners → no target hits");
            } else {
                log.leak("Settings.Secure.enabled_notification_listeners → " + hits);
            }
        } catch (Throwable t) {
            log.line("  [err] notif listeners: " + t.getMessage());
        }
    }

    /**
     * ActivityManager.getRunningServices — covers foreground services for
     * HuntMem's overlay. Reports both total count and foreground count,
     * and whether any target package is running a service right now.
     */
    private static void runningServicesCheck(Context ctx, V3Logger log) {
        try {
            ActivityManager am = (ActivityManager) ctx.getSystemService(Context.ACTIVITY_SERVICE);
            if (am == null) { log.line("  [skip] ActivityManager null"); return; }

            List<ActivityManager.RunningServiceInfo> svcs = am.getRunningServices(Integer.MAX_VALUE);
            int fgCount = 0;
            List<String> hits = new ArrayList<>();
            for (ActivityManager.RunningServiceInfo si : svcs) {
                if (si.foreground) fgCount++;
                String pkg = si.service == null ? null : si.service.getPackageName();
                if (pkg == null) continue;
                for (String tgt : TARGET_PACKAGES) {
                    if (tgt.equals(pkg)) hits.add(pkg + "/" + si.service.getClassName()
                            + " fg=" + si.foreground);
                }
            }
            String msg = "ActivityManager.getRunningServices total=" + svcs.size()
                    + " fg=" + fgCount;
            if (hits.isEmpty()) log.pass(msg + " → no target hits");
            else log.leak(msg + " → " + hits);
        } catch (Throwable t) {
            log.line("  [err] runningServices: " + t.getMessage());
        }
    }

    /* ======================= Tier B ======================= */

    private static void inputMethods(Context ctx, V3Logger log) {
        try {
            InputMethodManager imm = (InputMethodManager) ctx.getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm == null) { log.line("  [skip] IMM null"); return; }
            List<InputMethodInfo> list = imm.getInputMethodList();
            List<String> hits = new ArrayList<>();
            for (InputMethodInfo i : list) {
                for (String tgt : TARGET_PACKAGES) if (tgt.equals(i.getPackageName())) hits.add(i.getPackageName());
            }
            if (hits.isEmpty()) log.pass("InputMethodManager.getInputMethodList (" + list.size() + ") → no target hits");
            else log.leak("InputMethodManager.getInputMethodList → " + hits);
        } catch (Throwable t) { log.line("  [err] IMM: " + t.getMessage()); }
    }

    @SuppressLint("NewApi")
private static void roleHolders(Context ctx, V3Logger log) {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
        log.line("  [skip] RoleManager not on API<29"); return;
    }
    try {
        RoleManager rm = (RoleManager) ctx.getSystemService(Context.ROLE_SERVICE);
        if (rm == null) { log.line("  [skip] RoleManager null"); return; }
        String[] roles = {
                RoleManager.ROLE_ASSISTANT, RoleManager.ROLE_BROWSER,
                RoleManager.ROLE_DIALER, RoleManager.ROLE_HOME,
                "android.app.role.SYSTEM_GALLERY",
        };
        List<String> hits = new ArrayList<>();
        for (String role : roles) {
            try {
                // Reflection block replaces rm.getRoleHolders(role)
                List<String> holders = new ArrayList<>();
                java.lang.reflect.Method method = rm.getClass().getMethod("getRoleHolders", String.class);
                holders = (List<String>) method.invoke(rm, role);

                for (String h : holders) {
                    for (String tgt : TARGET_PACKAGES) if (tgt.equals(h)) hits.add(role + "→" + h);
                }
            } catch (Throwable ignore) {}
        }
        if (hits.isEmpty()) log.pass("RoleManager.getRoleHolders (" + roles.length + " roles) → no target hits");
        else log.leak("RoleManager.getRoleHolders → " + hits);
    } catch (Throwable t) { log.line("  [err] RoleManager: " + t.getMessage()); }
}

    private static void deviceAdmins(Context ctx, V3Logger log) {
        try {
            DevicePolicyManager dpm = (DevicePolicyManager) ctx.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm == null) { log.line("  [skip] DPM null"); return; }
            List<ComponentName> admins = dpm.getActiveAdmins();
            List<String> hits = new ArrayList<>();
            if (admins != null) {
                for (ComponentName cn : admins) {
                    for (String tgt : TARGET_PACKAGES) if (tgt.equals(cn.getPackageName())) hits.add(cn.flattenToShortString());
                }
            }
            String msg = "DPM.getActiveAdmins (" + (admins == null ? 0 : admins.size()) + ")";
            if (hits.isEmpty()) log.pass(msg + " → no target hits");
            else log.leak(msg + " → " + hits);
        } catch (Throwable t) { log.line("  [err] DPM: " + t.getMessage()); }
    }

    /* ======================= Tier C ======================= */

    private static void adbState(Context ctx, V3Logger log) {
        try {
            int adb = Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.ADB_ENABLED, 0);
            int dev = Settings.Global.getInt(ctx.getContentResolver(),
                    Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0);
            boolean clean = adb == 0 && dev == 0;
            String msg = "Settings.Global ADB_ENABLED=" + adb + " DEV_SETTINGS=" + dev;
            if (clean) log.pass(msg); else log.leak(msg + " → both should be 0 for clean device");
        } catch (Throwable t) { log.line("  [err] adbState: " + t.getMessage()); }
    }

    private static void buildProps(V3Logger log) {
        String tags = Build.TAGS;
        String type = Build.TYPE;
        boolean clean = "release-keys".equals(tags) && "user".equals(type);
        String msg = "Build.TAGS=" + tags + " Build.TYPE=" + type;
        if (clean) log.pass(msg); else log.leak(msg + " → expect release-keys/user");
    }

    /* ======================= Tier D ======================= */

    private static void procModules(V3Logger log) {
        File f = new File("/proc/modules");
        if (!f.canRead()) { log.pass("/proc/modules not readable from app (healthy)"); return; }
        List<String> hits = readForTokens(f, new String[]{"evdev_id_rewrite", "kernelpatch", "apatch"});
        if (hits.isEmpty()) log.pass("/proc/modules → no KPM-related entries visible");
        else log.leak("/proc/modules → " + hits);
    }

    private static void sysModule(V3Logger log) {
        File dir = new File("/sys/module/");
        if (!dir.canRead()) { log.pass("/sys/module/ not readable from app"); return; }
        String[] children = dir.list();
        List<String> hits = new ArrayList<>();
        if (children != null) {
            for (String c : children) {
                String l = c.toLowerCase();
                if (l.contains("evdev_id") || l.contains("kernelpatch") || l.contains("apatch")) hits.add(c);
            }
        }
        if (hits.isEmpty()) log.pass("/sys/module/ → no KPM leak (" + (children == null ? 0 : children.length) + " entries)");
        else log.leak("/sys/module/ → " + hits);
    }

    private static void apatchSysfs(V3Logger log) {
        String[] paths = {
                "/sys/kernel/kernelpatch", "/sys/kernel/apatch",
                "/proc/apatch", "/proc/kernelpatch",
        };
        List<String> hits = new ArrayList<>();
        for (String p : paths) if (new File(p).exists()) hits.add(p);
        if (hits.isEmpty()) log.pass("APatch sysfs/procfs breadcrumbs → absent");
        else log.leak("APatch sysfs → " + hits);
    }

    private static void kernelVersion(V3Logger log) {
        File f = new File("/proc/version");
        try (BufferedReader r = new BufferedReader(new FileReader(f))) {
            String line = r.readLine();
            boolean sus = line != null && (line.contains("KernelPatch") || line.contains("APatch") || line.contains("KernelSU"));
            String snippet = line == null ? "null" : line.substring(0, Math.min(80, line.length()));
            if (sus) log.leak("/proc/version → " + snippet);
            else log.pass("/proc/version → " + snippet);
        } catch (Throwable t) {
            log.line("  [err] /proc/version: " + t.getMessage());
        }
    }

    /* ======================= Tier E ======================= */

    private static void virtualDisplays(Context ctx, V3Logger log) {
        try {
            DisplayManager dm = (DisplayManager) ctx.getSystemService(Context.DISPLAY_SERVICE);
            if (dm == null) { log.line("  [skip] DisplayManager null"); return; }
            Display[] displays = dm.getDisplays();
            List<String> virt = new ArrayList<>();
            for (Display d : displays) {
                int flags = d.getFlags();
                if ((flags & Display.FLAG_PRIVATE) != 0 || (flags & Display.FLAG_PRESENTATION) != 0) {
                    virt.add(d.getDisplayId() + ":" + d.getName() + " flags=0x" + Integer.toHexString(flags));
                }
            }
            if (virt.isEmpty()) log.pass("DisplayManager.getDisplays (" + displays.length + ") → no private/virtual");
            else log.leak("DisplayManager.getDisplays → " + virt);
        } catch (Throwable t) { log.line("  [err] displays: " + t.getMessage()); }
    }

    /* ======================= helpers ======================= */

    private static List<String> readForTokens(File f, String[] tokens) {
        List<String> hits = new ArrayList<>();
        try (BufferedReader r = new BufferedReader(new FileReader(f))) {
            String line;
            while ((line = r.readLine()) != null) {
                for (String t : tokens) if (line.contains(t)) hits.add(line.trim());
            }
        } catch (Throwable ignore) {}
        return hits;
    }
}
