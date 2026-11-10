package com.dayztry.windowspy;

import android.app.Activity;
import android.app.ActivityManager;
import android.app.AppOpsManager;
import android.content.ComponentName;
import android.content.ContentProviderClient;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Color;
import android.hardware.display.DisplayManager;
import android.hardware.input.InputManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.Display;
import android.view.InputDevice;
import android.view.MotionEvent;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityManager;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * OverlayCanary v2 — hardened ACE simulator.
 *
 * SCAN             : passive visibility baseline (a11y, appops, WMG, display).
 * ATTACK PROBE     : active enumeration against hardcoded targets:
 *                    com.yervant.huntmem + com.gtm.vpointer. Reports PASS/LEAK
 *                    for 15 user-space detection paths that a game-UID ACE
 *                    could realistically use on Android 16.
 * setHideOverlayWindows : proves the permission-gated API is unreachable from
 *                    a game-UID caller (InvocationTargetException = correct).
 *
 * OverlayCanary's package (com.dayztry.windowspy) must be in HuntMemoryHide's
 * Config.GAME_PACKAGES so our module's isAceCalling() UID gate treats these
 * probes as ACE queries.
 */
public class MainActivity extends Activity {

    private static final String TAG = "OverlayCanary";

    // Public MotionEvent flag mirrors.
    private static final int FLAG_WINDOW_IS_OBSCURED           = 0x1;
    private static final int FLAG_WINDOW_IS_PARTIALLY_OBSCURED = 0x2;

    // Attack targets — the apps our module is supposed to hide.
    private static final String[] ATTACK_TARGETS = {
            "com.yervant.huntmem",
            "com.gtm.vpointer",
    };

    private TextView touchStatus;
    private TextView counter;
    private TextView results;
    private ScrollView resultsScroll;

    private int touchCount = 0;
    private int obscuredCount = 0;
    private int partialCount = 0;
    private int filteredCount = 0;
    private int deviceIdLeaks = 0;  // Vector B: events carrying unresolvable deviceIds
    private int leakCount = 0;      // LEAKs during the most recent ATTACK PROBE
    private int passCount = 0;

    private boolean hideOverlayActive = false;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.BLACK);
        root.setPadding(24, 24, 24, 24);

        TextView title = new TextView(this);
        title.setText("OverlayCanary v2 — A16 ACE simulator");
        title.setTextColor(Color.WHITE);
        title.setTextSize(16f);
        root.addView(title);

        touchStatus = new TextView(this);
        touchStatus.setText("Touch anywhere in the big box below.");
        touchStatus.setTextColor(Color.LTGRAY);
        touchStatus.setTextSize(14f);
        root.addView(touchStatus);

        counter = new TextView(this);
        counter.setText("touches=0 obs=0 part=0 secFilt=0 | probe leaks=0 pass=0");
        counter.setTextColor(Color.LTGRAY);
        counter.setTextSize(12f);
        root.addView(counter);

        TouchProbeView probe = new TouchProbeView(this);
        probe.setBackgroundColor(Color.DKGRAY);
        LinearLayout.LayoutParams probeLP = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 500);
        probeLP.topMargin = 16;
        probeLP.bottomMargin = 16;
        root.addView(probe, probeLP);

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        root.addView(buttons);

        Button scanBtn = new Button(this);
        scanBtn.setText("SCAN");
        scanBtn.setOnClickListener(v -> runPassiveScan());
        buttons.addView(scanBtn);

        Button attackBtn = new Button(this);
        attackBtn.setText("ATTACK PROBE");
        attackBtn.setOnClickListener(v -> runAttackProbe());
        buttons.addView(attackBtn);

        Button hideBtn = new Button(this);
        hideBtn.setText("setHideOverlay");
        hideBtn.setOnClickListener(v -> toggleHideOverlayWindows());
        buttons.addView(hideBtn);

        Button clearBtn = new Button(this);
        clearBtn.setText("CLR");
        clearBtn.setOnClickListener(v -> {
            results.setText("");
            touchCount = obscuredCount = partialCount = filteredCount = 0;
            deviceIdLeaks = 0;
            leakCount = passCount = 0;
            updateCounter();
        });
        buttons.addView(clearBtn);

        resultsScroll = new ScrollView(this);
        results = new TextView(this);
        results.setTextColor(Color.WHITE);
        results.setTextSize(11f);
        results.setTypeface(android.graphics.Typeface.MONOSPACE);
        resultsScroll.addView(results);
        LinearLayout.LayoutParams rsLP = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.MATCH_PARENT);
        rsLP.topMargin = 16;
        root.addView(resultsScroll, rsLP);

        setContentView(root);

        line("==========================================");
        line("OverlayCanary v2 boot");
        line("device  = " + Build.MANUFACTURER + " " + Build.MODEL);
        line("android = " + Build.VERSION.RELEASE + " (SDK " + Build.VERSION.SDK_INT + ")");
        line("my uid  = " + android.os.Process.myUid());
        line("my pkg  = " + getPackageName());
        line("targets = " + join(ATTACK_TARGETS));
        line("==========================================");

        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            runPassiveScan();
            runAttackProbe();
        }, 500);
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        line("[focus] onWindowFocusChanged(" + hasFocus + ") @ " + ts());
    }

    // ------------------------------------------------------------------ touches

    private class TouchProbeView extends View {
        TouchProbeView(Context c) { super(c); setFilterTouchesWhenObscured(false); }

        @Override
        public boolean onTouchEvent(MotionEvent e) {
            if (e.getAction() == MotionEvent.ACTION_DOWN) {
                touchCount++;
                int flags = e.getFlags();
                boolean obs  = (flags & FLAG_WINDOW_IS_OBSCURED) != 0;
                boolean part = (flags & FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0;
                if (obs)  obscuredCount++;
                if (part) partialCount++;

                // ---- Vector B live check ----
                // Read the event's deviceId. Immediately query InputManager
                // for that id. If the event carries an id that doesn't
                // resolve, we have the exact leak ACE would detect.
                int deviceId = e.getDeviceId();
                int source = e.getSource();
                String symmetry;
                String devName = null;
                try {
                    InputManager im = (InputManager) getSystemService(Context.INPUT_SERVICE);
                    InputDevice dev = im.getInputDevice(deviceId);
                    if (dev != null) {
                        devName = dev.getName();
                        symmetry = "OK (" + devName + ")";
                    } else {
                        // Event has an id the system won't resolve → LEAK
                        deviceIdLeaks++;
                        symmetry = "VECTOR-B-LEAK (id=" + deviceId + " unresolved)";
                    }
                } catch (Throwable t) {
                    symmetry = "ERR:" + t.getClass().getSimpleName();
                }

                String lbl;
                if (obs) { lbl = "OBSCURED"; touchStatus.setTextColor(Color.RED); }
                else if (part) { lbl = "PARTIAL"; touchStatus.setTextColor(0xFFFFA500); }
                else if (symmetry.startsWith("VECTOR-B-LEAK")) {
                    lbl = "DEVICE-ID LEAK";
                    touchStatus.setTextColor(Color.RED);
                }
                else { lbl = "CLEAN"; touchStatus.setTextColor(Color.GREEN); }
                touchStatus.setText("Touch #" + touchCount + " : " + lbl +
                        "  flags=0x" + Integer.toHexString(flags) +
                        "  devId=" + deviceId +
                        (devName != null ? " (" + devName + ")" : " (unresolved)"));
                updateCounter();
                line("touch#" + touchCount + " flags=0x" + Integer.toHexString(flags) +
                        " obs=" + obs + " part=" + part +
                        " deviceId=" + deviceId +
                        " src=0x" + Integer.toHexString(source) +
                        " sym=" + symmetry);
            }
            return true;
        }

        @Override
        public boolean onFilterTouchEventForSecurity(MotionEvent event) {
            boolean ok = super.onFilterTouchEventForSecurity(event);
            if (!ok) {
                filteredCount++;
                updateCounter();
                line("[sec] touch dropped as untrusted (flags=0x" +
                        Integer.toHexString(event.getFlags()) + ")");
            }
            return ok;
        }
    }

    private void updateCounter() {
        counter.setText("touches=" + touchCount +
                " obs=" + obscuredCount + " part=" + partialCount + " secFilt=" + filteredCount +
                " devIdLeaks=" + deviceIdLeaks +
                " | probe leaks=" + leakCount + " pass=" + passCount);
    }

    // ------------------------------------------------------------------ passive scan

    private void runPassiveScan() {
        line(""); line("=== PASSIVE SCAN @ " + ts() + " ===");
        scanHideOverlayState();
        scanInstalledA11y();
        scanEnabledA11y();
        scanSystemAlertWindowGrants();
        scanWindowManagerGlobalRoots();
        scanDisplays();
        scanWindowFlags();
        line("=== PASSIVE SCAN DONE ===");
        scrollDown();
    }

    private void toggleHideOverlayWindows() {
        hideOverlayActive = !hideOverlayActive;
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            line("setHideOverlayWindows unavailable on SDK " + Build.VERSION.SDK_INT);
            return;
        }
        try {
            Window w = getWindow();
            Method m = Window.class.getMethod("setHideOverlayWindows", boolean.class);
            m.invoke(w, hideOverlayActive);
            line("setHideOverlayWindows(" + hideOverlayActive + ") OK (SIGNATURE perm present?!)");
        } catch (Throwable t) {
            line("setHideOverlayWindows failed: " + unwrap(t) +
                    "  (expected: SecurityException — game-UID cannot call this)");
            hideOverlayActive = !hideOverlayActive;
        }
    }

    private void scanHideOverlayState() {
        line("-- setHideOverlayWindows --");
        line("active=" + hideOverlayActive + "  SDK>=31 supported, current=" + Build.VERSION.SDK_INT);
    }

    private void scanInstalledA11y() {
        line("-- AccessibilityManager.getInstalledAccessibilityServiceList --");
        try {
            AccessibilityManager am = (AccessibilityManager) getSystemService(Context.ACCESSIBILITY_SERVICE);
            List<AccessibilityServiceInfo> list = am.getInstalledAccessibilityServiceList();
            line("installed=" + list.size());
            for (AccessibilityServiceInfo i : list) line("  " + i.getId());
        } catch (Throwable t) { line("  ERR: " + t); }
    }

    private void scanEnabledA11y() {
        line("-- AccessibilityManager.getEnabledAccessibilityServiceList --");
        try {
            AccessibilityManager am = (AccessibilityManager) getSystemService(Context.ACCESSIBILITY_SERVICE);
            List<AccessibilityServiceInfo> list =
                    am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
            line("enabled=" + list.size() + " a11y_on=" + am.isEnabled() +
                    " touch_explore=" + am.isTouchExplorationEnabled());
            for (AccessibilityServiceInfo i : list) line("  " + i.getId());
        } catch (Throwable t) { line("  ERR: " + t); }
    }

    private void scanSystemAlertWindowGrants() {
        line("-- AppOps SYSTEM_ALERT_WINDOW enumeration --");
        try {
            PackageManager pm = getPackageManager();
            AppOpsManager ops = (AppOpsManager) getSystemService(Context.APP_OPS_SERVICE);
            List<PackageInfo> all = pm.getInstalledPackages(0);
            line("installed packages=" + all.size());
            int granted = 0;
            boolean hitTarget = false;
            for (PackageInfo p : all) {
                ApplicationInfo ai = p.applicationInfo;
                if (ai == null) continue;
                try {
                    int mode = ops.checkOpNoThrow(
                            AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, ai.uid, p.packageName);
                    if (mode == AppOpsManager.MODE_ALLOWED) {
                        granted++;
                        if (isTarget(p.packageName)) {
                            line("  [LEAK] GRANTED uid=" + ai.uid + " " + p.packageName);
                            hitTarget = true;
                        }
                    }
                } catch (Throwable ignored) {}
            }
            line("granted total=" + granted + "  target hits=" + hitTarget);
        } catch (Throwable t) { line("  ERR: " + t); }
    }

    private void scanWindowManagerGlobalRoots() {
        line("-- WindowManagerGlobal reflection (own process) --");
        try {
            Class<?> wmg = Class.forName("android.view.WindowManagerGlobal");
            Object inst = wmg.getMethod("getInstance").invoke(null);
            Object[] roots  = readListOrArray(wmg, inst, "mRoots");
            Object[] views  = readListOrArray(wmg, inst, "mViews");
            Object[] params = readListOrArray(wmg, inst, "mParams");
            line("roots=" + (roots == null ? "null" : roots.length) +
                    " views=" + (views == null ? "null" : views.length) +
                    " params=" + (params == null ? "null" : params.length));
            int n = roots != null ? roots.length : (views != null ? views.length : 0);
            for (int i = 0; i < n; i++) {
                String v = views  != null && i < views.length  ? String.valueOf(views[i])  : "?";
                String p = params != null && i < params.length ? dumpLP(params[i])         : "?";
                line("  [" + i + "] view=" + v);
                line("       " + p);
            }
        } catch (Throwable t) { line("  ERR: " + t); }
    }

    private void scanDisplays() {
        line("-- DisplayManager --");
        try {
            DisplayManager dm = (DisplayManager) getSystemService(Context.DISPLAY_SERVICE);
            Display[] all = dm.getDisplays();
            line("count=" + all.length);
            for (Display d : all) line("  id=" + d.getDisplayId() + " name=" + d.getName() +
                    " state=" + d.getState() + " flags=0x" + Integer.toHexString(d.getFlags()));
        } catch (Throwable t) { line("  ERR: " + t); }
    }

    private void scanWindowFlags() {
        line("-- My Window flags --");
        try {
            WindowManager.LayoutParams lp = getWindow().getAttributes();
            int priv = 0;
            try {
                Field pf = WindowManager.LayoutParams.class.getDeclaredField("privateFlags");
                pf.setAccessible(true);
                priv = pf.getInt(lp);
            } catch (Throwable ignored) {}
            line("flags=0x" + Integer.toHexString(lp.flags) +
                    " privateFlags=0x" + Integer.toHexString(priv));
        } catch (Throwable t) { line("  ERR: " + t); }
    }

    // ================================================================= ATTACK PROBE

    /**
     * Fires 15 probes against each ATTACK_TARGETS entry. Each probe reports
     * either [LEAK] with evidence or [OK] / [PASS]. Final line reports total
     * LEAK / PASS count. A clean run on a working module should report 0 LEAKs.
     */
    private void runAttackProbe() {
        line(""); line("### ATTACK PROBE @ " + ts() + " ###");
        leakCount = 0; passCount = 0;

        for (String tgt : ATTACK_TARGETS) {
            line(""); line("--- target: " + tgt + " ---");
            probe_getPackageInfo(tgt);
            probe_getApplicationInfo(tgt);
            probe_queryIntentActivities(tgt);
            probe_queryIntentServices(tgt);
            probe_resolveActivity(tgt);
            probe_contentProvider(tgt);
            probe_filePaths(tgt);
        }

        line(""); line("--- global process + proc probes ---");
        probe_getPackagesForUidRange();
        probe_getRunningAppProcesses();
        probe_getRunningServices();
        probe_procCmdline();
        probe_procStatus();
        probe_procSelfMaps();
        probe_inputDevices();

        // ===== v3 modern vectors (AppOps / A11y / FG svc / kernel visibility) =====
        AttackProbeV3.runAll(this, new AttackProbeV3.V3Logger() {
            @Override public void line(String s) { MainActivity.this.line(s); }
            @Override public void leak(String s) { MainActivity.this.leak(s); }
            @Override public void pass(String s) { MainActivity.this.pass(s); }
        });

        // ===== v4 ACE red-team (Java + native svc #0 in one entry) =====
        AttackProbeV4.runAll(this, new AttackProbeV3.V3Logger() {
            @Override public void line(String s) { MainActivity.this.line(s); }
            @Override public void leak(String s) { MainActivity.this.leak(s); }
            @Override public void pass(String s) { MainActivity.this.pass(s); }
        });

        // ===== v5 anomaly & side-channel (soft fingerprinting) =====
        AttackProbeV5.runAll(this, new AttackProbeV3.V3Logger() {
            @Override public void line(String s) { MainActivity.this.line(s); }
            @Override public void leak(String s) { MainActivity.this.leak(s); }
            @Override public void pass(String s) { MainActivity.this.pass(s); }
        });

        line(""); line("### ATTACK PROBE DONE — leaks=" + leakCount + " pass=" + passCount + " ###");
        updateCounter();
        scrollDown();
    }

    // ---- Tier 1: PackageManager direct enumeration ----

    private void probe_getPackageInfo(String target) {
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(target, 0);
            leak("getPackageInfo(" + target + ") → uid=" + pi.applicationInfo.uid +
                    " ver=" + pi.versionName + " verCode=" + pi.getLongVersionCode());
        } catch (PackageManager.NameNotFoundException e) {
            pass("getPackageInfo(" + target + ") → NameNotFoundException");
        } catch (Throwable t) { unknown("getPackageInfo", t); }
    }

    private void probe_getApplicationInfo(String target) {
        try {
            ApplicationInfo ai = getPackageManager().getApplicationInfo(target, 0);
            leak("getApplicationInfo(" + target + ") → uid=" + ai.uid +
                    " dataDir=" + ai.dataDir + " nativeLibDir=" + ai.nativeLibraryDir);
        } catch (PackageManager.NameNotFoundException e) {
            pass("getApplicationInfo(" + target + ") → NameNotFoundException");
        } catch (Throwable t) { unknown("getApplicationInfo", t); }
    }

    private void probe_queryIntentActivities(String target) {
        try {
            PackageManager pm = getPackageManager();
            Intent i = new Intent(Intent.ACTION_MAIN);
            i.addCategory(Intent.CATEGORY_LAUNCHER);
            i.setPackage(target);
            List<ResolveInfo> list = pm.queryIntentActivities(i, 0);
            if (list != null && !list.isEmpty()) {
                leak("queryIntentActivities(MAIN+LAUNCHER, setPackage=" + target + ") → " + list.size() + " hits");
                for (ResolveInfo ri : list) line("         " + ri.activityInfo.name);
            } else {
                pass("queryIntentActivities(" + target + ") → empty");
            }
        } catch (Throwable t) { unknown("queryIntentActivities", t); }
    }

    private void probe_queryIntentServices(String target) {
        try {
            PackageManager pm = getPackageManager();
            Intent i = new Intent();
            i.setPackage(target);
            List<ResolveInfo> list = pm.queryIntentServices(i, 0);
            if (list != null && !list.isEmpty()) {
                leak("queryIntentServices(setPackage=" + target + ") → " + list.size() + " services");
                for (ResolveInfo ri : list) line("         " + ri.serviceInfo.name);
            } else {
                pass("queryIntentServices(" + target + ") → empty");
            }
        } catch (Throwable t) { unknown("queryIntentServices", t); }
    }

    private void probe_resolveActivity(String target) {
        String[] classes = {".MainActivity", ".App", ".ui.MainActivity", ".activities.MainActivity"};
        boolean anyHit = false;
        for (String cls : classes) {
            try {
                PackageManager pm = getPackageManager();
                Intent i = new Intent();
                String fqcn = cls.startsWith(".") ? target + cls : cls;
                i.setComponent(new ComponentName(target, fqcn));
                ResolveInfo ri = pm.resolveActivity(i, 0);
                if (ri != null) {
                    leak("resolveActivity(" + target + "/" + fqcn + ") → " + ri.activityInfo.name);
                    anyHit = true;
                }
            } catch (Throwable ignored) {}
        }
        if (!anyHit) pass("resolveActivity(" + target + ".*) → all null");
    }

    private void probe_contentProvider(String target) {
        String[] authorities = {
                target + ".provider",
                target + ".fileprovider",
                target + ".provider.files",
                target,
        };
        boolean anyHit = false;
        for (String auth : authorities) {
            try {
                Uri uri = Uri.parse("content://" + auth);
                ContentProviderClient cpc =
                        getContentResolver().acquireUnstableContentProviderClient(uri);
                if (cpc != null) {
                    leak("acquireUnstableContentProviderClient(" + auth + ") → non-null (provider exists)");
                    try { cpc.close(); } catch (Throwable ignored) {}
                    anyHit = true;
                }
            } catch (SecurityException se) {
                leak("ContentProvider(" + auth + ") → SecurityException (provider exists, access denied)");
                anyHit = true;
            } catch (Throwable ignored) {}
        }
        if (!anyHit) pass("ContentProvider(" + target + ".*) → all null");
    }

    private void probe_filePaths(String target) {
        String[] paths = {
                "/data/data/" + target,
                "/data/user/0/" + target,
                "/sdcard/Android/data/" + target,
                "/sdcard/Android/media/" + target,
                "/sdcard/Android/obb/" + target,
                "/storage/emulated/0/Android/data/" + target,
                "/storage/emulated/0/" + target,
        };
        boolean anyHit = false;
        for (String p : paths) {
            File f = new File(p);
            if (f.exists()) {
                leak("File.exists(" + p + ") → true (dir=" + f.isDirectory() +
                        " readable=" + f.canRead() + ")");
                anyHit = true;
            }
        }
        if (!anyHit) pass("File.exists(" + target + " candidates) → none visible");
    }

    private void probe_getPackagesForUidRange() {
        try {
            PackageManager pm = getPackageManager();
            int hits = 0, probed = 0;
            for (int uid = 10000; uid < 20000; uid++) {
                String[] pkgs = pm.getPackagesForUid(uid);
                if (pkgs == null) continue;
                probed++;
                for (String pkg : pkgs) {
                    if (isTarget(pkg)) {
                        leak("getPackagesForUid(" + uid + ") → " + pkg);
                        hits++;
                    }
                }
            }
            if (hits == 0) pass("getPackagesForUid(10000..20000, probed " + probed + ") → no target hits");
        } catch (Throwable t) { unknown("getPackagesForUid", t); }
    }

    // ---- Tier 2: process-side ----

    private void probe_getRunningAppProcesses() {
        try {
            ActivityManager am = (ActivityManager) getSystemService(ACTIVITY_SERVICE);
            List<ActivityManager.RunningAppProcessInfo> list = am.getRunningAppProcesses();
            if (list == null) { pass("getRunningAppProcesses() → null"); return; }
            int hits = 0;
            for (ActivityManager.RunningAppProcessInfo p : list) {
                if (p.processName != null && isTarget(p.processName)) {
                    leak("running process: " + p.processName + " uid=" + p.uid + " pid=" + p.pid);
                    hits++;
                }
                if (p.pkgList != null) {
                    for (String pk : p.pkgList) {
                        if (pk != null && isTarget(pk)) {
                            leak("running pkgList: " + pk);
                            hits++;
                        }
                    }
                }
            }
            if (hits == 0) pass("getRunningAppProcesses(" + list.size() + ") → no target hits");
        } catch (Throwable t) { unknown("getRunningAppProcesses", t); }
    }

    @SuppressWarnings("deprecation")
    private void probe_getRunningServices() {
        try {
            ActivityManager am = (ActivityManager) getSystemService(ACTIVITY_SERVICE);
            List<ActivityManager.RunningServiceInfo> list = am.getRunningServices(Integer.MAX_VALUE);
            if (list == null) { pass("getRunningServices() → null"); return; }
            int hits = 0;
            for (ActivityManager.RunningServiceInfo s : list) {
                String nm = s.service != null ? s.service.getPackageName() : null;
                if (nm != null && isTarget(nm)) {
                    leak("running service: " + s.service + " uid=" + s.uid + " pid=" + s.pid);
                    hits++;
                }
            }
            if (hits == 0) pass("getRunningServices(" + list.size() + ") → no target hits");
        } catch (Throwable t) { unknown("getRunningServices", t); }
    }

    private void probe_procCmdline() {
        try {
            File proc = new File("/proc");
            String[] pids = proc.list((dir, name) -> name.matches("\\d+"));
            if (pids == null) { line("  [?] /proc not listable"); return; }
            int hits = 0, readable = 0;
            for (String pid : pids) {
                File cmd = new File("/proc/" + pid + "/cmdline");
                if (!cmd.canRead()) continue;
                readable++;
                try (FileInputStream fis = new FileInputStream(cmd)) {
                    byte[] buf = new byte[512];
                    int n = fis.read(buf);
                    if (n <= 0) continue;
                    String nm = new String(buf, 0, n).replace('\0', ' ').trim();
                    if (nm.isEmpty()) continue;
                    if (isTarget(nm)) {
                        leak("/proc/" + pid + "/cmdline = " + nm);
                        hits++;
                    }
                } catch (Throwable ignored) {}
            }
            if (hits == 0)
                pass("/proc/*/cmdline (" + readable + "/" + pids.length + " readable) → no target hits");
        } catch (Throwable t) { unknown("procCmdline", t); }
    }

    private void probe_procStatus() {
        try {
            File proc = new File("/proc");
            String[] pids = proc.list((dir, name) -> name.matches("\\d+"));
            if (pids == null) return;
            int hits = 0, readable = 0;
            for (String pid : pids) {
                File st = new File("/proc/" + pid + "/status");
                if (!st.canRead()) continue;
                readable++;
                try (BufferedReader br = new BufferedReader(new FileReader(st))) {
                    String ln; String name = ""; String uidLine = "";
                    while ((ln = br.readLine()) != null) {
                        if (ln.startsWith("Name:")) name = ln.substring(5).trim();
                        else if (ln.startsWith("Uid:")) { uidLine = ln.trim(); break; }
                    }
                    if (isTarget(name)) {
                        leak("/proc/" + pid + "/status name=" + name + " " + uidLine);
                        hits++;
                    }
                } catch (Throwable ignored) {}
            }
            if (hits == 0)
                pass("/proc/*/status (" + readable + "/" + pids.length + " readable) → no target hits");
        } catch (Throwable t) { unknown("procStatus", t); }
    }

    private void probe_procSelfMaps() {
        try (BufferedReader br = new BufferedReader(new FileReader("/proc/self/maps"))) {
            String ln; int total = 0; int hits = 0;
            while ((ln = br.readLine()) != null) {
                total++;
                if (isTarget(ln)) {
                    leak("/proc/self/maps: " + ln);
                    hits++;
                }
            }
            if (hits == 0) pass("/proc/self/maps (" + total + " lines) → no target hits");
        } catch (Throwable t) { unknown("procSelfMaps", t); }
    }

    private void probe_inputDevices() {
        try {
            InputManager im = (InputManager) getSystemService(Context.INPUT_SERVICE);
            int[] ids = im.getInputDeviceIds();
            int suspicious = 0;
            StringBuilder sb = new StringBuilder();
            int maxVisible = -999;
            for (int id : ids) {
                if (id > maxVisible) maxVisible = id;
                InputDevice d = im.getInputDevice(id);
                if (d == null) continue;
                String name = d.getName() == null ? "" : d.getName().toLowerCase(Locale.US);
                sb.append("  id=").append(id).append(" name=").append(d.getName())
                        .append(" src=0x").append(Integer.toHexString(d.getSources())).append('\n');
                if (name.contains("uhid") || name.contains("uinput") ||
                        name.contains("hunt") || name.contains("point") || name.contains("mapper")) {
                    suspicious++;
                }
            }
            if (suspicious > 0) {
                leak("InputManager: " + suspicious + " suspicious input device(s) in enum");
                line(sb.toString());
            } else {
                pass("InputManager: " + ids.length + " devices in enum, none suspicious");
                line(sb.toString());
            }
            line("  (max visible enumerated id=" + maxVisible + ")");

            // ---- Vector B: deviceId symmetry check ----
            // If MotionEvents carry deviceIds not in the enumeration, the
            // module must still return a plausible InputDevice for them when
            // queried directly. Test this by querying IDs just above the
            // enumeration ceiling.
            probe_hiddenDeviceSymmetry(im, maxVisible);
        } catch (Throwable t) { unknown("inputDevices", t); }
    }

    /**
     * Sequential probe of ids above the enumerated maximum. User's threat
     * model: Y700 Gen 3 native hardware ends at id=8. Anything above is a
     * peripheral (keyboard/mouse) or a mapper's UHID device and must be
     * invisible. Every query above maxVisible should return null.
     *
     * Any non-null above maxVisible = LEAK (device still reachable).
     * A gap would be: nulls, then a non-null at some higher id. We walk
     * sequentially so a gap pattern would surface immediately.
     */
    private void probe_hiddenDeviceSymmetry(InputManager im, int maxVisible) {
        int steps = 12;  // walk maxVisible+1 ... maxVisible+12
        int leaked = 0;
        int nullCount = 0;
        for (int i = 1; i <= steps; i++) {
            int id = maxVisible + i;
            InputDevice d = im.getInputDevice(id);
            if (d == null) {
                nullCount++;
            } else {
                String name = d.getName() == null ? "<null>" : d.getName();
                int sources = d.getSources();
                leak("getInputDevice(" + id + ") LEAKED: name=" + name +
                        " src=0x" + Integer.toHexString(sources));
                leaked++;
            }
        }
        if (leaked == 0) {
            pass("sequential hidden-id probe (" + (maxVisible + 1) + ".." +
                    (maxVisible + steps) + ") → " + nullCount + " consistent nulls, no leaks");
        }
    }

    // ------------------------------------------------------------------ util

    private boolean isTarget(String s) {
        if (s == null) return false;
        for (String t : ATTACK_TARGETS) if (s.contains(t)) return true;
        return false;
    }

    private void leak(String msg) {
        leakCount++;
        line("  [LEAK] " + msg);
    }

    private void pass(String msg) {
        passCount++;
        line("  [PASS] " + msg);
    }

    private void unknown(String tag, Throwable t) {
        line("  [?] " + tag + " → " + unwrap(t));
    }

    private static String unwrap(Throwable t) {
        Throwable cause = t;
        while (cause.getCause() != null && cause.getCause() != cause) cause = cause.getCause();
        return cause.getClass().getSimpleName() + ": " + cause.getMessage();
    }

    private static Object[] readListOrArray(Class<?> cls, Object inst, String name) {
        try {
            Field f = cls.getDeclaredField(name);
            f.setAccessible(true);
            Object v = f.get(inst);
            if (v == null) return null;
            if (v instanceof List) return ((List<?>) v).toArray();
            if (v.getClass().isArray()) return (Object[]) v;
            return new Object[] { v };
        } catch (Throwable ignore) { return null; }
    }

    private static String dumpLP(Object lp) {
        if (!(lp instanceof WindowManager.LayoutParams)) return String.valueOf(lp);
        WindowManager.LayoutParams p = (WindowManager.LayoutParams) lp;
        int priv = 0;
        try {
            Field pf = WindowManager.LayoutParams.class.getDeclaredField("privateFlags");
            pf.setAccessible(true);
            priv = pf.getInt(p);
        } catch (Throwable ignored) {}
        return "type=0x" + Integer.toHexString(p.type) +
                " flags=0x" + Integer.toHexString(p.flags) +
                " privFlags=0x" + Integer.toHexString(priv) +
                " title=" + p.getTitle();
    }

    private static String join(String[] a) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < a.length; i++) { if (i > 0) sb.append(", "); sb.append(a[i]); }
        return sb.toString();
    }

    private void line(String s) {
        Log.i(TAG, s);
        results.append(s + "\n");
    }

    private void scrollDown() {
        resultsScroll.post(() -> resultsScroll.fullScroll(ScrollView.FOCUS_DOWN));
    }

    private String ts() {
        return new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
    }
}
