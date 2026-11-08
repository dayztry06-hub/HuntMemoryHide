package com.dayztry.windowspy;

import android.app.Activity;
import android.app.AppOpsManager;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.hardware.display.DisplayManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.Display;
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

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * OverlayCanary
 *
 * Drops every Android 16 trick a user-space anti-cheat has for noticing an
 * overlay drawn over us or for noticing that incoming touches have passed
 * through an overlay.
 *
 * Add this package name to HuntMemoryHide's Config.GAME_PACKAGES so our
 * module's isAceCalling() UID gate treats it as "ACE" when it probes.
 *
 * If HuntMemory + vPointer are still visible to this canary with the module
 * loaded, the module is leaking. If they are hidden to this canary but visible
 * to su/shell tools, the module is working as intended.
 */
public class MainActivity extends Activity {

    private static final String TAG = "OverlayCanary";

    // Public MotionEvent flag mirrors (API 29+, values are stable).
    private static final int FLAG_WINDOW_IS_OBSCURED           = 0x1;
    private static final int FLAG_WINDOW_IS_PARTIALLY_OBSCURED = 0x2;

    private TextView touchStatus;
    private TextView counter;
    private TextView results;
    private ScrollView resultsScroll;

    private int touchCount = 0;
    private int obscuredCount = 0;
    private int partialCount = 0;
    private int filteredCount = 0;

    private boolean hideOverlayActive = false;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.BLACK);
        root.setPadding(24, 24, 24, 24);

        TextView title = new TextView(this);
        title.setText("OverlayCanary — A16 obscured-touch probe");
        title.setTextColor(Color.WHITE);
        title.setTextSize(16f);
        root.addView(title);

        touchStatus = new TextView(this);
        touchStatus.setText("Touch anywhere in the big box below.");
        touchStatus.setTextColor(Color.LTGRAY);
        touchStatus.setTextSize(14f);
        root.addView(touchStatus);

        counter = new TextView(this);
        counter.setText("touches=0  obscured=0  partial=0  filteredBySec=0");
        counter.setTextColor(Color.LTGRAY);
        counter.setTextSize(12f);
        root.addView(counter);

        // Big touch target with overridden onFilterTouchEventForSecurity.
        TouchProbeView probe = new TouchProbeView(this);
        probe.setBackgroundColor(Color.DKGRAY);
        LinearLayout.LayoutParams probeLP = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 600);
        probeLP.topMargin = 16;
        probeLP.bottomMargin = 16;
        root.addView(probe, probeLP);

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        root.addView(buttons);

        Button scanBtn = new Button(this);
        scanBtn.setText("SCAN");
        scanBtn.setOnClickListener(v -> runAllScans());
        buttons.addView(scanBtn);

        Button hideBtn = new Button(this);
        hideBtn.setText("setHideOverlayWindows");
        hideBtn.setOnClickListener(v -> toggleHideOverlayWindows());
        buttons.addView(hideBtn);

        Button clearBtn = new Button(this);
        clearBtn.setText("CLEAR");
        clearBtn.setOnClickListener(v -> {
            results.setText("");
            touchCount = obscuredCount = partialCount = filteredCount = 0;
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
        line("OverlayCanary boot");
        line("device  = " + Build.MANUFACTURER + " " + Build.MODEL);
        line("android = " + Build.VERSION.RELEASE + " (SDK " + Build.VERSION.SDK_INT + ")");
        line("my uid  = " + android.os.Process.myUid());
        line("my pkg  = " + getPackageName());
        line("==========================================");

        // Delayed autoscan so view is laid out first.
        new Handler(Looper.getMainLooper()).postDelayed(this::runAllScans, 400);
    }

    // ------------------------------------------------------------------ touches

    private class TouchProbeView extends View {
        TouchProbeView(Context c) { super(c); setFilterTouchesWhenObscured(false); }

        @Override
        public boolean onTouchEvent(MotionEvent e) {
            if (e.getAction() == MotionEvent.ACTION_DOWN) {
                touchCount++;
                int flags = e.getFlags();
                boolean obs   = (flags & FLAG_WINDOW_IS_OBSCURED) != 0;
                boolean part  = (flags & FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0;
                if (obs)  obscuredCount++;
                if (part) partialCount++;

                String label;
                if (obs) {
                    label = "OBSCURED (fully covered by overlay above)";
                    touchStatus.setTextColor(Color.RED);
                } else if (part) {
                    label = "PARTIALLY_OBSCURED (overlay in frame)";
                    touchStatus.setTextColor(0xFFFFA500);
                } else {
                    label = "CLEAN (no overlay on this touch)";
                    touchStatus.setTextColor(Color.GREEN);
                }
                touchStatus.setText("Touch #" + touchCount + " : " + label +
                        "  (flags=0x" + Integer.toHexString(flags) + ")");
                updateCounter();
                line("touch#" + touchCount + " flags=0x" + Integer.toHexString(flags) +
                        " obs=" + obs + " part=" + part +
                        " @ (" + (int)e.getX() + "," + (int)e.getY() + ")");
            }
            return true;
        }

        /**
         * Android calls this before dispatch. Returning false says "I'm dropping
         * this because I don't trust it" — useful signal even though our ctor
         * sets filterTouchesWhenObscured(false).
         */
        @Override
        public boolean onFilterTouchEventForSecurity(MotionEvent event) {
            boolean ok = super.onFilterTouchEventForSecurity(event);
            if (!ok) {
                filteredCount++;
                updateCounter();
                line("onFilterTouchEventForSecurity: Android dropped a touch (flags=0x" +
                        Integer.toHexString(event.getFlags()) + ")");
            }
            return ok;
        }
    }

    private void updateCounter() {
        counter.setText("touches=" + touchCount +
                "  obscured=" + obscuredCount +
                "  partial="  + partialCount +
                "  filteredBySec=" + filteredCount);
    }

    // ------------------------------------------------------------------ scans

    private void runAllScans() {
        line("");
        line("=== SCAN @ " + ts() + " ===");
        scanHideOverlayWindowsState();
        scanInstalledAccessibilityServices();
        scanEnabledAccessibilityServices();
        scanSystemAlertWindowGrants();
        scanWindowManagerGlobalRoots();
        scanDisplaysAndMediaProjection();
        scanWindowFlags();
        line("=== SCAN DONE ===");
        resultsScroll.post(() -> resultsScroll.fullScroll(ScrollView.FOCUS_DOWN));
    }

    /** Window.setHideOverlayWindows(boolean) was added in API 31. Android 12+. */
    private void toggleHideOverlayWindows() {
        hideOverlayActive = !hideOverlayActive;
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            line("setHideOverlayWindows: unavailable on SDK " + Build.VERSION.SDK_INT);
            return;
        }
        try {
            Window w = getWindow();
            Method m = Window.class.getMethod("setHideOverlayWindows", boolean.class);
            m.invoke(w, hideOverlayActive);
            line("setHideOverlayWindows(" + hideOverlayActive + ") OK");
        } catch (Throwable t) {
            line("setHideOverlayWindows failed: " + t);
            hideOverlayActive = !hideOverlayActive; // revert
        }
    }

    private void scanHideOverlayWindowsState() {
        line("-- setHideOverlayWindows --");
        line("active = " + hideOverlayActive +
                "  (supported SDK>=31, current=" + Build.VERSION.SDK_INT + ")");
    }

    private void scanInstalledAccessibilityServices() {
        line("-- AccessibilityManager.getInstalledAccessibilityServiceList --");
        try {
            AccessibilityManager am = (AccessibilityManager)
                    getSystemService(Context.ACCESSIBILITY_SERVICE);
            List<AccessibilityServiceInfo> list = am.getInstalledAccessibilityServiceList();
            line("installed = " + list.size());
            for (AccessibilityServiceInfo i : list) {
                line("  " + i.getId());
            }
        } catch (Throwable t) { line("  ERR: " + t); }
    }

    private void scanEnabledAccessibilityServices() {
        line("-- AccessibilityManager.getEnabledAccessibilityServiceList --");
        try {
            AccessibilityManager am = (AccessibilityManager)
                    getSystemService(Context.ACCESSIBILITY_SERVICE);
            List<AccessibilityServiceInfo> list =
                    am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
            line("enabled = " + list.size() + "  a11y_on=" + am.isEnabled() +
                    "  touch_explore=" + am.isTouchExplorationEnabled());
            for (AccessibilityServiceInfo i : list) {
                line("  " + i.getId());
            }
        } catch (Throwable t) { line("  ERR: " + t); }
    }

    /**
     * Enumerate every installed app whose SYSTEM_ALERT_WINDOW appop is granted.
     * This is the canonical user-space way for an attacker to answer "what app
     * could be overlaying me right now?". QUERY_ALL_PACKAGES is required on A11+.
     */
    private void scanSystemAlertWindowGrants() {
        line("-- AppOps SYSTEM_ALERT_WINDOW (OP_SYSTEM_ALERT_WINDOW=24) --");
        try {
            PackageManager pm = getPackageManager();
            AppOpsManager ops = (AppOpsManager) getSystemService(Context.APP_OPS_SERVICE);
            List<PackageInfo> all = pm.getInstalledPackages(0);
            line("installed packages = " + all.size());
            int granted = 0;
            for (PackageInfo p : all) {
                ApplicationInfo ai = p.applicationInfo;
                if (ai == null) continue;
                try {
                    int mode = ops.checkOpNoThrow(
                            AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, ai.uid, p.packageName);
                    if (mode == AppOpsManager.MODE_ALLOWED) {
                        granted++;
                        line("  GRANTED uid=" + ai.uid + "  " + p.packageName);
                    }
                } catch (Throwable ignored) {}
            }
            line("granted total = " + granted);
        } catch (Throwable t) { line("  ERR: " + t); }
    }

    /**
     * Reflect WindowManagerGlobal.mRoots / mParams / mViews. ACE uses this to
     * list its OWN process's attached windows (it can't see other apps' roots,
     * but will check its own for injected overlays).
     */
    private void scanWindowManagerGlobalRoots() {
        line("-- WindowManagerGlobal reflection (own process) --");
        try {
            Class<?> wmg = Class.forName("android.view.WindowManagerGlobal");
            Method getInstance = wmg.getMethod("getInstance");
            Object inst = getInstance.invoke(null);

            Object[] roots  = readListOrArray(wmg, inst, "mRoots");
            Object[] views  = readListOrArray(wmg, inst, "mViews");
            Object[] params = readListOrArray(wmg, inst, "mParams");

            int n = roots != null ? roots.length : (views != null ? views.length : 0);
            line("roots=" + (roots == null ? "null" : roots.length) +
                    " views=" + (views == null ? "null" : views.length) +
                    " params=" + (params == null ? "null" : params.length));
            for (int i = 0; i < n; i++) {
                String v = views  != null && i < views.length  ? String.valueOf(views[i])  : "?";
                String p = params != null && i < params.length ? dumpLP(params[i])         : "?";
                line("  [" + i + "] view=" + v);
                line("       " + p);
            }
        } catch (Throwable t) { line("  ERR: " + t); }
    }

    private static Object[] readListOrArray(Class<?> cls, Object inst, String name)
            throws Exception {
        try {
            Field f = cls.getDeclaredField(name);
            f.setAccessible(true);
            Object v = f.get(inst);
            if (v == null) return null;
            if (v instanceof List) return ((List<?>) v).toArray();
            if (v.getClass().isArray()) return (Object[]) v;
            return new Object[] { v };
        } catch (NoSuchFieldException nf) { return null; }
    }

    private static String dumpLP(Object lp) {
        if (!(lp instanceof WindowManager.LayoutParams)) return String.valueOf(lp);
        WindowManager.LayoutParams p = (WindowManager.LayoutParams) lp;
        int privateFlags = 0;
        try {
            Field pf = WindowManager.LayoutParams.class.getDeclaredField("privateFlags");
            pf.setAccessible(true);
            privateFlags = pf.getInt(p);
        } catch (Throwable ignored) {}
        return "type=0x" + Integer.toHexString(p.type) +
                " flags=0x" + Integer.toHexString(p.flags) +
                " privFlags=0x" + Integer.toHexString(privateFlags) +
                " title=" + p.getTitle();
    }

    private void scanDisplaysAndMediaProjection() {
        line("-- DisplayManager --");
        try {
            DisplayManager dm = (DisplayManager) getSystemService(Context.DISPLAY_SERVICE);
            Display[] all = dm.getDisplays();
            line("display count = " + all.length);
            for (Display d : all) {
                line("  id=" + d.getDisplayId() + " name=" + d.getName() +
                        " state=" + d.getState() + " flags=0x" + Integer.toHexString(d.getFlags()));
            }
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
            line("isHideOverlayActive(local)=" + hideOverlayActive);
        } catch (Throwable t) { line("  ERR: " + t); }
    }

    // ------------------------------------------------------------------ util

    private void line(String s) {
        Log.i(TAG, s);
        results.append(s + "\n");
    }

    private String ts() {
        return new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
    }
}
