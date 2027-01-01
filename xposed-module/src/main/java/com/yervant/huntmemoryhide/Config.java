package com.yervant.huntmemoryhide;

/**
 * HuntMemoryHide configuration.
 *
 * Edit HIDE_PACKAGES and GAME_PACKAGES to match your setup. Rebuild
 * (push to GitHub → CI builds → download .apk → install) after edits.
 */
public final class Config {

    private Config() {}

    // ==================================================================
    // Our hidden packages — the apps we're protecting
    //   Keep this to the REAL installed package names only, not
    //   speculative aliases. Substring matching in filters means any
    //   dump line that mentions these packages (activity records,
    //   window titles, task entries) will already be filtered.
    // ==================================================================

    public static final String[] HIDE_PACKAGES = {
        "com.yervant.huntmem",
        "com.gtm.vpointer",
        "com.k2tap.master",        
    };

    // Window-title fragments that identify our overlays even on lines
    // that happen not to carry the package name. Add to this list from
    // real `dumpsys window windows` output you've seen; leave empty if
    // the package name already appears in every dump line that matters.
    public static final String[] HIDE_WINDOW_NAMES = {
    };

    // ==================================================================
    // Game / ACE packages — our hooks only fire when the Binder caller
    // belongs to one of these UIDs. Normal system queries, your own
    // launcher, Settings, HMA-OSS, etc. all see the full truth.
    //
    // Add com.dayztry.windowspy here so OverlayCanary (the test APK)
    // sees exactly what a game-side ACE query would see.
    // ==================================================================

    public static final String[] GAME_PACKAGES = {
        "com.tencent.ig",                                   // PUBG Mobile (global)
        "com.tencent.rmos",                                 // Rust Mobile
        "com.proxima.dfm",                                  // Delta Force (global)
        "com.ubisoft.rainbowsixmobile.r6.fps.pvp.shooter", // Rainbow Six Mobile
        "com.tencent.rmcn",                                 // Lost Control Evolution (CN)
        "com.proximabeta.mf.uamo",                          // Arena Breakout
        "com.epicgames.fortnite",                           // Fortnite
        "com.scdetector.app",                               // Honeypot Detector
        "com.activision.callofduty.shooter",               // CoD Mobile
        "com.chunqiunativecheck",                          // Chunqiu Native Check
        "com.dayztry.windowspy",                           // OverlayCanary test APK
        "com.eltavine.duckdetector",                        // Duck Detector
    };

    // ==================================================================
    // Internal constants
    // ==================================================================

    public static final int FLAG_WINDOW_IS_OBSCURED           = 0x1;
    public static final int FLAG_WINDOW_IS_PARTIALLY_OBSCURED = 0x2;
    public static final int PRIVATE_FLAG_TRUSTED_OVERLAY      = 0x20000000;
    public static final int FLAG_SECURE                       = 0x2000;

    // ==================================================================
    // Input device enumeration cap — hides /dev/input/eventX nodes above
    // this ID from ACE queries. Legit hardware on Legion Y700 Gen 3
    // occupies IDs -1..8 (keys, haptic, pwr, touchscreen, pen, headset).
    // Anything higher (20..27 on this device) is secondary hardware OR
    // mapper-injected UHID devices. UID-gated, so Settings / Connected
    // Devices / SystemUI still see everything.
    // ==================================================================
    public static final int INPUT_DEVICE_MAX_VISIBLE_ID = 8;

    public static final boolean RETURN_SAFE_DUMMY_FOR_LOOKUPS = false;

    public static boolean isHidden(String pkg) {
        if (pkg == null) return false;
        for (String h : HIDE_PACKAGES) if (h.equals(pkg)) return true;
        return false;
    }

    public static boolean isGamePackage(String pkg) {
        if (pkg == null) return false;
        for (String g : GAME_PACKAGES) if (g.equals(pkg)) return true;
        return false;
    }

    public static boolean lineHasTarget(String s) {
        if (s == null) return false;
        for (String p : HIDE_PACKAGES)     if (s.contains(p)) return true;
        for (String w : HIDE_WINDOW_NAMES) if (s.contains(w)) return true;
        return false;
    }
}
