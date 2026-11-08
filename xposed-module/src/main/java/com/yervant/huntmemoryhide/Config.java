package com.yervant.huntmemoryhide;

/**
 * HuntMemoryHide configuration.
 *
 * Edit HIDE_PACKAGES, HIDE_WINDOW_NAMES, and GAME_PACKAGES to match your setup.
 * Rebuild (push to GitHub → CI builds → download .apk → install) after edits.
 */
public final class Config {

    private Config() {}

    // ==================================================================
    // Our hidden packages — the apps we're protecting
    // ==================================================================

    public static final String[] HIDE_PACKAGES = {
        "com.yervant.huntmem",
        "com.yervant.huntmem.lua",
        "com.yervant.huntmemory",
        "com.yervant.huntmemory.lua",
        "io.github.yervant7.huntmem",
        "io.github.yervant7.huntmemory",
        "com.gtm.vpointer",
    };

    public static final String[] HIDE_WINDOW_NAMES = {
        "HuntMemory", "huntmem",
        "LuaOverlay", "LuaEngine", "LuaCanvas",
        "MemoryScanner", "OverlayService", "ScriptRenderer",
        "VPointer", "vpointer", "PointerOverlay", "CursorOverlay",
    };

    // ==================================================================
    // Game packages — only filter when these are the Binder caller
    // ==================================================================

    public static final String[] GAME_PACKAGES = {
        "com.tencent.ig",
        "com.pubg.krmobile",
        "com.rekoo.pubgm",
        "com.tencent.tmgp.pubgmhd",
        "com.proximabeta.mf.uamo",
        "com.garena.game.kgtw",
        "com.riotgames.league.wildrifttw",
    public static final String[] GAME_PACKAGES = {
        "com.tencent.ig",                       // PUBG Mobile (global)
        "com.pubg.krmobile",                    // PUBG Mobile KR
        "com.rekoo.pubgm",                      // PUBG Mobile VN
        "com.tencent.tmgp.pubgmhd",             // Peacekeeper Elite (CN)
        "com.tencent.rmcn",                     // Rust CN
        "com.proximabeta.mf.uamo",              // Arena Breakout
        "com.garena.game.kgtw",                 // Honor of Kings TW
        "com.riotgames.league.wildrifttw",      // Wild Rift TW
        "com.activision.callofduty.shooter",    // CoDM (if you play it)
        "com.mobile.legends",                   // MLBB (if you play it)
    };

    // ==================================================================
    // Internal
    // ==================================================================

    public static final int FLAG_WINDOW_IS_OBSCURED           = 0x1;
    public static final int FLAG_WINDOW_IS_PARTIALLY_OBSCURED = 0x2;
    public static final int PRIVATE_FLAG_TRUSTED_OVERLAY      = 0x20000000;
    public static final int FLAG_SECURE                       = 0x2000;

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
