package com.yervant.huntmemoryhide;

/**
 * HuntMemoryHide configuration.
 *
 * ================================================================
 * EDIT THIS FILE to add/remove packages or window names.
 * ================================================================
 *
 * After editing:
 *   1. Rebuild      → ./gradlew :xposed-module:assembleRelease
 *   2. Repackage    → CI builds the ksu zip automatically on git push + tag
 *   3. Reflash      → KernelSU manager → flash new zip
 *   4. Reboot
 *
 * The two arrays at the top of this file are the only edit surface.
 */
public final class Config {

    private Config() {}

    // ==================================================================
    // === EDIT THESE TWO ARRAYS ========================================
    // ==================================================================

    /**
     * Full package names to hide — HuntMemory + Lua engine + vPointer + any
     * other app whose overlay window you want invisible to anti-cheat.
     *
     * The package name is ALSO what WMS uses as the window identifier, so
     * matching here also catches the window title / activity names in
     * dumpsys output automatically.
     */
    public static final String[] HIDE_PACKAGES = {
        // HuntMemory (actual package name per dumpsys — not "huntmemory")
        "com.yervant.huntmem",

        // Common HuntMemory aliases / Lua engine package variants
        "com.yervant.huntmem.lua",
        "com.yervant.huntmemory",
        "com.yervant.huntmemory.lua",
        "io.github.yervant7.huntmem",
        "io.github.yervant7.huntmemory",

        // vPointer — on-screen cursor overlay
        "com.gtm.vpointer",

        // Add more here as needed:
        // "com.other.overlay.app",
    };

    /**
     * Window / activity / view titles that appear in dumpsys window output.
     * Package names above are matched automatically; put ADDITIONAL custom
     * titles here only when WMS assigns a non-package title to a window.
     *
     * Case-sensitive substring match. Safe to leave the generic names in —
     * any dumpsys line containing them has its whole window block dropped.
     */
    public static final String[] HIDE_WINDOW_NAMES = {
        // HuntMemory UI pieces
        "HuntMemory",
        "huntmem",
        "LuaOverlay",
        "LuaEngine",
        "LuaCanvas",
        "MemoryScanner",
        "OverlayService",
        "ScriptRenderer",

        // vPointer UI pieces
        "VPointer",
        "vpointer",
        "PointerOverlay",
        "CursorOverlay",

        // Add more if you see them leak in dumpsys window output.
    };

    // ==================================================================
    // Internal constants — don't edit below unless you know AOSP flags.
    // ==================================================================

    public static final int FLAG_WINDOW_IS_OBSCURED           = 0x1;
    public static final int FLAG_WINDOW_IS_PARTIALLY_OBSCURED = 0x2;
    public static final int PRIVATE_FLAG_TRUSTED_OVERLAY      = 0x20000000;
    public static final int FLAG_SECURE                       = 0x2000;

    /**
     * DO NOT ENABLE. Locked to false.
     *
     * Null is the correct response for single-window lookups on our hidden
     * windows because it matches Android's legitimate "stale token" behaviour.
     * Returning a dummy WindowInfo (e.g., claiming to be com.android.systemui)
     * introduces a token-to-identity mismatch that ACE can cross-reference,
     * and a semantic contradiction that has no legit precedent in normal
     * Android operation. Null matches an existing behaviour; dummy invents
     * one that doesn't exist in nature.
     */
    public static final boolean RETURN_SAFE_DUMMY_FOR_LOOKUPS = false;

    // ==================================================================
    // Helpers used by hooks (hot path — leave inline).
    // ==================================================================

    public static boolean isHidden(String pkg) {
        if (pkg == null) return false;
        for (String h : HIDE_PACKAGES) if (h.equals(pkg)) return true;
        return false;
    }

    public static boolean lineHasTarget(String s) {
        if (s == null) return false;
        for (String p : HIDE_PACKAGES)     if (s.contains(p)) return true;
        for (String w : HIDE_WINDOW_NAMES) if (s.contains(w)) return true;
        return false;
    }
}
