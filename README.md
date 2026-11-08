# HuntMemoryHide

Overlay-hiding module for **HuntMemory + Lua engine** on KernelSU.

Makes HuntMemory's overlay window and its Lua canvas drawing invisible to
every known userspace overlay-detection vector.

**Scope:** `android` (system_server) only — never injects into game processes.
**Does NOT handle:** package enumeration / app-list hiding — use your separate
app-hiding module (HMA-OSS or similar) for that.

**Verified against AOSP Android 11 - 16 (Baklava).** Compiled against
compileSdk 36. Targets Android 16 devices like the Lenovo Legion Y700 Gen 3.

## What this module does

1. **Marks HuntMemory's overlay as a TRUSTED_OVERLAY** on the input dispatcher's
   InputWindowHandle (via `setInputConfigMasked` on Android 13+, boolean field
   on legacy) so the kernel input pipeline never sets
   `FLAG_WINDOW_IS_OBSCURED` / `PARTIALLY_OBSCURED` on touches destined for the game.
2. **Filters every `dumpsys window` output path** (text + proto + per-WindowState
   dump + DisplayContent + RootWindowContainer) so the overlay never appears in
   enumeration output.
3. **Wraps `forAllWindows` callbacks** across the WindowContainer hierarchy so
   programmatic enumeration also skips our windows (closes the ghost-window gap).
4. **Hides from focused-window / IME / token / single-window lookups**
   (`getFocusedWindow`, `getTopFocusedDisplayContent`, `windowForClientLocked`,
   `getWindowInfo(IBinder)`, plus WindowInfo-wrapper unwrap).
5. **Filters recent-tasks and the TaskSnapshot cache** so the HardwareBuffer
   thumbnail of our overlay/activity is never cached, and recent-apps lookups
   (both via ATMS and the lower-level RecentTasks service) skip our tasks.
6. **No-ops `setHideOverlayWindows`** so Android 12+ `HIDE_OVERLAY_WINDOWS`
   permission is defeated.
7. **Overrides `WindowState.isTrustedOverlay()` / `shouldSendTrustedOverlayPrivateFlag()`**
   to return true for our packages.

## Android 16 specifics

The Android 13+ `InputConfig` bitmap refactor is handled:
- `InputWindowHandle.inputConfig` is now an `@InputConfigFlags int` bitmap where
  `TRUSTED_OVERLAY = 1 << 8` (0x100).
- `InputMonitor.populateInputWindowHandle` takes `InputWindowHandleWrapper` on
  A14+, not raw `InputWindowHandle`.
- The module tries every known marking path: `setInputConfigMasked`,
  `setInputConfig`, raw `inputConfig` field, and legacy `trustedOverlay` boolean.
- Handles both wrapped and raw handle variants transparently.

## Coverage matrix

| Detection vector | Hook |
|---|---|
| `dumpsys window` text | WMS.dump/dumpWindowsLocked/dumpWindowsNoHeaderLocked/dumpSessionsLocked/dumpTokensLocked |
| `dumpsys window` proto | WindowState.dumpDebug/dumpDebugLocked skips our windows |
| `dumpsys` DisplayContent / RootWindowContainer | dump filters |
| `forAllWindows(Consumer)` / `forAllWindows(ToBooleanFunction)` enumeration | dynamic-proxy callback wrapping on WindowContainer, DisplayContent, RWC, DisplayArea, ActivityRecord, Task, WindowToken (interface + wrapper cached, no hot-path cost) |
| `getWindow` / `getWindows` list lookups | return-list filtering |
| `getWindowInfo(IBinder)` / token-addressed single-window lookups | result + wrapper unwrap → null for our packages |
| `getFocusedWindow`, `getTopFocusedDisplayContent`, `windowForClientLocked` | hidden-window → null |
| `getRecentTasks` / recent-apps list | ATMS.getTasks + RecentTasks.getRecentTasks + variants filter our tasks via ComponentName |
| `TaskSnapshot` / recent-apps thumbnail cache | TaskSnapshotController/AppSnapshotController getSnapshot → null; recordSnapshot skipped for our tasks → no HardwareBuffer cache entry ever created |
| `FLAG_WINDOW_IS_OBSCURED` / `PARTIALLY_OBSCURED` on MotionEvents | InputMonitor.populateInputWindowHandle + populateOverlayInputInfo + setInputWindowInfo mark handle trusted via A16 `setInputConfigMasked(TRUSTED_OVERLAY, TRUSTED_OVERLAY)` (A11-A12 fallback cascade also present) + zero touchable region |
| `PRIVATE_FLAG_TRUSTED_OVERLAY` | WMS.addWindow / relayoutWindow / updateLayoutParams inject |
| `WindowState.isTrustedOverlay()` / `shouldSendTrustedOverlayPrivateFlag()` | return true for our packages |
| `setHideOverlayWindows` / `HIDE_OVERLAY_WINDOWS` perm | WindowState.setHideOverlayWindows + WMS.setHideOverlayWindows → no-op |

### Intentionally NOT hooked

| Method family | Why |
|---|---|
| `WindowState.isVisible()` / `isOnScreen()` / `isDisplayed()` / `isReadyForDisplay()` | These are compositor hot-path methods called thousands of times/sec by SurfaceFlinger, layout pass, animation ticks. Hooking them + stack-walking to detect enumeration context would ANR system_server. Enumeration safety is fully handled by `forAllWindows` filtering + focus/token filtering — the window is already removed from every list ACE can iterate, so lying about visibility is redundant. |

## Requirements

- Android 11 - 16 (optimized for 16)
- KernelSU with Zygisk-Next or ReZygisk
- LSPosed-KSU **or** JingMatrix Vector (Xposed-API compatible)
- Your separate app-hiding module (HMA-OSS) for PackageManager enumeration
- HuntMemory installed

## Install

1. Build the module or grab the latest release zip.
2. Flash `HuntMemoryHide-vX.X.X.zip` via KernelSU Manager.
3. Reboot.
4. Open LSPosed (or Vector) Manager → enable **HuntMemory Hide**.
5. Scope: **android** only (nothing else).
6. Reboot once more.

## Configure

Edit `xposed-module/src/main/java/com/yervant/huntmemoryhide/Config.java`:

```java
public static final String[] HIDE_PACKAGES = {
    "com.yervant.huntmemory",
    "com.yervant.huntmemory.lua",
    // + any aliases
};

public static final String[] HIDE_WINDOW_NAMES = {
    "HuntMemory", "LuaOverlay", "LuaCanvas",
    // + any window titles that leak
};
```

Rebuild and reinstall after any change.

## Build

### Local

```bash
git clone https://github.com/YOUR_USER/HuntMemoryHide.git
cd HuntMemoryHide
./gradlew :xposed-module:assembleRelease

mkdir -p dist/module
cp -r ksu-module/* dist/module/
cp xposed-module/build/outputs/apk/release/xposed-module-release-unsigned.apk \
   dist/module/xposed-module.apk
cd dist/module && zip -r ../HuntMemoryHide-v1.1.0.zip .
```

### Via GitHub Actions

Push to GitHub. CI builds the zip on every push. Tag a release
(`git tag v1.1.0 && git push --tags`) to publish automatically.

## Verify

Run HuntMemory with its Lua overlay. From a non-root termux:

```bash
dumpsys window | grep -iE "huntmemory|luaoverlay|luacanvas"   # must be empty
dumpsys window visible-apps | grep -iE "huntmemory"            # empty
logcat | grep HMH
# Expected: [HMH] system_server hooks loaded
# Any "[HMH] class X not found" or "[HMH] hook X failed" line = tell me, I'll patch
```

## What this does NOT cover (by design — out of scope)

| Not handled | Use instead |
|---|---|
| `PackageManager.getInstalledPackages` / `pm list packages` | your HMA-OSS |
| `/proc` enumeration of HuntMemory process | SusFS `/proc` filter |
| `SurfaceFlinger::captureLayers` screen capture | separate KPM module |
| Play Integrity / SafetyNet | PIF module |

## License

MIT. See LICENSE.
