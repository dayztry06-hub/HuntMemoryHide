#!/system/bin/sh
MODDIR=${0%/*}
LOG=/data/local/tmp/huntmemoryhide-install.log

# Wait for boot
while [ "$(getprop sys.boot_completed)" != "1" ]; do
    sleep 1
done
# Give PackageManagerService time to finish scanning
sleep 15

APK="$MODDIR/apk/HuntMemoryHide.apk"
MARKER="$MODDIR/.apk_installed"

# Install (or reinstall on version bump) the Xposed APK
if [ -f "$APK" ]; then
    INSTALLED_VER=$(pm dump com.yervant.huntmemoryhide 2>/dev/null \
        | grep -m1 "versionName=" | head -1)
    PKG_VER=$(unzip -p "$APK" AndroidManifest.xml 2>/dev/null \
        | grep -ao "versionName[^\"']*" | head -1)
    if [ ! -f "$MARKER" ] || [ -z "$INSTALLED_VER" ]; then
        echo "[HMH] installing APK $(date)" >> "$LOG"
        pm install -r -g "$APK" >> "$LOG" 2>&1 \
            && touch "$MARKER"
    fi
fi

exit 0
