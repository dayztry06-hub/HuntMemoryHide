#!/system/bin/sh
SKIPUNZIP=0

ui_print " "
ui_print "  HuntMemoryHide installer"
ui_print "  --------------------------"
ui_print " "
ui_print "- Checking prerequisites..."

# Check for an Xposed-API-compatible framework
LSP_OK=false
if [ -d /data/adb/lspd ]; then LSP_OK=true; fi
if [ -f /data/adb/modules/zygisk_lsposed/module.prop ]; then LSP_OK=true; fi
if [ -f /data/adb/modules/vector/module.prop ]; then LSP_OK=true; fi
if [ -f /data/adb/modules/JingMatrix_Vector/module.prop ]; then LSP_OK=true; fi

if [ "$LSP_OK" = "false" ]; then
    ui_print "! No Xposed framework detected."
    ui_print "! Install LSPosed-KSU or JingMatrix Vector first, then re-flash."
    abort "Aborting."
fi

ui_print "- Xposed framework present."
ui_print "- Staging Xposed APK into module directory..."

# Stage the APK where service.sh can install it on next boot
mkdir -p "$MODPATH/apk"
if [ -f "$MODPATH/xposed-module.apk" ]; then
    mv "$MODPATH/xposed-module.apk" "$MODPATH/apk/HuntMemoryHide.apk"
    set_perm "$MODPATH/apk/HuntMemoryHide.apk" 0 0 0644
    ui_print "- APK staged."
else
    ui_print "! xposed-module.apk missing from zip."
    abort "Aborting — rebuild the zip with the APK included."
fi

ui_print " "
ui_print "- Install complete."
ui_print "- Reboot, then enable \"HuntMemory Hide\" in your"
ui_print "  LSPosed/Vector manager with scope = android only."
ui_print " "
