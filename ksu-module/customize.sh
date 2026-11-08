#!/system/bin/sh
SKIPUNZIP=0

ui_print " "
ui_print "  HuntMemoryHide installer"
ui_print "  --------------------------"
ui_print " "

# Scan /data/adb/modules for anything whose module.prop mentions LSPosed,
# Xposed, or Vector. Non-fatal — just informational. If nothing is detected,
# we still install (the module becomes active once a framework is present).
LSP_OK=false
if [ -d /data/adb/lspd ]; then LSP_OK=true; fi
for d in /data/adb/modules/*/; do
    [ -d "$d" ] || continue
    if [ -f "$d/module.prop" ]; then
        if grep -qiE "lsposed|xposed|vector" "$d/module.prop" 2>/dev/null; then
            LSP_OK=true
            break
        fi
    fi
done

if [ "$LSP_OK" = "true" ]; then
    ui_print "- Xposed-compatible framework detected."
else
    ui_print "! No Xposed framework auto-detected."
    ui_print "! If LSPosed/Vector IS installed under a custom name, this is fine."
    ui_print "! If not installed, module will be inert until you add one."
fi

ui_print "- Staging Xposed APK..."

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
ui_print "- Reboot, open your LSPosed/Vector manager, enable"
ui_print "  \"HuntMemory Hide\", scope = android only, reboot again."
ui_print " "
