# customize.sh - runs when Magisk / KernelSU / APatch installs this module.
#
# Recovery installs go through META-INF/com/google/android/update-binary
# instead; this file is only read by the managers' own module installers.
#
# The APK under system/priv-app/kernist is mounted by the manager at boot, so
# the app appears without `pm install`. This script only adds the daemon.

KROOT=/data/adb/kernist

ui_print "  kernist: installing kernistd to $KROOT"
mkdir -p "$KROOT/logs"
cp -f "$MODPATH"/kernistd/* "$KROOT"/
chmod 755 "$KROOT/kernistd"
chmod 600 "$KROOT"/*.py

# kernistd is python; Android has none in /system. Say it instead of pretending.
command -v python3 >/dev/null 2>&1 || \
  ui_print "  note: no python3 on this device; kernistd needs one (Termux or a ROM that ships it)"

ui_print "  done: manager app + daemon installed"
ui_print "  NOT root: flash a patched boot image for kernel-side root"
