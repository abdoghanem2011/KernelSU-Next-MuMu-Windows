#!/system/bin/sh
/system/bin/sh /system/etc/ksu-emulator/boot.sh >/dev/null 2>&1 &
exec /system/bin/powerbtnd.real "$@"
