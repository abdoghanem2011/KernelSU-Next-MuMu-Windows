#!/system/bin/sh
set -u
base=/system/etc/ksu-emulator
i=0
while ! grep -q ' /data ' /proc/mounts && [ "$i" -lt 60 ]; do
    i=$((i + 1))
    sleep 1
done
mkdir -p /data/adb/ksu-emulator /data/adb/ksu/bin
exec >/data/adb/ksu-emulator/boot.log 2>&1
echo "KernelSU-Next MuMu x86_64 boot: $(date -u)"
if grep -q '^kernelsu ' /proc/modules; then
    echo "kernelsu already loaded"
    exit 0
fi
if [ ! -x /data/adb/ksud ] || ! cmp -s /system/xbin/dusk /data/adb/ksud; then
    cp /system/xbin/dusk /data/adb/ksud
    chmod 0755 /data/adb/ksud
fi
/data/adb/ksud insmod "$base/kernelsu.ko" norc=1
rc=$?
echo "kernelsu insmod rc=$rc"
/system/xbin/dusk install || true
if [ ! -x /data/adb/ksud ]; then
    cp /system/xbin/dusk /data/adb/ksud
    chmod 0755 /data/adb/ksud
fi
if [ -f "$base/ksu_susfs" ] && [ ! -x /data/adb/ksu/bin/ksu_susfs ]; then
    cp "$base/ksu_susfs" /data/adb/ksu/bin/ksu_susfs
    chmod 0755 /data/adb/ksu/bin/ksu_susfs
fi
if [ -f "$base/susfs_guard_lkm.ko" ] && [ ! -d /sys/module/susfs_guard_lkm ]; then
    /data/adb/ksud insmod "$base/susfs_guard_lkm.ko" hide_modules=susfs_guard_lkm,kernelsu
    echo "susfs insmod rc=$?"
fi
/data/adb/ksud feature set 4 1 || true
/data/adb/ksud feature set 6 1 || true
/data/adb/ksud feature save || true
if [ -x /data/adb/ksu/bin/ksu_susfs ]; then
    /data/adb/ksu/bin/ksu_susfs show version || true
    /data/adb/ksu/bin/ksu_susfs enable_avc_log_spoofing 1 || true
    /data/adb/ksu/bin/ksu_susfs hide_sus_mnts_for_non_su_procs 1 || true
    /data/adb/ksu/bin/ksu_susfs add_sus_path /system/etc/ksu-emulator || true
    /data/adb/ksu/bin/ksu_susfs add_sus_path /system/etc/init/ksu-emulator.rc || true
    /data/adb/ksu/bin/ksu_susfs add_sus_path /system/xbin/dusk || true
    /data/adb/ksu/bin/ksu_susfs add_sus_path /system/xbin/ksu_susfs || true
fi
chmod 0755 /data/adb/modules/*/*.sh 2>/dev/null || true
/data/adb/ksud debug version || true
/data/adb/ksud post-fs-data || true
setprop sys.ksu_emulator.ready 1
echo "KernelSU-Next + SUSFS post-fs-data done (starting detached services watcher)"
rm -f /data/adb/ksu-emulator/.svc_detached
/system/bin/setsid -w /system/bin/sh -c '
    echo $$ >/sys/fs/cgroup/cgroup.procs 2>/dev/null || true
    : >/data/adb/ksu-emulator/.svc_detached
    exec </dev/null >>/data/adb/ksu-emulator/boot.log 2>&1
    /data/adb/ksud services || true
    echo "services done"
    j=0
    while [ "$j" -lt 120 ]; do
        if [ "$(getprop sys.boot_completed)" = "1" ]; then
            /data/adb/ksud boot-completed || true
            echo "boot-completed done"
            break
        fi
        j=$((j + 1))
        sleep 1
    done
' </dev/null >/dev/null 2>&1 &
bg_pid=$!
k=0
while [ ! -f /data/adb/ksu-emulator/.svc_detached ] && [ "$k" -lt 50 ]; do
    echo "$bg_pid" >/sys/fs/cgroup/cgroup.procs 2>/dev/null || true
    k=$((k + 1))
    sleep 0.1
done
