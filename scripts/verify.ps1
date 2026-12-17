[CmdletBinding()]
param(
    [int]$Instance = 0,
    [string]$Device = ""
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")

$Adb = Resolve-AdbExe
$Dev = Resolve-AdbDevice -Adb $Adb -Instance $Instance -ExplicitDevice $Device

$out = Invoke-AdbRootScript -Adb $Adb -Device $Dev -Script @'
set -eu
echo "=== VERSIONS ==="
KVER="$(/data/adb/ksud debug version | tr -d '\r')"
SVER="$(/data/adb/ksu/bin/ksu_susfs show version | tr -d '\r')"
SSUP="$(/data/adb/ksud susfs support | tr -d '\r')"
echo "KSU=$KVER | SUSFS=$SVER | SUPPORT=$SSUP"

echo "=== PROC_VERSION ==="
PV="$(cat /proc/version | tr -d '\r')"
echo "$PV"
if echo "$PV" | grep -q '@'; then
    echo "FAIL: @ present in /proc/version"
    exit 1
fi
if echo "$PV" | grep -qE 'UTC 202[6-9]'; then
    echo "FAIL: kernel build year >= 2026 in /proc/version"
    exit 1
fi

echo "=== KPROBES ==="
if grep -q '__x64_sys_reboot' /sys/kernel/debug/kprobes/list 2>/dev/null; then
    echo "FAIL: __x64_sys_reboot kprobe present"
    exit 1
fi
echo "OK: no reboot kprobe"

echo "=== LSMOD ==="
if lsmod | grep -qE '^(kernelsu|susfs_guard_lkm)[[:space:]]'; then
    echo "FAIL: hidden module visible in lsmod"
    exit 1
fi
echo "OK: modules hidden from lsmod"

echo "=== APP_UID_10123 ==="
runcon u:r:untrusted_app:s0:c512,c768 /data/adb/ksu/bin/busybox setuidgid 10123 /system/bin/sh -c '
  SE="$(cat /sys/fs/selinux/enforce 2>&1)"
  ST="$(stat -f -c "%t" /system 2>&1)"
  echo "APP_SELINUX_ENFORCE=$SE"
  echo "APP_STATFS_SYSTEM=0x$ST"
  test "$SE" = "1"
  test "$ST" = "ef53"
  for p in /system/etc/ksu-emulator /system/etc/init/ksu-emulator.rc /system/bin/powerbtnd.real /proc/susfs_path /sys/module/kernelsu /sys/module/susfs_guard_lkm; do
      if ls -d "$p" >/dev/null 2>&1; then
          echo "FAIL: visible path $p"
          exit 1
      fi
  done
  SYS_MNT="$(grep " /system " /proc/mounts)"
  echo "APP_PROC_MOUNTS_SYSTEM=$SYS_MNT"
  if echo "$SYS_MNT" | grep -qE "overlay|upperdir|[[:space:]]rw,"; then
      echo "FAIL: /system overlay or rw exposed in /proc/mounts"
      exit 1
  fi
  if grep -qE "/data/adb/|\.teesim-ctl|rezygisk|zygisk|lsposed|@lspd|trickystore|shamiko|magisk|riru" /proc/net/unix; then
      echo "FAIL: framework socket exposed in /proc/net/unix"
      exit 1
  fi
  SC_MODE="$(grep "^Seccomp:" /proc/self/status | cut -f2)"
  SC_FILT="$(grep "^Seccomp_filters:" /proc/self/status | cut -f2)"
  NNP_VAL="$(grep "^NoNewPrivs:" /proc/self/status | cut -f2)"
  if [ "$SC_MODE" != "2" ] || [ "$SC_FILT" != "1" ] || [ "$NNP_VAL" != "1" ]; then
      echo "FAIL: unexpected app Seccomp/NoNewPrivs (Seccomp=$SC_MODE filters=$SC_FILT NoNewPrivs=$NNP_VAL)"
      exit 1
  fi
  echo "APP_SECCOMP=OK"
  echo "APP_PROC_NET_UNIX=OK"
  echo "APP_PATHS_HIDDEN=OK"
'
echo "ALL_CHECKS_PASSED"
'@

$out | ForEach-Object { Write-Host $_ }
if (($out -join "`n") -notmatch "ALL_CHECKS_PASSED") {
    throw "Verification did not complete cleanly."
}
