[CmdletBinding()]
param(
    [int]$Instance = 0,
    [string]$Device = "",
    [string]$BackupDir = "",
    [switch]$NoReboot
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")

if (-not $BackupDir) {
    $RepoRoot = Split-Path -Parent $PSScriptRoot
    $BackupDir = Join-Path $RepoRoot "backups\instance-$Instance"
}
$BackupKernel = Join-Path $BackupDir "kernel.stock"
if (-not (Test-Path $BackupKernel)) {
    throw "Stock kernel backup not found at $BackupKernel. Refusing to uninstall without stock kernel backup."
}

$Adb = Resolve-AdbExe
$Dev = Resolve-AdbDevice -Adb $Adb -Instance $Instance -ExplicitDevice $Device

Write-Host "[1/3] Pushing stock kernel backup to $Dev..."
& $Adb -s $Dev push $BackupKernel /data/local/tmp/kernel.stock | Out-Null

Write-Host "[2/3] Restoring sda3:/kernel, powerbtnd, and cleaning installed files..."
Invoke-AdbRootScript -Adb $Adb -Device $Dev -Script @'
set -eu
mount -o rw,remount / 2>/dev/null || mount -o rw,remount /system 2>/dev/null || true

mkdir -p /data/local/tmp/sda3_mnt
mount -o rw /dev/block/sda3 /data/local/tmp/sda3_mnt
cp /data/local/tmp/kernel.stock /data/local/tmp/sda3_mnt/kernel
chown 1000:1000 /data/local/tmp/sda3_mnt/kernel
chmod 0644 /data/local/tmp/sda3_mnt/kernel
sync
umount /data/local/tmp/sda3_mnt
rmdir /data/local/tmp/sda3_mnt

if [ -f /system/bin/powerbtnd.real ]; then
    rm -f /system/bin/powerbtnd
    mv /system/bin/powerbtnd.real /system/bin/powerbtnd
    chmod 0755 /system/bin/powerbtnd
fi

rm -rf /system/etc/ksu-emulator /data/adb/ksu-emulator /data/adb/ksu
rm -f /system/etc/init/ksu-emulator.rc /system/xbin/dusk /system/xbin/ksu_susfs /system/etc/user_app/KernelSU.apk /data/adb/ksud /data/local/tmp/kernel.stock
pm uninstall me.weishu.kernelsu >/dev/null 2>&1 || true
pm uninstall com.rifsxd.ksunext >/dev/null 2>&1 || true
sync
'@ | Out-Null

if (-not $NoReboot) {
    Write-Host "[3/3] Restarting instance $Instance..."
    $mgr = Resolve-MuMuManager
    if ($mgr) {
        & $mgr control -v $Instance restart | Out-Null
    } else {
        & $Adb -s $Dev reboot | Out-Null
    }
    Write-Host "Uninstall complete."
} else {
    Write-Host "[3/3] Restored files (-NoReboot specified)."
}
