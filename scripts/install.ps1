[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BundleDir,
    [int]$Instance = 0,
    [string]$Device = "",
    [string]$BackupDir = "",
    [switch]$NoReboot
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")

$BundlePath = (Resolve-Path $BundleDir).Path
if (-not $BackupDir) {
    $RepoRoot = Split-Path -Parent $PSScriptRoot
    $BackupDir = Join-Path $RepoRoot "backups\instance-$Instance"
}
New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null

$RequiredFiles = @("kernelsu.ko", "susfs_guard_lkm.ko", "ksu_susfs", "ksud", "boot.sh", "powerbtnd_wrap.sh", "KernelSU_Next.apk")
foreach ($f in $RequiredFiles) {
    $fp = Join-Path $BundlePath $f
    if (-not (Test-Path $fp)) { throw "Missing bundle file: $fp" }
}
$KpatchFile = Join-Path $BundlePath "kernel.kpatch"
$PrebuiltKernel = Join-Path $BundlePath "kernel.patched"
if (-not (Test-Path $KpatchFile) -and -not (Test-Path $PrebuiltKernel)) {
    throw "Bundle must contain kernel.kpatch or kernel.patched"
}

$Adb = Resolve-AdbExe
$Dev = Resolve-AdbDevice -Adb $Adb -Instance $Instance -ExplicitDevice $Device
Write-Host "[1/5] Connected to $Dev (instance $Instance)"

# Pre-flight checks (note: MuMu Houdini / SUSFS may report uname -m as aarch64, so also inspect ro.product.cpu.abilist)
$preflight = Invoke-AdbRootScript -Adb $Adb -Device $Dev -Script @'
set -eu
echo "UNAME=$(uname -m)"
echo "ABILIST=$(getprop ro.product.cpu.abilist)"
echo "UID=$(id -u)"
test -b /dev/block/sda3
'@
$preText = $preflight -join "`n"
if ($preText -notmatch "x86_64") {
    throw "Unsupported guest architecture (expected x86_64):`n$preText"
}
if ($preText -notmatch "UID=0") {
    throw "Root shell required for initial installation. Enable Root temporarily in MuMu instance settings."
}

# Pull sda3:/kernel to inspect & backup
Write-Host "[2/5] Backing up and checking /dev/block/sda3:/kernel..."
Invoke-AdbRootScript -Adb $Adb -Device $Dev -Script @'
set -eu
mkdir -p /data/local/tmp/sda3_chk
mount -o ro /dev/block/sda3 /data/local/tmp/sda3_chk
cp /data/local/tmp/sda3_chk/kernel /data/local/tmp/current_sda3_kernel
chmod 0644 /data/local/tmp/current_sda3_kernel
umount /data/local/tmp/sda3_chk
rmdir /data/local/tmp/sda3_chk
'@ | Out-Null

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ksun_mumu_" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    $LocalCurKernel = Join-Path $TempDir "kernel.current"
    & $Adb -s $Dev pull /data/local/tmp/current_sda3_kernel $LocalCurKernel | Out-Null
    Invoke-AdbRootScript -Adb $Adb -Device $Dev -Script "rm -f /data/local/tmp/current_sda3_kernel" | Out-Null

    $CurBytes = [System.IO.File]::ReadAllBytes($LocalCurKernel)
    $CurSha = Get-BytesSha256Hex -Data $CurBytes

    $NeedFlashKernel = $true
    $LocalPatchedKernel = Join-Path $TempDir "kernel.patched"
    if (Test-Path $KpatchFile) {
        $hdr = Read-KpatchHeader -PatchPath $KpatchFile
        if ($CurSha -eq $hdr.PatchedSha256) {
            Write-Host "  sda3:/kernel is already patched ($CurSha); skipping kernel flash."
            $NeedFlashKernel = $false
        } elseif ($CurSha -eq $hdr.OrigSha256) {
            $BackupKernel = Join-Path $BackupDir "kernel.stock"
            if (-not (Test-Path $BackupKernel)) {
                Copy-Item $LocalCurKernel $BackupKernel
                Write-Host "  Saved stock kernel backup -> $BackupKernel"
            }
            $PatchedSha = Invoke-ApplyKernelKpatch -StockPath $LocalCurKernel -PatchPath $KpatchFile -OutPath $LocalPatchedKernel
            Write-Host "  Applied kernel.kpatch -> sha256=$PatchedSha"
        } else {
            throw "Unsupported stock kernel sha256=$CurSha (expected $($hdr.OrigSha256)). Rebuild from source using scripts/build/build_all.sh."
        }
    } else {
        Copy-Item $PrebuiltKernel $LocalPatchedKernel
        $PatchedSha = Get-BytesSha256Hex -Data ([System.IO.File]::ReadAllBytes($LocalPatchedKernel))
        if ($CurSha -eq $PatchedSha) {
            $NeedFlashKernel = $false
        } else {
            $BackupKernel = Join-Path $BackupDir "kernel.stock"
            if (-not (Test-Path $BackupKernel)) {
                Copy-Item $LocalCurKernel $BackupKernel
                Write-Host "  Saved stock kernel backup -> $BackupKernel"
            }
        }
    }

    Write-Host "[3/5] Pushing KernelSU-Next + SUSFS payload..."
    & $Adb -s $Dev push (Join-Path $BundlePath "kernelsu.ko") /data/local/tmp/kernelsu.ko | Out-Null
    & $Adb -s $Dev push (Join-Path $BundlePath "susfs_guard_lkm.ko") /data/local/tmp/susfs_guard_lkm.ko | Out-Null
    & $Adb -s $Dev push (Join-Path $BundlePath "ksu_susfs") /data/local/tmp/ksu_susfs | Out-Null
    & $Adb -s $Dev push (Join-Path $BundlePath "ksud") /data/local/tmp/ksud | Out-Null
    & $Adb -s $Dev push (Join-Path $BundlePath "boot.sh") /data/local/tmp/boot.sh | Out-Null
    & $Adb -s $Dev push (Join-Path $BundlePath "powerbtnd_wrap.sh") /data/local/tmp/powerbtnd_wrap.sh | Out-Null
    & $Adb -s $Dev push (Join-Path $BundlePath "KernelSU_Next.apk") /data/local/tmp/ksun.apk | Out-Null
    if ($NeedFlashKernel) {
        & $Adb -s $Dev push $LocalPatchedKernel /data/local/tmp/kernel.patched | Out-Null
    }

    Write-Host "[4/5] Staging system files, boot wrapper, and Manager..."
    $StageScript = @"
set -eu
mount -o rw,remount / 2>/dev/null || mount -o rw,remount /system 2>/dev/null || true
mkdir -p /system/etc/ksu-emulator /system/xbin /system/etc/user_app /data/adb/ksu/bin

cp /data/local/tmp/kernelsu.ko /system/etc/ksu-emulator/kernelsu.ko
cp /data/local/tmp/susfs_guard_lkm.ko /system/etc/ksu-emulator/susfs_guard_lkm.ko
cp /data/local/tmp/ksu_susfs /system/etc/ksu-emulator/ksu_susfs
cp /data/local/tmp/ksu_susfs /system/xbin/ksu_susfs
cp /data/local/tmp/ksu_susfs /data/adb/ksu/bin/ksu_susfs
cp /data/local/tmp/boot.sh /system/etc/ksu-emulator/boot.sh
cp /data/local/tmp/ksud /system/xbin/dusk
cp /data/local/tmp/ksud /data/adb/ksud
cp /data/local/tmp/ksun.apk /system/etc/user_app/KernelSU.apk

if [ ! -f /system/bin/powerbtnd.real ]; then
    cp /system/bin/powerbtnd /system/bin/powerbtnd.real
    chmod 0755 /system/bin/powerbtnd.real
fi
rm -f /system/bin/powerbtnd
cp /data/local/tmp/powerbtnd_wrap.sh /system/bin/powerbtnd
chmod 0755 /system/bin/powerbtnd

chmod 0644 /system/etc/ksu-emulator/kernelsu.ko /system/etc/ksu-emulator/susfs_guard_lkm.ko /system/etc/user_app/KernelSU.apk
chmod 0755 /system/etc/ksu-emulator/boot.sh /system/etc/ksu-emulator/ksu_susfs /system/xbin/ksu_susfs /data/adb/ksu/bin/ksu_susfs /system/xbin/dusk /data/adb/ksud

pm install -r /data/local/tmp/ksun.apk >/dev/null 2>&1 || true

if [ -f /data/local/tmp/kernel.patched ]; then
    mkdir -p /data/local/tmp/sda3_mnt
    mount -o rw /dev/block/sda3 /data/local/tmp/sda3_mnt
    cp /data/local/tmp/kernel.patched /data/local/tmp/sda3_mnt/kernel
    chown 1000:1000 /data/local/tmp/sda3_mnt/kernel
    chmod 0644 /data/local/tmp/sda3_mnt/kernel
    sync
    sha256sum /data/local/tmp/sda3_mnt/kernel
    umount /data/local/tmp/sda3_mnt
    rmdir /data/local/tmp/sda3_mnt
fi

rm -f /data/local/tmp/kernelsu.ko /data/local/tmp/susfs_guard_lkm.ko /data/local/tmp/ksu_susfs /data/local/tmp/ksud /data/local/tmp/boot.sh /data/local/tmp/powerbtnd_wrap.sh /data/local/tmp/ksun.apk /data/local/tmp/kernel.patched
sync
"@
    Invoke-AdbRootScript -Adb $Adb -Device $Dev -Script $StageScript | Out-Null

    if (-not $NoReboot) {
        Write-Host "[5/5] Cold restarting instance $Instance and waiting for KernelSU-Next + SUSFS..."
        Restart-MuMuInstanceAndWait -Adb $Adb -Device $Dev -Instance $Instance
        Write-Host "Installation complete. Run .\scripts\verify.ps1 to verify."
    } else {
        Write-Host "[5/5] Staged successfully (-NoReboot specified). Restart VM before use."
    }
} finally {
    Remove-Item -Recurse -Force -Path $TempDir -ErrorAction SilentlyContinue
}
