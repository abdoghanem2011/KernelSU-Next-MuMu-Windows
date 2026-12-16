# Shared PowerShell helpers for KernelSU-Next-MuMu-Windows (compatible with Windows PowerShell 5.1+)

Set-StrictMode -Version Latest

function Resolve-MuMuManager {
    $candidates = @(
        "C:\Program Files\Netease\MuMuPlayer\nx_main\MuMuManager.exe",
        "C:\Program Files\Netease\MuMu Player 12\shell\MuMuManager.exe",
        "D:\Program Files\Netease\MuMuPlayer\nx_main\MuMuManager.exe",
        "D:\Symlinks\Program Files\Netease\MuMuPlayer\nx_main\MuMuManager.exe"
    )
    foreach ($p in $candidates) {
        if (Test-Path $p) { return $p }
    }
    $cmd = Get-Command MuMuManager.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Resolve-AdbExe {
    $cmd = Get-Command adb.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $mgr = Resolve-MuMuManager
    if ($mgr) {
        $dir = Split-Path -Parent $mgr
        $adj = Join-Path $dir "adb.exe"
        if (Test-Path $adj) { return $adj }
    }
    throw "adb.exe not found in PATH or beside MuMuManager.exe. Install Android Platform Tools or add adb.exe to PATH."
}

function Resolve-AdbDevice {
    param(
        [string]$Adb,
        [int]$Instance = 0,
        [string]$ExplicitDevice = ""
    )
    if ($ExplicitDevice) { return $ExplicitDevice }

    $mgr = Resolve-MuMuManager
    if ($mgr) {
        try {
            $infoJson = & $mgr info -v $Instance 2>$null | Out-String
            $info = $infoJson | ConvertFrom-Json
            if ($info.adb_host_ip -and $info.adb_port) {
                $target = "$($info.adb_host_ip):$($info.adb_port)"
                & $Adb connect $target *> $null
                $devs = & $Adb devices
                if ($devs -match [regex]::Escape($target)) { return $target }
            }
        } catch {}
    }

    $lines = (& $Adb devices) | Where-Object { $_ -match "\tdevice$" }
    $list = @($lines | ForEach-Object { ($_ -split "\t")[0].Trim() })
    if ($list.Count -eq 1) { return $list[0] }
    if ($list -contains "emulator-5554" -and $Instance -eq 0) { return "emulator-5554" }
    throw "Could not uniquely resolve ADB device (found: $($list -join ', ')). Pass -Device explicitly."
}

function Invoke-AdbRootScript {
    param(
        [string]$Adb,
        [string]$Device,
        [string]$Script
    )
    $lf = $Script.Replace("`r`n", "`n")
    $out = $lf | & $Adb -s $Device shell "su 0 sh"
    $rc = $LASTEXITCODE
    if ($rc -ne 0) {
        throw "ADB root script failed (exit=$rc):`n$($out -join "`n")"
    }
    return $out
}

function Get-BytesSha256Hex {
    param([byte[]]$Data)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Data)
        return ([System.BitConverter]::ToString($hash)).Replace("-", "").ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Read-KpatchHeader {
    param([string]$PatchPath)
    $raw = [System.IO.File]::ReadAllBytes($PatchPath)
    if ($raw.Length -lt 92) { throw "Invalid kpatch file (too short)" }
    $magic = [System.Text.Encoding]::ASCII.GetString($raw, 0, 8)
    if ($magic -ne "KPATCH01") { throw "Invalid kpatch magic: $magic" }
    $origHash = ([System.BitConverter]::ToString($raw, 8, 32)).Replace("-", "").ToLowerInvariant()
    $patchedHash = ([System.BitConverter]::ToString($raw, 40, 32)).Replace("-", "").ToLowerInvariant()
    $origSize = [System.BitConverter]::ToUInt64($raw, 72)
    $patchedSize = [System.BitConverter]::ToUInt64($raw, 80)
    $hunkCount = [System.BitConverter]::ToUInt32($raw, 88)
    return [pscustomobject]@{
        Raw          = $raw
        OrigSha256   = $origHash
        PatchedSha256 = $patchedHash
        OrigSize     = $origSize
        PatchedSize  = $patchedSize
        HunkCount    = $hunkCount
    }
}

function Invoke-ApplyKernelKpatch {
    param(
        [string]$StockPath,
        [string]$PatchPath,
        [string]$OutPath
    )
    $hdr = Read-KpatchHeader -PatchPath $PatchPath
    $stockBytes = [System.IO.File]::ReadAllBytes($StockPath)
    $actualSha = Get-BytesSha256Hex -Data $stockBytes
    if ($actualSha -ne $hdr.OrigSha256 -or [uint64]$stockBytes.Length -ne $hdr.OrigSize) {
        throw "Stock kernel mismatch: got sha256=$actualSha size=$($stockBytes.Length), expected sha256=$($hdr.OrigSha256) size=$($hdr.OrigSize)."
    }

    $out = New-Object byte[] $hdr.PatchedSize
    [Array]::Copy($stockBytes, 0, $out, 0, [Math]::Min($stockBytes.Length, $out.Length))

    $pos = 92
    for ($h = 0; $h -lt $hdr.HunkCount; $h++) {
        $offset = [System.BitConverter]::ToUInt32($hdr.Raw, $pos)
        $rawLen = [System.BitConverter]::ToUInt32($hdr.Raw, $pos + 4)
        $compLen = [System.BitConverter]::ToUInt32($hdr.Raw, $pos + 8)
        $pos += 12

        $ms = New-Object System.IO.MemoryStream($hdr.Raw, $pos, [int]$compLen)
        $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Decompress)
        try {
            $totalRead = 0
            while ($totalRead -lt $rawLen) {
                $n = $gz.Read($out, [int]($offset + $totalRead), [int]($rawLen - $totalRead))
                if ($n -le 0) { break }
                $totalRead += $n
            }
            if ($totalRead -ne $rawLen) {
                throw "Corrupt hunk #$h in $PatchPath (expected $rawLen bytes, got $totalRead)"
            }
        } finally {
            $gz.Dispose()
            $ms.Dispose()
        }
        $pos += [int]$compLen
    }

    $outSha = Get-BytesSha256Hex -Data $out
    if ($outSha -ne $hdr.PatchedSha256) {
        throw "Patched kernel checksum mismatch: got $outSha, expected $($hdr.PatchedSha256)"
    }
    [System.IO.File]::WriteAllBytes($OutPath, $out)
    return $outSha
}

function Restart-MuMuInstanceAndWait {
    param(
        [string]$Adb,
        [string]$Device,
        [int]$Instance = 0,
        [int]$TimeoutSec = 120
    )
    $mgr = Resolve-MuMuManager
    if ($mgr) {
        & $mgr control -v $Instance restart | Out-Null
    } else {
        & $Adb -s $Device reboot | Out-Null
    }
    Start-Sleep -Seconds 5
    & $Adb -s $Device wait-for-device

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $bc = ((& $Adb -s $Device shell getprop sys.boot_completed 2>$null) | Out-String).Trim()
        $kr = ((& $Adb -s $Device shell getprop sys.ksu_emulator.ready 2>$null) | Out-String).Trim()
        if ($bc -eq "1" -and $kr -eq "1") { return }
        Start-Sleep -Seconds 2
    }
    throw "Timed out waiting for Android boot and sys.ksu_emulator.ready=1 on $Device"
}
