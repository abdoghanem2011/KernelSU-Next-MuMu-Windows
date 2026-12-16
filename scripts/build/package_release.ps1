[CmdletBinding()]
param(
    [string]$OutDir = "",
    [string]$DistDir = "",
    [string]$Version = "v1.0.0"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $OutDir) { $OutDir = Join-Path $RepoRoot "out" }
if (-not $DistDir) { $DistDir = Join-Path $RepoRoot "dist" }
$OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
$DistDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DistDir)

$Stage = Join-Path $DistDir "KernelSU-Next-MuMu-Windows-$Version"
$Bundle = Join-Path $Stage "bundle"
if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
New-Item -ItemType Directory -Force -Path $Bundle, (Join-Path $Stage "scripts"), (Join-Path $Stage "docs") | Out-Null

# Notice: we ship kernel.kpatch (delta against stock kernel), never NetEase's proprietary stock kernel binary.
$Map = @{
    "kernelsu.stripped.ko"        = "kernelsu.ko"
    "susfs_guard_lkm.stripped.ko" = "susfs_guard_lkm.ko"
    "ksu_susfs"                   = "ksu_susfs"
    "ksud"                        = "ksud"
    "KernelSU_Next.apk"           = "KernelSU_Next.apk"
    "kernel.kpatch"               = "kernel.kpatch"
    "boot.sh"                     = "boot.sh"
    "ksu-emulator.rc"             = "ksu-emulator.rc"
}
foreach ($k in $Map.Keys) {
    $src = Join-Path $OutDir $k
    if (-not (Test-Path $src)) { throw "Missing build artifact in OutDir: $src" }
    Copy-Item $src (Join-Path $Bundle $Map[$k])
}

Copy-Item (Join-Path $RepoRoot "scripts\common.ps1") (Join-Path $Stage "scripts\common.ps1")
Copy-Item (Join-Path $RepoRoot "scripts\install.ps1") (Join-Path $Stage "scripts\install.ps1")
Copy-Item (Join-Path $RepoRoot "scripts\verify.ps1") (Join-Path $Stage "scripts\verify.ps1")
Copy-Item (Join-Path $RepoRoot "scripts\uninstall.ps1") (Join-Path $Stage "scripts\uninstall.ps1")
Copy-Item (Join-Path $RepoRoot "docs\ARCHITECTURE.md") (Join-Path $Stage "docs\ARCHITECTURE.md")
Copy-Item (Join-Path $RepoRoot "README.md") (Join-Path $Stage "README.md")
Copy-Item (Join-Path $RepoRoot "LICENSE") (Join-Path $Stage "LICENSE")
Copy-Item (Join-Path $RepoRoot "NOTICE.md") (Join-Path $Stage "NOTICE.md")

# Generate SHA256SUMS.txt
$Hashes = Get-ChildItem -Path $Stage -Recurse -File | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($Stage.Length + 1).Replace("\", "/")
    $h = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLowerInvariant()
    "$h  $rel"
}
[System.IO.File]::WriteAllLines((Join-Path $Stage "SHA256SUMS.txt"), $Hashes)

$ZipPath = Join-Path $DistDir "KernelSU-Next-MuMu-Windows-$Version.zip"
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path "$Stage\*" -DestinationPath $ZipPath
Write-Host "Packaged release archive: $ZipPath"
