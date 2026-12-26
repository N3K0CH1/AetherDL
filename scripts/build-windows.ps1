# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

<#
.SYNOPSIS
    Builds standalone Windows x64 native Rust + Slint AetherDL portable archive (.zip) and Inno Setup 6 installer (.exe).
#>

[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = (Resolve-Path (Join-Path $ScriptDir "..")).Path
Set-Location $RootDir

$CargoTomlPath = Join-Path $RootDir "Cargo.toml"
$CargoText = Get-Content -LiteralPath $CargoTomlPath -Raw -Encoding UTF8
if ($CargoText -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
    throw "Could not parse workspace version from $CargoTomlPath"
}
$AppVersion = $Matches[1]
Write-Host "==> Building AetherDL v$AppVersion for Windows x64 (Rust + Slint)..."

if (-not $SkipBuild) {
    cargo build --locked --release -p aether-app
    if ($LASTEXITCODE -ne 0) { throw "cargo build --locked --release failed (exit code $LASTEXITCODE)" }
}

$BuiltRawExe = Join-Path $RootDir "target\release\aether-dl.exe"
if (-not (Test-Path -LiteralPath $BuiltRawExe)) {
    throw "Built binary not found at $BuiltRawExe"
}

$DistDir = Join-Path $RootDir "dist"
New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
$AppDistDir = Join-Path $DistDir "AetherDL"
if (Test-Path -LiteralPath $AppDistDir) {
    Remove-Item -LiteralPath $AppDistDir -Recurse -Force
}
New-Item -ItemType Directory -Path $AppDistDir -Force | Out-Null

$BuiltExe = Join-Path $AppDistDir "AetherDL.exe"
Copy-Item -LiteralPath $BuiltRawExe -Destination $BuiltExe -Force
Copy-Item -LiteralPath (Join-Path $RootDir "LICENSE") -Destination (Join-Path $AppDistDir "LICENSE") -Force
Copy-Item -LiteralPath (Join-Path $RootDir "NOTICE") -Destination (Join-Path $AppDistDir "NOTICE") -Force
Copy-Item -LiteralPath (Join-Path $RootDir "README.md") -Destination (Join-Path $AppDistDir "README.md") -Force
Copy-Item -LiteralPath (Join-Path $RootDir "assets\icons\aether.ico") -Destination (Join-Path $AppDistDir "aether-dl.ico") -Force
$LicensesDir = Join-Path $AppDistDir "licenses"
New-Item -ItemType Directory -Path $LicensesDir -Force | Out-Null
Get-ChildItem -LiteralPath (Join-Path $RootDir "assets\fonts") -Filter "OFL-*.txt" | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $LicensesDir $_.Name) -Force
}

Write-Host "==> Smoke-testing built AetherDL.exe --version..."
$PrevEapVer = $ErrorActionPreference
try {
    $ErrorActionPreference = "Continue"
    $VerOutput = (& $BuiltExe --version 2>&1 | Out-String).Trim()
    $VerExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $PrevEapVer
}
if ($VerExit -ne 0 -or $VerOutput -notmatch [regex]::Escape($AppVersion)) {
    throw "AetherDL.exe --version failed or mismatched version ${AppVersion}: exit $VerExit ('$VerOutput')"
}
Write-Host "    $VerOutput"

$PortableZipName = "AetherDL-$AppVersion-windows-x64-portable.zip"
$PortableZipPath = Join-Path $DistDir $PortableZipName
if (Test-Path -LiteralPath $PortableZipPath) {
    Remove-Item -LiteralPath $PortableZipPath -Force
}
Write-Host "==> Creating portable archive $PortableZipName..."
Compress-Archive -Path $AppDistDir -DestinationPath $PortableZipPath -CompressionLevel Optimal -Force

$ArtifactsToHash = @($PortableZipPath)

if (-not $SkipInstaller) {
    $IsccCandidates = @()
    $IsccCmd = Get-Command "iscc.exe" -ErrorAction SilentlyContinue
    if ($IsccCmd) { $IsccCandidates += $IsccCmd.Source }
    if (${env:ProgramFiles(x86)}) {
        $IsccCandidates += (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe")
    }
    if ($env:ProgramFiles) {
        $IsccCandidates += (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe")
    }
    if ($env:LOCALAPPDATA) {
        $IsccCandidates += (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
    }

    $IsccExe = $IsccCandidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    if (-not $IsccExe) {
        throw "Inno Setup 6 compiler (ISCC.exe) not found. Install Inno Setup 6 or pass -SkipInstaller."
    }

    $IssPath = Join-Path $RootDir "scripts\installer.iss"
    Write-Host "==> Compiling Inno Setup installer via $IsccExe..."
    & $IsccExe "/DMyAppVersion=$AppVersion" $IssPath
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed" }

    $SetupExeName = "AetherDL-$AppVersion-windows-x64-setup.exe"
    $SetupExePath = Join-Path $DistDir $SetupExeName
    if (-not (Test-Path -LiteralPath $SetupExePath)) {
        throw "Expected installer executable not found at $SetupExePath"
    }
    $ArtifactsToHash = @($SetupExePath, $PortableZipPath)
}

$ShaFile = Join-Path $DistDir "SHA256SUMS-windows.txt"
[string[]]$ShaLines = @(foreach ($Artifact in $ArtifactsToHash) {
    $Hash = (Get-FileHash -LiteralPath $Artifact -Algorithm SHA256).Hash.ToLowerInvariant()
    $Name = Split-Path -Leaf $Artifact
    "$Hash  $Name"
})
[System.IO.File]::WriteAllLines($ShaFile, $ShaLines, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "==> Windows build complete! SHA-256 sums:"
Get-Content -LiteralPath $ShaFile | ForEach-Object { Write-Host "    $_" }
