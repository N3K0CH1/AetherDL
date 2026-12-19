# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

<#
.SYNOPSIS
    Builds standalone Windows x64 AetherDL portable archive (.zip) and Inno Setup 6 installer (.exe).
#>

[CmdletBinding()]
param(
    [string]$PythonExe = "python",
    [switch]$SkipPip,
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = (Resolve-Path (Join-Path $ScriptDir "..")).Path
Set-Location $RootDir

# Read APP_VERSION from aether_dl/__init__.py
$InitPath = Join-Path $RootDir "aether_dl\__init__.py"
$InitText = Get-Content -LiteralPath $InitPath -Raw -Encoding UTF8
if ($InitText -notmatch 'APP_VERSION\s*=\s*"([^"]+)"') {
    throw "Could not parse APP_VERSION from $InitPath"
}
$AppVersion = $Matches[1]
Write-Host "==> Building AetherDL v$AppVersion for Windows x64..."

if (-not $SkipPip) {
    Write-Host "==> Installing Windows dependencies & PyInstaller..."
    & $PythonExe -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed" }
    & $PythonExe -m pip install -r (Join-Path $RootDir "requirements-windows.txt") pyinstaller pillow
    if ($LASTEXITCODE -ne 0) { throw "Failed to install requirements-windows.txt" }

    # Best-effort install of standalone deno JS runtime wheel for YouTube EJS solver bundling
    Write-Host "==> Attempting best-effort install of deno binary wheel..."
    $PrevEapDeno = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        & $PythonExe -m pip install --only-binary=:all: deno 2>&1 | Out-Host
        $DenoExit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $PrevEapDeno
    }
    if ($DenoExit -ne 0) {
        Write-Warning "Optional deno wheel could not be installed; continuing without bundled deno.exe."
        $global:LASTEXITCODE = 0
    }
}

# Stage deno.exe into build/win-bin so PyInstaller bundles it inside _internal/bin/deno.exe
$WinBinDir = Join-Path $RootDir "build\win-bin"
if (Test-Path -LiteralPath $WinBinDir) {
    Remove-Item -LiteralPath $WinBinDir -Recurse -Force
}
New-Item -ItemType Directory -Path $WinBinDir -Force | Out-Null

$DenoLookupCode = @'
import os, shutil, sys, sysconfig
from pathlib import Path

cands = []
try:
    import deno as _d
    fn = getattr(_d, "find_deno_bin", None)
    if callable(fn):
        b = str(fn() or "").strip()
        if b:
            cands.append(Path(b))
except Exception:
    pass

for base in (
    Path(sys.executable).parent,
    Path(sys.executable).resolve().parent,
    Path(sys.prefix),
    Path(sys.prefix).resolve(),
):
    cands.extend([base / "Scripts" / "deno.exe", base / "bin" / "deno.exe", base / "deno.exe"])

sc = sysconfig.get_path("scripts")
if sc:
    cands.append(Path(sc) / "deno.exe")

for nm in ("deno.exe", "deno"):
    w = shutil.which(nm)
    if w and Path(w).suffix.lower() not in (".cmd", ".bat", ".ps1"):
        cands.append(Path(w))

home = Path(os.environ.get("USERPROFILE") or str(Path.home()))
cands.append(home / ".deno" / "bin" / "deno.exe")

for c in cands:
    if c.is_file():
        print(str(c.resolve()))
        break
'@
$DenoPath = ([string](& $PythonExe -c $DenoLookupCode | Out-String)).Trim()
if ($DenoPath -and (Test-Path -LiteralPath $DenoPath)) {
    Copy-Item -LiteralPath $DenoPath -Destination (Join-Path $WinBinDir "deno.exe") -Force
    Write-Host "==> Staged bundled deno.exe from $DenoPath"
}

# Ensure assets/icons/aether.ico exists
$IcoPath = Join-Path $RootDir "assets\icons\aether.ico"
if (-not (Test-Path -LiteralPath $IcoPath)) {
    Write-Host "==> Generating assets/icons/aether.ico via Pillow..."
    $IconsDir = Split-Path -Parent $IcoPath
    & $PythonExe -c "import io, struct, sys; from pathlib import Path; from PIL import Image; d=Path(sys.argv[1]); frames=[(s, (lambda b: (Image.open(d/f'{s}.png').convert('RGBA').save(b, format='PNG'), b.getvalue())[1])(io.BytesIO())) for s in (16,32,48,64,128,256)]; off=6+16*len(frames); ent=bytearray(); pay=bytearray(); [(ent.extend(struct.pack('<BBBBHHII', 0 if s>=256 else s, 0 if s>=256 else s, 0, 0, 1, 32, len(p), off+len(pay))), pay.extend(p)) for s,p in frames]; (d/'aether.ico').write_bytes(struct.pack('<HHH',0,1,len(frames))+bytes(ent)+bytes(pay))" $IconsDir
    if ($LASTEXITCODE -ne 0) { throw "Failed to generate aether.ico" }
}

# Clean previous PyInstaller output
$DistDir = Join-Path $RootDir "dist"
New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
$AppDistDir = Join-Path $DistDir "AetherDL"
if (Test-Path -LiteralPath $AppDistDir) {
    Remove-Item -LiteralPath $AppDistDir -Recurse -Force
}

Write-Host "==> Running PyInstaller (aether_dl.spec)..."
& $PythonExe -m PyInstaller --noconfirm --clean (Join-Path $RootDir "aether_dl.spec")
if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed" }

$BuiltExe = Join-Path $AppDistDir "AetherDL.exe"
if (-not (Test-Path -LiteralPath $BuiltExe)) {
    throw "Expected PyInstaller executable not found at $BuiltExe"
}

if ($DenoPath -and (Test-Path -LiteralPath $DenoPath)) {
    $BundledInternalDeno = Join-Path $AppDistDir "_internal\bin\deno.exe"
    $BundledRootDeno = Join-Path $AppDistDir "bin\deno.exe"
    if ((-not (Test-Path -LiteralPath $BundledInternalDeno)) -and (-not (Test-Path -LiteralPath $BundledRootDeno))) {
        $TargetBinDir = if (Test-Path -LiteralPath (Join-Path $AppDistDir "_internal")) {
            Join-Path $AppDistDir "_internal\bin"
        } else {
            Join-Path $AppDistDir "bin"
        }
        New-Item -ItemType Directory -Path $TargetBinDir -Force | Out-Null
        Copy-Item -LiteralPath $DenoPath -Destination (Join-Path $TargetBinDir "deno.exe") -Force
    }
    Write-Host "==> Verified bundled deno.exe inside PyInstaller onedir bundle."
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
if ($VerExit -ne 0) {
    throw "AetherDL.exe --version exited with code $VerExit"
}
Write-Host "    $VerOutput"

# Build portable ZIP archive: dist/AetherDL-<ver>-windows-x64-portable.zip
$PortableZipName = "AetherDL-$AppVersion-windows-x64-portable.zip"
$PortableZipPath = Join-Path $DistDir $PortableZipName
if (Test-Path -LiteralPath $PortableZipPath) {
    Remove-Item -LiteralPath $PortableZipPath -Force
}
Write-Host "==> Creating portable archive $PortableZipName..."
Compress-Archive -Path $AppDistDir -DestinationPath $PortableZipPath -CompressionLevel Optimal -Force

$ArtifactsToHash = @($PortableZipPath)

# Compile Inno Setup 6 installer: dist/AetherDL-<ver>-windows-x64-setup.exe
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

# Write SHA256SUMS-windows.txt
$ShaFile = Join-Path $DistDir "SHA256SUMS-windows.txt"
$ShaLines = foreach ($Artifact in $ArtifactsToHash) {
    $Hash = (Get-FileHash -LiteralPath $Artifact -Algorithm SHA256).Hash.ToLowerInvariant()
    $Name = Split-Path -Leaf $Artifact
    "$Hash  $Name"
}
[System.IO.File]::WriteAllLines($ShaFile, $ShaLines, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "==> Windows build complete! SHA-256 sums:"
Get-Content -LiteralPath $ShaFile | ForEach-Object { Write-Host "    $_" }
