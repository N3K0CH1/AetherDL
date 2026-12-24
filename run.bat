@echo off
REM SPDX-License-Identifier: GPL-3.0-or-later
REM Copyright (C) 2026 N3K0CH1
REM Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
setlocal EnableExtensions

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

if exist "%SCRIPT_DIR%\AetherDL.exe" (
    "%SCRIPT_DIR%\AetherDL.exe" %*
    exit /b %ERRORLEVEL%
)
if exist "%SCRIPT_DIR%\target\release\aether-dl.exe" (
    "%SCRIPT_DIR%\target\release\aether-dl.exe" %*
    exit /b %ERRORLEVEL%
)
if exist "%SCRIPT_DIR%\target\debug\aether-dl.exe" (
    "%SCRIPT_DIR%\target\debug\aether-dl.exe" %*
    exit /b %ERRORLEVEL%
)
cargo run --manifest-path "%SCRIPT_DIR%\Cargo.toml" --release -p aether-app -- %*
exit /b %ERRORLEVEL%
