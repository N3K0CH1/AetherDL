@echo off
REM SPDX-License-Identifier: GPL-3.0-or-later
REM Copyright (C) 2026 N3K0CH1
REM Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
setlocal EnableExtensions

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

if defined PYTHONPATH (
    set "PYTHONPATH=%SCRIPT_DIR%;%PYTHONPATH%"
) else (
    set "PYTHONPATH=%SCRIPT_DIR%"
)

set "USE_CONSOLE=0"
if /i "%~1"=="--version" set "USE_CONSOLE=1"
if /i "%~1"=="-V" set "USE_CONSOLE=1"
if /i "%~1"=="--help" set "USE_CONSOLE=1"
if /i "%~1"=="-h" set "USE_CONSOLE=1"

if exist "%SCRIPT_DIR%\.venv\Scripts\python.exe" goto :run_venv

where py >nul 2>nul
if %ERRORLEVEL% EQU 0 goto :run_py

python -m aether_dl.main %*
exit /b %ERRORLEVEL%

:run_venv
set "PATH=%SCRIPT_DIR%\.venv\Scripts;%PATH%"
if "%USE_CONSOLE%"=="0" if exist "%SCRIPT_DIR%\.venv\Scripts\pythonw.exe" (
    start "" "%SCRIPT_DIR%\.venv\Scripts\pythonw.exe" -m aether_dl.main %*
    exit /b 0
)
"%SCRIPT_DIR%\.venv\Scripts\python.exe" -m aether_dl.main %*
exit /b %ERRORLEVEL%

:run_py
py -3 -m aether_dl.main %*
exit /b %ERRORLEVEL%
