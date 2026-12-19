@echo off
REM SPDX-License-Identifier: GPL-3.0-or-later
REM Copyright (C) 2026 N3K0CH1
REM Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
setlocal EnableExtensions

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

if defined PYTHONPATH goto :append_pypath
set "PYTHONPATH=%SCRIPT_DIR%"
goto :check_args

:append_pypath
set "PYTHONPATH=%SCRIPT_DIR%;%PYTHONPATH%"

:check_args
set "USE_CONSOLE=0"
:scan_args
if "%~1"=="" goto :after_check_args
if "%~1"=="--" goto :after_check_args
if "%~1"=="--version" (
    set "USE_CONSOLE=1"
    goto :after_check_args
)
if "%~1"=="-V" (
    set "USE_CONSOLE=1"
    goto :after_check_args
)
if "%~1"=="--help" (
    set "USE_CONSOLE=1"
    goto :after_check_args
)
if "%~1"=="-h" (
    set "USE_CONSOLE=1"
    goto :after_check_args
)
shift
goto :scan_args
:after_check_args

if exist "%SCRIPT_DIR%\.venv\Scripts\python.exe" goto :run_venv

if "%USE_CONSOLE%"=="0" (
    where pyw >nul 2>nul
    if not errorlevel 1 goto :run_pyw
)
where py >nul 2>nul
if not errorlevel 1 goto :run_py

if "%USE_CONSOLE%"=="0" (
    where pythonw >nul 2>nul
    if not errorlevel 1 goto :run_pythonw
)
python -m aether_dl.main %*
exit /b %ERRORLEVEL%

:run_venv
set "PATH=%SCRIPT_DIR%\.venv\Scripts;%PATH%"
if "%USE_CONSOLE%"=="0" if exist "%SCRIPT_DIR%\.venv\Scripts\pythonw.exe" goto :run_venv_gui
"%SCRIPT_DIR%\.venv\Scripts\python.exe" -m aether_dl.main %*
exit /b %ERRORLEVEL%

:run_venv_gui
start "" "%SCRIPT_DIR%\.venv\Scripts\pythonw.exe" -m aether_dl.main %*
exit /b %ERRORLEVEL%

:run_pyw
start "" pyw -3 -m aether_dl.main %*
exit /b %ERRORLEVEL%

:run_py
py -3 -m aether_dl.main %*
exit /b %ERRORLEVEL%

:run_pythonw
start "" pythonw -m aether_dl.main %*
exit /b %ERRORLEVEL%
