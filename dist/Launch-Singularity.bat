@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "SCRIPT_DIR=%~dp0"
if not "%SCRIPT_DIR:~-2%"==":\" if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
cd /d "%SCRIPT_DIR%"
title Singularity Browser

set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "IS_UPDATE=0"
:parse_args
if "%~1"=="" goto :args_done
if /i "%~1"=="--update" (
    set "IS_UPDATE=1"
    goto :args_done
)
shift
goto :parse_args

:args_done
if "%IS_UPDATE%"=="1" goto :do_update
goto :do_launch

:do_update
if not exist "%PS_EXE%" (
    echo [ERROR] Windows PowerShell not found at "%PS_EXE%".
    pause
    endlocal & exit /b 1
)
if not exist "%SCRIPT_DIR%\Update-Singularity.ps1" (
    echo [ERROR] Updater script not found at "%SCRIPT_DIR%\Update-Singularity.ps1".
    pause
    endlocal & exit /b 1
)
"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%\Update-Singularity.ps1" -InstallDir "%SCRIPT_DIR%"
set "EXIT_CODE=%ERRORLEVEL%"
endlocal & exit /b %EXIT_CODE%

:do_launch
if exist "%SCRIPT_DIR%\singularity.exe" (
    start "" "%SCRIPT_DIR%\singularity.exe"
    endlocal & exit /b 0
) else if exist "%LOCALAPPDATA%\Programs\Singularity\singularity.exe" (
    start "" "%LOCALAPPDATA%\Programs\Singularity\singularity.exe"
    endlocal & exit /b 0
) else (
    echo [ERROR] singularity.exe not found. Download Singularity-setup.exe from https://github.com/MyMasha/Singularity/releases
    pause
    endlocal & exit /b 1
)
