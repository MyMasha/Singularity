@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "SCRIPT_DIR=%~dp0"
if not "%SCRIPT_DIR:~-2%"==":\" if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
cd /d "%SCRIPT_DIR%"
title Singularity Browser v3.0.13

set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "IS_UPDATE=0"
setlocal EnableDelayedExpansion
set "SINGULARITY_RAW_CMD=!CMDCMDLINE!"
if exist "!PS_EXE!" (
    "!PS_EXE!" -NoProfile -NonInteractive -Command "if ($env:SINGULARITY_RAW_CMD -match '(?i)(?:^|\s)\x22?--update\x22?(?:\s|$)') { exit 0 } else { exit 1 }" >nul 2>&1
    if "!ERRORLEVEL!"=="0" (
        endlocal & set "IS_UPDATE=1"
    ) else (
        endlocal & set "IS_UPDATE=0"
    )
) else (
    endlocal
)

if "%IS_UPDATE%"=="1" goto :do_update
goto :do_launch

:do_update
if not exist "%PS_EXE%" (
    echo [ERROR] Windows PowerShell not found at "%PS_EXE%".
    pause
    endlocal & exit /b 1
)
if not exist "%SCRIPT_DIR%\dist\Update-Singularity.ps1" (
    echo [ERROR] Updater script not found at "%SCRIPT_DIR%\dist\Update-Singularity.ps1".
    pause
    endlocal & exit /b 1
)
"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%\dist\Update-Singularity.ps1" -InstallDir "%SCRIPT_DIR%"
set "EXIT_CODE=%ERRORLEVEL%"
endlocal & exit /b %EXIT_CODE%

:do_launch
if exist "%SCRIPT_DIR%\singularity.exe" (
    start "" "%SCRIPT_DIR%\singularity.exe"
    endlocal & exit /b 0
) else if exist "%SCRIPT_DIR%\dist\singularity.exe" (
    start "" "%SCRIPT_DIR%\dist\singularity.exe"
    endlocal & exit /b 0
) else if exist "%LOCALAPPDATA%\Programs\Singularity\singularity.exe" (
    start "" "%LOCALAPPDATA%\Programs\Singularity\singularity.exe"
    endlocal & exit /b 0
) else (
    echo [ERROR] singularity.exe not found. Download Singularity-setup.exe from https://github.com/MyMasha/Singularity/releases
    pause
    endlocal & exit /b 1
)
