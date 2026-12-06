@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
title Singularity Browser v3.0.13

if exist ".\singularity.exe" (
    start "" ".\singularity.exe"
    endlocal & exit /b 0
) else (
    echo [ERROR] singularity.exe not found. Download the latest release from https://github.com/MyMasha/Singularity/releases
    pause
    endlocal & exit /b 1
)
