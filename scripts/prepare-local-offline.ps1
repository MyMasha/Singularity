#Requires -Version 5.1
<#
.SYNOPSIS
    One-time online preparation for 100% offline local development, debugging, and patching.
.DESCRIPTION
    1. Checks required local tools (git, cargo, rustc, python, node, ninja/Visual Studio).
    2. Stages the proprietary-codec Pure Chromium CEF 150 SDK into .cef-sdk (SHA-256 verified).
    3. Runs `cargo fetch --locked` so Cargo builds/tests work strictly with `--offline --locked`.
    4. Optionally runs `scripts/setup-fast-build.ps1`.
    5. Verifies JS syntax and offline workspace test compilation (`--offline --locked --no-run`).
#>
param(
    [string]$CefDir = ".cef-sdk",
    [switch]$SkipFastBuildSetup,
    [switch]$SkipCompileCheck
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

Write-Host "=== Singularity Local Offline Preparation (Windows) ===" -ForegroundColor Cyan
Write-Host "Repo root: $RepoRoot"

$missing = @()
foreach ($cmd in @("git", "cargo", "rustc", "python", "node")) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        $missing += $cmd
    }
}
if ($missing.Count -gt 0) {
    Write-Error "Missing required tools on PATH: $($missing -join ', '). Install them first, then re-run this script."
    exit 1
}

$ninjaFound = Get-Command ninja -ErrorAction SilentlyContinue
if (-not $ninjaFound) {
    $vsRoots = @(
        "C:\Program Files\Microsoft Visual Studio",
        "C:\Program Files (x86)\Microsoft Visual Studio"
    ) | Where-Object { Test-Path $_ }
    $vsNinja = $vsRoots | ForEach-Object {
        Get-ChildItem -Path $_ -Recurse -Filter "ninja.exe" -ErrorAction SilentlyContinue
    } | Select-Object -First 1
    if ($vsNinja) {
        $env:PATH = "$($vsNinja.DirectoryName);$env:PATH"
        Write-Host "[OK] Found Visual Studio Ninja: $($vsNinja.FullName)" -ForegroundColor Green
    } else {
        Write-Warning "ninja.exe not found on PATH or inside Visual Studio. Install 'C++ CMake tools for Windows' in VS Build Tools before compiling CEF."
    }
} else {
    Write-Host "[OK] Found Ninja: $($ninjaFound.Source)" -ForegroundColor Green
}

$resolvedCefDir = if ([System.IO.Path]::IsPathRooted($CefDir)) {
    $CefDir
} else {
    Join-Path $RepoRoot $CefDir
}

Write-Host "`n[1/4] Staging CEF 150 SDK (OBS 7871 H.264/AAC) into: $resolvedCefDir" -ForegroundColor Cyan
$env:CEF_DOWNLOAD_URL = "http://127.0.0.1:1/forbidden-spotify-fallback"
python scripts/prepare-cef-win64.py $resolvedCefDir
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
$env:CEF_PATH = $resolvedCefDir

Write-Host "`n[2/4] Caching all Rust dependencies locally (`cargo fetch --locked`)" -ForegroundColor Cyan
cargo fetch --locked
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

if (-not $SkipFastBuildSetup -and (Test-Path (Join-Path $PSScriptRoot "setup-fast-build.ps1"))) {
    Write-Host "`n[3/4] Running fast build setup (scripts/setup-fast-build.ps1)" -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot "setup-fast-build.ps1")
} else {
    Write-Host "`n[3/4] Skipping setup-fast-build.ps1" -ForegroundColor Yellow
}

if (-not $SkipCompileCheck) {
    Write-Host "`n[4/4] Verifying 100% offline readiness (JS syntax + cargo test --offline --locked --no-run)" -ForegroundColor Cyan
    node --check crates/singularity-ui/assets/ui/app.js
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    cargo test --workspace --locked --offline --no-run
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "`n[4/4] Skipping offline compile check" -ForegroundColor Yellow
}

Write-Host "`n=== Local offline environment is READY ===" -ForegroundColor Green
Write-Host "Next agent commands (100% offline):"
Write-Host "  .\scripts\debug-offline.ps1 -Mode test                      # Full offline test suite"
Write-Host "  .\scripts\debug-offline.ps1 -Mode test -Filter tab_capture  # Targeted fast test"
Write-Host "  .\scripts\debug-offline.ps1 -Mode smoke                     # Real Windows CEF 150 smoke test"
Write-Host "  .\scripts\debug-offline.ps1 -Mode launch                    # Isolated debug browser + local test lab"
Write-Host "  .\scripts\debug-offline.ps1 -Mode launch -ExtensionDir C:\path\to\unpacked-ext"
Write-Host "  .\scripts\debug-offline.ps1 -Mode clean                     # Clean scratch profiles & staging"
Write-Host "Full guide: .agent\LOCAL_OFFLINE_DEBUG.md"
