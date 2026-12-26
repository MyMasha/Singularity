#Requires -Version 5.1
<#
.SYNOPSIS
    100% offline build, staging, test, CEF smoke test, and interactive debug launcher for Windows.
.DESCRIPTION
    Stages CEF 150 runtime files as regular non-symlink copies from .cef-sdk into dist/debug-offline/,
    keeps all profiles/logs strictly isolated in .debug-offline/, and never touches %APPDATA%\.singularity
    or Windows default-browser registry keys.
#>
param(
    [ValidateSet("test", "smoke", "launch", "stage", "lab", "verify", "clean")]
    [string]$Mode = "test",
    [ValidateSet("release-fast", "debug", "release")]
    [string]$Profile = "release-fast",
    [string]$Filter = "",
    [string]$Crate = "",
    [string]$ExtensionDir = "",
    [string]$Url = "",
    [int]$Port = 4173,
    [string]$CefDir = ".cef-sdk",
    [switch]$NoLab,
    [switch]$CleanProfile,
    [switch]$NoBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$DebugRoot = Join-Path $RepoRoot ".debug-offline"
$ProfileDir = Join-Path $DebugRoot "profile"
$SmokeRoamingDir = Join-Path $DebugRoot "smoke-roaming"
$SmokeProfileDir = Join-Path $DebugRoot "smoke-profile"
$SmokeLogPath = Join-Path $DebugRoot "smoke.log"
$SmokeCefLogPath = Join-Path $DebugRoot "smoke-cef.log"
$CefLogPath = Join-Path $DebugRoot "cef.log"
$StageDir = Join-Path $RepoRoot "dist\debug-offline"
$LabPidFile = Join-Path $DebugRoot "lab.pid"
$ResolvedCefDir = if ([System.IO.Path]::IsPathRooted($CefDir)) { $CefDir } else { Join-Path $RepoRoot $CefDir }

$StageRootSuffixes = @(".dll", ".dat", ".bin", ".pak")
$StageRootExact = @("vk_swiftshader_icd.json")

function Ensure-Dir([string]$Path) {
    if (-not (Test-Path $Path)) {
        New-Item -ItemType Directory -Force -Path $Path | Out-Null
    }
}

function ConvertTo-Win32QuotedArg {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    # RFC / Win32 CommandLineToArgvW quoting: double backslashes before '"' and before closing '"'
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $bsCount = 0
    for ($i = 0; $i -lt $Value.Length; $i++) {
        $ch = $Value[$i]
        if ($ch -eq '\') {
            $bsCount++
        } elseif ($ch -eq '"') {
            [void]$sb.Append('\', $bsCount * 2 + 1)
            [void]$sb.Append('"')
            $bsCount = 0
        } else {
            if ($bsCount -gt 0) {
                [void]$sb.Append('\', $bsCount)
                $bsCount = 0
            }
            [void]$sb.Append($ch)
        }
    }
    if ($bsCount -gt 0) {
        [void]$sb.Append('\', $bsCount * 2)
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Copy-FileIfChanged([string]$Src, [string]$Dst) {
    $srcItem = Get-Item -LiteralPath $Src -Force
    if ($srcItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing symlink/reparse point source file: $Src"
    }
    if (Test-Path -LiteralPath $Dst) {
        $dstItem = Get-Item -LiteralPath $Dst -Force
        if ($dstItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            Remove-Item -LiteralPath $Dst -Force
        } elseif (($dstItem.Length -eq $srcItem.Length) -and ($dstItem.LastWriteTimeUtc -eq $srcItem.LastWriteTimeUtc)) {
            return
        }
    }
    Copy-Item -LiteralPath $Src -Destination $Dst -Force
}

function Build-And-Stage {
    if (-not (Test-Path $ResolvedCefDir)) {
        throw "Missing CEF SDK directory '$ResolvedCefDir'. Run .\scripts\prepare-local-offline.ps1 while online first."
    }

    $env:CEF_PATH = $ResolvedCefDir
    $env:CEF_DOWNLOAD_URL = "http://127.0.0.1:1/forbidden-spotify-fallback"

    if (-not $NoBuild) {
        Write-Host "[build] cargo build --offline --locked --profile $Profile -p singularity-app" -ForegroundColor Cyan
        if ($Profile -eq "debug") {
            cargo build --offline --locked -p singularity-app
        } else {
            cargo build --offline --locked --profile $Profile -p singularity-app
        }
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    $dllSrc = Join-Path $RepoRoot "target\$Profile\singularity_app.dll"
    if (-not (Test-Path -LiteralPath $dllSrc)) {
        throw "Missing compiled binary '$dllSrc'. Re-run without -NoBuild."
    }

    Ensure-Dir $StageDir
    $localesDst = Join-Path $StageDir "locales"
    Ensure-Dir $localesDst

    Write-Host "[stage] Staging binary and CEF runtime (regular copies, no symlinks) -> $StageDir" -ForegroundColor Cyan
    # singularity.exe is CEF's sandbox bootstrap; our code lives in singularity.dll.
    & python (Join-Path $RepoRoot "scripts\package-windows-cef.py") --stage-bootstrap $ResolvedCefDir $dllSrc $StageDir
    if ($LASTEXITCODE -ne 0) { throw "Failed staging the sandbox bootstrap ($LASTEXITCODE)" }

    Get-ChildItem -LiteralPath $ResolvedCefDir -File | ForEach-Object {
        $ext = $_.Extension.ToLowerInvariant()
        $nameLower = $_.Name.ToLowerInvariant()
        if (($StageRootSuffixes -contains $ext) -or ($StageRootExact -contains $nameLower)) {
            Copy-FileIfChanged $_.FullName (Join-Path $StageDir $_.Name)
        }
    }

    $localesSrc = Join-Path $ResolvedCefDir "locales"
    foreach ($loc in @("en-US.pak", "fr.pak")) {
        $src = Join-Path $localesSrc $loc
        if (Test-Path -LiteralPath $src) {
            Copy-FileIfChanged $src (Join-Path $localesDst $loc)
        }
    }

    foreach ($req in @("singularity.exe", "singularity.dll", "chrome_elf.dll", "libcef.dll", "icudtl.dat", "resources.pak", "locales\en-US.pak", "locales\fr.pak")) {
        $p = Join-Path $StageDir $req
        if (-not (Test-Path -LiteralPath $p)) {
            throw "Offline debug stage is missing required runtime file: $p"
        }
    }
    Write-Host "[stage] OK -> $(Join-Path $StageDir 'singularity.exe')" -ForegroundColor Green
}

function Stage-Extension([string]$SrcDir) {
    $resolvedExt = (Resolve-Path $SrcDir).Path
    $manifest = Join-Path $resolvedExt "manifest.json"
    if (-not (Test-Path -LiteralPath $manifest)) {
        throw "Extension directory '$resolvedExt' does not contain manifest.json."
    }
    $rawName = Split-Path -Leaf $resolvedExt
    $safeName = ($rawName -replace '[^a-zA-Z0-9_-]', '_').ToLowerInvariant()
    if ([string]::IsNullOrWhiteSpace($safeName)) {
        $safeName = "offline_ext"
    }
    $extDst = Join-Path (Join-Path $ProfileDir "extensions") $safeName
    Ensure-Dir (Split-Path -Parent $extDst)
    if (Test-Path -LiteralPath $extDst) {
        Remove-Item -Recurse -Force -LiteralPath $extDst
    }
    Copy-Item -Recurse -Force -LiteralPath $resolvedExt -Destination $extDst
    Write-Host "[ext] Staged unpacked extension '$safeName' into $extDst" -ForegroundColor Green
}

function Run-Win32SyntaxCheck {
    if (Get-Command rustfmt -ErrorAction SilentlyContinue) {
        rustfmt --edition 2021 --emit stdout `
            crates/singularity-ui/src/cef_runtime.rs `
            crates/singularity-ui/src/server/windows_state.rs `
            crates/singularity-ui/src/server/windows_loop.rs | Out-Null
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Write-Host "[OK] rustfmt syntax check passed for Windows-only files" -ForegroundColor Green
    } else {
        Write-Warning "rustfmt not found; skipping Win32 syntax parse check."
    }
}

function Stop-LabServerIfTracked {
    if (Test-Path -LiteralPath $LabPidFile) {
        $rawLine = Get-Content -LiteralPath $LabPidFile -ErrorAction SilentlyContinue | Select-Object -First 1
        $savedPid = if ($null -ne $rawLine) { ([string]$rawLine).Trim() } else { "" }
        [int]$pidInt = 0
        if (($savedPid -match '^\d+$') -and [int]::TryParse($savedPid, [ref]$pidInt) -and $pidInt -gt 0) {
            $proc = Get-Process -Id $pidInt -ErrorAction SilentlyContinue
            if ($proc) {
                $isLabServer = $false
                if ($proc.ProcessName -match '^(python|python3|py)(\d(\.\d+)*)?$') {
                    try {
                        $cimProc = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $pidInt" -ErrorAction SilentlyContinue
                        if ($null -ne $cimProc -and $null -ne $cimProc.CommandLine -and $cimProc.CommandLine -like "*offline-test-server.py*") {
                            $isLabServer = $true
                        }
                    } catch {
                        $isLabServer = $false
                    }
                }
                if ($isLabServer) {
                    Stop-Process -Id $pidInt -Force -ErrorAction SilentlyContinue
                } else {
                    Write-Warning "Refusing to stop PID $pidInt from lab.pid: process '$($proc.ProcessName)' does not match offline-test-server.py."
                }
            }
        }
        Remove-Item -Force -LiteralPath $LabPidFile -ErrorAction SilentlyContinue
    }
}

$SavedEnvNames = @(
    "CEF_PATH",
    "CEF_DOWNLOAD_URL",
    "SINGULARITY_ALLOW_SMOKE_TEST_CEF",
    "SINGULARITY_OFFLINE_DEBUG",
    "SINGULARITY_CEF_VERBOSE",
    "SINGULARITY_ROAMING_DIR"
)
$SavedEnv = @{}
foreach ($envName in $SavedEnvNames) {
    $SavedEnv[$envName] = [System.Environment]::GetEnvironmentVariable($envName, "Process")
}

Push-Location $RepoRoot
try {
switch ($Mode) {
    "clean" {
        Stop-LabServerIfTracked
        foreach ($d in @($DebugRoot, $StageDir)) {
            if (Test-Path -LiteralPath $d) {
                Remove-Item -Recurse -Force -LiteralPath $d
                Write-Host "[clean] Removed $d" -ForegroundColor Green
            }
        }
        Write-Host "[clean] Done (.cef-sdk and %APPDATA%\.singularity untouched)." -ForegroundColor Green
    }

    "lab" {
        python scripts/offline-test-server.py --port $Port
    }

    "test" {
        Write-Host "[test] 100% offline checks & tests" -ForegroundColor Cyan
        node --check crates/singularity-ui/assets/ui/app.js
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        python -m py_compile scripts/offline-test-server.py
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Run-Win32SyntaxCheck

        $cargoArgs = @("test", "--offline", "--locked")
        if (-not [string]::IsNullOrWhiteSpace($Crate)) {
            $cargoArgs += @("-p", $Crate)
        } else {
            $cargoArgs += "--workspace"
        }
        if (-not [string]::IsNullOrWhiteSpace($Filter)) {
            $cargoArgs += $Filter
        }
        Write-Host "[test] cargo $($cargoArgs -join ' ')" -ForegroundColor Cyan
        cargo @cargoArgs
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    "stage" {
        Build-And-Stage
    }

    "verify" {
        Build-And-Stage
        Ensure-Dir $ProfileDir
        $exe = Join-Path $StageDir "singularity.exe"
        $env:SINGULARITY_OFFLINE_DEBUG = "1"
        $env:SINGULARITY_CEF_VERBOSE = "1"
        & $exe --debug-offline --roaming-dir $ProfileDir --verify-only
        exit $LASTEXITCODE
    }

    "smoke" {
        Build-And-Stage
        Ensure-Dir $DebugRoot
        Remove-Item -Force -LiteralPath $SmokeLogPath, $SmokeCefLogPath -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force -LiteralPath $SmokeRoamingDir, $SmokeProfileDir -ErrorAction SilentlyContinue
        Ensure-Dir $SmokeRoamingDir

        $exe = Join-Path $StageDir "singularity.exe"
        $env:SINGULARITY_ALLOW_SMOKE_TEST_CEF = "1"
        $env:SINGULARITY_OFFLINE_DEBUG = "1"
        $env:SINGULARITY_CEF_VERBOSE = "1"
        $env:SINGULARITY_ROAMING_DIR = $SmokeRoamingDir

        Write-Host "[smoke] Running real Windows CEF 150 smoke test (offline, isolated)..." -ForegroundColor Cyan
        $smokeArgs = (
            @("--debug-offline", "--smoke-test-cef", "--smoke-log", $SmokeLogPath, "--smoke-cef-log", $SmokeCefLogPath, "--smoke-profile", $SmokeProfileDir) |
                ForEach-Object { ConvertTo-Win32QuotedArg $_ }
        ) -join " "
        $proc = Start-Process -FilePath $exe `
            -ArgumentList $smokeArgs `
            -WorkingDirectory $DebugRoot -PassThru

        if (-not $proc.WaitForExit(60000)) {
            try { $proc.Kill($true) } catch {}
            Write-Host "=== Smoke Log ===" -ForegroundColor Yellow
            if (Test-Path $SmokeLogPath) { Get-Content $SmokeLogPath }
            Write-Host "=== CEF Log (tail 120) ===" -ForegroundColor Yellow
            if (Test-Path $SmokeCefLogPath) { Get-Content $SmokeCefLogPath | Select-Object -Last 120 }
            Write-Error "Offline CEF smoke test TIMED OUT after 60s."
            exit 1
        }

        Write-Host "=== Smoke Log ===" -ForegroundColor Cyan
        if (Test-Path $SmokeLogPath) { Get-Content $SmokeLogPath } else { Write-Host "(no smoke log written)" }

        if ($proc.ExitCode -ne 0) {
            Write-Host "=== CEF Log (tail 120) ===" -ForegroundColor Yellow
            if (Test-Path $SmokeCefLogPath) { Get-Content $SmokeCefLogPath | Select-Object -Last 120 }
            Write-Error "Offline CEF smoke test FAILED (exit code $($proc.ExitCode))."
            exit $proc.ExitCode
        }
        if (Test-Path (Join-Path $SmokeProfileDir "running.lock")) {
            Write-Error "Clean shutdown FAILED: running.lock left behind in $SmokeProfileDir"
            exit 1
        }
        if (Test-Path (Join-Path $SmokeProfileDir "crashes\last_crash.json")) {
            Write-Error "Clean shutdown FAILED: crash report generated during smoke test!"
            exit 1
        }
        if (Test-Path $SmokeCefLogPath) {
            $interesting = Select-String -Path $SmokeCefLogPath -Pattern "ERROR|WARNING|tabCapture|permission" | Select-Object -Last 25
            if ($interesting) {
                Write-Host "=== CEF Log highlights ===" -ForegroundColor DarkYellow
                $interesting | ForEach-Object { Write-Host $_.Line }
            }
        }
        Write-Host "[smoke] PASSED! Full logs: $SmokeLogPath | $SmokeCefLogPath" -ForegroundColor Green
    }

    "launch" {
        Build-And-Stage
        if ($CleanProfile -and (Test-Path -LiteralPath $ProfileDir)) {
            Remove-Item -Recurse -Force -LiteralPath $ProfileDir
        }
        Ensure-Dir $ProfileDir
        Ensure-Dir (Join-Path $ProfileDir "extensions")

        if (-not [string]::IsNullOrWhiteSpace($ExtensionDir)) {
            Stage-Extension $ExtensionDir
        }

        $targetUrl = $Url
        $labProc = $null
        if (-not $NoLab) {
            Stop-LabServerIfTracked
            Write-Host "[lab] Starting loopback test server on http://127.0.0.1:$Port/" -ForegroundColor Cyan
            $labScript = Join-Path $RepoRoot "scripts\offline-test-server.py"
            $labArgs = (@($labScript, "--port", "$Port") | ForEach-Object { ConvertTo-Win32QuotedArg $_ }) -join " "
            $labProc = Start-Process -FilePath "python" `
                -ArgumentList $labArgs `
                -WorkingDirectory $RepoRoot -PassThru -WindowStyle Hidden
            Set-Content -LiteralPath $LabPidFile -Value $labProc.Id
            $ready = $false
            for ($i = 0; $i -lt 30; $i++) {
                try {
                    $resp = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 1
                    if ($resp.ok -eq $true) { $ready = $true; break }
                } catch {}
                Start-Sleep -Milliseconds 150
            }
            if (-not $ready) {
                Write-Warning "Offline test lab did not respond on /health yet; continuing launch."
            }
            if ([string]::IsNullOrWhiteSpace($targetUrl)) {
                $targetUrl = "http://127.0.0.1:$Port/"
            }
        }

        $exe = Join-Path $StageDir "singularity.exe"
        $env:SINGULARITY_OFFLINE_DEBUG = "1"
        $env:SINGULARITY_CEF_VERBOSE = "1"
        $env:SINGULARITY_ROAMING_DIR = $ProfileDir

        $launchArgItems = @("--debug-offline", "--roaming-dir", $ProfileDir, "--cef-log", $CefLogPath)
        if (-not [string]::IsNullOrWhiteSpace($targetUrl)) {
            $launchArgItems += @("--", $targetUrl)
        }
        $launchArgs = ($launchArgItems | ForEach-Object { ConvertTo-Win32QuotedArg $_ }) -join " "

        Write-Host "[launch] Starting isolated offline debug Singularity..." -ForegroundColor Green
        Write-Host "  Profile : $ProfileDir"
        Write-Host "  CEF log : $CefLogPath"
        Write-Host "  Crashes : $(Join-Path $ProfileDir 'crashes')"
        if (-not [string]::IsNullOrWhiteSpace($targetUrl)) {
            Write-Host "  URL     : $targetUrl"
        }

        try {
            $browser = Start-Process -FilePath $exe -ArgumentList $launchArgs -WorkingDirectory $StageDir -PassThru
            $browser.WaitForExit()
        } finally {
            if ($labProc -and -not $labProc.HasExited) {
                Stop-Process -Id $labProc.Id -Force -ErrorAction SilentlyContinue
            }
            Remove-Item -Force -LiteralPath $LabPidFile -ErrorAction SilentlyContinue
        }
    }
}
} finally {
    foreach ($envName in $SavedEnvNames) {
        [System.Environment]::SetEnvironmentVariable($envName, $SavedEnv[$envName], "Process")
    }
    Pop-Location
}
