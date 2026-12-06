<#
.SYNOPSIS
    Installs the locally built Singularity release bundle into %LOCALAPPDATA%\Programs\Singularity and launches it.
.PARAMETER Build
    Rebuild release binaries and repackage dist\singularity-bundle.zip before installing.
#>
[CmdletBinding()]
param(
    [switch]$Build
)

$ErrorActionPreference = "Stop"
$repoRoot   = Split-Path -Parent $PSScriptRoot
$installDir = Join-Path $env:LOCALAPPDATA "Programs\Singularity"
$bundleZip  = Join-Path $repoRoot "dist\singularity-bundle.zip"

$prevCefPath = $env:CEF_PATH
Push-Location $repoRoot
try {
    if ($Build -or -not (Test-Path $bundleZip)) {
        Write-Host "[Singularity] Building local release binaries..."
        & cargo build --release --locked --bin singularity --bin Singularity-Setup
        if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed ($LASTEXITCODE)" }

        if ([string]::IsNullOrWhiteSpace($env:CEF_PATH)) {
            $env:CEF_PATH = Join-Path $repoRoot ".cef-sdk"
        }
        & python (Join-Path $repoRoot "scripts\package-windows-cef.py") --fast
        if ($LASTEXITCODE -ne 0) { throw "package-windows-cef.py failed ($LASTEXITCODE)" }
    }

    if (Get-Process singularity -ErrorAction SilentlyContinue) {
        Write-Host "[Singularity] Fermez d'abord Singularity proprement (bouton X) pour sauvegarder vos onglets et cookies..."
        while (Get-Process singularity -ErrorAction SilentlyContinue) {
            Start-Sleep -Milliseconds 400
        }
        Start-Sleep -Milliseconds 500
    }

    New-Item -ItemType Directory -Force -Path $installDir | Out-Null
    Write-Host "[Singularity] Installation du build local dans $installDir ..."
    Expand-Archive -Path $bundleZip -DestinationPath $installDir -Force

    $installedExe = Join-Path $installDir "singularity.exe"
    $ver = & $installedExe --version
    if ($LASTEXITCODE -ne 0) { throw "Installed singularity.exe --version failed ($LASTEXITCODE)" }
    Write-Host "[OK] Version installée : $ver"

    Start-Process -FilePath $installedExe -WorkingDirectory $installDir
    Write-Host "[OK] Singularity lancé."
} finally {
    if ($null -eq $prevCefPath) {
        Remove-Item Env:CEF_PATH -ErrorAction SilentlyContinue
    } else {
        $env:CEF_PATH = $prevCefPath
    }
    Pop-Location
}
