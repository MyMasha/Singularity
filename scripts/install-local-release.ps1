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
        & cargo build --release --locked -p singularity-app -p singularity-installer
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
    $installItem = Get-Item -LiteralPath $installDir -Force
    if ($installItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing symbolic link / junction install directory: $installDir"
    }

    $stageExtractDir = Join-Path (Split-Path -Parent $installDir) ("Singularity.staging." + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $stageExtractDir | Out-Null
    try {
        Write-Host "[Singularity] Extraction et vérification dans $stageExtractDir ..."
        Expand-Archive -Path $bundleZip -DestinationPath $stageExtractDir -Force
        foreach ($req in @("singularity.exe", "singularity.dll", "chrome_elf.dll", "libcef.dll")) {
            if (-not (Test-Path -LiteralPath (Join-Path $stageExtractDir $req))) {
                throw "Bundle missing required file: $req"
            }
        }

        Write-Host "[Singularity] Nettoyage des DLL/ressources obsolètes et installation dans $installDir ..."
        $newRootNames = @{}
        Get-ChildItem -LiteralPath $stageExtractDir -File -Force | ForEach-Object {
            $newRootNames[$_.Name.ToLowerInvariant()] = $true
        }
        $runtimeSuffixes = @(".dll", ".dat", ".bin", ".pak")
        Get-ChildItem -LiteralPath $installDir -File -Force | ForEach-Object {
            $ext = $_.Extension.ToLowerInvariant()
            $nameLower = $_.Name.ToLowerInvariant()
            $isRuntime = ($runtimeSuffixes -contains $ext) -or ($nameLower -eq "vk_swiftshader_icd.json")
            if ($isRuntime -and -not $newRootNames.ContainsKey($nameLower)) {
                Remove-Item -LiteralPath $_.FullName -Force
            }
        }
        $oldLocales = Join-Path $installDir "locales"
        if (Test-Path -LiteralPath $oldLocales) {
            $locItem = Get-Item -LiteralPath $oldLocales -Force
            if ($locItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                throw "Refusing symbolic link / junction locales directory: $oldLocales"
            }
            Remove-Item -LiteralPath $oldLocales -Recurse -Force
        }
        Copy-Item -Path (Join-Path $stageExtractDir "*") -Destination $installDir -Recurse -Force
    } finally {
        if (Test-Path -LiteralPath $stageExtractDir) {
            Remove-Item -LiteralPath $stageExtractDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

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
