# SPDX-License-Identifier: GPL-3.0-or-later
# Stages the Tauri desktop app and the Windows passkey provider COM server and
# builds an MSIX package. The desktop executable is built unless
# -SkipDesktopBuild is passed; the provider is always built in release mode.

param(
    [switch]$SkipDesktopBuild,
    [string]$StageDir = "",
    [string]$OutputPath = "",
    [string]$CertPath = "",
    [string]$CertPassword = ""
)

$ErrorActionPreference = "Stop"

$desktopDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$tauriDir = Join-Path $desktopDir "src-tauri"
$providerDir = Join-Path $desktopDir "windows-provider"
$templatePath = Join-Path $desktopDir "windows\AppxManifest.xml.template"
$packageJson = Get-Content (Join-Path $desktopDir "package.json") -Raw | ConvertFrom-Json
$version = [string]$packageJson.version
$numericVersion = ($version -split "-")[0]
$parts = @($numericVersion -split "\.")
while ($parts.Count -lt 4) { $parts += "0" }
$manifestVersion = ($parts[0..3] -join ".")

if (-not $SkipDesktopBuild) {
    Write-Host "Building Safeky desktop executable (release, no bundle)..."
    Push-Location $desktopDir
    try {
        & npx.cmd tauri build --no-bundle
        if ($LASTEXITCODE -ne 0) { throw "tauri build --no-bundle failed ($LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
}

Write-Host "Building Safeky Windows passkey provider (release)..."
& cargo build --release --manifest-path (Join-Path $providerDir "Cargo.toml") --target-dir (Join-Path $tauriDir "target")
if ($LASTEXITCODE -ne 0) { throw "passkey provider build failed ($LASTEXITCODE)" }

$releaseDir = Join-Path $tauriDir "target\release"
$desktopExe = Join-Path $releaseDir "safeky-desktop.exe"
$providerExe = Join-Path $releaseDir "safeky-passkey-provider.exe"
if (-not (Test-Path $desktopExe)) { throw "Desktop executable not found: $desktopExe" }
if (-not (Test-Path $providerExe)) { throw "Passkey provider executable not found: $providerExe" }

if ([string]::IsNullOrWhiteSpace($StageDir)) {
    $StageDir = Join-Path $tauriDir "target\msix-stage"
}
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
$assetsDir = Join-Path $StageDir "Assets"
New-Item -ItemType Directory -Force -Path $assetsDir | Out-Null

Copy-Item $desktopExe (Join-Path $StageDir "safeky-desktop.exe")
Copy-Item $providerExe (Join-Path $StageDir "safeky-passkey-provider.exe")

$iconDir = Join-Path $tauriDir "icons"
$icons = @(
    "StoreLogo.png",
    "Square44x44Logo.png",
    "Square150x150Logo.png"
)
foreach ($icon in $icons) {
    $source = Join-Path $iconDir $icon
    if (-not (Test-Path $source)) {
        throw "Required icon not found: $source"
    }
    Copy-Item $source (Join-Path $assetsDir $icon)
}

$manifest = Get-Content $templatePath -Raw
$manifest = $manifest.Replace("{{VERSION}}", $manifestVersion)
Set-Content -Path (Join-Path $StageDir "AppxManifest.xml") -Value $manifest -Encoding UTF8

$makeAppx = Get-Command makeappx.exe -ErrorAction SilentlyContinue
if (-not $makeAppx) {
    $kitsBin = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        ForEach-Object { Join-Path $_.FullName "x64\makeappx.exe" } |
        Where-Object { Test-Path $_ } |
        Select-Object -First 1
    if (-not $kitsBin) { throw "makeappx.exe not found (Windows SDK required)" }
    $makeAppxPath = $kitsBin
} else {
    $makeAppxPath = $makeAppx.Source
}

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $distDir = Join-Path $desktopDir "dist"
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    $OutputPath = Join-Path $distDir ("Safeky-{0}-x64.msix" -f $version)
} else {
    $outParent = Split-Path -Parent $OutputPath
    if ($outParent) { New-Item -ItemType Directory -Force -Path $outParent | Out-Null }
}

if (Test-Path $OutputPath) { Remove-Item -Force $OutputPath }
Write-Host "Packing MSIX: $OutputPath"
& $makeAppxPath pack /d $StageDir /p $OutputPath /o
if ($LASTEXITCODE -ne 0) { throw "makeappx pack failed ($LASTEXITCODE)" }

if (-not [string]::IsNullOrWhiteSpace($CertPath)) {
    $signTool = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if (-not $signTool) {
        $kitsSign = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending |
            ForEach-Object { Join-Path $_.FullName "x64\signtool.exe" } |
            Where-Object { Test-Path $_ } |
            Select-Object -First 1
        if (-not $kitsSign) { throw "signtool.exe not found (Windows SDK required)" }
        $signToolPath = $kitsSign
    } else {
        $signToolPath = $signTool.Source
    }
    $signArgs = @("sign", "/fd", "SHA256", "/f", $CertPath)
    if (-not [string]::IsNullOrWhiteSpace($CertPassword)) {
        $signArgs += @("/p", $CertPassword)
    }
    $signArgs += $OutputPath
    & $signToolPath @signArgs
    if ($LASTEXITCODE -ne 0) { throw "signtool sign failed ($LASTEXITCODE)" }
}

Write-Host "MSIX package created: $OutputPath"
