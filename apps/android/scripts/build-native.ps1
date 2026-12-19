# SPDX-License-Identifier: GPL-3.0-or-later
# Cross-compiles libsafeky_ffi.so for Android ABIs using cargo-ndk.
# Requires: Rust Android targets, Android NDK, cargo-ndk, ANDROID_NDK_HOME or NDK_HOME.
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$jniOut = Join-Path $PSScriptRoot '..\app\src\main\jniLibs'
New-Item -ItemType Directory -Force -Path $jniOut | Out-Null

if (-not (Get-Command cargo-ndk -ErrorAction SilentlyContinue)) {
    throw 'cargo-ndk not found. Install with: cargo install cargo-ndk'
}
if (-not $env:ANDROID_NDK_HOME -and -not $env:NDK_HOME) {
    throw 'ANDROID_NDK_HOME or NDK_HOME must point to an installed Android NDK.'
}

Push-Location $repoRoot
try {
    $targets = @('arm64-v8a', 'armeabi-v7a', 'x86_64')
    $argsList = @()
    foreach ($abi in $targets) { $argsList += @('-t', $abi) }
    $argsList += @('-o', (Resolve-Path $jniOut).Path, 'build', '-p', 'safeky-ffi', '--release', '--lib')
    $previousErrorAction = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & cargo ndk @argsList
    $exitCode = $LASTEXITCODE
    $ErrorActionPreference = $previousErrorAction
    if ($exitCode -ne 0) { throw "cargo ndk build failed with exit code $exitCode" }
    Write-Host 'Android native libraries written to app/src/main/jniLibs'
}
finally {
    Pop-Location
}
