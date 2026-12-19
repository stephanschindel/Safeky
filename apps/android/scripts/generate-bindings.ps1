# SPDX-License-Identifier: GPL-3.0-or-later
# Generates the Kotlin UniFFI bindings for safeky-ffi into app/src/main/java.
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$appMain = Join-Path $PSScriptRoot '..\app\src\main\java'
$outDir = (Resolve-Path $appMain).Path
Push-Location $repoRoot
try {
    cargo build -p safeky-ffi --lib
    if ($LASTEXITCODE -ne 0) { throw 'cargo build -p safeky-ffi --lib failed' }

    $hostLib = if ($env:OS -eq 'Windows_NT') {
        'target\debug\safeky_ffi.dll'
    } elseif ($IsMacOS) {
        'target\debug\libsafeky_ffi.dylib'
    } else {
        'target\debug\libsafeky_ffi.so'
    }
    if (-not (Test-Path $hostLib)) { throw "Host library not found: $hostLib" }

    cargo run -p safeky-ffi --features cli --bin uniffi-bindgen -- `
        generate --library $hostLib --language kotlin --out-dir $outDir
    if ($LASTEXITCODE -ne 0) { throw 'uniffi-bindgen failed' }
    Write-Host "Kotlin bindings generated in $outDir\uniffi\safeky_ffi"
}
finally {
    Pop-Location
}
