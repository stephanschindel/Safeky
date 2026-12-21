# SPDX-License-Identifier: GPL-3.0-or-later
# Installs the signed Safeky MSIX, launches the packaged desktop app, verifies
# the Windows passkey plugin registration via WebAuthNPluginGetAuthenticatorState,
# checks the local broker token and optionally opens the local Test-RP.
#
# Requirements: Windows 11 24H2/25H2 (build >= 26100.6725), administrator shell
# or Developer Mode/sideloading enabled, and the MSIX signing certificate
# trusted for the machine/current user (LocalMachine\TrustedPeople + Root for
# self-signed dev certs; CurrentUser Root was not sufficient for Add-AppxPackage
# in testing).

param(
    [Parameter(Mandatory = $true)]
    [string]$MsixPath,
    [string]$CerPath = "",
    [switch]$OpenTestPage,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$clsid = [Guid]"b0f6a2e8-3c5d-4a97-9e1f-6d4b8c2a7f10"
$packageName = "org.safeky.desktop"

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SafekyWebAuthnPluginCheck {
    [DllImport("webauthn.dll", CallingConvention = CallingConvention.StdCall)]
    public static extern int WebAuthNPluginGetAuthenticatorState(ref Guid rclsid, out int state);
}
'@

function Get-PluginState {
    $guid = $clsid
    $state = -1
    $hr = [SafekyWebAuthnPluginCheck]::WebAuthNPluginGetAuthenticatorState([ref]$guid, [ref]$state)
    if ($hr -lt 0) {
        return @{ HResult = ("0x{0:X8}" -f ($hr -band 0xffffffffL)); Registered = $false; State = $null }
    }
    return @{ HResult = "0x{0:X8}" -f ($hr -band 0xffffffffL); Registered = $true; State = $state }
}

if ($Uninstall) {
    $pkg = Get-AppxPackage -Name $packageName -ErrorAction SilentlyContinue
    if ($pkg) { Remove-AppxPackage -Package $pkg.PackageFullName }
    Write-Output "Removed $packageName (if installed)."
    exit 0
}

$os = Get-CimInstance Win32_OperatingSystem
$build = [int]$os.BuildNumber
$ubr = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").UBR
$productType = [int]$os.ProductType
Write-Output "Windows: $($os.Caption) build $build.$ubr ProductType=$productType"
if ($build -lt 26100) {
    throw "Windows 11 24H2/25H2 or newer is required for IPluginAuthenticator."
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
Write-Output "Administrator: $isAdmin"

if (-not [string]::IsNullOrWhiteSpace($CerPath)) {
    if (-not $isAdmin) {
        throw "Importing the certificate into LocalMachine stores requires an elevated shell."
    }
    Import-Certificate -FilePath $CerPath -CertStoreLocation "Cert:\LocalMachine\TrustedPeople" | Out-Null
    & certutil.exe -addstore -f Root $CerPath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not trust certificate in LocalMachine Root." }
}

Add-AppxPackage -Path (Resolve-Path $MsixPath)
$pkg = Get-AppxPackage -Name $packageName | Select-Object -First 1
if (-not $pkg) { throw "Package $packageName not installed after Add-AppxPackage." }
Write-Output "Installed: $($pkg.PackageFullName)"

# Launch via shell activation so the process receives package identity.
$family = $pkg.PackageFamilyName
Start-Process "explorer.exe" "shell:AppsFolder\$family!Safeky"
Start-Sleep -Seconds 5
if (-not (Get-Process -Name "safeky-desktop" -ErrorAction SilentlyContinue)) {
    $exe = Join-Path $pkg.InstallLocation "safeky-desktop.exe"
    Write-Output "Explorer activation did not start the app; starting $exe directly."
    Start-Process $exe
}

$status = @{ Registered = $false; HResult = "not queried"; State = $null }
for ($attempt = 0; $attempt -lt 12; $attempt++) {
    Start-Sleep -Seconds 5
    $status = Get-PluginState
    if ($status.Registered -or $status.HResult -eq "0x80004001") { break }
}
Write-Output ("Plugin state: " + ($status | ConvertTo-Json -Compress))

$pluginSupported = ($productType -eq 1) -and ($status.HResult -ne "0x80004001")
if (-not $pluginSupported) {
    Write-Output "SKIP: Windows passkey plugin API is not available on this OS edition/build (Windows Server or missing Plugin-API update). Package installation and manifest are valid; run this check on a Windows 11 client desktop for OS-dialog verification."
} elseif (-not $status.Registered) {
    Write-Output "Hint: Start the packaged Safeky app once (or check the provider log and package identity)."
}

$token = Join-Path $env:APPDATA "org.safeky.desktop\broker.token"
Write-Output "Broker token present: $(Test-Path $token)"
$providerLog = Join-Path $env:APPDATA "org.safeky.desktop\passkey-provider.log"
if (Test-Path $providerLog) {
    Write-Output "Provider log:"
    Get-Content $providerLog -Tail 20
} else {
    Write-Output "Provider log absent; see desktop app and provider diagnostics."
}

if ($OpenTestPage) {
    $page = Resolve-Path (Join-Path $PSScriptRoot "..\windows\test-rp.html")
    # Serve with Python if available; otherwise print instructions.
    if (Get-Command python -ErrorAction SilentlyContinue) {
        Start-Process "python" "-m http.server 8765 --bind 127.0.0.1 --directory `"$(Split-Path $page)`""
        Start-Sleep -Seconds 2
        Start-Process "http://localhost:8765/test-rp.html"
    } else {
        Write-Output "Serve manually: python -m http.server 8765 --directory `"$(Split-Path $page)`" then open http://localhost:8765/test-rp.html"
    }
}

if ($pluginSupported -and -not $status.Registered) {
    exit 2
}
Get-Process -Name "safeky-desktop", "safeky-passkey-provider" -ErrorAction SilentlyContinue | Stop-Process -Force
