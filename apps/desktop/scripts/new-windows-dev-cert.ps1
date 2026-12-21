# SPDX-License-Identifier: GPL-3.0-or-later
# Creates a self-signed code-signing certificate for local/development MSIX
# signing and trusts it for the current user (TrustedPeople). Do NOT use this
# certificate for public distribution; production builds require an Authenticode
# certificate from a trusted CA (see apps/desktop/BUILDING.md).

param(
    [string]$OutDir = (Join-Path $env:TEMP "safeky-dev-cert"),
    [string]$Publisher = "CN=Safeky contributors",
    [string]$Password = ""
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

if ([string]::IsNullOrWhiteSpace($Password)) {
    $bytes = New-Object byte[] 24
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    $Password = [Convert]::ToBase64String($bytes)
}

$cert = New-SelfSignedCertificate `
    -Type CodeSigningCert `
    -Subject $Publisher `
    -KeyAlgorithm RSA `
    -KeyLength 3072 `
    -HashAlgorithm SHA256 `
    -KeyExportPolicy Exportable `
    -FriendlyName "Safeky Dev Code Signing" `
    -NotAfter (Get-Date).AddYears(1) `
    -CertStoreLocation "Cert:\CurrentUser\My"

$pfxPath = Join-Path $OutDir "safeky-dev.pfx"
$cerPath = Join-Path $OutDir "safeky-dev.cer"
$securePassword = ConvertTo-SecureString -String $Password -Force -AsPlainText

Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $securePassword | Out-Null
Export-Certificate -Cert $cert -FilePath $cerPath | Out-Null

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
Import-Certificate -FilePath $cerPath -CertStoreLocation "Cert:\CurrentUser\TrustedPeople" | Out-Null
if ($isAdmin) {
    # MSIX deployment reliably trusts self-signed packages from LocalMachine stores.
    Import-Certificate -FilePath $cerPath -CertStoreLocation "Cert:\LocalMachine\TrustedPeople" | Out-Null
    & certutil.exe -addstore -f Root $cerPath | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Could not trust the development certificate in LocalMachine Root (certutil exit $LASTEXITCODE)"
    }
} else {
    # Self-signed MSIX certificates must chain to a trusted root for Add-AppxPackage.
    # certutil avoids the interactive consent UI that blocked CurrentUser\Root import.
    & certutil.exe -user -addstore -f Root $cerPath | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Could not trust the development certificate in Cert:\CurrentUser\Root (certutil exit $LASTEXITCODE)"
    }
    Write-Warning "Not elevated: CurrentUser Root alone may not satisfy Add-AppxPackage cert-chain checks. Re-run elevated for LocalMachine trust."
}

Write-Output "Thumbprint=$($cert.Thumbprint)"
Write-Output "Pfx=$pfxPath"
Write-Output "Cer=$cerPath"
Write-Output "Password=$Password"
if ($isAdmin) {
    Write-Output "Trusted in LocalMachine TrustedPeople + Root and CurrentUser TrustedPeople (development only)"
} else {
    Write-Output "Trusted for current user in TrustedPeople + Root (development only; elevation recommended for MSIX install)"
}
