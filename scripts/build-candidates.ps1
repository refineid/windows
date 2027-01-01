# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Build test artifacts only. No signing key, installation or publishing.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('x64', 'arm64')]
    [string]$Architecture,

    [Parameter(Mandatory)]
    [string]$Destination,

    [datetime]$BuildTime = [datetime]::UtcNow
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Exercise mapped-image replacement on each native Windows runner.
& "$PSScriptRoot/test-loaded-image.ps1"
$arch = $Architecture.ToLowerInvariant()
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root 'apps\RefineID-winui\RefineID.csproj'
$staging = [IO.Directory]::CreateTempSubdirectory('refineid-packages-').FullName
$output = New-Item -ItemType Directory -Path $Destination

# Use the Store revision convention. Symbols and submission metadata are separate.
& dotnet build $project -c Release "-p:Platform=$arch" `
    -p:RefineIdNightlyBuild=true -p:GenerateAppxPackageOnBuild=true `
    -p:AppxPackageSigningEnabled=false -p:UapAppxPackageBuildMode=SideloadOnly `
    -p:DebugType=none -p:DebugSymbols=false "-p:AppxPackageDir=$staging\"
if ($LASTEXITCODE) { throw 'MSIX build failed.' }

& (Join-Path $root 'packaging\windows\build-msi.ps1') -Architecture $arch -OutputDirectory $staging -BuildTime $BuildTime

$app = @(Get-ChildItem -LiteralPath $staging -Recurse -File -Filter 'RefineID_*.msix')
$driver = @(Get-ChildItem -LiteralPath $staging -File -Filter 'RefineID.CardDriver-*.msi')
if ($app.Count -ne 1 -or $driver.Count -ne 1) { throw 'Expected one app and one driver installer.' }

. "$PSScriptRoot/app-package.ps1"
$zip = [IO.Compression.ZipFile]::OpenRead($app[0].FullName)
try { Assert-AppPackage -Zip $zip -Arch $arch } finally { $zip.Dispose() }

# Open the installer database read-only. Never execute it to check the platform.
if ($driver[0].Length -gt 16MB -or
    (Get-AuthenticodeSignature -LiteralPath $driver[0].FullName).Status -ne 'NotSigned') {
    throw 'Expected an unsigned driver MSI within the app download limit.'
}
# Check the actual cabinet, including the File table and fixed VERSIONINFO.
. (Join-Path $root 'packaging\windows\driver-package.ps1')
if ($driver[0].Name -cnotmatch "^RefineID\.CardDriver-([0-9.]+)-$arch\.msi\z") {
    throw 'Unexpected driver package name.'
}
$null = Get-DriverPayload $driver[0].FullName $arch ([version]$Matches[1]) -Nightly
$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $installer.OpenDatabase($driver[0].FullName, 0)
# Both the cached uninstall and the incoming install run during an upgrade.
# Neither package owns the shared Windows Smart Card service.
foreach ($query in @(
    "SELECT Name FROM _Tables WHERE Name='ServiceControl'",
    "SELECT Action FROM InstallExecuteSequence WHERE Action='StopServices' OR Action='StartServices'"
)) {
    $view = $database.OpenView($query)
    $view.Execute()
    if ($view.Fetch()) { throw 'The card driver package must leave Windows services running.' }
    $view.Close()
}
$view = $database.OpenView("SELECT Directory_, KeyPath FROM Component WHERE Component='Pkcs11Dll'")
$view.Execute()
$module = $view.Fetch()
if (!$module -or $module.StringData(1) -cne 'RefineIDFolder' -or $module.StringData(2) -cne 'Pkcs11Dll') {
    throw 'Expected a separate PKCS#11 component under Program Files\RefineID.'
}
$view.Close()
$view = $database.OpenView("SELECT FileName, DirProperty, InstallMode FROM RemoveFile WHERE Component_='Pkcs11Dll'")
$view.Execute()
$replacement = $view.Fetch()
if (!$replacement -or $replacement.StringData(1).Split('|')[-1] -cne 'refineid_pkcs11.dll' -or
    $replacement.StringData(2) -cne 'RefineIDFolder' -or $replacement.IntegerData(3) -ne 1 -or $view.Fetch()) {
    throw 'Expected replacement of only the previous PKCS#11 DLL on install.'
}
$view.Close()

Copy-Item -LiteralPath $app[0].FullName, $driver[0].FullName -Destination $output.FullName
Get-ChildItem -LiteralPath $output.FullName -File | Get-FileHash -Algorithm SHA256
