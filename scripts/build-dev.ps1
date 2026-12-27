# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Build the native desktop and unsigned driver package together for a live test.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Destination)

$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Run this on Windows.' }
$cpu = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
$root = Split-Path $PSScriptRoot
$bundle = (New-Item -ItemType Directory -Path $Destination).FullName
$desktop = Join-Path $bundle 'Desktop'
$previous = $env:REFINEID_VERSION
try {
    $env:REFINEID_VERSION = $null
    & "$root/packaging/windows/build-msi.ps1" -Architecture $cpu -OutputDirectory $bundle
    $version = [version]$env:REFINEID_VERSION
    if (!(Test-Path -LiteralPath "$bundle/RefineID.CardDriver-$version-$cpu.msi" -PathType Leaf)) {
        throw 'Missing driver package from this build.'
    }
    & dotnet build "$root/apps/RefineID-winui/RefineID.csproj" -c Release "-p:Platform=$cpu" `
        "-p:RefineIdVersion=$version" -p:WindowsPackageType=None -p:EnableMsixTooling=false `
        -p:WindowsAppSDKSelfContained=false -p:GenerateAppxPackageOnBuild=false `
        -p:AppxPackageSigningEnabled=false -p:SelfContained=false -o "$desktop\"
    if ($LASTEXITCODE) { throw 'Desktop build failed.' }
    Write-Host "Built $cpu $version. From ordinary PowerShell run:"
    Write-Host "scripts/install-dev-drivers.ps1 -Package `"$bundle/RefineID.CardDriver-$version-$cpu.msi`""
    Write-Host "scripts/install-dev-app.ps1 -Source `"$desktop`""
} finally {
    $env:REFINEID_VERSION = $previous
}
