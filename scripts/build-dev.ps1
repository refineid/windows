# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Build the native desktop and unsigned driver package together for a live test.
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()][string]$Destination,
    [ValidateSet('arm64', 'x64')][string]$Architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
)

$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Run this on Windows.' }
. "$PSScriptRoot/dev-build-cache.ps1"
$cpu = $Architecture.ToLowerInvariant()
$root = Split-Path $PSScriptRoot
$temporary = !$PSBoundParameters.ContainsKey('Destination')
if ($temporary) {
    # Retirement compares against the pair installed on this machine.
    if ($cpu -ne [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
        throw 'Give -Destination for a build going to another computer.'
    }
    $cache = Get-DevBuildCache $root
    [IO.Directory]::CreateDirectory($cache) | Out-Null
    Assert-PlainDirectory $cache
    $Destination = Join-Path $cache ([guid]::NewGuid().ToString('N'))
    $ref = git -C $root rev-parse --symbolic-full-name HEAD
    if ($LASTEXITCODE -or !$ref) { throw 'Cannot identify the build branch.' }
} elseif (Test-DevBundlePath ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination))) {
    throw 'This path is reserved for managed builds. Choose another destination.'
}
$bundle = (New-Item -ItemType Directory -Path $Destination).FullName
$desktop = Join-Path $bundle 'Desktop'
$previous = $env:REFINEID_VERSION
try {
    $env:REFINEID_VERSION = $null
    & "$root/packaging/windows/build-msi.ps1" -Architecture $cpu -OutputDirectory $bundle | Out-Host
    $version = [version]$env:REFINEID_VERSION
    if (!(Test-Path -LiteralPath "$bundle/RefineID.CardDriver-$version-$cpu.msi" -PathType Leaf)) {
        throw 'Missing driver package from this build.'
    }
    & dotnet build "$root/apps/RefineID-winui/RefineID.csproj" -c Release "-p:Platform=$cpu" `
        "-p:RefineIdVersion=$version" -p:WindowsPackageType=None -p:EnableMsixTooling=false `
        -p:WindowsAppSDKSelfContained=false -p:GenerateAppxPackageOnBuild=false `
        -p:AppxPackageSigningEnabled=false -p:SelfContained=false -o "$desktop\" | Out-Host
    if ($LASTEXITCODE) { throw 'Desktop build failed.' }
    if ($temporary) { Write-DevBuildReceipt $bundle $ref $version }
    Write-Host "Built $cpu $version. From ordinary PowerShell run:"
    Write-Host "scripts/install-dev-drivers.ps1 -Package `"$bundle/RefineID.CardDriver-$version-$cpu.msi`""
    Write-Host "scripts/install-dev-app.ps1 -Source `"$desktop`""
    $bundle
} finally {
    $env:REFINEID_VERSION = $previous
}
