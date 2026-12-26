# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Package)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'driver-package.ps1')

function Assert-Rejection {
    param([scriptblock]$Action, [string]$Message)
    try { & $Action } catch {
        if (!$_.Exception.Message.Contains($Message)) { throw }
        return
    }
    throw "Expected rejection matching $Message"
}

$fixture = Join-Path ([IO.Directory]::CreateTempSubdirectory('release-check-').FullName) 'record.json'
'{"version":"","arm64":"","x64":"" /* comment */}' | Set-Content -LiteralPath $fixture
Assert-Rejection { Read-DriverRelease $fixture } 'Invalid driver release JSON'
'{"version":"","arm64":"","x64":"","x64":""}' | Set-Content -LiteralPath $fixture
Assert-Rejection { Read-DriverRelease $fixture } 'Invalid driver release record'
$record = @{ version = ''; arm64 = ''; x64 = '' }
$record | ConvertTo-Json | Set-Content -LiteralPath $fixture
if (Read-DriverRelease $fixture) { throw 'Empty configuration enabled a release.' }
$record.version = '26.12.24.1347'
$record.arm64 = 'a' * 64
$record | ConvertTo-Json | Set-Content -LiteralPath $fixture
Assert-Rejection { Read-DriverRelease $fixture } 'Invalid driver release record'
$record.x64 = $record.arm64
$record | ConvertTo-Json | Set-Content -LiteralPath $fixture
Assert-Rejection { Read-DriverRelease $fixture } 'Invalid driver release record'
$record.x64 = 'b' * 64
$record | ConvertTo-Json | Set-Content -LiteralPath $fixture
if ((Read-DriverRelease $fixture).version -ne $record.version) { throw 'Valid release record rejected.' }
if ((Get-DriverProductVersion $record.version) -ne '26.12.24574') { throw 'Wrong MSI version.' }
Assert-Rejection { Get-DriverProductVersion '26.2.29.1234' } 'Invalid driver release date'
Assert-Rejection { Get-DriverProductVersion '26.12.31.2360' } 'Invalid driver release date'

$file = Get-Item -LiteralPath $Package
if ($file.Name -notmatch '^RefineID\.CardDriver-([0-9.]+)-(arm64|x64)\.msi\z') { throw 'Unexpected fixture.' }
$version = [version]$Matches[1]
$arch = $Matches[2]
$other = if ($arch -eq 'arm64') { 'x64' } else { 'arm64' }
$images = @(Get-DriverPayload $file.FullName $arch $version)
if ($images.Count -ne 3) { throw 'Missing executable payload.' }
Assert-Rejection { Get-DriverPayload $file.FullName $other $version } 'Wrong MSI architecture'
$wrongVersion = [version]::new($version.Major, ($version.Minor % 12) + 1, 1, 0)
Assert-Rejection { Get-DriverPayload $file.FullName $arch $wrongVersion } 'Unexpected MSI product or version'
foreach ($image in $images) {
    Assert-Rejection { Assert-DriverSignature $image ('0' * 64) } 'Expected a trusted'
}
Assert-Rejection { Assert-DriverPackage $file.FullName $arch $version ('0' * 64) } 'Expected a trusted'
Write-Host "Release checks passed. Unsigned $arch package and payloads rejected."
