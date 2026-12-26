# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Stage production installers, optionally uploading a draft for review.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Packages,
    [Parameter(Mandatory)][version]$Version,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}\z')][string]$SignerSha256,
    [Parameter(Mandatory)][string]$Destination,
    [switch]$CreateDraft
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($Version.Revision -lt 0) { throw 'Expected a four-part release version.' }

. (Join-Path $PSScriptRoot 'driver-package.ps1')

$release = [ordered]@{ version = $Version.ToString() }
$staging = [IO.Directory]::CreateTempSubdirectory('refineid-drivers-').FullName
foreach ($arch in 'arm64', 'x64') {
    $source = Join-Path $Packages "RefineID.CardDriver-$Version-$arch.msi"
    $path = Join-Path $staging "windows-drivers-stable-$arch.msi"
    Copy-Item -LiteralPath $source -Destination $path
    $release[$arch] = Assert-DriverPackage -Path $path -Architecture $arch -Version $Version -Signer $SignerSha256
}

# Write only after both files pass. Recheck the copies against the pinned bytes.
$output = New-Item -ItemType Directory -Path $Destination
foreach ($arch in 'arm64', 'x64') {
    $name = "windows-drivers-stable-$arch.msi"
    $copy = Copy-Item -LiteralPath (Join-Path $staging $name) -Destination $output.FullName -PassThru
    if ((Get-FileHash -LiteralPath $copy.FullName -Algorithm SHA256).Hash -ne $release[$arch]) {
        throw 'Staged driver changed during copying.'
    }
}
$release | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $output.FullName 'DriverRelease.json') -Encoding utf8NoBOM

if ($CreateDraft) {
    # This read requires administration access, unavailable to the CI token.
    $immutable = gh api repos/refineid/windows/immutable-releases --jq .enabled
    if ($LASTEXITCODE -or $immutable -cne 'true') { throw 'Enable immutable releases before staging.' }
    $files = foreach ($arch in 'arm64', 'x64') {
        Join-Path $output.FullName "windows-drivers-stable-$arch.msi"
    }
    $commit = git -C $PSScriptRoot rev-parse HEAD
    if ($LASTEXITCODE -or !$commit) { throw 'Cannot identify the source commit.' }
    gh release create "v$Version" @files --repo refineid/windows --draft --target $commit `
        --title "RefineID Card Driver $Version" --notes "Signed Windows drivers for ARM64 and x64."
    if ($LASTEXITCODE) { throw 'Cannot create the driver release draft.' }
}
