# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Promote the approved draft on main, or re-stage the same release after a failed deployment.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Destination)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'driver-package.ps1')

$repo = 'refineid/windows'
if ($env:GITHUB_REPOSITORY -cne $repo -or $env:GITHUB_REF -cne 'refs/heads/main' -or
    $env:GITHUB_EVENT_NAME -notin 'push','workflow_dispatch') {
    throw 'Only the main branch can publish drivers.'
}
$signer = $env:REFINEID_DRIVER_SIGNER_SHA256
if (!$signer -or $signer -notmatch '^[a-f0-9]{64}\z') { throw 'Missing approved driver signer.' }
$record = Read-DriverRelease
if (!$record) { throw 'No approved release.' }
$version = [version]$record.version
$tag = "v$version"
$releaseId = gh release view $tag --repo $repo --json databaseId --jq .databaseId
if ($LASTEXITCODE -or $releaseId -notmatch '^[0-9]+\z') { throw 'Expected a staged GitHub Release.' }

function Get-ApprovedRelease {
    $release = gh api "repos/$repo/releases/$releaseId" | ConvertFrom-Json
    if ($LASTEXITCODE -or $release.tag_name -cne $tag -or $release.prerelease -or $release.assets.Count -ne 2) {
        throw 'Expected exactly two assets on the approved release.'
    }
    foreach ($arch in 'arm64', 'x64') {
        $asset = @($release.assets | Where-Object name -CEQ "windows-drivers-stable-$arch.msi")
        if ($asset.Count -ne 1 -or $asset[0].state -ne 'uploaded' -or
            $asset[0].size -gt 16MB -or $asset[0].digest -ne "sha256:$($record[$arch])") {
            throw "Release asset or digest mismatch for $arch."
        }
    }
    return $release
}

$null = Get-ApprovedRelease
$temp = [IO.Directory]::CreateTempSubdirectory('refineid-release-').FullName
gh release download $tag --repo $repo --pattern 'windows-drivers-stable-*.msi' --dir $temp
if ($LASTEXITCODE) { throw 'Cannot download release assets.' }
$checksums = foreach ($arch in 'arm64', 'x64') {
    $name = "windows-drivers-stable-$arch.msi"
    $file = Join-Path $temp $name
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $record[$arch]) {
        throw 'Downloaded asset differs from the app release record.'
    }
    $digest = Assert-DriverPackage $file $arch $version $signer
    if ($digest -ne $record[$arch]) { throw 'Verified package differs from the approved release.' }
    "$digest  $name"
}

# A queued or replayed workflow cannot replace a newer release.
$head = gh api "repos/$repo/commits/main" --jq .sha
if ($LASTEXITCODE -or !$head -or $head -ne $env:GITHUB_SHA) { throw 'Stale release workflow.' }
$tags = gh api --paginate "repos/$repo/releases?per_page=100" --jq '.[] | select(.draft == false and .prerelease == false) | .tag_name'
if ($LASTEXITCODE) { throw 'Cannot determine the latest release.' }
foreach ($other in $tags) {
    if ($other -match '^v([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\z' -and [version]$Matches[1] -gt $version) {
        throw 'Refusing to roll the stable channel back.'
    }
}

$release = Get-ApprovedRelease
if ($release.draft) {
    gh api --method PATCH "repos/$repo/releases/$releaseId" -F draft=false -f make_latest=true --silent
    if ($LASTEXITCODE) { throw 'Release publication failed.' }
}
if ((Get-ApprovedRelease).draft) { throw 'Release is still a draft.' }

$output = New-Item -ItemType Directory -Path $Destination
foreach ($arch in 'arm64', 'x64') {
    $file = Join-Path $temp "windows-drivers-stable-$arch.msi"
    $copy = Copy-Item -LiteralPath $file -Destination $output.FullName -PassThru
    if ((Get-FileHash -LiteralPath $copy.FullName -Algorithm SHA256).Hash -ne $record[$arch]) {
        throw 'Pages asset differs from the verified release.'
    }
}
Set-Content -LiteralPath (Join-Path $output.FullName 'SHA256SUMS') -Value $checksums -Encoding ascii
