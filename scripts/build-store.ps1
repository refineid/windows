# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('x64', 'arm64')][string]$Architecture,
    [Parameter(Mandatory)][long]$BuildTicks,
    [Parameter(Mandatory)][string]$Destination,
    [switch]$MiddlewarePreview
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/store-package.ps1"
$identity = Get-StoreIdentity
$arch = $Architecture.ToLowerInvariant()
$stamp = [datetime]::new($BuildTicks, [DateTimeKind]::Utc)
$version = Get-StoreVersion $stamp
$project = Join-Path (Split-Path -Parent $PSScriptRoot) 'apps/RefineID-winui'
$work = [IO.Directory]::CreateTempSubdirectory('refineid-store-').FullName
try {
    $manifest = Join-Path $work 'Package.appxmanifest'
    $xml = [xml]::new()
    $xml.Load("$project/Package.appxmanifest")
    $xml.Package.Identity.Name = $identity.name
    $xml.Package.Identity.Publisher = $identity.publisher
    $xml.Package.Properties.PublisherDisplayName = $identity.publisherDisplayName
    $xml.Save($manifest)

    # Give each packaging pass a fresh intermediate directory. A previous SDK
    # StoreUpload can survive even when the standalone MSIX has been rebuilt.
    $build = @(
        "$project/RefineID.csproj", '-c', 'Release', '--no-incremental',
        "-p:Platform=$arch", "-p:RefineIdBuildTicks=$BuildTicks",
        "-p:IntermediateOutputPath=$work\obj\", "-p:OutputPath=$work\bin\",
        "-p:CustomAfterMicrosoftCommonProps=$PSScriptRoot\store.targets",
        "-p:RefineIdStoreManifest=$manifest", "-p:AppxPackageDir=$work\packages\",
        '-p:RefineIdStoreBuild=true', '-p:GenerateAppxPackageOnBuild=true',
        '-p:AppxPackageSigningEnabled=false', '-p:UapAppxPackageBuildMode=StoreUpload',
        '-p:AppxBundle=Never', '-p:AppxSymbolPackageEnabled=false',
        '-p:DebugType=none', '-p:DebugSymbols=false'
    )
    if ($MiddlewarePreview) { $build += '-p:RefineIdMiddlewarePreview=true' }
    dotnet build @build
    if ($LASTEXITCODE) { throw 'Store build failed.' }

    $uploads = @(Get-ChildItem -LiteralPath "$work/packages" -Recurse -File -Filter '*.msixupload')
    if ($uploads.Count -ne 1) { throw 'Expected a single Store upload.' }
    $upload = $uploads[0]
    Assert-StoreUpload -Upload $upload.FullName -Architecture $arch -Version $version -Identity $identity -MiddlewarePreview:$MiddlewarePreview
    $directory = New-Item -ItemType Directory -Path $Destination
    Copy-Item -LiteralPath $upload.FullName -Destination $directory.FullName
    Get-FileHash -LiteralPath (Join-Path $directory.FullName $upload.Name) |
        ForEach-Object { "$($_.Hash.ToLowerInvariant())  $($upload.Name)" } |
        Set-Content -LiteralPath (Join-Path $directory.FullName 'SHA256SUMS') -Encoding ascii
} finally {
    # Never remove the destination, the checkout or a caller-provided path.
    $scratch = Get-Item -LiteralPath $work
    if ($scratch.Parent.FullName -ne (Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName.TrimEnd('\') -or
        $scratch.Name -notlike 'refineid-store-*' -or $scratch.LinkType) {
        throw 'Unexpected Store scratch directory.'
    }
    Remove-Item -LiteralPath $scratch.FullName -Recurse -Force
}
Write-Host "Verified Store package $arch $version."
