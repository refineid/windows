# Copyright 2027 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$Destination,
    [Parameter(Mandatory)][long]$BuildTicks
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/store-package.ps1"
$identity = Get-StoreIdentity
$version = Get-StoreVersion ([datetime]::new($BuildTicks, [DateTimeKind]::Utc))
$work = [IO.Directory]::CreateTempSubdirectory('refineid-bundle-')
try {
    $parts = $work.CreateSubdirectory('packages')
    $hashes = @{}
    foreach ($arch in 'arm64', 'x64') {
        $name = "RefineID_${version}_$arch.msix"
        $upload = Join-Path $Source "$arch/${name}upload"
        Assert-StoreUpload -Upload $upload -Architecture $arch -Version $version -Identity $identity -MiddlewarePreview
        $zip = [IO.Compression.ZipFile]::OpenRead($upload)
        try {
            $file = Join-Path $parts.FullName $name
            [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry($name), $file)
            $hashes[$name] = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
        } finally { $zip.Dispose() }
    }

    $sdk = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
    $tool = Get-ChildItem "$sdk/10.*/x64/makeappx.exe" -File |
        Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
    if (!$tool) { throw 'Windows SDK MakeAppx is required.' }
    $stem = "RefineID_MiddlewarePreview_$version"
    $bundle = Join-Path $work.FullName "$stem.msixbundle"
    & $tool.FullName bundle /bv $version.ToString() /d $parts.FullName /p $bundle
    if ($LASTEXITCODE) { throw 'MakeAppx bundle failed.' }

    $zip = [IO.Compression.ZipFile]::OpenRead($bundle)
    try {
        $manifest = [xml]::new()
        $stream = $zip.GetEntry('AppxMetadata/AppxBundleManifest.xml').Open()
        try { $manifest.Load($stream) } finally { $stream.Dispose() }
        $id = $manifest.Bundle.Identity
        $packages = @($manifest.Bundle.Packages.Package)
        if ($id.Name -cne $identity.name -or $id.Publisher -cne $identity.publisher -or
            $id.Version -cne $version.ToString() -or $packages.Count -ne 2 -or
            @($zip.Entries | Where-Object FullName -like '*.msix').Count -ne 2) {
            throw 'Unexpected bundle identity or package count.'
        }
        foreach ($arch in 'arm64', 'x64') {
            $name = "RefineID_${version}_$arch.msix"
            $item = @($packages | Where-Object Architecture -ceq $arch)
            if ($item.Count -ne 1 -or $item[0].FileName -cne $name -or
                $item[0].Type -cne 'application' -or $item[0].Version -cne $version.ToString()) {
                throw "Unexpected bundle entry for $arch."
            }
            $stream = $zip.GetEntry($name).Open()
            try {
                if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -cne $hashes[$name]) {
                    throw "Bundle changed the checked $arch package."
                }
            } finally { $stream.Dispose() }
        }
    } finally { $zip.Dispose() }

    $out = New-Item -ItemType Directory -Path $Destination
    $path = Join-Path $out.FullName "$stem.msixupload"
    $zip = [IO.Compression.ZipFile]::Open($path, [IO.Compression.ZipArchiveMode]::Create)
    try {
        $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $bundle, "$stem.msixbundle")
    } finally { $zip.Dispose() }
    Get-FileHash -LiteralPath $path
} finally {
    $work.Delete($true)
}
