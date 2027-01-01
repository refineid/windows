# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
Set-StrictMode -Version Latest
. "$PSScriptRoot/app-package.ps1"

function Get-StoreIdentity {
    $id = $env:REFINEID_STORE_IDENTITY | ConvertFrom-Json -AsHashtable
    foreach ($key in 'name', 'publisher', 'publisherDisplayName') {
        $value = $id[$key]
        if ($value -isnot [string] -or !$value.Trim() -or $value -cne $value.Trim()) {
            throw "Missing or malformed Store identity field $key."
        }
    }
    if ($id.name -notmatch '^[A-Za-z0-9.-]{3,50}\z' -or
        $id.publisher -cnotmatch '^CN=[A-Fa-f0-9]{8}-(?:[A-Fa-f0-9]{4}-){3}[A-Fa-f0-9]{12}\z') {
        throw 'Expected the Partner Center package name and publisher.'
    }
    return $id
}

function Get-StoreVersion([datetime]$Stamp) {
    # Store reserves the last component. Match the app's UTC CalVer.
    return [version]::new(($Stamp.Year - 2000), $Stamp.Month, $Stamp.Day, 0)
}

function Assert-StoreUpload {
    param(
        [Parameter(Mandatory)][string]$Upload,
        [Parameter(Mandatory)][ValidateSet('x64','arm64')][string]$Architecture,
        [Parameter(Mandatory)][version]$Version,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Identity,
        [switch]$MiddlewarePreview
    )

    # The SDK generates two MSIX files. The one inside the upload is what
    # Partner Center will see. Never infer its identity from the test copy.
    $stem = "RefineID_${Version}_$Architecture"
    $archive = [IO.Compression.ZipFile]::OpenRead($Upload)
    try {
        if ([IO.Path]::GetFileName($Upload) -cne "$stem.msixupload" -or
            $archive.Entries.Count -ne 1 -or $archive.Entries[0].FullName -cne "$stem.msix") {
            throw 'Unexpected Store upload name or contents.'
        }
        $stream = $archive.Entries[0].Open()
        try {
            $msix = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Read)
            try {
                $manifest = Assert-AppPackage -Zip $msix -Arch $Architecture -MiddlewarePreview:$MiddlewarePreview -PassThru
            } finally { $msix.Dispose() }
        } finally { $stream.Dispose() }
    } finally { $archive.Dispose() }

    $package = $manifest.Package
    if ($package.NamespaceURI -cne 'http://schemas.microsoft.com/appx/manifest/foundation/windows10' -or
        $package.Identity.Name -cne $Identity.name -or
        $package.Identity.Publisher -cne $Identity.publisher -or
        $package.Properties.PublisherDisplayName -cne $Identity.publisherDisplayName) {
        throw 'Embedded manifest differs from the reserved Store identity.'
    }
    if ($package.Identity.Version -cne $Version.ToString() -or
        $package.Identity.ProcessorArchitecture -cne $Architecture) {
        throw 'Embedded manifest does not match the build stamp and architecture.'
    }
}
