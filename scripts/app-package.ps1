# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
function Assert-AppPackage {
    param(
        [Parameter(Mandatory)][IO.Compression.ZipArchive]$Zip,
        [Parameter(Mandatory)][ValidateSet('x64','arm64')][string]$Arch,
        [switch]$PassThru
    )

    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Zip.Entries) {
        if (!$names.Add($item.FullName)) { throw 'Duplicate app package entry.' }
    }
    $manifest = [xml]::new()
    $stream = $Zip.GetEntry('AppxManifest.xml').Open()
    try { $manifest.Load($stream) } finally { $stream.Dispose() }
    $identity = $manifest.Package.Identity
    if ($identity.ProcessorArchitecture -ne $Arch -or ([version]$identity.Version).Revision -ne 0 `
        -or $identity.Version -eq '1.0.0.0') {
        throw 'Unexpected app architecture or Store version.'
    }
    foreach ($name in 'RefineID.exe', 'refineid_rapp_ffi.dll', 'refineid_settings_ffi.dll') {
        $entry = $Zip.GetEntry($name)
        if (!$entry -or !$entry.Length) { throw "Missing $name in MSIX." }
        $image = [IO.MemoryStream]::new()
        try {
            $stream = $entry.Open()
            try { $stream.CopyTo($image) } finally { $stream.Dispose() }
            $image.Position = 0
            $pe = [System.Reflection.PortableExecutable.PEReader]::new($image)
            try {
                $expected = if ($Arch -eq 'x64') { 'Amd64' } else { 'Arm64' }
                if ($pe.PEHeaders.CoffHeader.Machine.ToString() -ne $expected) {
                    throw "Wrong architecture in $name."
                }
            } finally { $pe.Dispose() }
        } finally { $image.Dispose() }
    }
    if ($Zip.Entries.Name -match '^(refineid_minidriver\.dll|refineid_pkcs11\.dll|refineid-agent\.exe|.*\.msi)$') {
        throw 'Driver payload in the app package.'
    }
    if ($PassThru) { return $manifest }
}
