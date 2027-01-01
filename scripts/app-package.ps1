# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
function Assert-AppPackage {
    param(
        [Parameter(Mandatory)][IO.Compression.ZipArchive]$Zip,
        [Parameter(Mandatory)][ValidateSet('x64','arm64')][string]$Arch,
        [switch]$PassThru,
        [switch]$MiddlewarePreview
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
    $required = @('RefineID.exe', 'refineid_rapp_ffi.dll', 'refineid_settings_ffi.dll')
    $middleware = @('refineid_minidriver.dll', 'refineid_pkcs11.dll', 'refineid-agent.exe')
    foreach ($item in $Zip.Entries) {
        $leaf = ($item.FullName -split '[/\\]')[-1]
        if ($leaf -match '\.(msi|inf|cat|sys)$') { throw 'Installer or driver file in MSIX.' }
        if ($leaf -in $middleware -and (!$MiddlewarePreview -or $item.FullName -cnotin $middleware)) {
            throw 'Unexpected middleware payload in MSIX.'
        }
    }
    if ($MiddlewarePreview) { $required += $middleware }
    foreach ($name in $required) {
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
    if ($PassThru) { return $manifest }
}
