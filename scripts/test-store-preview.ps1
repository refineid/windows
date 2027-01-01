# Copyright 2027 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/app-package.ps1"

# The managed assembly is a portable PE fixture. Only the machine field
# matters to this packaging check. Never load or execute the changed bytes.
$fixture = [IO.File]::ReadAllBytes([System.IO.Compression.ZipArchive].Assembly.Location)
$offset = [BitConverter]::ToInt32($fixture, 60) + 4
function Test-PackageCase([string]$Arch, [bool]$Preview, [string[]]$Extra, [string]$Failure, [string]$Wrong = '') {
    $buffer = [IO.MemoryStream]::new()
    try {
        $writer = [IO.Compression.ZipArchive]::new($buffer, 'Create', $true)
        try {
            $xml = $writer.CreateEntry('AppxManifest.xml').Open()
            try {
                $xml.Write([Text.Encoding]::UTF8.GetBytes("<Package><Identity ProcessorArchitecture='$Arch' Version='27.1.1.0'/></Package>"))
            } finally { $xml.Dispose() }
            foreach ($name in @('RefineID.exe','refineid_rapp_ffi.dll','refineid_settings_ffi.dll') + $Extra) {
                $machine = if (($Arch -eq 'x64') -xor ($name -eq $Wrong)) { 0x8664 } else { 0xaa64 }
                [BitConverter]::GetBytes([uint16]$machine).CopyTo($fixture, $offset)
                $entry = $writer.CreateEntry($name).Open()
                try { $entry.Write($fixture) } finally { $entry.Dispose() }
            }
        } finally { $writer.Dispose() }
        $buffer.Position = 0
        $reader = [IO.Compression.ZipArchive]::new($buffer, 'Read')
        try {
            Assert-AppPackage -Zip $reader -Arch $Arch -MiddlewarePreview:$Preview
            if ($Failure) { throw "Accepted an invalid package. Expected $Failure" }
        } catch {
            if (!$Failure -or !$_.Exception.Message.StartsWith($Failure)) { throw }
        } finally { $reader.Dispose() }
    } finally { $buffer.Dispose() }
}

$files = @('refineid_minidriver.dll','refineid_pkcs11.dll','refineid-agent.exe')
foreach ($arch in 'arm64', 'x64') {
    Test-PackageCase $arch $false @() ''
    Test-PackageCase $arch $true $files ''
    Test-PackageCase $arch $false $files 'Unexpected middleware'
    foreach ($file in $files) {
        Test-PackageCase $arch $true ($files -ne $file) "Missing $file"
        Test-PackageCase $arch $true $files "Wrong architecture in $file" $file
    }
    Test-PackageCase $arch $true ($files + 'sub/refineid-agent.exe') 'Unexpected middleware'
    Test-PackageCase $arch $true ($files + 'REFINEID-AGENT.EXE') 'Duplicate app'
    foreach ($ext in 'msi','sys','inf','cat') {
        Test-PackageCase $arch $true ($files + "setup.$ext") 'Installer or driver'
    }
}
Write-Host 'Store package checks passed for both architectures.'
