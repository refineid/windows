# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3

. "$PSScriptRoot/../packaging/windows/driver-package.ps1"
. "$PSScriptRoot/loaded-image.ps1"

function Get-DevDriverPaths {
    $folder = Join-Path $env:ProgramFiles 'RefineID'
    @{
        'refineid-agent.exe' = Join-Path $folder 'refineid-agent.exe'
        'refineid_pkcs11.dll' = Join-Path $folder 'refineid_pkcs11.dll'
        'refineid_minidriver.dll' = Join-Path ([Environment]::SystemDirectory) 'refineid_minidriver.dll'
    }
}

# Check the native development package before asking for elevation. The
# caller must already trust its source. These builds are unsigned.
function Read-DevDriverPackage([string]$Package) {
    if (!$IsWindows) { throw 'Run this on Windows.' }
    $cpu = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    if ([Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString() -ne $cpu) {
        throw 'Use native PowerShell for this machine.'
    }
    $msi = Get-Item -LiteralPath $Package
    if ($msi.Name -notmatch "^RefineID\.CardDriver-([0-9.]+)-$cpu\.msi\z") {
        throw "Expected a native $cpu RefineID driver package."
    }
    $version = [version]$Matches[1]

    $paths = Get-DevDriverPaths
    $expected = @{}
    $images = @(Get-DriverPayload $msi.FullName $cpu $version -Nightly)
    try {
        if ($images.Count -ne $paths.Count) { throw 'Incomplete MSI payload.' }
        foreach ($image in $images) {
            $name = [IO.Path]::GetFileName($image)
            $file = $paths[$name]
            if (!$file -or $expected.ContainsKey($name)) { throw "Unexpected driver file $name." }
            $expected[$name] = (Get-FileHash -LiteralPath $image).Hash
        }
    } finally {
        $scratch = if ($images.Count) { [IO.DirectoryInfo]::new((Split-Path $images[0])) }
        if ($scratch -and $scratch.Parent.FullName -eq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetTempPath()) -and
            $scratch.Name.StartsWith('refineid-inspect-') -and !($scratch.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Remove-Item -LiteralPath $scratch.FullName -Force -Recurse
        }
    }
    [pscustomobject]@{
        File = $msi.FullName
        Architecture = $cpu
        Version = $version
        Paths = $paths
        Hashes = $expected
    }
}

function Assert-DevDriverFiles($Driver) {
    foreach ($name in $Driver.Paths.Keys) {
        if ($Driver.Hashes[$name] -cne (Get-FileHash -LiteralPath $Driver.Paths[$name]).Hash) {
            throw "$name differs from $($Driver.Version). Install the matching $($Driver.Architecture) MSI before testing."
        }
    }
}
