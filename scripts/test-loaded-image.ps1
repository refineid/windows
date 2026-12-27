# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/loaded-image.ps1"

# Simulate MSI replacing a DLL while a browser still has the old file mapped.
$scratch = [IO.Directory]::CreateTempSubdirectory("refineid-swap-test-")
$path = Join-Path $scratch.FullName 'module.bin'
$aside = Join-Path $scratch.FullName 'old.bin'
$longer = "$path.old"
$file = $memory = $view = $null
try {
    [IO.File]::WriteAllText($path, 'first')
    $file = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite,Delete')
    $memory = [IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile(
        $file, [NullString]::Value, 0, 'Read', 'None', $true)
    $view = $memory.CreateViewAccessor(0, 0, 'Read')
    $address = $view.SafeMemoryMappedViewHandle.DangerousGetHandle()
    if (![RefineID.LoadedImage]::Matches($PID, $address, $path)) { throw 'Missed mapped file.' }
    [IO.File]::Move($path, $aside)
    [IO.File]::WriteAllText($path, 'other')
    if ([RefineID.LoadedImage]::Matches($PID, $address, $path)) { throw 'Accepted a stale mapping.' }
    if (![RefineID.LoadedImage]::Matches($PID, $address, $aside)) { throw 'Lost renamed file.' }
    [IO.File]::Move($aside, $longer)
    if ([RefineID.LoadedImage]::Matches($PID, $address, $path)) { throw 'Accepted a path prefix.' }
    if (![RefineID.LoadedImage]::Matches($PID, $address, $longer)) { throw 'Lost longer path.' }
} finally {
    if ($view) { $view.Dispose() }
    if ($memory) { $memory.Dispose() }
    if ($file) { $file.Dispose() }
    [IO.File]::Delete($path)
    [IO.File]::Delete($aside)
    [IO.File]::Delete($longer)
    $scratch.Delete()
}
