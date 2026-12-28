# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/loaded-image.ps1"
. "$PSScriptRoot/publish-dev-desktop.ps1"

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

# Exercise the same publication step as the desktop installer. A locked
# launcher must leave the entire checked build available for a retry.
$scratch = [IO.Directory]::CreateTempSubdirectory("refineid-desktop-test-")
$stage = Join-Path $scratch.FullName 'Incoming'
$installed = Join-Path $scratch.FullName 'Desktop'
$files = 'refineid.exe', 'RefineID.dll', 'nested\module.dll'
try {
    [void][IO.Directory]::CreateDirectory((Join-Path $stage 'nested'))
    [IO.File]::Copy((Join-Path $PSHOME 'pwsh.exe'), (Join-Path $stage 'refineid.exe'))
    [IO.File]::Copy((Join-Path $PSHOME 'pwsh.dll'), (Join-Path $stage 'RefineID.dll'))
    [IO.File]::WriteAllText((Join-Path $stage 'nested\module.dll'), 'nested')
    Get-Inventory $stage | Set-Content -LiteralPath (Join-Path $stage $manifest)

    # Simulate termination mid-move and refuse to touch unexpected content.
    [void][IO.Directory]::CreateDirectory($installed)
    foreach ($name in $manifest, 'RefineID.dll') {
        [IO.File]::Move((Join-Path $stage $name), (Join-Path $installed $name))
    }
    $extra = Join-Path $installed 'extra.json'
    [IO.File]::WriteAllText($extra, 'keep')
    try {
        Undo-DesktopPublication $stage $installed
        throw 'Accepted modified partial install.'
    } catch {
        if ($_.Exception.Message -notlike 'Interrupted desktop build changed*') { throw }
    }
    if ([IO.File]::ReadAllText($extra) -cne 'keep') { throw 'Unexpected content changed.' }
    [IO.File]::Delete($extra)
    Undo-DesktopPublication $stage $installed
    Assert-ManagedBuild $stage
    if (Test-Path -LiteralPath $installed) { throw 'Failed to recover interrupted install.' }

    $lock = [IO.File]::Open((Join-Path $stage 'RefineID.exe'), 'Open', 'Read', 'None')
    try {
        Publish-DevDesktop $stage $installed
        throw 'Published a locked launcher.'
    } catch [IO.IOException] {
        if (Test-Path -LiteralPath $installed) { throw 'Left a partial installation.' }
    } finally { $lock.Dispose() }
    Assert-ManagedBuild $stage

    Publish-DevDesktop $stage $installed
    foreach ($name in $files) {
        $path = Join-Path $installed $name
        $memory = [IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile(
            $path, 'Open', [NullString]::Value, 0, 'Read')
        try {
            $view = $memory.CreateViewAccessor(0, 0, 'Read')
            try {
                $address = $view.SafeMemoryMappedViewHandle.DangerousGetHandle()
                if (![RefineID.LoadedImage]::Matches($PID, $address, $path)) {
                    throw "First mapping did not use the installed path for $name."
                }
            } finally { $view.Dispose() }
        } finally { $memory.Dispose() }
    }
    Assert-ManagedBuild $installed
    if (Test-Path -LiteralPath $stage) { throw 'Left a staging directory.' }
    # A deferred cleanup may remove only the empty staging skeleton.
    $empty = Join-Path $stage 'nested'
    [void][IO.Directory]::CreateDirectory($empty)
    $extra = Join-Path $stage 'extra.json'
    [IO.File]::WriteAllText($extra, 'keep')
    try {
        Remove-EmptyDesktop $stage $installed
        throw 'Accepted unexpected file.'
    } catch {
        if ($_.Exception.Message -notlike 'Development builds require a regular directory*') { throw }
    }
    if (![IO.Directory]::Exists($empty)) { throw 'Partially removed unexpected tree.' }
    [IO.File]::Delete($extra)
    Remove-EmptyDesktop $stage $installed
} finally {
    foreach ($directory in $stage, $installed) {
        if (![IO.Directory]::Exists($directory)) { continue }
        foreach ($name in $files + $manifest + 'extra.json') {
            $path = Join-Path $directory $name
            if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) }
        }
        $nested = Join-Path $directory 'nested'
        if ([IO.Directory]::Exists($nested)) { [IO.Directory]::Delete($nested) }
        [IO.Directory]::Delete($directory)
    }
    $scratch.Delete()
}
