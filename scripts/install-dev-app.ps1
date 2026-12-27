# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Install one trusted, unpackaged WinUI build for this developer.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Source,
    [switch]$VerifyOnly,
    [switch]$RequireFirefoxModule,
    [switch]$AppOnly
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Run this on Windows.' }
$sourcePath = (Get-Item -LiteralPath $Source).FullName
$root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'RefineID\Development'
$current = Join-Path $root 'Desktop'
$next = Join-Path $root 'Incoming'
$previous = Join-Path $root 'Previous'
$manifest = '.refineid-build'
$required = 'RefineID.exe', 'RefineID.dll', 'RefineID.pri', 'refineid_rapp_ffi.dll', 'refineid_settings_ffi.dll'
if ($root.StartsWith($sourcePath + '\', [StringComparison]::OrdinalIgnoreCase) -or
    $sourcePath.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Build outside the installation directory.'
}
foreach ($file in $required) {
    if (-not (Test-Path -LiteralPath (Join-Path $sourcePath $file) -PathType Leaf)) {
        throw "Missing $file. Select an unpackaged RefineID build."
    }
}
$deps = Get-Content -LiteralPath (Join-Path $sourcePath 'RefineID.deps.json') -Raw | ConvertFrom-Json
$cpu = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture
if ($deps.runtimeTarget.name -notlike "*/win-$cpu") { throw "Expected a native Windows $cpu build." }

if ($AppOnly) {
    if ($VerifyOnly -or $RequireFirefoxModule) { throw 'App-only deployment cannot verify a live test.' }
    Write-Warning 'App only. Drivers and running processes are unverified. Do not use for hardware acceptance.'
} else {
    $version = [version](Get-Item -LiteralPath (Join-Path $sourcePath 'RefineID.dll')).VersionInfo.FileVersion
    $package = Join-Path (Split-Path $sourcePath) "RefineID.CardDriver-$version-$cpu.msi"
    if (!(Test-Path -LiteralPath $package -PathType Leaf)) {
        throw "Missing $version MSI next to the desktop folder. Run scripts/build-dev.ps1 for live testing."
    }
    & "$PSScriptRoot/check-dev-drivers.ps1" -Package $package -RequireFirefoxModule:$RequireFirefoxModule
}

function Assert-PlainDirectory([string]$Path) {
    $dir = Get-Item -LiteralPath $Path -Force
    if ($dir.FullName -ne [IO.Path]::GetFullPath($Path)) { throw 'Unexpected build path.' }
    if (-not $dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Development builds require a regular directory.'
    }
}

# The manifest covers every file. An added document, changed binary or link
# stops retirement. Never use a manifest entry as a path for deletion.
function Get-Inventory([string]$Directory) {
    Assert-PlainDirectory $Directory
    Get-ChildItem -LiteralPath $Directory -Force -Recurse | Sort-Object FullName | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link in build.' }
        $relative = [IO.Path]::GetRelativePath($Directory, $_.FullName)
        if (-not $_.PSIsContainer -and $relative -ne $manifest) {
            if ($_.Extension -notin '.dll','.exe','.pdb','.json','.png','.ico','.pri','.xbf','.mui','.winmd','.html') {
                throw 'Expected a clean deployment folder containing only app files.'
            }
            "$((Get-FileHash -LiteralPath $_.FullName).Hash) $relative"
        }
    }
}

function Assert-ManagedBuild([string]$Directory) {
    $actual = @(Get-Inventory $Directory)
    $expected = Get-Content -LiteralPath (Join-Path $Directory $manifest)
    if (-not $actual.Count -or (Compare-Object $actual $expected -CaseSensitive)) {
        throw 'Development folder changed. Move any personal files out before updating.'
    }
}

function Remove-PreviousBuild {
    if (Test-Path -LiteralPath $previous) {
        Assert-ManagedBuild $previous
        Remove-Item -LiteralPath $previous -Recurse -Force
    }
}

foreach ($path in @((Split-Path $root), $root)) {
    if (-not (Test-Path -LiteralPath $path)) { New-Item -ItemType Directory -Path $path | Out-Null }
    Assert-PlainDirectory $path
}
$lock = [IO.File]::Open((Join-Path $root 'update.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
try {
    $exe = Join-Path $current 'RefineID.exe'
    $inventory = @(Get-Inventory $sourcePath)
    if ($VerifyOnly) {
        Assert-ManagedBuild $current
        if (Compare-Object $inventory @(Get-Inventory $current) -CaseSensitive) {
            throw 'The installed desktop differs from the intended build.'
        }
        $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
        $running = @(Get-Process RefineID -ErrorAction SilentlyContinue | Where-Object SessionId -EQ $session)
        if ($running.Count -ne 1 -or $running[0].Path -ne $exe) {
            throw 'Expected only the managed development app running in this session.'
        }
        $modules = @($running[0].Modules | Where-Object ModuleName -In $required)
        foreach ($name in 'RefineID.exe', 'RefineID.dll') {
            if ($name -notin $modules.ModuleName) { throw "The desktop has not loaded $name." }
        }
        foreach ($module in $modules) {
            $file = Join-Path $current $module.ModuleName
            if ($module.FileName -ne $file -or ![RefineID.LoadedImage]::Matches($running[0].Id, $module.BaseAddress, $file)) {
                throw "The running desktop has a different $($module.ModuleName)."
            }
        }
        Write-Host "Verified running desktop $version against all $($inventory.Count) source files."
        return
    }

    if ((Test-Path -LiteralPath $previous) -and -not (Test-Path -LiteralPath $current)) {
        Assert-ManagedBuild $previous
        Move-Item -LiteralPath $previous -Destination $current
    }
    Remove-PreviousBuild
    if (Test-Path -LiteralPath $current) { Assert-ManagedBuild $current }
    if (Test-Path -LiteralPath $next) {
        Assert-ManagedBuild $next
        Remove-Item -LiteralPath $next -Recurse -Force
    }
    if (Test-Path -LiteralPath (Join-Path $sourcePath $manifest)) { throw 'Use the original build as input.' }
    Copy-Item -LiteralPath $sourcePath -Destination $next -Recurse -Force
    $inventory | Set-Content -LiteralPath (Join-Path $next $manifest)
    Assert-ManagedBuild $next
    $closeTimeout = [TimeSpan]::FromSeconds(10)
    foreach ($app in Get-Process -Name RefineID -ErrorAction SilentlyContinue) {
        if ($app.Path -eq $exe -and -not ($app.CloseMainWindow() -and $app.WaitForExit([int]$closeTimeout.TotalMilliseconds))) {
            throw 'The development app is still busy. Finish the operation before updating.'
        }
    }
    if (Test-Path -LiteralPath $current) {
        Assert-ManagedBuild $current
        Move-Item -LiteralPath $current -Destination $previous
    }
    try {
        Move-Item -LiteralPath $next -Destination $current
    } catch {
        if (Test-Path -LiteralPath $previous) { Move-Item -LiteralPath $previous -Destination $current }
        throw
    }
    Remove-PreviousBuild
    Assert-ManagedBuild $current
    $exe
} finally {
    $lock.Dispose()
}
