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
. "$PSScriptRoot/dev-build-cache.ps1"
$sourcePath = (Get-Item -LiteralPath $Source).FullName
$root = $devRoot
$current = Join-Path $root 'Desktop'
$next = Join-Path $root 'Incoming'
$previous = Join-Path $root 'Previous'
if ($root.StartsWith($sourcePath + '\', [StringComparison]::OrdinalIgnoreCase) -or
    $sourcePath.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Build outside the installation directory.'
}
$cpu = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture

if ($AppOnly) {
    if ($VerifyOnly -or $RequireFirefoxModule) { throw 'App-only deployment cannot verify a live test.' }
    Write-Warning 'App only. Drivers and running processes are unverified. Do not use for hardware acceptance.'
}

function Remove-PreviousBuild {
    if (Test-Path -LiteralPath $previous) {
        Assert-ManagedBuild $previous
        Remove-Item -LiteralPath $previous -Recurse -Force
    }
}

$lock = Open-DevUpdateLock $root
try {
    Assert-NativeDesktop $sourcePath $cpu
    $version = $null
    if (!$AppOnly) {
        $version = [version](Get-Item -LiteralPath (Join-Path $sourcePath 'RefineID.dll')).VersionInfo.FileVersion
        $package = Join-Path (Split-Path $sourcePath) "RefineID.CardDriver-$version-$cpu.msi"
        if (!(Test-Path -LiteralPath $package -PathType Leaf)) {
            throw "Missing $version MSI next to the desktop folder. Run scripts/build-dev.ps1 for live testing."
        }
        $driver = & "$PSScriptRoot/check-dev-drivers.ps1" -Package $package -RequireFirefoxModule:$RequireFirefoxModule -PassThru
    }
    $exe = Join-Path $current 'RefineID.exe'
    $inventory = @(Get-Inventory $sourcePath)
    Assert-DevBuildSource (Split-Path $sourcePath)
    if ($VerifyOnly) {
        Assert-ManagedBuild $current
        Assert-NativeDesktop $current $cpu $version
        if (Compare-Object $inventory @(Get-Inventory $current) -CaseSensitive) {
            throw 'The installed desktop differs from the intended build.'
        }
        $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
        $running = @(Get-Process RefineID -ErrorAction SilentlyContinue | Where-Object SessionId -EQ $session)
        if ($running.Count -ne 1 -or $running[0].Path -ne $exe) {
            throw 'Expected only the managed development app running in this session.'
        }
        $modules = @($running[0].Modules | Where-Object ModuleName -In $desktopFiles)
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

    Undo-DesktopPublication $next $current
    if ((Test-Path -LiteralPath $previous) -and -not (Test-Path -LiteralPath $current)) {
        Assert-ManagedBuild $previous
        Move-Item -LiteralPath $previous -Destination $current
    }
    if (Test-Path -LiteralPath $current) { Assert-ManagedBuild $current }
    if (Test-Path -LiteralPath $next) {
        if (Test-Path -LiteralPath (Join-Path $next $manifest)) {
            Assert-ManagedBuild $next
            Remove-Item -LiteralPath $next -Recurse -Force
        } else {
            Remove-EmptyDesktop $next $current
        }
    }
    Remove-PreviousBuild
    if (Test-Path -LiteralPath (Join-Path $sourcePath $manifest)) { throw 'Use the original build as input.' }
    Copy-Item -LiteralPath $sourcePath -Destination $next -Recurse -Force
    $inventory | Set-Content -LiteralPath (Join-Path $next $manifest)
    Assert-ManagedBuild $next
    Assert-NativeDesktop $next $cpu $version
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
        Publish-DevDesktop $next $current
        try {
            Assert-ManagedBuild $current
            Assert-NativeDesktop $current $cpu $version
        } catch {
            # Keep unexpected files for inspection and allow the previous
            # verified desktop to return to its original location.
            [IO.Directory]::Move($current, (Join-Path $root "Unverified-$([guid]::NewGuid())"))
            throw
        }
    } catch {
        if ((Test-Path -LiteralPath $previous) -and !(Test-Path -LiteralPath $current)) {
            Move-Item -LiteralPath $previous -Destination $current
        }
        throw
    }
    Remove-PreviousBuild
    if (!$AppOnly) {
        # The matching drivers and published desktop have both passed. Keep
        # the update lock through retirement so another install cannot race it.
        try {
            Save-DevPair $current $driver.Hashes
            $version = Get-PairedDevVersion $current $driver.Paths
        } catch {
            Write-Warning 'Cannot confirm the installed pair for cleanup. Retry the paired install.'
            return $exe
        }
        # A transfer is retired by its sender. The target needs no Git checkout.
        if (!(Test-Path -LiteralPath "$(Split-Path $sourcePath)$transferName")) {
            try { Invoke-DevBuildCleanup -Repository $PSScriptRoot -Installed $version -Clean }
            catch { Write-Warning 'Temporary build cleanup deferred to housekeeping.' }
        }
    }
    $exe
} finally {
    $lock.Dispose()
}
