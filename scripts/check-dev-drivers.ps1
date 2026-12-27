# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Compare the current desktop session to one trusted development MSI. Never install it.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Package,
    [switch]$RequireFirefoxModule
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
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
. "$PSScriptRoot/../packaging/windows/driver-package.ps1"

. "$PSScriptRoot/loaded-image.ps1"

$folder = Join-Path $env:ProgramFiles 'RefineID'
$agent = 'refineid-agent.exe'
$pkcs = 'refineid_pkcs11.dll'
$paths = @{
    $agent = Join-Path $folder $agent
    $pkcs = Join-Path $folder $pkcs
    'refineid_minidriver.dll' = Join-Path ([Environment]::SystemDirectory) 'refineid_minidriver.dll'
}
$expected = @{}
$images = @(Get-DriverPayload $msi.FullName $cpu $version -Nightly)
try {
    if ($images.Count -ne $paths.Count) { throw 'Incomplete MSI payload.' }
    foreach ($image in $images) {
        $name = [IO.Path]::GetFileName($image)
        $file = $paths[$name]
        if (!$file -or $expected.ContainsKey($name)) { throw "Unexpected driver file $name." }
        $expected[$name] = (Get-FileHash -LiteralPath $image).Hash
        if ($expected[$name] -cne (Get-FileHash -LiteralPath $file).Hash) {
            throw "$name differs from $version. Install the matching $cpu MSI before testing."
        }
    }
} finally {
    $scratch = if ($images.Count) { [IO.DirectoryInfo]::new((Split-Path $images[0])) }
    if ($scratch -and $scratch.Parent.FullName -eq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetTempPath()) -and
        $scratch.Name.StartsWith('refineid-inspect-') -and !($scratch.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Remove-Item -LiteralPath $scratch.FullName -Force -Recurse
    }
}

$session = [Diagnostics.Process]::GetCurrentProcess().SessionId
$watchers = 0
$firefox = $false
foreach ($process in Get-Process -Name refineid-agent,RefineID,firefox,msedge,chrome -ErrorAction SilentlyContinue) {
    if ($process.SessionId -ne $session -or $process.HasExited) { continue }
    try {
        $modules = $process.Modules
        if (!$modules.Count) { throw 'No readable modules.' }
    } catch {
        if ($process.HasExited) { continue }
        throw "Cannot inspect $($process.ProcessName) (PID $($process.Id)). $($_.Exception.Message) Retry when it is ready."
    }
    foreach ($module in $modules) {
        $name = $module.ModuleName
        if (!$paths.ContainsKey($name)) { continue }
        if ($module.FileName -ne $paths[$name] -or !([RefineID.LoadedImage]::Matches($process.Id, $module.BaseAddress, $paths[$name]))) {
            throw "Cannot confirm $version for $name in $($process.ProcessName). Restart that application before testing."
        }
        if ($name -eq $agent) { $watchers++ }
        if ($name -eq $pkcs -and $process.ProcessName -eq 'firefox') { $firefox = $true }
    }
}
if ($watchers -ne 1) { throw 'Expected one installed watcher in this desktop session.' }
if ($RequireFirefoxModule -and !$firefox) { throw 'Firefox has not loaded the installed RefineID PKCS#11 module.' }
foreach ($name in $paths.Keys) {
    if ($expected[$name] -cne (Get-FileHash -LiteralPath $paths[$name]).Hash) {
        throw "$name changed during verification. Check again."
    }
}
Write-Host "Verified $cpu $version MSI files, watcher and loaded RefineID browser and app modules in session $session. Firefox PKCS#11 loaded = $firefox. System services excluded."
