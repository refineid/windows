# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Compare the current desktop session to one trusted development MSI. Never install it.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Package,
    [switch]$RequireFirefoxModule,
    [switch]$PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/dev-driver-package.ps1"
$driver = Read-DevDriverPackage $Package
Assert-DevDriverFiles $driver
$version = $driver.Version
$paths = $driver.Paths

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
        if ($name -eq 'refineid-agent.exe') { $watchers++ }
        if ($name -eq 'refineid_pkcs11.dll' -and $process.ProcessName -eq 'firefox') { $firefox = $true }
    }
}
if ($watchers -ne 1) { throw 'Expected one installed watcher in this desktop session.' }
if ($RequireFirefoxModule -and !$firefox) { throw 'Firefox has not loaded the installed RefineID PKCS#11 module.' }
Assert-DevDriverFiles $driver
Write-Host "Verified $($driver.Architecture) $version MSI files, watcher and loaded RefineID browser and app modules in session $session. Firefox PKCS#11 loaded = $firefox. System services excluded."
if ($PassThru) { $driver }
