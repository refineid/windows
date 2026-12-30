# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Opt in the signed-in user's Firefox and Edge. Never take over another provider.
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName='Install')]
param(
    [Parameter(Mandatory, ParameterSetName='Install')][string]$Source,
    [Parameter(Mandatory, ParameterSetName='Remove')][switch]$Remove
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Web eID development registration requires Windows.' }
. "$PSScriptRoot/dev-web-eid.ps1"

$target = 'Firefox and Edge for the current user'
$action = if ($Remove) { 'Remove RefineID Web eID' } else { 'Register RefineID Web eID' }
if (!$PSCmdlet.ShouldProcess($target, $action)) { return }
if (!$Remove) {
    & "$PSScriptRoot/install-dev-app.ps1" -Source $Source -VerifyOnly
}

$lock = Open-DevUpdateLock $devRoot
try {
    $entries = Get-WebEidEntries -Remove:$Remove
    if ($Remove) {
        Clear-WebEidRegistrations
        return
    }

    $sourceHost = Get-Item -LiteralPath (Join-Path $Source 'refineid-web-eid.exe')
    if ([version](Get-Item -LiteralPath $program).VersionInfo.FileVersion -ne
        [version](Get-Item -LiteralPath (Join-Path (Split-Path $program) 'RefineID.dll')).VersionInfo.FileVersion -or
        (Get-FileHash -LiteralPath $program).Hash -cne (Get-FileHash -LiteralPath $sourceHost.FullName).Hash) {
        throw 'Web eID and the verified desktop do not match.'
    }
    foreach ($entry in $entries) { Assert-WebEidManifest $entry }
    Assert-WebEidAvailable
    try {
        foreach ($entry in $entries) { Add-WebEidRegistration $entry }
        Assert-WebEidAvailable
    } catch {
        Clear-WebEidRegistrations
        throw
    }
    Write-Host "Registered RefineID Web eID for $target."
} finally { $lock.Dispose() }
