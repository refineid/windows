# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Exercise registration and rollback under disposable keys, outside any browser.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/dev-web-eid.ps1"
$directory = [IO.Directory]::CreateTempSubdirectory('refineid-web-eid-').FullName
$sandbox = 'Software\RefineID-WebEid-Test-' + [guid]::NewGuid().ToString('N')
$base = [Microsoft.Win32.Registry]::CurrentUser
$entries = Get-WebEidEntries
foreach ($entry in $entries) { $entry.Key = "$sandbox\$($entry.Browser)" }

try {
    $firefox, $edge = $entries
    Add-WebEidRegistration $firefox
    if ((Get-Content -LiteralPath $firefox.File -Raw | ConvertFrom-Json).allowed_extensions.Count -ne 1) {
        throw 'Missing Firefox extension.'
    }
    # The second publication collides with a different provider.
    $other = $base.CreateSubKey($edge.Key)
    try { $other.SetValue('', 'other') } finally { $other.Dispose() }
    $rejected = $false
    try { Add-WebEidRegistration $edge } catch { $rejected = $true }
    Clear-WebEidRegistrations
    if (!$rejected -or (Test-Path -LiteralPath $firefox.File) -or
        (Test-Path -LiteralPath $edge.File) -or (Test-Path -LiteralPath "HKCU:\$($firefox.Key)") -or
        [Microsoft.Win32.Registry]::GetValue("HKEY_CURRENT_USER\$($edge.Key)", '', $null) -ne 'other') {
        throw 'Incomplete rollback or another registration was changed.'
    }

    $rejected = $false
    try { Publish-WebEidKey $edge } catch { $rejected = $true }
    if (!$rejected -or [Microsoft.Win32.Registry]::GetValue("HKEY_CURRENT_USER\$($edge.Key)", '', $null) -ne 'other') {
        throw 'A competing provider was overwritten.'
    }
    $base.DeleteSubKey($edge.Key)
    foreach ($entry in $entries) {
        Add-WebEidRegistration $entry
        $entry.OwnsKey = $entry.OwnsFile = $false
        Add-WebEidRegistration $entry
        if ($entry.OwnsKey -or $entry.OwnsFile) { throw 'Reinstallation claimed existing artifacts.' }
        $entry.OwnsKey = $entry.OwnsFile = $true
    }
    if ((Get-Content -LiteralPath $edge.File -Raw | ConvertFrom-Json).allowed_origins.Count -ne 1) {
        throw 'Missing Edge extension.'
    }
    [IO.File]::WriteAllText($edge.File, 'other')
    $rejected = $false
    try { Clear-WebEidRegistrations -WarningAction SilentlyContinue } catch { $rejected = $true }
    if (!$rejected -or (Test-Path -LiteralPath $firefox.File) -or
        [IO.File]::ReadAllText($edge.File) -ne 'other') {
        throw 'Removal failed to isolate an unexpected manifest.'
    }
    [IO.File]::WriteAllText($edge.File, $edge.Content)
    Clear-WebEidRegistrations
    Clear-WebEidRegistrations
    Write-Host 'Registration, reinstallation, collision, rollback and removal passed.'
} finally {
    foreach ($entry in $entries) {
        $base.DeleteSubKey($entry.Key, $false)
        [IO.File]::Delete($entry.File)
        $folder = Split-Path $entry.File
        if (Test-Path -LiteralPath $folder) { [IO.Directory]::Delete($folder) }
    }
    $base.DeleteSubKey($sandbox, $false)
    [IO.Directory]::Delete($directory)
}
