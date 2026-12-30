# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Per-user Web eID registration and compensation.
. "$PSScriptRoot/publish-dev-desktop.ps1"
$program = Join-Path $devRoot 'Desktop\refineid-web-eid.exe'
$directory = Join-Path (Split-Path $devRoot) 'WebEid'
$providers = [ordered]@{
    Firefox = 'Mozilla'
    Edge = 'Microsoft\Edge'
}

function Get-WebEidManifest([string]$Browser) {
    $record = [ordered]@{
        name = 'eu.webeid'
        description = 'RefineID Web eID'
        type = 'stdio'
        path = $program
    }
    if ($Browser -eq 'Firefox') {
        $record.allowed_extensions = @('{e68418bc-f2b0-4459-a9ea-3e72b6751b07}')
    } else {
        $record.allowed_origins = @('chrome-extension://gnmckgbandlkacikdndelhfghdejfido/')
    }
    $record | ConvertTo-Json -Compress
}

function Get-WebEidKey([string]$Vendor) {
    "Software\$Vendor\NativeMessagingHosts\eu.webeid"
}

function Assert-WebEidAvailable {
    # Edge also looks for Chromium and Chrome registrations. Installing
    # a higher-priority key would shadow those just like a direct overwrite.
    foreach ($vendor in @($providers.Values) + @('Chromium','Google\Chrome')) {
        $path = Get-WebEidKey $vendor
        foreach ($hive in 'CurrentUser','LocalMachine') {
            foreach ($view in 'Registry32','Registry64') {
                $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
                $key = $null
                try {
                    $key = $base.OpenSubKey($path)
                    if ($null -eq $key) { continue }
                    $browser = $providers.Keys | Where-Object { $providers[$_] -eq $vendor }
                    if (!$browser -or $hive -ne 'CurrentUser' -or
                        $key.GetValue('') -ne (Join-Path $directory "$browser\eu.webeid.json")) {
                        throw 'An existing Web eID provider is registered. No registrations changed.'
                    }
                } finally {
                    if ($key) { $key.Dispose() }
                    $base.Dispose()
                }
            }
        }
    }
}

function Assert-WebEidManifest($Entry) {
    $folder = Split-Path $Entry.File
    foreach ($parent in (Split-Path $directory), $directory, $folder) {
        if (Test-Path -LiteralPath $parent) { Assert-PlainDirectory $parent }
    }
    if (Test-Path -LiteralPath $Entry.File) {
        $item = Get-Item -LiteralPath $Entry.File -Force
        if ($item.LinkType -or [IO.File]::ReadAllText($Entry.File) -cne $Entry.Content) {
            throw "Unexpected Web eID manifest for $($Entry.Browser)."
        }
    }
}

function Remove-WebEidRegistration($Entry) {
    Assert-WebEidManifest $Entry
    $base = [Microsoft.Win32.Registry]::CurrentUser
    if ($Entry.OwnsKey) {
        $rights = [Security.AccessControl.RegistryRights]'ReadKey, WriteKey, Delete'
        $key = $base.OpenSubKey($Entry.Key, 'ReadWriteSubTree', $rights)
        if ($key) {
            $retired = [guid]::NewGuid().ToString('N')
            $name = Split-Path $Entry.Key -Leaf
            try {
                if ($key.GetValue('') -ne $Entry.File) { return }
                if ($key.ValueCount -ne 1 -or $key.SubKeyCount) { throw 'Unexpected provider data.' }
                # Retire this exact, still-open key. A subsequent registration
                # at the public name is outside cleanup's reach.
                Rename-WebEidKey $key $retired
                if ($key.GetValue('') -ne $Entry.File -or $key.ValueCount -ne 1 -or $key.SubKeyCount) {
                    Rename-WebEidKey $key $name
                    throw 'Registration changed during removal.'
                }
            } finally { $key.Dispose() }
            $base.DeleteSubKey((Join-Path (Split-Path $Entry.Key) $retired))
        }
    }
    if ($Entry.OwnsFile -and [IO.File]::Exists($Entry.File)) {
        [IO.File]::Delete($Entry.File)
    }
}

# Windows refuses RegRenameKey when the destination exists. Stage the
# complete registration beside it so even a concurrent install wins safely.
function Rename-WebEidKey($Key, [string]$Name) {
    if (!('RefineID.WebEidRegistry' -as [type])) {
        Add-Type -Namespace RefineID -Name WebEidRegistry -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("advapi32.dll", ExactSpelling=true, CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
public static extern int RegRenameKey(Microsoft.Win32.SafeHandles.SafeRegistryHandle parent, string source, string destination);
"@
    }
    $status = [RefineID.WebEidRegistry]::RegRenameKey($Key.Handle, [NullString]::Value, $Name)
    if ($status) { throw [ComponentModel.Win32Exception]::new($status) }
}

function Publish-WebEidKey($Entry) {
    $parent = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey((Split-Path $Entry.Key))
    $pending = [guid]::NewGuid().ToString('N')
    try {
        $key = $parent.CreateSubKey($pending)
        try {
            $key.SetValue('', $Entry.File, 'String')
            Rename-WebEidKey $key (Split-Path $Entry.Key -Leaf)
            $Entry.OwnsKey = $true
        } finally { $key.Dispose() }
    } finally {
        try { if (!$Entry.OwnsKey) { $parent.DeleteSubKey($pending, $false) } }
        finally { $parent.Dispose() }
    }
}

function Add-WebEidRegistration($Entry) {
    if (![IO.File]::Exists($Entry.File)) {
        $folder = Split-Path $Entry.File
        [void][IO.Directory]::CreateDirectory($folder)
        Assert-WebEidManifest $Entry
        $pending = Join-Path $folder ([IO.Path]::GetRandomFileName())
        $file = [IO.File]::Open($pending, 'CreateNew', 'Write', 'None')
        try {
            try {
                $bytes = [Text.Encoding]::UTF8.GetBytes($Entry.Content)
                $file.Write($bytes, 0, $bytes.Length)
            } finally { $file.Dispose() }
            [IO.File]::Move($pending, $Entry.File)
            $Entry.OwnsFile = $true
        } finally { [IO.File]::Delete($pending) }
    }
    Assert-WebEidManifest $Entry
    $existing = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($Entry.Key)
    if ($existing) {
        try {
            if ($existing.GetValue('') -ne $Entry.File) { throw 'Provider changed during registration.' }
            return
        } finally { $existing.Dispose() }
    }
    Publish-WebEidKey $Entry
}

# Roll back only entries published by this invocation. An existing installation
# can be verified again without rewriting its files or losing it on failure.
function Get-WebEidEntries([switch]$Remove) {
    foreach ($browser in $providers.Keys) {
        [pscustomobject]@{
            Browser = $browser
            Key = Get-WebEidKey $providers[$browser]
            File = Join-Path $directory "$browser\eu.webeid.json"
            Content = Get-WebEidManifest $browser
            OwnsKey = $Remove.IsPresent
            OwnsFile = $Remove.IsPresent
        }
    }
}

function Clear-WebEidRegistrations {
    [CmdletBinding()]
    param()
    $failed = $false
    foreach ($entry in $entries) {
        if (!$entry.OwnsKey -and !$entry.OwnsFile) { continue }
        try { Remove-WebEidRegistration $entry }
        catch {
            Write-Warning "Could not remove the $($entry.Browser) registration safely."
            $failed = $true
        }
    }
    if ($failed) { throw 'Web eID cleanup incomplete.' }
}
