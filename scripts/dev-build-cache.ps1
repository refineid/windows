# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3

. "$PSScriptRoot/publish-dev-desktop.ps1"
$receiptName = '.refineid-dev-build'
$transferName = '.refineid-transfer'
$confirmedName = '.refineid-confirmed'
$transferScripts = @(
    'check-dev-drivers', 'dev-build-cache', 'dev-build-retirement', 'dev-driver-package',
    'install-dev-app', 'install-dev-drivers', 'install-dev-transfer', 'loaded-image', 'publish-dev-desktop'
) | ForEach-Object { "scripts\$_.ps1" }
$transferScripts += 'packaging\windows\driver-package.ps1'
$bundlePattern = '^[0-9a-f]{32}$'
$pairName = '.refineid-verified-pair'

# Shared by this clone's worktrees, outside both the source and the installation.
function Get-DevBuildCache([string]$Repository) {
    $common = git -C $Repository rev-parse --path-format=absolute --git-common-dir
    if ($LASTEXITCODE -or !$common) { throw 'Cannot locate the shared Git directory.' }
    $dir = [IO.Path]::GetFullPath($common)
    Assert-PlainDirectory $dir
    Join-Path $dir 'refineid-dev-builds'
}

# Only the paired installer records a commit, with the hashes from the
# verified MSI. A standalone app or driver update cannot authorize cleanup.
function Get-DevPairInventory([string]$Desktop, [hashtable]$Hashes) {
    (Get-FileHash -LiteralPath (Join-Path $Desktop $manifest)).Hash
    foreach ($name in $Hashes.Keys | Sort-Object) { "$($Hashes[$name]) $name" }
}

function Save-DevPair([string]$Desktop, [hashtable]$Hashes) {
    $receipt = Join-Path (Split-Path $Desktop) $pairName
    $temp = "$receipt.$([guid]::NewGuid())"
    try {
        Get-DevPairInventory $Desktop $Hashes | Set-Content -LiteralPath $temp
        [IO.File]::Move($temp, $receipt, $true)
    } finally { [IO.File]::Delete($temp) }
}

function Get-PairedDevVersion([string]$Desktop, [hashtable]$DriverPaths) {
    Assert-ManagedBuild $Desktop
    Assert-DesktopFiles $Desktop
    $version = [version](Get-Item -LiteralPath "$Desktop/RefineID.dll").VersionInfo.FileVersion
    if (!$version -or !$DriverPaths) { throw 'Unidentified development installation.' }
    $hashes = @{}
    foreach ($name in $DriverPaths.Keys) {
        $file = Get-Item -LiteralPath $DriverPaths[$name]
        if ($file.LinkType -or [version]$file.VersionInfo.FileVersion -ne $version) {
            throw 'Desktop and drivers differ.'
        }
        $hashes[$name] = (Get-FileHash -LiteralPath $file.FullName).Hash
    }
    $receipt = Join-Path (Split-Path $Desktop) $pairName
    $expected = Get-Content -LiteralPath $receipt
    if (Compare-Object $expected @(Get-DevPairInventory $Desktop $hashes) -CaseSensitive) {
        throw 'Installed files differ from the last successful paired install.'
    }
    $version
}

# The receipt lives beside its bundle. Bind the branch, version, directory
# identity and contents together. No path for deletion comes from a receipt.
function Get-DevBuildDigest([IO.DirectoryInfo]$Folder, [string]$Branch, [version]$Version, $Retirement,
    [string]$Target, [string]$Architecture) {
    $path = $Folder.FullName
    $desktop = Join-Path $path 'Desktop'
    $cpu = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    if ($Target) {
        if ($Architecture -cnotin 'arm64', 'x64') { throw 'Unexpected target architecture.' }
        $cpu = $Architecture
    }
    $msi = Get-Item -LiteralPath (Join-Path $path "RefineID.CardDriver-$Version-$cpu.msi")
    $entries = @(Get-ChildItem -LiteralPath $path -Recurse -Force)
    foreach ($entry in $entries) {
        $relative = [IO.Path]::GetRelativePath($path, $entry.FullName)
        if ($relative -clike 'Desktop\*') { continue }
        if ($entry.PSIsContainer) {
            if ($relative -ceq 'Desktop') { continue }
            if ($Target -and $relative -cin 'scripts', 'packaging', 'packaging\windows') { continue }
        } else {
            if ($relative -cin $msi.Name, "$($msi.Name).log") { continue }
            if ($Target -and $relative -cin $transferScripts) { continue }
        }
        throw 'Unexpected bundle entry.'
    }
    if ($entries | Where-Object { $_.LinkType -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }) {
        throw 'Linked build entry.'
    }
    $lines = @($Folder.Name, $Branch, $Version.ToString())
    foreach ($dir in $entries | Where-Object PSIsContainer | Sort-Object { $_.FullName.Length }) {
        if ($Retirement) { $Retirement.HoldDirectory($dir.FullName) }
        $lines += "directory $([IO.Path]::GetRelativePath($path, $dir.FullName))"
    }
    Assert-DesktopFiles $desktop
    if (Test-Path -LiteralPath (Join-Path $desktop $manifest)) { throw 'Installed desktop.' }
    $payload = @($msi) + @(Get-DesktopPayload $desktop)
    if ($Target) {
        $lines += "transfer $cpu $Target"
        foreach ($script in $transferScripts) { $payload += Get-Item -LiteralPath (Join-Path $path $script) }
    }
    foreach ($file in $payload) {
        if ($file.IsReadOnly) { throw 'Read-only build entry.' }
        $stream = if ($Retirement) { $Retirement.Open($file.FullName) }
                  else { $file.Open('Open', 'Read', 'ReadWrite, Delete') }
        try {
            $lines += "$((Get-FileHash -InputStream $stream).Hash) $([IO.Path]::GetRelativePath($path, $file.FullName))"
        } finally { if (!$Retirement) { $stream.Dispose() } }
    }
    $paths = @($entries.FullName) + $path
    if ($Retirement) {
        $paths += if ($Target) { "$path$confirmedName" } else { "$path$receiptName" }
    }
    # Check streams and membership while all files and their parents are held.
    if (Get-Item -LiteralPath $paths -Force -Stream * |
        Where-Object Stream -ne ':$DATA') { throw 'Extra data stream.' }
    if ($Retirement) {
        $now = @(Get-ChildItem -LiteralPath $path -Recurse -Force)
        if (Compare-Object @($entries.FullName) @($now.FullName) -CaseSensitive) {
            throw 'Contents changed during cleanup.'
        }
    }
    [Array]::Sort($lines, [StringComparer]::Ordinal)
    $bytes = [Text.Encoding]::UTF8.GetBytes($lines -join [char]0)
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
}

function Write-DevBuildReceipt([string]$Bundle, [string]$Branch, [version]$Version) {
    $folder = Get-Item -LiteralPath $Bundle -Force
    $digest = Get-DevBuildDigest $folder $Branch $Version
    Set-Content -LiteralPath "$Bundle$receiptName" -Value @($Branch, $Version, $digest)
}

function New-DevTransfer([string]$Bundle, [string]$Branch, [version]$Version, [string]$Target, [string]$Architecture) {
    $repo = Split-Path $PSScriptRoot
    $folder = Get-Item -LiteralPath $Bundle -Force
    foreach ($script in $transferScripts) {
        $dest = Join-Path $folder.FullName $script
        [IO.Directory]::CreateDirectory((Split-Path $dest)) | Out-Null
        [IO.File]::Copy((Join-Path $repo $script), $dest)
    }
    $digest = Get-DevBuildDigest $folder $Branch $Version $null $Target $Architecture
    @($Branch, $Version.ToString(), $digest, $Target, $Architecture) | Out-File -LiteralPath "$($folder.FullName)$transferName" -NoClobber -Encoding utf8
}

function Confirm-DevTransfer([IO.DirectoryInfo]$Folder, [string]$Target, [string]$Answer, [string]$Repository = $PSScriptRoot) {
    if (!(Test-DevBundlePath $Folder $Repository)) { throw 'Expected a managed transfer.' }
    $path = $Folder.FullName
    $pending = "$path$transferName"
    $ref, $version, $expected, $recipient, $cpu = Get-Content -LiteralPath $pending
    if ($Answer -cnotmatch '^[A-F0-9]{64}\z' -or $Target -cne $recipient -or $Answer -cne $expected) {
        throw 'Verification did not match this transfer.'
    }
    # Keep proof for the next housekeeping run if a file is still in use.
    [IO.File]::Move($pending, "$path$confirmedName")
    try { $result = Get-BuildVerdict $Folder $null $ref $true }
    catch { $result = 'REVIEW (cleanup deferred)' }
    Write-Host "build $($Folder.Name)  verdict: $result"
}

function Test-DevBundlePath([IO.DirectoryInfo]$Folder, [string]$Repository = $PSScriptRoot) {
    $Folder.Name -cmatch $bundlePattern -and $Folder.Parent -and
        $Folder.Parent.Name -eq 'refineid-dev-builds' -and
        $Folder.Parent.FullName -eq (Get-DevBuildCache $Repository)
}

function Assert-DevBuildSource([string]$Bundle, [string]$Repository = $PSScriptRoot) {
    $folder = Get-Item -LiteralPath $Bundle -Force
    if (!(Test-DevBundlePath $folder $Repository)) { return }
    Assert-PlainDirectory $Bundle
    $ref, $version, $expected = Get-Content -LiteralPath "$Bundle$receiptName"
    if ($expected -isnot [string] -or $expected -cne (Get-DevBuildDigest $folder $ref $version)) {
        throw 'Temporary build changed. Rebuild before installation.'
    }
}

function Get-BuildVerdict([IO.DirectoryInfo]$Folder, [version]$Installed, [string]$Branch, [bool]$Clean) {
    $path = $Folder.FullName
    $receipt = "$path$receiptName"
    $transfer = Test-Path -LiteralPath "$path$confirmedName" -PathType Leaf
    if (Test-Path -LiteralPath "$path$transferName") { return 'KEEP (awaiting target verification)' }
    if ($transfer) {
        if (Test-Path -LiteralPath $receipt) { return 'REVIEW (ambiguous receipt)' }
        $receipt = "$path$confirmedName"
    }
    if (!(Test-Path -LiteralPath $receipt -PathType Leaf)) { return }
    Assert-PlainDirectory $path
    $marker = Get-Item -LiteralPath $receipt -Force
    if ($marker.LinkType -or $marker.IsReadOnly -or ($marker.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-Item -LiteralPath $receipt -Stream * | Where-Object Stream -ne ':$DATA')) {
        return 'REVIEW (unexpected receipt)'
    }
    $text = Get-Content -LiteralPath $receipt -Raw
    $fields = $text.TrimEnd() -split '\r?\n'
    $ref, $version, $expected, $target, $cpu = $fields
    if ($Branch -and $ref -cne $Branch) { return }
    if (!$ref -or $expected -isnot [string] -or $expected -cnotmatch '^[A-F0-9]{64}$') {
        return 'REVIEW (invalid receipt)'
    }
    if ($transfer) {
        if ($fields.Count -ne 5 -or !$target) { return 'REVIEW (invalid confirmation)' }
    } else {
        if ($fields.Count -ne 3) { return 'REVIEW (invalid receipt)' }
        if (!$Installed -or [version]$version -ge $Installed) { return 'KEEP (current or newer)' }
        $cpu = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    }

    $retirement = if ($Clean) {
        . "$PSScriptRoot/dev-build-retirement.ps1"
        [RefineID.BuildRetirement]::new()
    }
    try {
        if ($Clean) {
            $retirement.HoldDirectory($Folder.Parent.FullName)
            $retirement.HoldDirectory($path)
            $reader = [IO.StreamReader]::new($retirement.Open($receipt))
            if ($reader.ReadToEnd() -cne $text) { return 'REVIEW (changed receipt)' }
        }
        $actual = Get-DevBuildDigest $Folder $ref $version $retirement $target $cpu
        if ($expected -cne $actual) { return 'REVIEW (changed build)' }
        if (!$Clean) { return 'CANDIDATE (recheck use with --clean)' }
        $retirement.Commit((Join-Path $path "RefineID.CardDriver-$version-$cpu.msi.log"))
        'REMOVED'
    } finally { if ($retirement) { $retirement.Dispose() } }
}

function Invoke-DevBuildCleanup {
    param([string]$Repository, [version]$Installed, [string]$Branch, [switch]$Clean)
    $cache = Get-DevBuildCache $Repository
    if (!(Test-Path -LiteralPath $cache)) { return }
    Assert-PlainDirectory $cache
    foreach ($folder in Get-ChildItem -LiteralPath $cache -Force -Directory) {
        if ($folder.Name -cnotmatch $bundlePattern) { continue }
        try { $result = Get-BuildVerdict $folder $Installed $Branch $Clean.IsPresent }
        catch {
            $result = if ($_.Exception.GetBaseException() -is [InvalidOperationException]) {
                'REVIEW (retirement incomplete, inspect remaining files)'
            } else { 'REVIEW (busy, unexpected or unreadable build)' }
        }
        if ($result) { Write-Host "build $($folder.Name)  verdict: $result" }
    }
}
