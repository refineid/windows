# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3

$manifest = '.refineid-build'
$devRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'RefineID\Development'
$desktopFiles = 'RefineID.exe', 'RefineID.dll', 'RefineID.pri', 'refineid_rapp_ffi.dll', 'refineid_settings_ffi.dll'

function Assert-PlainDirectory([string]$Path) {
    $dir = Get-Item -LiteralPath $Path -Force
    if ($dir.FullName -ne [IO.Path]::GetFullPath($Path)) { throw 'Unexpected build path.' }
    if (-not $dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Development builds require a regular directory.'
    }
}

# All worktrees install into the same desktop. Serialize driver changes,
# paired verification, desktop publication and cleanup for this user.
function Open-DevUpdateLock([string]$Root) {
    foreach ($path in @((Split-Path $Root), $Root)) {
        if (!(Test-Path -LiteralPath $path)) { New-Item -ItemType Directory -Path $path | Out-Null }
        Assert-PlainDirectory $path
    }
    [IO.File]::Open((Join-Path $Root 'update.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
}

function Assert-DesktopFiles([string]$Directory) {
    foreach ($file in $desktopFiles) {
        if (!(Test-Path -LiteralPath (Join-Path $Directory $file) -PathType Leaf)) {
            throw "Missing $file. Select an unpackaged RefineID build."
        }
    }
}

function Assert-NativeDesktop([string]$Directory, [string]$Architecture, [version]$Version) {
    Assert-DesktopFiles $Directory
    $deps = Get-Content -LiteralPath (Join-Path $Directory 'RefineID.deps.json') -Raw | ConvertFrom-Json
    if ($deps.runtimeTarget.name -notlike "*/win-$Architecture") { throw "Expected a native Windows $Architecture build." }
    if ($Version -and [version](Get-Item -LiteralPath "$Directory/RefineID.dll").VersionInfo.FileVersion -ne $Version) {
        throw 'Staged desktop version does not match the verified driver package.'
    }
}

function Get-DesktopPayload([string]$Directory) {
    Assert-PlainDirectory $Directory
    Get-ChildItem -LiteralPath $Directory -Force -Recurse | Sort-Object FullName | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link in build.' }
        $relative = [IO.Path]::GetRelativePath($Directory, $_.FullName)
        if (-not $_.PSIsContainer -and $relative -ne $manifest) {
            if ($_.Extension -notin '.dll','.exe','.pdb','.json','.png','.ico','.pri','.xbf','.mui','.winmd','.html') {
                throw 'Expected a clean deployment folder containing only app files.'
            }
            $_
        }
    }
}

# The manifest covers every file. An added document, changed binary or link
# stops retirement. Never use a manifest entry as a path for deletion.
function Get-Inventory([string]$Directory) {
    foreach ($file in Get-DesktopPayload $Directory) {
        "$((Get-FileHash -LiteralPath $file.FullName).Hash) $([IO.Path]::GetRelativePath($Directory, $file.FullName))"
    }
}

function Assert-ManagedBuild([string]$Directory) {
    $actual = @(Get-Inventory $Directory)
    $expected = Get-Content -LiteralPath (Join-Path $Directory $manifest)
    if (-not $actual.Count -or (Compare-Object $actual $expected -CaseSensitive)) {
        throw 'Development folder changed. Move any personal files out before updating.'
    }
}

# After a process interruption the checked files may be split across both
# directories. Only move them back if their union still matches the single
# manifest. All staging directories survive until the launcher is published.
function Undo-DesktopPublication([string]$Staging, [string]$Destination) {
    if (!(Test-Path -LiteralPath (Join-Path $Staging 'RefineID.exe')) -or
        !(Test-Path -LiteralPath $Destination) -or
        (Test-Path -LiteralPath (Join-Path $Destination 'RefineID.exe'))) { return }

    $files = @(Get-Inventory $Staging) + @(Get-Inventory $Destination)
    $records = @($Staging, $Destination | ForEach-Object { Join-Path $_ $manifest } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
    if ($records.Count -ne 1 -or (Compare-Object $files (Get-Content -LiteralPath $records[0]) -CaseSensitive)) {
        throw 'Interrupted desktop build changed. Preserve both directories for inspection.'
    }
    foreach ($file in Get-ChildItem -LiteralPath $Destination -File -Force -Recurse) {
        $relative = [IO.Path]::GetRelativePath($Destination, $file.FullName)
        [IO.File]::Move($file.FullName, (Join-Path $Staging $relative))
    }
    Remove-EmptyDesktop $Destination $Staging
}

function Remove-EmptyDesktop([string]$Directory, [string]$Mirror) {
    # Check the whole tree before deleting even one empty directory. Every
    # published subdirectory must still have its counterpart on the other side.
    Assert-PlainDirectory $Directory
    Assert-PlainDirectory $Mirror
    $dirs = @(Get-ChildItem -LiteralPath $Directory -Force -Recurse |
        Sort-Object FullName -Descending | Select-Object -ExpandProperty FullName)
    foreach ($dir in $dirs) {
        Assert-PlainDirectory $dir
        Assert-PlainDirectory (Join-Path $Mirror ([IO.Path]::GetRelativePath($Directory, $dir)))
    }
    $dirs += $Directory
    if (Get-Item -LiteralPath $dirs -Force -Stream *) { throw 'Unexpected data on a build directory.' }
    foreach ($dir in $dirs) { [IO.Directory]::Delete($dir) }
}

# Renaming a parent directory can leave the staging name on its children's
# mappings. Move each file to its final path. The launcher commits the build.
function Publish-DevDesktop([string]$Staging, [string]$Destination) {
    Assert-PlainDirectory $Staging
    $entries = @(Get-ChildItem -LiteralPath $Staging -Recurse -Force)
    if ($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }) {
        throw 'Unexpected link in staged build.'
    }
    $launcher = Join-Path $Staging 'RefineID.exe'
    $files = @($entries | Where-Object { !$_.PSIsContainer } |
        Sort-Object { $_.FullName -eq $launcher })
    if (!$files.Count -or $files[-1].FullName -ne $launcher) { throw 'Missing staged launcher.' }
    $moved = [Collections.Generic.List[string]]::new()
    New-Item -ItemType Directory -Path $Destination -ErrorAction Stop | Out-Null
    try {
        foreach ($dir in $entries | Where-Object PSIsContainer | Sort-Object FullName) {
            $path = Join-Path $Destination ([IO.Path]::GetRelativePath($Staging, $dir.FullName))
            New-Item -ItemType Directory -Path $path -ErrorAction Stop | Out-Null
        }
        foreach ($file in $files) {
            $relative = [IO.Path]::GetRelativePath($Staging, $file.FullName)
            [IO.File]::Move($file.FullName, (Join-Path $Destination $relative))
            $moved.Add($relative)
        }
    } catch {
        # The file that blocked publication can also be unreadable. In this
        # process we know exactly which moves succeeded without reopening it.
        $failure = $_
        try {
            foreach ($relative in $moved) {
                [IO.File]::Move((Join-Path $Destination $relative), (Join-Path $Staging $relative))
            }
            Remove-EmptyDesktop $Destination $Staging
        } catch {
            throw "Publication failed: $failure. Rollback incomplete: $_. Release any locks and rerun the installer."
        }
        throw
    }
    try { Remove-EmptyDesktop $Staging $Destination }
    catch [IO.IOException], [UnauthorizedAccessException] {
        Write-Warning 'Staging cleanup deferred until the next deployment.'
    }
}
