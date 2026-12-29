# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Repository, [string]$Branch, [switch]$Clean)

$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Inspect Windows development builds on Windows.' }
. "$PSScriptRoot/dev-build-cache.ps1"
. "$PSScriptRoot/dev-driver-package.ps1"

$current = Join-Path $devRoot 'Desktop'
if (!(Test-Path -LiteralPath (Join-Path $devRoot $pairName) -PathType Leaf)) { return }
$lock = $null
try {
    Assert-PlainDirectory (Split-Path $devRoot)
    Assert-PlainDirectory $devRoot
    if ($Clean) { $lock = Open-DevUpdateLock $devRoot }
    $version = Get-PairedDevVersion $current (Get-DevDriverPaths)
    Invoke-DevBuildCleanup -Repository $Repository -Installed $version -Branch $Branch -Clean:$Clean
} catch {
    Write-Warning 'Cannot confirm a matching desktop and drivers. Keeping temporary builds.'
} finally { if ($lock) { $lock.Dispose() } }
