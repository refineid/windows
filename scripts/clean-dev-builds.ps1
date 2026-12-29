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
# Confirmed transfers do not depend on a local installation. Without a
# verified pair, keep every native build and still retry those transfers.
$lock = $null
$version = $null
try {
    if (Test-Path -LiteralPath (Join-Path $devRoot $pairName) -PathType Leaf) {
        try {
            Assert-PlainDirectory (Split-Path $devRoot)
            Assert-PlainDirectory $devRoot
            if ($Clean) { $lock = Open-DevUpdateLock $devRoot }
            $version = Get-PairedDevVersion $current (Get-DevDriverPaths)
        } catch {
            Write-Warning 'Cannot confirm a matching desktop and drivers. Keeping local builds.'
        }
    }
    Invoke-DevBuildCleanup -Repository $Repository -Installed $version -Branch $Branch -Clean:$Clean
} finally { if ($lock) { $lock.Dispose() } }
