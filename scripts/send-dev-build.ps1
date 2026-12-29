# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Bundle,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_.-]*\z')][string]$Target,
    [switch]$Resume
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/dev-build-cache.ps1"
$folder = Get-Item -LiteralPath $Bundle -Force
$path = $folder.FullName
if (!(Test-DevBundlePath $folder)) { throw 'Expected a managed transfer.' }
Assert-PlainDirectory $path
$pending = "$path$transferName"
$ref, $version, $expected, $recipient, $cpu = Get-Content -LiteralPath $pending
if ($Target -cne $recipient -or (!$Resume -and $expected -cne (Get-DevBuildDigest $folder $ref $version $null $recipient $cpu))) {
    throw 'Build or destination changed.'
}

$id = $folder.Name
$options = @('-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ForwardAgent=no')
# Use built-in PowerShell for SSH so the Store alias remains available to
# the desktop. Only the checked hexadecimal directory name enters commands.
function Invoke-Target([string]$Script) {
    $command = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Script.Replace('BUILD', $id)))
    ssh @options $Target powershell.exe -NoProfile -NonInteractive -EncodedCommand $command
}

if (!$Resume) {
    if (Get-ChildItem -LiteralPath $path -Filter '*.msi.log' -Force) { throw 'Do not transfer installer logs.' }
    # Reserve the unique directory first. Never merge into an old transfer.
    Invoke-Target @'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$p = Join-Path $HOME 'rid\BUILD'
if ((Test-Path -LiteralPath "$p.refineid-transfer") -or (Test-Path -LiteralPath "$p.refineid-confirmed")) { exit 1 }
New-Item -ItemType Directory -Path $p | Out-Null
'@
    if ($LASTEXITCODE) { throw 'Cannot reserve a new target folder. Use -Resume after a successful copy.' }
    scp @options -r $path $pending ($Target + ':rid/')
    if ($LASTEXITCODE) { throw 'Copy failed. Keeping the build.' }
}
Write-Host "On $Target run in ordinary PowerShell 7 from your home directory:"
Write-Host ".\rid\$id\scripts\install-dev-transfer.ps1"
Write-Host "To resume confirmation: ./scripts/send-dev-build.ps1 -Target $Target -Bundle '$path' -Resume"

# One authenticated connection. No remote installation, scheduled task or
# network access from unattended housekeeping. The target writes this file
# only after the desktop and drivers pass live verification.
$answer = Invoke-Target @'
$p = Join-Path $HOME 'rid\BUILD.refineid-confirmed'
$deadline = [Diagnostics.Stopwatch]::StartNew()
while ($deadline.Elapsed -lt [TimeSpan]::FromMinutes(10)) {
    if (Test-Path -LiteralPath $p -PathType Leaf) {
        $line = Get-Content -LiteralPath $p -Raw
        if ($line) { $line.Trim(); exit 0 }
    }
    Start-Sleep -Seconds 1
}
exit 1
'@
if ($LASTEXITCODE) { throw 'Target verification unavailable. Keeping the build.' }
Confirm-DevTransfer $folder $Target $answer
