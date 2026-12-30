# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Run on the signed-in desktop of the receiving PC.
[CmdletBinding()]
param([switch]$VerifyOnly)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/dev-build-cache.ps1"

$folder = Get-Item -LiteralPath (Split-Path $PSScriptRoot)
$bundle = $folder.FullName
$proof = "$bundle$confirmedName"
# Only one attempt can own a transfer. A successful transfer is final.
$receipt = [IO.StreamReader]::new([IO.File]::Open("$bundle$transferName", 'Open', 'Read', 'None'))
try {
    if (Test-Path -LiteralPath $proof) { throw 'Already verified. Resume on the sender or start a new transfer.' }
    $ref, $version, $expected, $target, $cpu = $receipt.ReadToEnd().TrimEnd() -split '\r?\n'
    if ($folder.Name -cnotmatch $bundlePattern -or !$target -or $cpu -ne [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -or
        $expected -cne (Get-DevBuildDigest $folder $ref $version $null $target $cpu)) {
        throw 'The transferred build does not match the source or this computer.'
    }

    $desktop = Join-Path $bundle 'Desktop'
    if (!$VerifyOnly) {
        & "$PSScriptRoot/install-dev-drivers.ps1" -Package "$bundle/RefineID.CardDriver-$version-$cpu.msi"
        $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
        if (!(Get-Process refineid-agent -ErrorAction SilentlyContinue | Where-Object SessionId -eq $session)) {
            Start-Process -FilePath "$env:ProgramFiles\RefineID\refineid-agent.exe" -WindowStyle Hidden
        }
        $app = & "$PSScriptRoot/install-dev-app.ps1" -Source $desktop
        $process = Start-Process -FilePath $app -WorkingDirectory (Split-Path $app) -PassThru
        if (!$process.WaitForInputIdle([int][TimeSpan]::FromSeconds(30).TotalMilliseconds)) { throw 'Desktop did not start.' }
    }
    & "$PSScriptRoot/install-dev-app.ps1" -Source $desktop -VerifyOnly
    $actual = Get-DevBuildDigest $folder $ref $version $null $target $cpu
    if ($actual -cne $expected) { throw 'Transfer changed during installation.' }
    $temp = "$proof.$([guid]::NewGuid())"
    try {
        [IO.File]::WriteAllText($temp, $actual)
        [IO.File]::Move($temp, $proof)
    } finally { [IO.File]::Delete($temp) }
} finally { $receipt.Dispose() }
