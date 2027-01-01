# Copyright 2027 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Source)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Only run on disposable GitHub-hosted runners.'
}
$arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
foreach ($channel in 'Development','Release') {
    $installer = @(Get-ChildItem -LiteralPath $Source -Filter "RefineID-$channel-*.exe" -File)
    $dir = "$env:LOCALAPPDATA/Programs/RefineID-$channel"
    if ($installer.Count -ne 1 -or (Test-Path $dir)) { throw 'Expected one installer and a clean machine.' }
    $version = $installer[0].BaseName.Split('-')[-1]
    $flags = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART'
    $old = "$Source/previous/RefineID-$channel-1.0.0.0.exe"
    $key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall"
    $appId = "RefineID.Desktop.${channel}_is1"
    $prior = Start-Process $old -ArgumentList $flags -PassThru -Wait
    if ($prior.ExitCode -or (Get-ItemPropertyValue "$key/$appId" DisplayVersion) -ne '1.0.0.0' -or
        (Get-Content "$dir/1.0.0.0/RefineID.dll" -Raw).Trim() -ne 'upgrade fixture') { throw 'Fixture setup failed.' }
    $setup = Start-Process $installer[0].FullName -ArgumentList $flags -PassThru -Wait
    if ($setup.ExitCode) { throw "Setup failed with $($setup.ExitCode)." }
    $entries = @(Get-ChildItem $key | Where-Object PSChildName -like "RefineID.Desktop.$channel*")
    $actual = (Get-Item "$dir/$version/RefineID.dll").VersionInfo.FileVersion
    if ($entries.Count -ne 1 -or $entries[0].PSChildName -ne $appId -or
        (Get-ItemPropertyValue "$key/$appId" DisplayVersion) -ne $version -or
        $actual -ne $version) { throw 'Upgrade did not replace the previous version.' }
    $downgrade = Start-Process $old -ArgumentList $flags -Wait -PassThru
    if (!$downgrade.ExitCode -or (Get-ItemPropertyValue "$key/$appId" DisplayVersion) -ne $version) {
        throw 'Older installer did not refuse a downgrade.'
    }
    $exe = "$dir/$version/RefineID.exe"
    $pe = [System.Reflection.PortableExecutable.PEReader]::new([IO.File]::OpenRead($exe))
    try {
        $expected = if ($arch -eq 'X64') { 'Amd64' } else { 'Arm64' }
        if ($pe.PEHeaders.CoffHeader.Machine.ToString() -ne $expected) { throw 'Incorrect installed architecture.' }
    } finally { $pe.Dispose() }
    $app = Start-Process $exe -WorkingDirectory "$dir/$version" -PassThru
    try {
        if ($app.WaitForExit(12000)) { throw "$channel exited at startup with $($app.ExitCode)." }
        if (!$app.WaitForInputIdle(30000)) { throw 'Application did not become responsive.' }
    } finally {
        if (!$app.HasExited) { $app.Kill(); $app.WaitForExit() }
    }
    Write-Host "$channel upgraded and started on $arch."
}
foreach ($channel in 'Development','Release') {
    $dir = "$env:LOCALAPPDATA/Programs/RefineID-$channel"
    $appId = "RefineID.Desktop.${channel}_is1"
    if (!(Test-Path "$key/$appId")) { throw 'Missing side-by-side installation.' }
    $uninstall = Start-Process "$dir/unins000.exe" -ArgumentList $flags -Wait -PassThru
    if ($uninstall.ExitCode -or (Get-ChildItem "$dir/*/RefineID.exe" -ErrorAction SilentlyContinue) -or (Test-Path "$key/$appId")) { throw "$channel removal failed." }
    Write-Host "$channel removed on $arch."
}
