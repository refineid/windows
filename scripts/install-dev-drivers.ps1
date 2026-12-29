# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Install a trusted local test build. Do not close applications or start a stopped watcher.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Package)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/dev-driver-package.ps1"
. "$PSScriptRoot/dev-build-cache.ps1"

$session = [Diagnostics.Process]::GetCurrentProcess().SessionId
$caller = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$session -or $caller.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from ordinary PowerShell on the signed-in desktop. Let Windows Installer request elevation.'
}

function Get-SessionWatcher {
    Get-Process -Name refineid-agent -ErrorAction SilentlyContinue |
        Where-Object { $_.SessionId -eq $session -and !$_.HasExited }
}

$lock = Open-DevUpdateLock $devRoot
try {
    $driver = Read-DevDriverPackage $Package
    Assert-DevBuildSource (Split-Path $driver.File)
    $agent = $driver.Paths['refineid-agent.exe']
    $before = @(Get-SessionWatcher)
    if ($before.Count -gt 1) { throw 'Another watcher handoff may be in progress.' }

    # If this shell exits while msiexec is still running, housekeeping
    # must wait for the next successful paired installation.
    [IO.File]::Delete((Join-Path $devRoot $pairName))

    # The embedded UI requests UAC for installation. Elevating the client
    # itself would also elevate the per-user post-commit action.
    $install = Start-Process -FilePath "$([Environment]::SystemDirectory)\msiexec.exe" -PassThru -WindowStyle Hidden -ArgumentList (
        '/i "{0}" /norestart /l*v "{0}.log"' -f $driver.File)
    $install.WaitForExit()
    if ($install.ExitCode -ne 0) { throw "MSI returned $($install.ExitCode). See $($driver.File).log" }
    Assert-DevDriverFiles $driver

    # Post-commit is asynchronous. Wait up to the replacement's lock deadline
    # for an idle desktop. Never interrupt an in-flight browser signature.
    $deadline = [TimeSpan]::FromSeconds(10)
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    do {
        $running = @(Get-SessionWatcher)
        if (!$before.Count -and !$running.Count) {
            Write-Host "Installed $($driver.Version). The watcher remains stopped in this session."
            return
        }
        if ($before.Count -and $running.Count -eq 1) {
            $watcher = $running[0]
            $mapped = $false
            try {
                $image = $watcher.MainModule
                $mapped = $image -and $image.FileName -eq $agent -and
                    [RefineID.LoadedImage]::Matches($watcher.Id, $image.BaseAddress, $agent) -and !$watcher.HasExited
            } catch {
                # The loader list or mapping can disappear before HasExited changes.
                Write-Verbose "Watcher image unavailable: $($_.Exception.Message)"
            }
            if ($mapped) {
                Assert-DevDriverFiles $driver
                Write-Host "Verified installed files and watcher $($driver.Version) (PID $($watcher.Id)). Check browsers separately."
                return
            }
        }
        Start-Sleep -Milliseconds 100
    } while ($elapsed.Elapsed -lt $deadline)
    if (!$before.Count) { throw 'A watcher started during installation. Check the session before testing.' }
    throw "MSI completed but the $($driver.Version) watcher is not confirmed. Wait for any active request and recheck before testing."
} finally { $lock.Dispose() }
