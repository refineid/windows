# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Exercise the install and housekeeping cleanup in a disposable clone.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/dev-build-cache.ps1"
$sandbox = [IO.Directory]::CreateTempSubdirectory('refineid-clean-')
$cpu = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
$msiName = "RefineID.CardDriver-26.1.1.9-$cpu.msi"
$launcher = 'Desktop/RefineID.exe'
$installed = [version]'26.1.1.10'

function New-Fixture([string]$Branch = 'test', [version]$Version = '26.1.1.9') {
    $bundle = Join-Path $cache ([guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory("$bundle/Desktop/Assets") | Out-Null
    foreach ($name in "RefineID.CardDriver-$Version-$cpu.msi", 'Desktop/Assets/logo.png') {
        Set-Content -LiteralPath (Join-Path $bundle $name) -Value 'fixture'
    }
    foreach ($name in $desktopFiles) { Set-Content -LiteralPath "$bundle/Desktop/$name" -Value 'fixture' }
    Write-DevBuildReceipt $bundle "refs/heads/$Branch" $Version
    $bundle
}

function Invoke-Housekeeping([switch]$Clean, [string]$Branch) {
    $output = Invoke-DevBuildCleanup -Repository $PWD.Path -Installed $installed -Clean:$Clean -Branch $Branch 6>&1
    $output -join [Environment]::NewLine
}

function New-TransferFixture {
    $foreign = if ($cpu -eq 'arm64') { 'x64' } else { 'arm64' }
    $folder = Get-Item -LiteralPath (New-Fixture)
    Rename-Item -LiteralPath "$($folder.FullName)/$msiName" -NewName "RefineID.CardDriver-26.1.1.9-$foreign.msi"
    Remove-Item -LiteralPath "$($folder.FullName)$receiptName"
    New-DevTransfer $folder.FullName 'refs/heads/test' '26.1.1.9' 'test-pc' $foreign
    $folder
}

Push-Location -LiteralPath $sandbox.FullName
try {
    git init -q -b main
    if ($LASTEXITCODE) { throw 'Cannot create test repository.' }
    $cache = Get-DevBuildCache $PWD.Path
    if ((Split-Path (Split-Path $cache)) -ne $PWD.Path) { throw 'Unexpected cache root.' }

    $root = Join-Path $sandbox.FullName 'Development'
    $writer = Open-DevUpdateLock $root
    try {
        $blocked = $false
        try { (Open-DevUpdateLock $root).Dispose() } catch [IO.IOException] { $blocked = $true }
        if (!$blocked) { throw 'Concurrent update accepted.' }
    } finally { $writer.Dispose() }
    (Open-DevUpdateLock $root).Dispose()

    # Stand in for a paired installation with versioned files already on Windows.
    $desktop = Join-Path $root 'Desktop'
    $stage = [IO.Directory]::CreateDirectory("$root/Incoming").FullName
    foreach ($name in $desktopFiles) { Set-Content -LiteralPath "$stage/$name" -Value 'fixture' }
    $image = "$PSHOME/pwsh.dll"
    Copy-Item -LiteralPath $image -Destination "$stage/RefineID.dll" -Force
    Set-Content -LiteralPath "$stage/RefineID.deps.json" -Value (@{ runtimeTarget = @{ name = "test/win-$cpu" } } | ConvertTo-Json)
    Get-Inventory $stage | Set-Content -LiteralPath "$stage/$manifest"
    $blocked = $false
    try { Assert-NativeDesktop $stage $cpu $installed } catch { $blocked = $true }
    if (!$blocked) { throw 'Mismatched staged desktop accepted.' }
    Assert-NativeDesktop $stage $cpu ([version](Get-Item $image).VersionInfo.FileVersion)
    Publish-DevDesktop $stage $desktop
    $paths = @{ agent = $image; pkcs11 = $image; driver = $image }
    $hash = (Get-FileHash $image).Hash
    $blocked = $false
    try { Get-PairedDevVersion $desktop $paths } catch { $blocked = $true }
    if (!$blocked) { throw 'Matching versions alone authorized deletion.' }
    Save-DevPair $desktop @{ agent = $hash; pkcs11 = $hash; driver = $hash }
    $paired = Get-PairedDevVersion $desktop $paths
    if ($paired -ne [version](Get-Item $image).VersionInfo.FileVersion) { throw 'Paired installation missed.' }
    $blocked = $false
    $paths.driver = [object].Assembly.Location
    try { Get-PairedDevVersion $desktop $paths }
    catch { $blocked = $true }
    if (!$blocked) { throw 'Mixed app and driver versions authorized deletion.' }
    $paths.driver = $image
    Save-DevPair $desktop @{ agent = $hash; pkcs11 = 'other'; driver = $hash }
    $blocked = $false
    try { Get-PairedDevVersion $desktop $paths } catch { $blocked = $true }
    if (!$blocked) { throw 'Changed driver hash authorized deletion.' }

    $stale = New-Fixture
    Assert-DevBuildSource $stale $PWD.Path
    $export = [IO.Directory]::CreateDirectory("$cache/keep")
    Assert-DevBuildSource $export.FullName $PWD.Path
    if (!(Test-DevBundlePath $stale $PWD.Path) -or (Test-DevBundlePath $export $PWD.Path)) {
        throw 'Incorrect temporary build boundary.'
    }
    $log = "$stale/$msiName.log"
    Set-Content -LiteralPath $log -Value 'diagnostic'
    $other = New-Fixture 'test/other'
    $modified = New-Fixture
    Set-Content -LiteralPath "$modified/Desktop/refineid_rapp_ffi.dll" -Value 'changed'
    $blocked = $false
    try { Assert-DevBuildSource $modified $PWD.Path } catch { $blocked = $true }
    if (!$blocked) { throw 'Changed managed desktop accepted as install input.' }
    $extra = New-Fixture
    Set-Content -LiteralPath "$extra/Desktop/notes.json" -Value 'keep'
    $rootExtra = New-Fixture
    Set-Content -LiteralPath "$rootExtra/notes.txt" -Value 'keep'
    $busy = New-Fixture
    $heldDirectory = New-Fixture
    $missing = New-Fixture
    Remove-Item -LiteralPath "$missing$receiptName"
    $linked = New-Fixture
    $outside = New-Item -ItemType Directory -Path "$sandbox/external"
    Set-Content -LiteralPath "$outside/keep" -Value 'keep'
    Assert-DevBuildSource $outside.FullName $PWD.Path
    $junction = New-Item -ItemType Junction -Path "$linked/Desktop/redirect" -Target $outside.FullName
    $stream = New-Fixture
    Set-Content -LiteralPath "$stream/$msiName" -Stream 'extra' -Value 'keep'
    $current = New-Fixture -Version $installed
    $newer = New-Fixture -Version '26.1.1.11'
    $changedMsi = New-Fixture
    Set-Content -LiteralPath "$changedMsi/$msiName" -Value 'changed'
    $renamed = New-Fixture
    Rename-Item -LiteralPath "$renamed/$msiName" -NewName "RefineID.CardDriver-26.1.1.1-$cpu.msi"
    $edits = Get-Content -LiteralPath "$renamed$receiptName"
    $edits[1] = '26.1.1.1'
    Set-Content -LiteralPath "$renamed$receiptName" -Value $edits
    $copied = Join-Path $cache ([guid]::NewGuid().ToString('N'))
    Copy-Item -LiteralPath $other -Destination $copied -Recurse
    Copy-Item -LiteralPath "$other$receiptName" -Destination "$copied$receiptName"
    $readOnly = New-Fixture
    (Get-Item "$readOnly/$launcher").IsReadOnly = $true
    $invalid = New-Fixture
    $note = Join-Path $invalid 'Desktop/notes.txt'
    Set-Content -LiteralPath $note -Value 'keep'
    $noApp = New-Fixture
    Remove-Item -LiteralPath "$noApp/Desktop" -Recurse

    . "$PSScriptRoot/dev-build-retirement.ps1"
    $holder = [RefineID.BuildRetirement]::new()
    $holder.HoldDirectory("$heldDirectory\Desktop\Assets")
    $lock = [IO.File]::Open("$busy/$launcher", 'Open', 'Read', 'Read')
    try {
        $preview = Invoke-Housekeeping -Branch refs/heads/test
        if (!$preview.Contains("$(Split-Path $stale -Leaf)  verdict: CANDIDATE ") -or
            $preview.Contains("$(Split-Path $readOnly -Leaf)  verdict: CANDIDATE ") -or
            $preview.Contains((Split-Path $other -Leaf)) -or !(Test-Path -LiteralPath "$stale/$launcher")) {
            throw "Unexpected preview $preview"
        }
        $result = Invoke-Housekeeping -Clean -Branch refs/heads/test
        if ((Test-Path -LiteralPath "$stale/Desktop") -or (Test-Path -LiteralPath "$stale/$msiName") -or
            (Test-Path -LiteralPath "$stale$receiptName") -or (Get-Content -LiteralPath $log) -ne 'diagnostic') {
            throw "Stale build or log mishandled. $result"
        }
        if (!(Test-Path -LiteralPath "$other/$launcher")) { throw 'Wrong branch removed.' }
        $result = Invoke-Housekeeping -Clean
        if (Test-Path -LiteralPath $other) { throw "Missed other branch. $result" }
        foreach ($kept in $current, $newer, $renamed) {
            if (!(Test-Path -LiteralPath "$kept/$launcher")) { throw "Removed a protected build. $result" }
        }
        foreach ($kept in $modified, $extra, $rootExtra, $missing, $busy, $linked, $stream, $changedMsi, $invalid, $readOnly, $copied, $heldDirectory) {
            foreach ($name in $msiName, $launcher, 'Desktop/Assets/logo.png') {
                if (!(Test-Path -LiteralPath "$kept/$name")) { throw "Unsafe removal in $kept. $result" }
            }
        }
        if (!(Test-Path -LiteralPath $note) -or !(Test-Path -LiteralPath "$noApp/$msiName")) {
            throw 'An invalid receipt authorized deletion.'
        }
        if (!(Test-Path -LiteralPath "$outside/keep")) { throw 'Followed a junction.' }
    } finally { $lock.Dispose(); $holder.Dispose() }
    (Get-Item "$readOnly/$launcher").IsReadOnly = $false
    $result = Invoke-Housekeeping -Clean
    if (Test-Path -LiteralPath $busy, $readOnly, $heldDirectory | Where-Object { $_ }) { throw "Missed released build. $result" }
    # A host install cannot retire a pending transfer, even at a higher
    # version. Replaying a different transfer's proof must also fail.
    $pending = New-TransferFixture
    $otherPC = New-TransferFixture
    $answer = (Get-Content -LiteralPath "$($pending.FullName)$transferName")[2]
    $log = Invoke-Housekeeping -Clean
    foreach ($case in @(@($pending, 'other-pc', $answer), @($otherPC, 'test-pc', $answer), @($pending, 'test-pc', ''))) {
        $blocked = $false
        try { Confirm-DevTransfer $case[0] $case[1] $case[2] $PWD.Path } catch { $blocked = $true }
        if (!$blocked) { throw 'Wrong target, transfer or missing acknowledgment accepted.' }
    }
    if (!(Test-Path -LiteralPath $pending.FullName) -or !(Test-Path -LiteralPath $otherPC.FullName)) {
        throw 'Lost a pending build.'
    }

    # Check target-side rejection without running the real installer.
    $target = New-TransferFixture
    $proof = "$($target.FullName)$confirmedName"
    $check = Join-Path $target.FullName 'scripts/install-dev-transfer.ps1'
    try {
        & $check -VerifyOnly
        throw 'Accepted the wrong architecture.'
    } catch { if ($_.Exception.Message -notlike 'The transferred build does not match*') { throw } }
    if (Test-Path -LiteralPath $proof) { throw 'Failed verification produced confirmation.' }
    Set-Content -LiteralPath $proof -Value 'previous confirmation'
    try {
        & $check -VerifyOnly
        throw 'Reused a successful transfer.'
    } catch { if ($_.Exception.Message -notlike 'Already verified.*') { throw } }
    if ((Get-Content -LiteralPath $proof) -cne 'previous confirmation') { throw 'Replaced existing proof.' }
    $changed = New-TransferFixture
    $proof = (Get-Content -LiteralPath "$($changed.FullName)$transferName")[2]
    Set-Content -LiteralPath "$($changed.FullName)/scripts/install-dev-app.ps1" -Value 'changed'
    Confirm-DevTransfer $changed 'test-pc' $proof $PWD.Path
    if (!(Test-Path -LiteralPath $changed.FullName)) { throw 'Removed a modified transfer.' }

    $held = [IO.File]::Open("$($pending.FullName)/$launcher", 'Open', 'Read', 'None')
    try {
        Confirm-DevTransfer $pending 'test-pc' $answer $PWD.Path
        if (!(Test-Path -LiteralPath "$($pending.FullName)$confirmedName")) { throw 'Lost proof for busy build.' }
    } finally { $held.Dispose() }
    Invoke-DevBuildCleanup -Repository $PWD.Path -Branch 'refs/heads/another' -Clean 6>$null
    if (!(Test-Path -LiteralPath $pending.FullName)) { throw 'Crossed branch boundary.' }
    Invoke-DevBuildCleanup -Repository $PWD.Path 6>$null
    if (!(Test-Path -LiteralPath $pending.FullName)) { throw 'Preview removed a transfer.' }
    Invoke-DevBuildCleanup -Repository $PWD.Path -Clean 6>$null
    if (Test-Path -LiteralPath $pending.FullName) { throw 'Missed verified cross-build without local install.' }
    $proof = (Get-Content -LiteralPath "$($otherPC.FullName)$transferName")[2]
    Confirm-DevTransfer $otherPC 'test-pc' $proof $PWD.Path
    if (Test-Path -LiteralPath $otherPC.FullName) { throw 'Confirmed transfer not retired immediately.' }
    if (!(Test-Path -LiteralPath $changed.FullName) -or !(Test-Path -LiteralPath $current)) { throw 'Unrelated build removed.' }

    Write-Host 'ok: temporary Windows build cleanup'
} finally {
    Pop-Location
    if ($sandbox.Parent.FullName -eq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetTempPath()) -and
        $sandbox.Name.StartsWith('refineid-clean-')) {
        Remove-Item -LiteralPath $sandbox.FullName -Recurse -Force
    }
}
