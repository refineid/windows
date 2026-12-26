# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3

function Get-DriverProductVersion {
    param([version]$Version)

    # Match Version::product_version in crates/refineid-msi/src/build.rs.
    $hour = [math]::Floor($Version.Revision / 100)
    $minute = $Version.Revision % 100
    if ($Version.Major -lt 10 -or $Version.Major -gt 99 -or $Version.Minor -lt 1 -or $Version.Minor -gt 12 -or
        $Version.Build -lt 1 -or $Version.Build -gt [datetime]::DaysInMonth(2000 + $Version.Major, $Version.Minor) -or
        $Version.Revision -lt 0 -or $hour -gt 23 -or $minute -gt 59) {
        throw 'Invalid driver release date or time.'
    }
    $slot = [math]::Floor(($hour * 60 + $minute) * 1000 / 1440)
    return '{0}.{1}.{2}' -f $Version.Major, $Version.Minor, ($Version.Build * 1000 + $slot)
}

function Read-DriverRelease {
    param([string]$Path = (Join-Path $PSScriptRoot '../../apps/RefineID-winui/DriverRelease.json'))

    # Match the app's strict JSON syntax, including case and duplicate keys.
    $stream = [IO.File]::OpenRead((Get-Item -LiteralPath $Path).FullName)
    try {
        $json = [Text.Json.JsonDocument]::Parse($stream, [Text.Json.JsonDocumentOptions]::new())
    } catch { throw 'Invalid driver release JSON.' } finally { $stream.Dispose() }
    try {
        $record = @{}
        foreach ($entry in $json.RootElement.EnumerateObject()) {
            if ($entry.Name -cnotin 'version','arm64','x64' -or $record.ContainsKey($entry.Name) -or
                $entry.Value.ValueKind -ne 'String') { throw 'Invalid driver release record.' }
            $record[$entry.Name] = $entry.Value.GetString()
        }
        if ($record.Count -ne 3) { throw 'Invalid driver release record.' }
    } finally { $json.Dispose() }
    if ($record.version -eq '' -and $record.arm64 -eq '' -and $record.x64 -eq '') { return }
    if ($record.version -cnotmatch '^[0-9]{2}\.[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,4}\z' -or
        ([version]$record.version).ToString() -cne $record.version -or
        $record.arm64 -notmatch '^[a-f0-9]{64}\z' -or $record.x64 -notmatch '^[a-f0-9]{64}\z' -or
        $record.arm64 -eq $record.x64) { throw 'Invalid driver release record.' }
    $null = Get-DriverProductVersion ([version]$record.version)
    return $record
}

function Assert-DriverSignature {
    param([string]$Path, [string]$Signer)

    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
        !$signature.TimeStamperCertificate -or
        $signature.SignerCertificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -ne $Signer) {
        throw "Expected a trusted, timestamped signature from the approved publisher on $([IO.Path]::GetFileName($Path))."
    }
}

function Get-DriverPayload {
    param([string]$Path, [string]$Architecture, [version]$Version, [switch]$Nightly)

    # Read the MSI database and its embedded cabinet without installing anything.
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.OpenDatabase($Path, 0)
    $platform = $database.SummaryInformation(0).Property(7).Split(';')[0]
    if ($platform -ne $Architecture) { throw 'Wrong MSI architecture.' }
    $view = $database.OpenView('SELECT Property, Value FROM Property')
    $null = $view.Execute()
    $properties = @{}
    while ($row = $view.Fetch()) { $properties[$row.StringData(1)] = $row.StringData(2) }
    $null = $view.Close()
    if ($properties.ProductName -ne 'RefineID Card Driver' -or $properties.Manufacturer -ne 'RefineID' -or
        $properties.ProductVersion -ne (Get-DriverProductVersion $Version)) {
        throw 'Unexpected MSI product or version.'
    }

    if ($properties.REBOOT -cne 'ReallySuppress' -or $properties.MSIRESTARTMANAGERCONTROL -cne 'DisableShutdown') {
        throw 'Expected Restart Manager detection without application shutdown or automatic reboot.'
    }
    $view = $database.OpenView("SELECT ``Type``, Source, Target FROM CustomAction WHERE Action='RefineIDWatcherHandoff'")
    $null = $view.Execute()
    $row = $view.Fetch()
    if (!$row -or $row.IntegerData(1) -ne 210 -or $row.StringData(2) -cne 'AgentExe' -or
        $row.StringData(3) -cne '--after-upgrade') { throw 'Unexpected watcher handoff.' }
    $null = $view.Close()

    # Accept only the compressed, single-media layout emitted by refineid-msi.
    $view = $database.OpenView('SELECT DiskId, LastSequence, Cabinet FROM Media')
    $null = $view.Execute()
    $media = $view.Fetch()
    if (!$media -or $media.IntegerData(1) -ne 1 -or $media.StringData(3) -cne '#payload.cab' -or
        $view.Fetch() -or !($database.SummaryInformation(0).Property(15) -band 2)) {
        throw 'Expected a single embedded installer cabinet.'
    }
    $last = $media.IntegerData(2)
    $null = $view.Close()
    $files = @{}
    $sequences = [Collections.Generic.HashSet[int]]::new()
    $view = $database.OpenView('SELECT File, FileName, Attributes, `Sequence`, Version, Language FROM File')
    $null = $view.Execute()
    while ($row = $view.Fetch()) {
        $sequence = $row.IntegerData(4)
        if ($sequence -lt 1 -or $sequence -gt $last -or !$sequences.Add($sequence) -or
            $row.IntegerData(3) -ne 512 -or $files.ContainsKey($row.StringData(1))) {
            throw 'Unexpected installer file mapping.'
        }
        $key = $row.StringData(1)
        if ($key -in 'MinidriverDll','AgentExe','Pkcs11Dll') {
            if ($row.StringData(5) -cne $Version.ToString() -or $row.StringData(6) -cne '1033') {
                throw "Incorrect MSI file version or language for $key."
            }
        } elseif ($row.StringData(5) -or $row.StringData(6)) {
            throw 'Unexpected version on a non-executable payload.'
        }
        $files[$key] = $row.StringData(2).Split('|')[-1]
    }
    $null = $view.Close()
    if ($Nightly -and $files.Count -ne 3) { throw 'Unexpected files in the nightly driver MSI.' }
    if ($files.Count -ne $last) { throw 'Incomplete installer media.' }
    if ($files.MinidriverDll -ne 'refineid_minidriver.dll' -or $files.AgentExe -ne 'refineid-agent.exe' -or
        $files.Pkcs11Dll -ne 'refineid_pkcs11.dll' -or
        !($files.Count -eq 3 -or ($files.Count -eq 5 -and $files.CardDriverInf -eq 'refineid_card.inf' -and
            $files.CardDriverCatalog -eq 'refineid_card.cat'))) {
        throw 'Unexpected installer files.'
    }

    # The UI handler runs before file installation. Require an exact copy
    # of the Card Module checked below, including its release signature.
    $view = $database.OpenView('SELECT Attributes, MessageFilter, Data FROM MsiEmbeddedUI')
    $null = $view.Execute()
    $ui = $view.Fetch()
    if (!$ui -or $ui.IntegerData(1) -ne 3 -or $ui.IntegerData(2) -ne 0x02000023 -or
        $ui.DataSize(3) -lt 1 -or $ui.DataSize(3) -gt 16MB -or $view.Fetch()) {
        throw 'Unexpected installer UI.'
    }
    $embedded = [Text.Encoding]::Latin1.GetBytes($ui.ReadStream(3, $ui.DataSize(3), 1))
    $null = $view.Close()
    $temp = [IO.Directory]::CreateTempSubdirectory('refineid-inspect-').FullName
    $cabinet = Join-Path $temp 'payload.cab'
    $view = $database.OpenView("SELECT Data FROM _Streams WHERE Name='payload.cab'")
    $null = $view.Execute()
    $record = $view.Fetch()
    $length = $record.DataSize(1)
    if ($length -lt 1 -or $length -gt 16MB) { throw 'Unexpected cabinet length.' }
    $stream = $record.ReadStream(1, $length, 1)
    $null = $view.Close()
    [IO.File]::WriteAllBytes($cabinet, [Text.Encoding]::Latin1.GetBytes($stream))
    foreach ($key in 'MinidriverDll', 'AgentExe', 'Pkcs11Dll') {
        & "$env:WINDIR\System32\expand.exe" $cabinet "-F:$key" $temp | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot inspect driver cabinet.' }
        $file = Join-Path $temp $files[$key]
        Copy-Item -LiteralPath (Join-Path $temp $key) -Destination $file
        if ($key -eq 'MinidriverDll' -and
            [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($embedded)) -cne (Get-FileHash $file).Hash) {
            throw 'The installer UI differs from the verified Card Module.'
        }
        $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($file)
        $fixed = [version]::new($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
        $product = [version]::new($info.ProductMajorPart, $info.ProductMinorPart, $info.ProductBuildPart, $info.ProductPrivatePart)
        if ($fixed -ne $Version -or $product -ne $Version -or $installer.FileVersion($file, $true) -cne '1033' -or
            $info.FileVersion -cne $Version.ToString() -or
            $info.ProductVersion -cne $Version.ToString() -or $info.OriginalFilename -cne $files[$key]) {
            throw "Incorrect VERSIONINFO in $key."
        }
        $binary = [IO.File]::OpenRead($file)
        try {
            $pe = [System.Reflection.PortableExecutable.PEReader]::new($binary)
            try {
                $expected = if ($Architecture -eq 'x64') { 'Amd64' } else { 'Arm64' }
                if ($pe.PEHeaders.CoffHeader.Machine.ToString() -ne $expected) {
                    throw "Wrong machine type in $key."
                }
            } finally { $pe.Dispose() }
        } finally { $binary.Dispose() }
        $file
    }
}

function Assert-DriverPackage {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateSet('arm64','x64')][string]$Architecture,
        [Parameter(Mandatory)][version]$Version,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}\z')][string]$Signer
    )

    if ((Get-Item -LiteralPath $Path).Length -gt 16MB) { throw 'MSI exceeds the app download limit.' }
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    Assert-DriverSignature $Path $Signer
    $images = @(Get-DriverPayload $Path $Architecture $Version)
    if ($images.Count -ne 3) { throw 'Incomplete driver payload.' }
    foreach ($image in $images) { Assert-DriverSignature $image $Signer }
    return $hash
}
