# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Build test artifacts only. No signing key, installation or publishing.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('x64', 'arm64')]
    [string]$Architecture,

    [Parameter(Mandatory)]
    [string]$Destination
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$arch = $Architecture.ToLowerInvariant()
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root 'apps\RefineID-winui\RefineID.csproj'
$staging = [IO.Directory]::CreateTempSubdirectory('refineid-packages-').FullName
$output = New-Item -ItemType Directory -Path $Destination

# Use the Store revision convention. Symbols and submission metadata are separate.
& dotnet build $project -c Release "-p:Platform=$arch" `
    -p:RefineIdNightlyBuild=true -p:GenerateAppxPackageOnBuild=true `
    -p:AppxPackageSigningEnabled=false -p:UapAppxPackageBuildMode=SideloadOnly `
    -p:DebugType=none -p:DebugSymbols=false "-p:AppxPackageDir=$staging\"
if ($LASTEXITCODE) { throw 'MSIX build failed.' }

& (Join-Path $root 'packaging\windows\build-msi.ps1') -Architecture $arch -OutputDirectory $staging

$app = @(Get-ChildItem -LiteralPath $staging -Recurse -File -Filter 'RefineID_*.msix')
$driver = @(Get-ChildItem -LiteralPath $staging -File -Filter 'RefineID.CardDriver-*.msi')
if ($app.Count -ne 1 -or $driver.Count -ne 1) { throw 'Expected one app and one driver installer.' }

$zip = [IO.Compression.ZipFile]::OpenRead($app[0].FullName)
try {
    $manifest = [xml]::new()
    $stream = $zip.GetEntry('AppxManifest.xml').Open()
    try { $manifest.Load($stream) } finally { $stream.Dispose() }
    $identity = $manifest.Package.Identity
    if ($identity.ProcessorArchitecture -ne $arch -or ([version]$identity.Version).Revision -ne 0 `
        -or $identity.Version -eq '1.0.0.0') {
        throw 'Unexpected app architecture or Store version.'
    }
    foreach ($name in 'RefineID.exe', 'refineid_rapp_ffi.dll', 'refineid_settings_ffi.dll') {
        $entry = $zip.GetEntry($name)
        if (!$entry -or !$entry.Length) { throw "Missing $name in MSIX." }
        $image = [IO.MemoryStream]::new()
        try {
            $stream = $entry.Open()
            try { $stream.CopyTo($image) } finally { $stream.Dispose() }
            $image.Position = 0
            $pe = [System.Reflection.PortableExecutable.PEReader]::new($image)
            try {
                $expected = if ($arch -eq 'x64') { 'Amd64' } else { 'Arm64' }
                if ($pe.PEHeaders.CoffHeader.Machine.ToString() -ne $expected) {
                    throw "Wrong architecture in $name."
                }
            } finally { $pe.Dispose() }
        } finally { $image.Dispose() }
    }
    if ($zip.Entries.Name -match '^(refineid_minidriver\.dll|refineid_pkcs11\.dll|refineid-agent\.exe|.*\.msi)$') {
        throw 'Driver payload in the app package.'
    }
} finally { $zip.Dispose() }

# Open the installer database read-only. Never execute it to check the platform.
if ($driver[0].Length -gt 16MB -or
    (Get-AuthenticodeSignature -LiteralPath $driver[0].FullName).Status -ne 'NotSigned') {
    throw 'Expected an unsigned driver MSI within the app download limit.'
}
$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $installer.OpenDatabase($driver[0].FullName, 0)
if ($database.SummaryInformation(0).Property(7).Split(';')[0] -ne $arch) {
    throw 'Wrong MSI platform.'
}
$view = $database.OpenView("SELECT Value FROM Property WHERE Property='ProductName'")
$view.Execute()
if ($view.Fetch().StringData(1) -cne 'RefineID Card Driver') { throw 'Wrong MSI product.' }
$view.Close()
$view = $database.OpenView('SELECT FileName FROM File')
$view.Execute()
$files = while ($record = $view.Fetch()) { $record.StringData(1).Split('|')[-1] }
$view.Close()
if ($files.Count -ne 3) { throw 'Unexpected files in the nightly driver MSI.' }
foreach ($name in 'refineid_minidriver.dll', 'refineid-agent.exe', 'refineid_pkcs11.dll') {
    if ($name -notin $files) { throw "Missing $name in MSI." }
}
$view = $database.OpenView("SELECT Directory_, KeyPath FROM Component WHERE Component='Pkcs11Dll'")
$view.Execute()
$module = $view.Fetch()
if (!$module -or $module.StringData(1) -cne 'RefineIDFolder' -or $module.StringData(2) -cne 'Pkcs11Dll') {
    throw 'Expected a separate PKCS#11 component under Program Files\RefineID.'
}
$view.Close()
$view = $database.OpenView("SELECT FileName, DirProperty, InstallMode FROM RemoveFile WHERE Component_='Pkcs11Dll'")
$view.Execute()
$replacement = $view.Fetch()
if (!$replacement -or $replacement.StringData(1).Split('|')[-1] -cne 'refineid_pkcs11.dll' -or
    $replacement.StringData(2) -cne 'RefineIDFolder' -or $replacement.IntegerData(3) -ne 1 -or $view.Fetch()) {
    throw 'Expected replacement of only the previous PKCS#11 DLL on install.'
}
$view.Close()

Copy-Item -LiteralPath $app[0].FullName, $driver[0].FullName -Destination $output.FullName
Get-ChildItem -LiteralPath $output.FullName -File | Get-FileHash -Algorithm SHA256
