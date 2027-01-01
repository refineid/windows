# Copyright 2027 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('x64','arm64')][string]$Architecture,
    [Parameter(Mandatory)][string]$Candidates,
    [Parameter(Mandatory)][string]$Destination
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$driver = @(Get-ChildItem -LiteralPath $Candidates -File -Filter "RefineID.CardDriver-*-$Architecture.msi")
if ($driver.Count -ne 1 -or $driver[0].Name -notmatch '^RefineID\.CardDriver-([0-9.]+)-') {
    throw 'Missing verified driver from the native build.'
}
$version = [version]$Matches[1]
$null = New-Item -ItemType Directory -Path $Destination
$version.ToString() | Set-Content "$Destination/version.txt" -Encoding ascii
Copy-Item -LiteralPath $driver[0].FullName -Destination "$Destination/card-$Architecture.msi"
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products '*' -property installationPath
if (!$vs) { throw 'Missing Visual Studio installation.' }
$crt = Get-ChildItem "$vs/VC/Redist/MSVC/*/$Architecture/Microsoft.VC*.CRT" -Directory |
    Where-Object { $_.Parent.Parent.Name -match '^\d+\.\d+\.\d+(\.\d+)?$' } |
    Sort-Object { [version]$_.Parent.Parent.Name } -Descending | Select-Object -First 1
if (!$crt) { throw "Missing $Architecture redistributable runtime." }
foreach ($config in 'Debug','Release') {
    $out = Join-Path $Destination $config
    $obj = Join-Path (Split-Path -Parent $Destination) "desktop-obj-$config"
    dotnet build "$root/apps/RefineID-winui/RefineID.csproj" --no-incremental -c $config -o $out `
        "-p:IntermediateOutputPath=$obj\" "-p:Platform=$Architecture" "-p:RefineIdVersion=$version" -p:WindowsPackageType=None `
        -p:EnableMsixTooling=false -p:GenerateAppxPackageOnBuild=false -p:WindowsAppSDKSelfContained=true `
        -p:SelfContained=true -p:DebugType=none -p:DebugSymbols=false
    if ($LASTEXITCODE) { throw "Desktop build failed for $config." }
    Copy-Item "$($crt.FullName)/*.dll" -Destination $out
    foreach ($file in 'RefineID.exe','RefineID.dll','RefineID.pri','refineid_rapp_ffi.dll',
             'refineid_settings_ffi.dll','coreclr.dll','Microsoft.UI.Xaml.dll','vcruntime140.dll') {
        if (!(Test-Path -LiteralPath "$out/$file" -PathType Leaf)) { throw "Missing $file in $config." }
    }
    if (Get-ChildItem -LiteralPath $out -Recurse -File | Where-Object Name -In @(
        'refineid_minidriver.dll','refineid_pkcs11.dll','refineid-agent.exe')) {
        throw 'Middleware must be installed by Windows Installer.'
    }
    foreach ($native in 'RefineID.exe','refineid_rapp_ffi.dll','refineid_settings_ffi.dll',
             'coreclr.dll','Microsoft.UI.Xaml.dll','vcruntime140.dll') {
        $pe = [System.Reflection.PortableExecutable.PEReader]::new([IO.File]::OpenRead("$out/$native"))
        try {
            $expected = if ($Architecture -eq 'x64') { 'Amd64' } else { 'Arm64' }
            if ($pe.PEHeaders.CoffHeader.Machine.ToString() -ne $expected) {
                throw "Incorrect architecture for $native in $config."
            }
        } finally { $pe.Dispose() }
    }
    $app = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes("$out/RefineID.dll"))
    foreach ($type in 'DevErrorWindow','DevErrorLog') {
        if ($app.Contains($type) -ne ($config -eq 'Debug')) { throw "Unexpected $type in $config." }
    }
}
