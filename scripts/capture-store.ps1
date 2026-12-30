# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$AppDirectory,
    [Parameter(Mandatory)][string]$Destination,
    [ValidateSet('Queue','Original','Modified','Batch','Limits','Pairing','Empty')][string]$Screen = 'Queue'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$app = (Get-Item -LiteralPath $AppDirectory).FullName
if (Test-Path -LiteralPath $Destination) { throw 'Choose a new output directory.' }
$deps = Get-Content -LiteralPath "$app/RefineID.deps.json" -Raw | ConvertFrom-Json -AsHashtable
if ($deps.runtimeTarget.name -cnotmatch '/(win-(arm64|x64))$') { throw 'Expected a Windows desktop build.' }
$rid = $Matches[1]
$arch = $Matches[2]
if (!$IsWindows -or
    $arch -ne [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -or
    $arch -ne [System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString()) {
    throw 'Capture on a native desktop of the same architecture.'
}
# Use the same Windows projection as the GitHub build, even on an older local SDK.
$projection = @($deps.libraries.Keys | Where-Object { $_ -like 'runtimepack.Microsoft.Windows.SDK.NET.Ref/*' })
if ($projection.Count -ne 1 -or $projection[0] -cnotmatch '/(\d+\.\d+\.\d+\.\d+)$') {
    throw 'Expected the Windows SDK version in RefineID.deps.json.'
}
$sdk = $Matches[1]
$project = Join-Path (Split-Path -Parent $PSScriptRoot) 'tests/StoreScreenshots'
$work = [IO.Directory]::CreateTempSubdirectory('refineid-screenshots-').FullName
try {
    $hostDir = "$work/host"
    dotnet build $project -c Release --no-incremental -r $rid -o $hostDir `
        "-p:PackageRoot=$app" "-p:WindowsSdkPackageVersion=$sdk" "-p:IntermediateOutputPath=$work\obj\"
    if ($LASTEXITCODE) { throw 'Could not build the capture host.' }
    if ((Get-FileHash -LiteralPath "$app/RefineID.dll").Hash -ne
        (Get-FileHash -LiteralPath "$hostDir/RefineID.dll").Hash) { throw 'Wrong WinUI assembly.' }
    # Keep the original desktop build intact. Use its compiled XAML, language
    # resources and icon, with the index named after the host executable.
    Copy-Item -LiteralPath "$app/RefineID.pri" -Destination "$hostDir/StoreScreenshots.pri" -Force
    Get-ChildItem -LiteralPath $app -File -Filter '*.xbf' | Copy-Item -Destination $hostDir -Force
    if (!(Test-Path -LiteralPath "$hostDir/Assets")) {
        Copy-Item -LiteralPath "$app/Assets" -Destination $hostDir -Recurse
    }
    if ($Screen -notin 'Queue','Pairing','Empty') {
        Copy-Item -LiteralPath "$app/refineid_settings_ffi.dll" -Destination $hostDir
        foreach ($sample in 'original','modified') {
            Copy-Item -LiteralPath "$PSScriptRoot/../doc/verification/RefineID-$sample.pdf" -Destination $hostDir
        }
    }
    $languages = 'en-US','fi-FI','sv-SE','et-EE'
    foreach ($language in $languages) {
        $process = Start-Process -FilePath "$hostDir/StoreScreenshots.exe" -ArgumentList @($language, $Screen) `
            -WorkingDirectory $hostDir -WindowStyle Hidden -PassThru -RedirectStandardError "$work/error.txt"
        if (!$process.WaitForExit(30000)) {
            $process.Kill()
            $process.WaitForExit()
            throw "Timed out capturing $language."
        }
        $process.WaitForExit()
        if ($process.ExitCode -ne 0 -or !(Test-Path -LiteralPath "$hostDir/$language.png")) {
            # Report only the exception type from the host, never runtime dumps or file paths.
            $reason = "exit code $($process.ExitCode)"
            if ((Get-Content -LiteralPath "$work/error.txt" -Raw) -cmatch '^Capture stopped: (\w+)\s*$') {
                $reason = $Matches[1]
            }
            throw "Capture failed for $language ($reason). Check the app version, language, display scaling and desktop session."
        }
        Write-Host "Captured $language."
    }
    $output = New-Item -ItemType Directory -Path $Destination
    foreach ($language in $languages) {
        Copy-Item -LiteralPath "$hostDir/$language.png" -Destination $output.FullName
    }
} finally {
    $scratch = Get-Item -LiteralPath $work
    if ($scratch.Parent.FullName -ne (Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName.TrimEnd('\') -or
        $scratch.Name -notlike 'refineid-screenshots-*' -or $scratch.LinkType) {
        throw 'Unexpected capture scratch directory.'
    }
    Remove-Item -LiteralPath $scratch.FullName -Recurse -Force
}
