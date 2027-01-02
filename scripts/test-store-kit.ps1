# Copyright Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Upload,
    [Parameter(Mandatory)][string]$Report
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$appcert = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\App Certification Kit\appcert.exe'
if (!(Test-Path -LiteralPath $appcert -PathType Leaf)) { throw 'Install Windows SDK App Certification Kit on x64.' }
if (Test-Path -LiteralPath $Report) { throw 'Use a fresh report path.' }
$Report = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Report)
Add-Type -AssemblyName System.IO.Compression.FileSystem
$file = Join-Path ([IO.Path]::GetTempPath()) "$([guid]::NewGuid()).msix"
$zip = [IO.Compression.ZipFile]::OpenRead((Get-Item -LiteralPath $Upload).FullName)
try {
    $zipName = [IO.Path]::GetFileNameWithoutExtension($Upload)
    if ($zip.Entries.Count -ne 1 -or $zip.Entries[0].FullName -cne "$zipName.msix") {
        throw 'Unexpected Store upload.'
    }
    [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.Entries[0], $file)
} finally { $zip.Dispose() }

try {
    & $appcert reset
    if ($LASTEXITCODE) { throw 'Cannot reset the certification kit.' }
    & $appcert test -appxpackagepath $file -reportoutputpath $Report
    if ($LASTEXITCODE) { throw "Kit execution failed ($LASTEXITCODE)." }
    $xml = [xml]::new()
    $xml.Load($Report)
    $tests = $xml.SelectNodes('/REPORT/REQUIREMENTS//TEST')
    if (!$tests.Count -or $xml.REPORT.PARTIAL_RUN -cne 'FALSE' -or $xml.REPORT.OVERALL_RESULT -cne 'PASS') {
        throw 'Missing, partial or failed certification report.'
    }
    foreach ($test in $tests) {
        $result = $test.SelectSingleNode('RESULT')
        if (!$result -or $result.InnerText -cnotin 'PASS', 'FAIL') { throw 'Missing or unknown test result.' }
        if ($result.InnerText -ceq 'PASS') { continue }
        # Keep the full report on the runner. Only print binary leaf names,
        # never package paths, machine metadata or raw diagnostic text.
        foreach ($node in $test.SelectNodes('.//text() | .//@*')) {
            $names = [regex]::Matches($node.Value, '(?i)[a-z0-9_][a-z0-9_.-]*\.(?:dll|exe)\b')
            if ($names.Count) { Write-Host "Kit binaries: $($names.Value -join ', ')" }
        }
        if ($test.OPTIONAL -cne 'TRUE') { throw "Required kit test failed: $($test.NAME)" }
        Write-Warning "Optional kit test needs review: $($test.NAME)"
    }
    Write-Host "Kit package checks passed. $($tests.Count) results. No app deployment."
} finally { Remove-Item -LiteralPath $file }
