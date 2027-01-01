; Copyright 2027 Petri Koistinen
; SPDX-License-Identifier: Apache-2.0
; Inputs are the two checked native builds from one GitHub Actions run.
[Setup]
AppId=RefineID.Desktop.{#Channel}
AppName=RefineID {#Channel} (unsigned test)
AppVersion={#BuildVersion}
AppPublisher=RefineID
DefaultDirName={localappdata}\Programs\RefineID-{#Channel}
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64os or arm64
ArchitecturesInstallIn64BitMode=x64os or arm64
MinVersion=10.0.19041
OutputBaseFilename=RefineID-{#Channel}-{#BuildVersion}
UninstallDisplayIcon={app}\RefineID.exe
SetupIconFile=..\..\apps\RefineID-winui\Assets\AppIcon.ico
Compression=lzma2/fast
SolidCompression=no
WizardStyle=modern
UsePreviousTasks=no
RestartApplications=no

[Tasks]
Name: "cards"; Description: "Install or update RefineID Card Driver for all users (requires administrator approval, removed separately)"

[Files]
Source: "{#Inputs}\x64\card-x64.msi"; Flags: dontcopy
Source: "{#Inputs}\arm64\card-arm64.msi"; Flags: dontcopy
Source: "{#Inputs}\x64\{#Config}\*"; DestDir: "{app}"; Excludes: "*.pdb"; Flags: recursesubdirs ignoreversion; Check: not IsArm64
Source: "{#Inputs}\arm64\{#Config}\*"; DestDir: "{app}"; Excludes: "*.pdb"; Flags: recursesubdirs ignoreversion; Check: IsArm64

[Icons]
Name: "{autoprograms}\RefineID {#Channel}"; Filename: "{app}\RefineID.exe"

[Run]
Filename: "{app}\RefineID.exe"; Description: "Open RefineID {#Channel}"; Flags: nowait postinstall skipifsilent

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  PackageName: String;
  Status: Integer;
begin
  Result := '';
  if not WizardIsTaskSelected('cards') then exit;
  if IsArm64 then PackageName := 'card-arm64.msi' else PackageName := 'card-x64.msi';
  ExtractTemporaryFile(PackageName);
  if not Exec(ExpandConstant('{sys}\msiexec.exe'),
      '/i "' + ExpandConstant('{tmp}\') + PackageName + '" /passive /norestart',
      '', SW_SHOW, ewWaitUntilTerminated, Status) then
    Result := SysErrorMessage(Status)
  else if Status = 3010 then
    NeedsRestart := True
  else if Status <> 0 then
    Result := 'Card Driver setup failed (' + IntToStr(Status) +
      '). Retry or go back and deselect the optional Card Driver.';
end;
