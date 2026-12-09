; Oyster Windows installer (Inno Setup 6). Built by .github/workflows/binaries.yml:
;   iscc /DAppVersion=0.4.0 /DGuiDir=...\Oyster /DCliExe=...\oyster.exe /DOutputDir=... oyster.iss
; Per-user install (no admin rights): the desktop app, the oyster CLI and an optional PATH entry.

#ifndef AppVersion
  #error Pass /DAppVersion=x.y.z
#endif

[Setup]
AppId={{6F1C2B7E-3D7A-4E55-9B8E-CE27A4D0B1F3}
AppName=Oyster
AppVersion={#AppVersion}
AppVerName=Oyster {#AppVersion}
AppPublisher=ABYSSS
AppPublisherURL=https://abysss.io
AppSupportURL=https://abysss.io
DefaultDirName={autopf}\Oyster
DefaultGroupName=Oyster
DisableProgramGroupPage=yes
UsePreviousAppDir=no
UsePreviousGroup=no
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename=Oyster-PKI-{#AppVersion}-windows-x64-installer
SetupIconFile=..\icons\oyster.ico
UninstallDisplayIcon={app}\Oyster.exe
LicenseFile=..\..\LICENSE
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "Add the oyster command-line tool to PATH"; GroupDescription: "Command line:"

[Files]
Source: "{#GuiDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#CliExe}"; DestDir: "{app}\bin"; DestName: "oyster.exe"; Flags: ignoreversion

[Icons]
Name: "{group}\Oyster"; Filename: "{app}\Oyster.exe"
Name: "{group}\Uninstall Oyster"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Oyster"; Filename: "{app}\Oyster.exe"; Tasks: desktopicon

[Registry]
Root: HKA; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; \
  ValueData: "{olddata};{app}\bin"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}\bin'))

[Run]
Filename: "{app}\Oyster.exe"; Description: "{cm:LaunchProgram,Oyster}"; Flags: nowait postinstall skipifsilent

[Code]
function EnvironmentRoot: Integer;
begin
  if IsAdminInstallMode then
    Result := HKEY_LOCAL_MACHINE
  else
    Result := HKEY_CURRENT_USER;
end;

function EnvironmentKey: String;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

function NeedsAddPath(Dir: String): Boolean;
var
  Paths: String;
begin
  if not RegQueryStringValue(EnvironmentRoot, EnvironmentKey, 'Path', Paths) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Paths) + ';') = 0;
end;

procedure RemovePath(Dir: String);
var
  Paths: String;
  P: Integer;
begin
  if not RegQueryStringValue(EnvironmentRoot, EnvironmentKey, 'Path', Paths) then
    exit;
  P := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Paths) + ';');
  if P = 0 then
    exit;
  Delete(Paths, P - 1, Length(Dir) + 1);
  RegWriteExpandStringValue(EnvironmentRoot, EnvironmentKey, 'Path', Paths);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemovePath(ExpandConstant('{app}\bin'));
end;
