; Installationsprogramm fuer die Netzanzeige (Inno Setup) - ohne Administratorrechte
#define V GetEnv("NZ_VERSION")
[Setup]
AppId={{3E7A2C51-9B44-4D1F-8C2E-6A0F5B7D1C93}
AppName=Netzanzeige
AppVersion={#V}
AppVerName=Netzanzeige {#V}
DefaultDirName={userpf}\Netzanzeige
DefaultGroupName=Netzanzeige
DisableProgramGroupPage=yes
DisableDirPage=yes
OutputDir=.
OutputBaseFilename=Netzanzeige-Setup-{#V}
SetupIconFile=netzanzeige.ico
UninstallDisplayIcon={app}\Netzanzeige.exe
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=lowest
ArchitecturesInstallIn64BitMode=x64
WizardStyle=modern

[Languages]
Name: "german"; MessagesFile: "compiler:Languages\German.isl"

[Tasks]
Name: "autostart"; Description: "Mit Windows starten"

[Files]
Source: "dist\Netzanzeige\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\Netzanzeige"; Filename: "{app}\Netzanzeige.exe"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Netzanzeige"; ValueData: """{app}\Netzanzeige.exe"""; Tasks: autostart

[Run]
Filename: "{app}\Netzanzeige.exe"; Description: "Netzanzeige jetzt starten"; Flags: postinstall nowait skipifsilent

[Code]
procedure StopApp();
var
  Code: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/im Netzanzeige.exe /f', '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopApp();
  Result := '';
end;

function InitializeUninstall(): Boolean;
begin
  StopApp();
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Netzanzeige');
end;
