; SPDX-License-Identifier: GPL-3.0-or-later
; Copyright (C) 2026 N3K0CH1
; Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
;
; Inno Setup 6 installer script for AetherDL 3.0 (Native Rust + Slint, Windows 10 / 11 x64).

#ifndef MyAppVersion
  #define MyAppVersion "3.2.6"
#endif

#define MyAppName "AetherDL"
#define MyAppPublisher "N3K0CH1"
#define MyAppURL "https://github.com/N3K0CH1/AetherDL"
#define MyAppExeName "AetherDL.exe"
#define MyAppUserModelId "dev.n3k0ch1.AetherDL"
#define MyAppMutex "dev.n3k0ch1.AetherDL.Mutex"
#define MyAppGuid "{{8F4E2C1A-9D3B-4A7E-B6C2-5E1F0A9D8C7B}"

[Setup]
AppId={#MyAppGuid}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
#if VER >= EncodeVer(6,3,0,0)
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#else
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
#endif
MinVersion=10.0.17763
LicenseFile=..\LICENSE
InfoBeforeFile=..\NOTICE
OutputDir=..\dist
OutputBaseFilename=AetherDL-{#MyAppVersion}-windows-x64-setup
SetupIconFile=..\assets\icons\aether.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern
ChangesAssociations=yes
CloseApplications=yes
CloseApplicationsFilter=*.exe
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "magnetassoc"; Description: "Associate magnet: links with {#MyAppName}"; GroupDescription: "Protocol & File Associations:"
Name: "torrentassoc"; Description: "Associate .torrent files with {#MyAppName}"; GroupDescription: "Protocol & File Associations:"

[InstallDelete]
; Clean up legacy v1.x PyInstaller _internal directory when upgrading in-place to native v2.0
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "..\dist\AetherDL\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; AppUserModelID: "{#MyAppUserModelId}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; AppUserModelID: "{#MyAppUserModelId}"; Tasks: desktopicon

[Registry]
; magnet: URI scheme association (HKA resolves to HKCU for no-admin per-user installs)
Root: HKA; Subkey: "Software\Classes\magnet"; ValueType: string; ValueName: ""; ValueData: "URL:Magnet Protocol"; Flags: uninsdeletekey; Tasks: magnetassoc
Root: HKA; Subkey: "Software\Classes\magnet"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""; Tasks: magnetassoc
Root: HKA; Subkey: "Software\Classes\magnet\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"",0"; Tasks: magnetassoc
Root: HKA; Subkey: "Software\Classes\magnet\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" -- ""%1"""; Tasks: magnetassoc

; .torrent file association via ProgID AetherDL.Torrent
Root: HKA; Subkey: "Software\Classes\AetherDL.Torrent"; ValueType: string; ValueName: ""; ValueData: "BitTorrent Metadata File"; Flags: uninsdeletekey; Tasks: torrentassoc
Root: HKA; Subkey: "Software\Classes\AetherDL.Torrent\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"",0"; Tasks: torrentassoc
Root: HKA; Subkey: "Software\Classes\AetherDL.Torrent\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" -- ""%1"""; Tasks: torrentassoc
Root: HKA; Subkey: "Software\Classes\.torrent"; ValueType: string; ValueName: ""; ValueData: "AetherDL.Torrent"; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: torrentassoc
Root: HKA; Subkey: "Software\Classes\.torrent\OpenWithProgids"; ValueType: string; ValueName: "AetherDL.Torrent"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: torrentassoc

; Remove runtime-registered Windows toast notification AppUserModelId key on uninstall
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\{#MyAppUserModelId}"; Flags: dontcreatekey uninsdeletekey

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Clean ephemeral runtime lock/cache files while preserving user downloads and aether.db
Type: files; Name: "{localappdata}\aether-dl\instance.json"
Type: filesandordirs; Name: "{localappdata}\aether-dl\cache"
Type: filesandordirs; Name: "{app}\_internal"
Type: dirifempty; Name: "{app}"

[Code]
function IsSelfUpdate(): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
  begin
    if CompareText(ParamStr(I), '/AETHER_SELFUPDATE') = 0 then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function InitializeSetup(): Boolean;
var
  Waited: Integer;
begin
  Result := True;
  // Only poll up to 10s during an in-app self-update (/AETHER_SELFUPDATE), where AetherDL
  // launches setup.exe right before calling request_quit() (draining transfers & SQLite WAL
  // before releasing its Win32 SingleInstanceGuard mutex). Manual launches prompt immediately.
  if IsSelfUpdate() then
  begin
    Waited := 0;
    while CheckForMutexes('{#MyAppMutex}') and (Waited < 50) do
    begin
      Sleep(200);
      Waited := Waited + 1;
    end;
  end;
  while CheckForMutexes('{#MyAppMutex}') do
  begin
    if WizardSilent then
    begin
      Result := False;
      Exit;
    end;
    if MsgBox(
      'AetherDL is currently running. Please close AetherDL and click Retry to continue installation, or Cancel to exit.',
      mbError,
      MB_RETRYCANCEL
    ) = IDCANCEL then
    begin
      Result := False;
      Exit;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  while CheckForMutexes('{#MyAppMutex}') do
  begin
    if WizardSilent then
    begin
      Result := 'AetherDL is currently running. Close AetherDL before installing.';
      Exit;
    end;
    if MsgBox(
      'AetherDL was started while setup was open. Please close AetherDL and click Retry to continue installation, or Cancel to exit.',
      mbError,
      MB_RETRYCANCEL
    ) = IDCANCEL then
    begin
      Result := 'Installation cancelled because AetherDL is currently running.';
      Exit;
    end;
  end;
end;

function InitializeUninstall(): Boolean;
begin
  Result := True;
  while CheckForMutexes('{#MyAppMutex}') do
  begin
    if UninstallSilent then
    begin
      Result := False;
      Exit;
    end;
    if MsgBox(
      'AetherDL is currently running. Please close AetherDL and click Retry to continue uninstalling, or Cancel to exit.',
      mbError,
      MB_RETRYCANCEL
    ) = IDCANCEL then
    begin
      Result := False;
      Exit;
    end;
  end;
end;
