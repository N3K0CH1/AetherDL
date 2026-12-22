; SPDX-License-Identifier: GPL-3.0-or-later
; Copyright (C) 2026 N3K0CH1
; Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.
;
; Inno Setup 6 installer script for AetherDL (Windows 10 / 11 x64).

#ifndef MyAppVersion
  #define MyAppVersion "1.8.13"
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
AppMutex={#MyAppMutex}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "magnetassoc"; Description: "Associate magnet: links with {#MyAppName}"; GroupDescription: "Protocol & File Associations:"
Name: "torrentassoc"; Description: "Associate .torrent files with {#MyAppName}"; GroupDescription: "Protocol & File Associations:"

[InstallDelete]
; Remove previous PyInstaller runtime directory before unpacking upgraded bundle to prevent stale DLL/.pyd conflicts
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
Root: HKA; Subkey: "Software\Classes\magnet\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""; Tasks: magnetassoc

; .torrent file association via ProgID AetherDL.Torrent
Root: HKA; Subkey: "Software\Classes\AetherDL.Torrent"; ValueType: string; ValueName: ""; ValueData: "BitTorrent Metadata File"; Flags: uninsdeletekey; Tasks: torrentassoc
Root: HKA; Subkey: "Software\Classes\AetherDL.Torrent\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"",0"; Tasks: torrentassoc
Root: HKA; Subkey: "Software\Classes\AetherDL.Torrent\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""; Tasks: torrentassoc
Root: HKA; Subkey: "Software\Classes\.torrent"; ValueType: string; ValueName: ""; ValueData: "AetherDL.Torrent"; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: torrentassoc
Root: HKA; Subkey: "Software\Classes\.torrent\OpenWithProgids"; ValueType: string; ValueName: "AetherDL.Torrent"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: torrentassoc

; Remove runtime-registered Windows toast notification AppUserModelId key on uninstall
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\{#MyAppUserModelId}"; Flags: dontcreatekey uninsdeletekey

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Clean ephemeral runtime lock/cache files and residual runtime directory while preserving user downloads and aether.db
Type: files; Name: "{localappdata}\aether-dl\instance.json"
Type: filesandordirs; Name: "{localappdata}\aether-dl\cache"
Type: filesandordirs; Name: "{app}\_internal"
Type: dirifempty; Name: "{app}"

[Code]
const
  WebView2ClientGuid = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  WebView2DownloadUrl = 'https://go.microsoft.com/fwlink/p/?LinkId=2124703';

function HasValidWebView2Version(const RootKey: Integer; const SubKey: String): Boolean;
var
  Ver: String;
begin
  Result := False;
  if RegQueryStringValue(RootKey, SubKey, 'pv', Ver) then
  begin
    if (Ver <> '') and (Ver <> '0.0.0.0') then
      Result := True;
  end;
end;

function IsWebView2RuntimeInstalled(): Boolean;
begin
  Result :=
    HasValidWebView2Version(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\' + WebView2ClientGuid) or
    HasValidWebView2Version(HKLM, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\' + WebView2ClientGuid) or
    HasValidWebView2Version(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\' + WebView2ClientGuid);
end;

function InitializeSetup(): Boolean;
var
  ErrCode: Integer;
begin
  Result := True;
  if (not WizardSilent()) and (not IsWebView2RuntimeInstalled()) then
  begin
    if MsgBox(
      'Microsoft Edge WebView2 Runtime was not detected on this system.' + #13#10 + #13#10 +
      'AetherDL uses Windows 10/11 Edge WebView2 for its hardware-accelerated Liquid Glass UI.' + #13#10 +
      'Would you like to open the official Microsoft WebView2 Runtime download page now?',
      mbConfirmation,
      MB_YESNO
    ) = IDYES then
    begin
      ShellExec('open', WebView2DownloadUrl, '', '', SW_SHOWNORMAL, ewNoWait, ErrCode);
    end;
  end;
end;
