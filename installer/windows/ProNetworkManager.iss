; Pro Network Manager - Inno Setup 6 kurulum betiği
; Derleme: ISCC.exe /DAppVersion=0.3.0 ProNetworkManager.iss

#ifndef AppVersion
  #define AppVersion "0.3.0"
#endif
#ifndef BinDir
  #define BinDir "..\..\bin"
#endif

[Setup]
AppId={{6C1E8F2A-4B7D-4E3A-9C55-0F1B2D3E4A5C}
AppName=Pro Network Manager
AppVersion={#AppVersion}
AppVerName=Pro Network Manager {#AppVersion}
AppPublisher=Pro Technologies
DefaultDirName={autopf}\Pro Network Manager
DefaultGroupName=Pro Network Manager
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=Output
OutputBaseFilename=ProNetworkManager-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
SetupIconFile=..\icons\ProNetworkManager.ico
UninstallDisplayIcon={app}\ProNetworkManager.ico
UninstallDisplayName=Pro Network Manager

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#BinDir}\ProNetworkManager.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\pronet.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\icons\ProNetworkManager.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Pro Network Manager"; Filename: "{app}\ProNetworkManager.exe"; IconFilename: "{app}\ProNetworkManager.ico"
Name: "{autodesktop}\Pro Network Manager"; Filename: "{app}\ProNetworkManager.exe"; IconFilename: "{app}\ProNetworkManager.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\pronet.exe"; Parameters: "service install"; Flags: runhidden waituntilterminated; StatusMsg: "Servis kuruluyor..."
Filename: "{app}\ProNetworkManager.exe"; Description: "{cm:LaunchProgram,Pro Network Manager}"; Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\ProNetworkManager"

[UninstallRun]
Filename: "{app}\pronet.exe"; Parameters: "service uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallService"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  OldExe: String;
  ResultCode: Integer;
begin
  Result := '';
  OldExe := ExpandConstant('{app}\pronet.exe');
  if FileExists(OldExe) then
    Exec(OldExe, 'service uninstall', ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ResultCode);
  { Her kurulum temiz başlar: eski hesap oturumları ve cihaz anahtarları silinir. }
  DelTree(ExpandConstant('{commonappdata}\ProNetworkManager'), True, True, True);
  DelTree(ExpandConstant('{userappdata}\ProNet'), True, True, True);
end;
