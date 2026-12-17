; Inno Setup 6.3+. scripts/build_setup.bat recompila o EXE antes dos setups.
; Os motores sao externos ao EXE. O modo site requer Chromium do Playwright.
; O build fornece MyDistDir e le MyAppVersion de src/version.py.
#ifndef MyAppVersion
#error Execute scripts\build_setup.bat para obter a versao de src/version.py
#endif
#define MyAppName "horash"
#define MyAppPublisher "horash"
#define MyAppURL "https://github.com/seiti-kg/horash"

[Setup]
AppId=horash
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
OutputDir={#MyDistDir}
OutputBaseFilename=horash_setup
Compression=lzma
SolidCompression=yes
PrivilegesRequired=lowest
WizardStyle=modern
SetupIconFile=..\web\favicon.ico
UninstallDisplayIcon={app}\horash.exe
DisableDirPage=no
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "brazilianportuguese"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Components]
Name: "core"; Description: "horash (modo site requer Chromium do Playwright)"; Types: full compact custom; Flags: fixed
Name: "yara"; Description: "YARA e regras de deteccao"; Types: full; ExtraDiskSpaceRequired: 104857600
Name: "clamav"; Description: "ClamAV e banco de assinaturas"; Types: full; ExtraDiskSpaceRequired: 314572800

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
; Core e instaladores dos motores
Source: "{#MyDistDir}\horash.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: core
Source: "bootstrap.ps1"; DestDir: "{app}\tools"; Flags: ignoreversion; Components: core
Source: "install_clamav.ps1"; DestDir: "{app}\tools"; Flags: ignoreversion; Components: clamav
Source: "install_yara.ps1"; DestDir: "{app}\tools"; Flags: ignoreversion; Components: yara
Source: "..\yara\fallback.yar"; DestDir: "{app}\yara"; Flags: onlyifdoesntexist; Components: yara
Source: "..\web\favicon.ico"; DestDir: "{app}\web"; Flags: ignoreversion; Components: core
; docs
Source: "..\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion; Components: core
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion; Components: core
Source: "..\docs\*"; DestDir: "{app}\docs"; Flags: ignoreversion recursesubdirs createallsubdirs; Components: core
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion; Components: core

[Icons]
Name: "{group}\horash"; Filename: "{app}\horash.exe"; IconFilename: "{app}\web\favicon.ico"; Components: core
Name: "{group}\{cm:UninstallProgram,horash}"; Filename: "{uninstallexe}"; Components: core
Name: "{autodesktop}\horash (EXE)"; Filename: "{app}\horash.exe"; IconFilename: "{app}\web\favicon.ico"; Tasks: desktopicon; Components: core

[Run]
Filename: "{app}\horash.exe"; Description: "{cm:LaunchProgram,horash}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Preservar bases, regras e arquivos locais que nao pertencem ao manifesto.
Type: dirifempty; Name: "{app}\clamav"
Type: dirifempty; Name: "{app}\yara"

[Code]
var
  BootstrapFailed: Boolean;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if FileExists(ExpandConstant('{app}\horash.bat')) then
    Result := 'Esta pasta ja tem a instalacao PowerShell. Escolha outra pasta.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Args: String;
  ResultCode: Integer;
begin
  if CurStep <> ssPostInstall then Exit;
  if not (WizardIsComponentSelected('clamav') or WizardIsComponentSelected('yara')) then Exit;
  Args := ExpandConstant('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{app}\tools\bootstrap.ps1"');
  if not WizardIsComponentSelected('clamav') then Args := Args + ' -no-clamav';
  if not WizardIsComponentSelected('yara') then Args := Args + ' -no-yara';
  if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
              Args, ExpandConstant('{app}'), SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode)
     or (ResultCode <> 0) then
  begin
    BootstrapFailed := True;
    Log('Falha no bootstrap. Codigo ' + IntToStr(ResultCode));
    SuppressibleMsgBox('Instalacao parcial. Verifique os motores em Config e execute tools\bootstrap.ps1 novamente.',
                       mbInformation, MB_OK, IDOK);
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  if BootstrapFailed then Result := 10 else Result := 0;
end;
