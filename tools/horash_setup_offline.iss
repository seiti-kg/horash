; Inno Setup 6.3+. scripts/build_setup.bat recompila o EXE antes dos setups.
; Os motores sao externos ao EXE. O modo site requer Chromium do Playwright.
; MyDistDir, MyYarc e MyAppVersion sao fornecidos por scripts/build_setup.bat.
#ifndef MyAppVersion
#error Execute scripts\build_setup.bat para obter a versao de src/version.py
#endif
#define MyAppName "horash"
#define MyAppPublisher "horash"
#define MyAppURL "https://github.com/seiti-kg/horash"

[Setup]
AppId=horash
AppName={#MyAppName} (offline)
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
OutputDir={#MyDistDir}
OutputBaseFilename=horash_setup_offline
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
Name: "yara"; Description: "YARA regras (ja incluso)"; Types: full compact custom; Flags: fixed
Name: "clamav"; Description: "ClamAV + banco (ja incluso, ~300 MB)"; Types: full compact custom; Flags: fixed

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#MyDistDir}\horash.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: core
; Incluir somente os binarios, licencas e bases necessarios.
Source: "..\clamav\clamscan.exe"; DestDir: "{app}\clamav"; Flags: ignoreversion; Components: clamav
Source: "..\clamav\clamd.exe"; DestDir: "{app}\clamav"; Flags: ignoreversion; Components: clamav
Source: "..\clamav\clamdscan.exe"; DestDir: "{app}\clamav"; Flags: ignoreversion; Components: clamav
Source: "..\clamav\freshclam.exe"; DestDir: "{app}\clamav"; Flags: ignoreversion; Components: clamav
Source: "..\clamav\*.dll"; DestDir: "{app}\clamav"; Flags: ignoreversion; Components: clamav
Source: "..\clamav\COPYING.txt"; DestDir: "{app}\clamav"; Flags: ignoreversion; Components: clamav
Source: "..\clamav\certs\clamav.crt"; DestDir: "{app}\clamav\certs"; Flags: ignoreversion; Components: clamav
Source: "..\clamav\db\main.cvd"; DestDir: "{app}\clamav\db"; Flags: onlyifdoesntexist skipifsourcedoesntexist; Components: clamav; Check: NeedsDatabase('main')
Source: "..\clamav\db\main.cld"; DestDir: "{app}\clamav\db"; Flags: onlyifdoesntexist skipifsourcedoesntexist; Components: clamav; Check: NeedsDatabase('main')
Source: "..\clamav\db\main-*.cvd.sign"; DestDir: "{app}\clamav\db"; Flags: onlyifdoesntexist skipifsourcedoesntexist; Components: clamav
Source: "..\clamav\db\daily.cvd"; DestDir: "{app}\clamav\db"; Flags: onlyifdoesntexist skipifsourcedoesntexist; Components: clamav; Check: NeedsDatabase('daily')
Source: "..\clamav\db\daily.cld"; DestDir: "{app}\clamav\db"; Flags: onlyifdoesntexist skipifsourcedoesntexist; Components: clamav; Check: NeedsDatabase('daily')
Source: "..\clamav\db\daily-*.cvd.sign"; DestDir: "{app}\clamav\db"; Flags: onlyifdoesntexist skipifsourcedoesntexist; Components: clamav
Source: "..\clamav\db\bytecode.cvd"; DestDir: "{app}\clamav\db"; Flags: onlyifdoesntexist skipifsourcedoesntexist; Components: clamav; Check: NeedsDatabase('bytecode')
Source: "..\clamav\db\bytecode.cld"; DestDir: "{app}\clamav\db"; Flags: onlyifdoesntexist skipifsourcedoesntexist; Components: clamav; Check: NeedsDatabase('bytecode')
Source: "..\clamav\db\bytecode-*.cvd.sign"; DestDir: "{app}\clamav\db"; Flags: onlyifdoesntexist skipifsourcedoesntexist; Components: clamav
Source: "..\yara\yara64.exe"; DestDir: "{app}\yara"; Flags: ignoreversion; Components: yara
Source: "..\yara\yarac64.exe"; DestDir: "{app}\yara"; Flags: ignoreversion; Components: yara
Source: "..\yara\rules\full.yar"; DestDir: "{app}\yara\rules"; Flags: ignoreversion; Components: yara
Source: "{#MyYarc}"; DestDir: "{app}\yara\rules"; Flags: ignoreversion; Components: yara
Source: "..\web\favicon.ico"; DestDir: "{app}\web"; Flags: ignoreversion; Components: core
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

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if FileExists(ExpandConstant('{app}\horash.bat')) then
    Result := 'Esta pasta ja tem a instalacao PowerShell. Escolha outra pasta.';
end;

function NeedsDatabase(Name: String): Boolean;
var
  Base: String;
begin
  Base := ExpandConstant('{app}\clamav\db\') + Name;
  Result := not FileExists(Base + '.cvd') and not FileExists(Base + '.cld');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Conf: String;
begin
  if CurStep = ssPostInstall then
  begin
    Conf := ExpandConstant('{app}\clamav\freshclam.conf');
    if not FileExists(Conf) then
      if not SaveStringToFile(Conf, 'DatabaseMirror database.clamav.net' + #13#10, False) then
        RaiseException('Falha ao criar freshclam.conf');
  end;
end;
