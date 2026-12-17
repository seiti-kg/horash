@echo off
setlocal
pushd "%~dp0\.." || exit /b 1
if not defined HORASH_BUILD_DIR set "HORASH_BUILD_DIR=%CD%\build"
if not defined HORASH_DIST_DIR set "HORASH_DIST_DIR=%CD%\dist"
if not "%~1"=="" if /i not "%~1"=="--online" (
    echo [!] Uso: build_setup.bat [--online]
    goto fail
)
set "ISCC=iscc.exe"
where iscc.exe >nul 2>nul
if errorlevel 1 (
    set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
    if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
)
if /i not "%ISCC%"=="iscc.exe" if not exist "%ISCC%" (
    echo [!] Inno Setup 6 nao encontrado. Consulte https://jrsoftware.org/isdl.php
    goto fail
)

rem Nao gerar instaladores parciais se faltarem dados para o pacote offline.
if /i not "%~1"=="--online" (
    for %%F in (clamav\clamscan.exe clamav\clamd.exe clamav\clamdscan.exe clamav\freshclam.exe clamav\libclamav.dll clamav\libfreshclam.dll clamav\certs\clamav.crt clamav\COPYING.txt yara\yara64.exe yara\yarac64.exe yara\rules\full.yar) do if not exist "%%F" goto engines
    for %%F in (main daily) do if not exist "clamav\db\%%F.cvd" if not exist "clamav\db\%%F.cld" goto engines
)

rem Os dois setups usam o mesmo executavel atualizado, sem motores embutidos.
call "%~dp0build.bat" || goto fail
set "BUILDPY=%HORASH_BUILD_DIR%\venv\Scripts\python.exe"
"%BUILDPY%" -c "from src.version import __version__; print(__version__)" > "%HORASH_BUILD_DIR%\version.txt" || goto fail
set /p "APPVERSION=" < "%HORASH_BUILD_DIR%\version.txt" || goto fail
if /i "%~1"=="--online" goto compile

rem Nao baixe ou altere as protecoes da maquina durante um build.
"%BUILDPY%" -c "from pathlib import Path; from src import scanner; h=scanner.check_scanners(); ok=h['clamav_available'] and Path(h['clamav_path']).samefile('clamav/clamscan.exe') and Path(h['yara_path']).samefile('yara/yara64.exe') and tuple(map(int, h['yara_version'].split('.'))) >= (4,6,0); raise SystemExit(0 if ok else 1)" || goto engines
clamav\clamscan.exe --database=clamav\db --no-summary LICENSE || goto engines
yara\yarac64.exe -w yara\rules\full.yar "%HORASH_BUILD_DIR%\full.yarc" || goto engines
yara\yara64.exe -C "%HORASH_BUILD_DIR%\full.yarc" LICENSE >nul || goto engines

:compile
"%ISCC%" "/DMyDistDir=%HORASH_DIST_DIR%" "/DMyAppVersion=%APPVERSION%" tools\horash_setup.iss || goto fail
if /i "%~1"=="--online" goto success
"%ISCC%" "/DMyDistDir=%HORASH_DIST_DIR%" "/DMyAppVersion=%APPVERSION%" "/DMyYarc=%HORASH_BUILD_DIR%\full.yarc" tools\horash_setup_offline.iss || goto fail
:success
echo [*] Build %APPVERSION% concluido em "%HORASH_DIST_DIR%"
popd
exit /b 0

:engines
echo [!] Offline requer ClamAV atualizado com banco e YARA nativo com regras full. Verifique tools\bootstrap.ps1.
:fail
popd
exit /b 1
