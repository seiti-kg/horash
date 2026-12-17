@echo off
setlocal
pushd "%~dp0\.." || exit /b 1
if not defined HORASH_BUILD_DIR set "HORASH_BUILD_DIR=%CD%\build"
if not defined HORASH_DIST_DIR set "HORASH_DIST_DIR=%CD%\dist"
set "PYINSTALLER_CONFIG_DIR=%HORASH_BUILD_DIR%\pyinstaller-cache"
set "BUILDPY=%HORASH_BUILD_DIR%\venv\Scripts\python.exe"

if not exist "%BUILDPY%" (
    python -m venv "%HORASH_BUILD_DIR%\venv" || goto fail
)
"%BUILDPY%" -c "import sys; sys.exit(sys.version_info < (3,11) or sys.maxsize < 2**32)" || goto fail
"%BUILDPY%" -m pip install -r requirements\build.txt || goto fail
"%BUILDPY%" -m pip check || goto fail
"%BUILDPY%" -m PyInstaller horash.spec --noconfirm --clean --workpath "%HORASH_BUILD_DIR%\work" --distpath "%HORASH_DIST_DIR%" || goto fail
if not exist "%HORASH_DIST_DIR%\horash.exe" goto fail
echo [*] Executavel gerado: "%HORASH_DIST_DIR%\horash.exe"
popd
exit /b 0

:fail
echo [!] Build falhou. Verifique o Python 3.11+ x64 e as dependencias.
popd
exit /b 1
