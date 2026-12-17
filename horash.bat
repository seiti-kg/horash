@echo off
setlocal
set "HORASH_DIR=%~dp0"
if exist "%HORASH_DIR%.venv\Scripts\python.exe" (
    "%HORASH_DIR%.venv\Scripts\python.exe" "%HORASH_DIR%src\main.py"
    exit /b
)
for %%P in (python python3 py) do (
    %%P -c "import sys;sys.exit(sys.version_info < (3,11))" >nul 2>nul
    if not errorlevel 1 (
        %%P "%HORASH_DIR%src\main.py"
        exit /b
    )
)
echo [!] Python 3.11+ nao encontrado. Reinstale o horash ou acesse https://www.python.org/downloads/
exit /b 1
