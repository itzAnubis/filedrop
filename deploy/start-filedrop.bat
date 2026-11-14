@echo off
setlocal
cd /d "%~dp0"

if not exist "master.key" (
    echo [ERROR] master.key not found! Run install-service.ps1 first.
    pause
    exit /b 1
)

set /p FILEDROP_MASTER_KEY=<master.key
set FILEDROP_BIND=0.0.0.0:8082

echo Starting FileDrop Vault on http://%FILEDROP_BIND% ...
filedrop.exe
pause
