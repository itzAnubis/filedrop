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

echo Starting FileDrop Vault and Caddy HTTPS Proxy (https://transfer.lan)...
start "FileDrop Vault" cmd /c "filedrop.exe"
timeout /t 2 /nobreak >nul
caddy.exe run --config Caddyfile --adapter caddyfile
pause
