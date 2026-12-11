@echo off
setlocal
cd /d "%~dp0"

set "FILEDROP_MASTER_KEY="
if exist "master.key" (
    set /p FILEDROP_MASTER_KEY=<master.key
) else if not exist "key.json" (
    echo [ERROR] No master key found. Run install-service.ps1, then filedrop.exe key protect.
    pause
    exit /b 1
)

set FILEDROP_BIND=0.0.0.0:8082

echo Starting FileDrop Vault and Caddy HTTPS Proxy (https://transfer.lan)...
start "FileDrop Vault" cmd /c "filedrop.exe"
timeout /t 2 /nobreak >nul
caddy.exe run --config Caddyfile --adapter caddyfile
pause
