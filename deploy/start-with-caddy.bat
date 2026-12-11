@echo off
setlocal
cd /d "%~dp0"

set "FILEDROP_MASTER_KEY="
if exist "key.json" (
    rem The application loads the protected key from key.json.
) else if exist "master.key" (
    set /p FILEDROP_MASTER_KEY=<master.key
) else (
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
