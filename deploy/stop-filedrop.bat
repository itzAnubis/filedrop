@echo off
cd /d "%~dp0"
echo Stopping FileDrop Vault background process...
tasklist /FI "IMAGENAME eq filedrop.exe" 2>nul | find /I "filedrop.exe" >nul
if %ERRORLEVEL% NEQ 0 (
    echo [INFO] FileDrop Vault was not running.
    exit /b 0
)

taskkill /F /IM filedrop.exe >nul 2>&1
ping -n 2 127.0.0.1 >nul

tasklist /FI "IMAGENAME eq filedrop.exe" 2>nul | find /I "filedrop.exe" >nul
if %ERRORLEVEL%==0 (
    echo [ERROR] Access denied stopping filedrop.exe. Right-click stop-filedrop.bat and "Run as administrator".
    pause
    exit /b 1
)

echo [OK] FileDrop Vault stopped.
exit /b 0
