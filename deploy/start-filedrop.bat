@echo off
setlocal EnableDelayedExpansion

:: Move to the directory where this .bat file is located
cd /d "%~dp0"

if not exist "filedrop.exe" (
    echo [ERROR] filedrop.exe not found in "%~dp0"
    pause
    exit /b 1
)

:: Stop any previously running filedrop.exe instance so the port is free
tasklist /FI "IMAGENAME eq filedrop.exe" 2>nul | find /I "filedrop.exe" >nul
if %ERRORLEVEL%==0 (
    echo Stopping existing filedrop.exe...
    taskkill /F /IM filedrop.exe >nul 2>&1
    ping -n 2 127.0.0.1 >nul

    :: Verify it actually stopped (if started as Admin/Service, non-admin taskkill gets Access Denied)
    tasklist /FI "IMAGENAME eq filedrop.exe" 2>nul | find /I "filedrop.exe" >nul
    if !ERRORLEVEL!==0 (
        echo [ERROR] Could not stop the already-running filedrop.exe ^(Access Denied^).
        echo Please right-click start-filedrop.bat and choose "Run as administrator",
        echo or stop the FileDrop service first.
        pause
        exit /b 1
    )
)

:: Load the legacy master.key only when no protected key.json exists
set "FILEDROP_MASTER_KEY="
if not exist "key.json" (
    if exist "master.key" (
        set /p FILEDROP_MASTER_KEY=<"master.key"
    )
)

:: Ensure storage\blobs directory exists
if not exist "storage\blobs" (
    mkdir "storage\blobs" >nul 2>&1
)

echo Starting FileDrop Vault in the background...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "if ('%FILEDROP_MASTER_KEY%' -ne '') { $env:FILEDROP_MASTER_KEY = '%FILEDROP_MASTER_KEY%' }; Start-Process -FilePath '%~dp0filedrop.exe' -WorkingDirectory '%~dp0' -WindowStyle Hidden -RedirectStandardOutput '%~dp0filedrop.log' -RedirectStandardError '%~dp0filedrop.err.log'"

ping -n 2 127.0.0.1 >nul

tasklist /FI "IMAGENAME eq filedrop.exe" 2>nul | find /I "filedrop.exe" >nul
if %ERRORLEVEL%==0 (
    echo [OK] FileDrop Vault is now running in the background!
    echo Logs: "%~dp0filedrop.log"
) else (
    echo [ERROR] FileDrop failed to start. Check "%~dp0filedrop.err.log"
    if exist "filedrop.err.log" type "filedrop.err.log"
    pause
    exit /b 1
)

exit /b 0
