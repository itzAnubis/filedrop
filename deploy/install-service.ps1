<#
.SYNOPSIS
    Deploys FileDrop on a Windows host for LAN access and optional NSSM Windows Service registration.
.PARAMETER AppDir
    Directory containing filedrop.exe (defaults to current directory).
.PARAMETER BindAddress
    IP:PORT to listen on. Use "0.0.0.0:8082" for direct LAN HTTP, or "127.0.0.1:8082" behind Caddy.
.PARAMETER InstallService
    If specified, registers FileDrop as a Windows Service using nssm.exe.
#>
param(
    [string]$AppDir = (Get-Location).Path,
    [string]$BindAddress = "0.0.0.0:8082",
    [switch]$InstallService
)

$ErrorActionPreference = "Stop"

# 1. Generate or reuse the master key.
#    If key.json exists, the application loads the protected key itself and
#    the service must NOT receive FILEDROP_MASTER_KEY.
$KeyFile = Join-Path $AppDir "master.key"
$ProtectedKeyFile = Join-Path $AppDir "key.json"
if (Test-Path $ProtectedKeyFile) {
    $MasterKey = $null
    Write-Host "Protected key found at $ProtectedKeyFile; the service will load it from key.json."
} elseif (Test-Path $KeyFile) {
    $MasterKey = (Get-Content $KeyFile -Raw).Trim()
    Write-Host "Using existing master key from $KeyFile"
} else {
    $Bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($Bytes)
    $MasterKey = ($Bytes | ForEach-Object { $_.ToString("x2") }) -join ""
    Set-Content -Path $KeyFile -Value $MasterKey -NoNewline
    Write-Host "Generated new 256-bit master key -> $KeyFile (KEEP THIS BACKED UP!)" -ForegroundColor Yellow
}

# 2. Open Windows Firewall for LAN PCs (requires Administrator)
$RuleName = "FileDrop Vault LAN"
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $IsAdmin) {
    Write-Warning "Not running as Administrator; skipping the firewall rule. Run this script as Administrator to open TCP 8082/443."
} elseif (-not (Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $RuleName `
        -Direction Inbound `
        -Protocol TCP `
        -LocalPort 8082,443 `
        -Profile Private,Domain `
        -Action Allow | Out-Null
    Write-Host "Opened Windows Firewall TCP ports 8082 & 443 (Private/Domain profiles)." -ForegroundColor Green
} else {
    Write-Host "Firewall rule '$RuleName' already exists."
}

# 3. Optional NSSM Windows Service Registration
if ($InstallService) {
    $ExePath = Join-Path $AppDir "filedrop.exe"
    if (-not (Test-Path $ExePath)) {
        throw "filedrop.exe not found at $ExePath"
    }
    $Nssm = Get-Command nssm.exe -ErrorAction SilentlyContinue
    if (-not $Nssm) {
        throw "nssm.exe not found in PATH. Place nssm.exe in PATH or $AppDir and retry."
    }

    # Reinstall cleanly if a FileDrop service already exists.
    if (Get-Service -Name FileDrop -ErrorAction SilentlyContinue) {
        Write-Host "Existing FileDrop service found; stopping and removing it..."
        & nssm stop FileDrop | Out-Null
        & nssm remove FileDrop confirm | Out-Null
        Start-Sleep -Seconds 2
    }

    & nssm install FileDrop $ExePath
    & nssm set FileDrop AppDirectory $AppDir
    if ($MasterKey) {
        & nssm set FileDrop AppEnvironmentExtra "FILEDROP_MASTER_KEY=$MasterKey" "FILEDROP_BIND=$BindAddress"
    } else {
        & nssm set FileDrop AppEnvironmentExtra "FILEDROP_BIND=$BindAddress"
    }
    & nssm set FileDrop AppStdout (Join-Path $AppDir "filedrop.log")
    & nssm set FileDrop AppStderr (Join-Path $AppDir "filedrop.err.log")
    & nssm set FileDrop AppRotateFiles 1
    & nssm set FileDrop AppRotateOnline 1
    & nssm set FileDrop AppRotateBytes 10485760
    & nssm set FileDrop Start SERVICE_AUTO_START
    & nssm start FileDrop
    Write-Host "FileDrop Windows Service installed and started! (optional setup)" -ForegroundColor Green
} else {
    Write-Host "`nTo run FileDrop manually for LAN access:" -ForegroundColor Cyan
    if ($MasterKey) {
        Write-Host "  `$env:FILEDROP_MASTER_KEY = (Get-Content .\master.key -Raw).Trim()"
    } else {
        Write-Host "  (master key is loaded from key.json)"
    }
    Write-Host "  `$env:FILEDROP_BIND = '$BindAddress'"
    Write-Host "  .\filedrop.exe"
}

if ($MasterKey -and -not (Test-Path $ProtectedKeyFile)) {
    Write-Host "`nOptional hardening: run '.\filedrop.exe key protect' as Administrator, then re-run this script if you use a service." -ForegroundColor Yellow
}
