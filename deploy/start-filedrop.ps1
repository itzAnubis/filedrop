$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not $env:FILEDROP_MASTER_KEY -and -not (Test-Path "$PSScriptRoot\key.json") -and (Test-Path "$PSScriptRoot\master.key")) {
    $env:FILEDROP_MASTER_KEY = (Get-Content "$PSScriptRoot\master.key" -Raw).Trim()
}
Write-Host "Starting FileDrop Vault (configured via .env) ..." -ForegroundColor Green
& "$PSScriptRoot\filedrop.exe"
