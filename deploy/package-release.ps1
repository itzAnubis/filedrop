<#
.SYNOPSIS
    Builds the Windows x64 production bundle for a FileDrop GitHub release.

.DESCRIPTION
    Collects the release binary, deployment scripts, .env.example, quickstart,
    license notices, and selected docs into a versioned folder, writes
    SHA256SUMS.txt, and creates FileDrop-<version>-windows-x64.zip plus a
    .sha256 checksum file.

    It never includes master.key, .env, storage/, logs, or user data. The
    master key is generated per deployment by install-service.ps1.

.PARAMETER Version
    Release label, e.g. v0.2.0.

.PARAMETER OutputDir
    Output directory. Defaults to dist\release (gitignored).
#>
param(
    [string]$Version = "v0.2.0",
    [string]$OutputDir = "dist\release"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Exe = Join-Path $Root "target\release\filedrop.exe"
if (-not (Test-Path $Exe)) {
    throw "Release binary not found at $Exe. Run: cargo build --release"
}

$Name = "FileDrop-$Version-windows-x64"
$Stage = [System.IO.Path]::GetFullPath((Join-Path $OutputDir $Name))
if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
New-Item -ItemType Directory -Force -Path $Stage | Out-Null

Copy-Item $Exe (Join-Path $Stage "filedrop.exe")
$DeployFiles = @(
    "start-filedrop.bat",
    "stop-filedrop.bat",
    "start-filedrop.ps1",
    "start-with-caddy.bat",
    "install-service.ps1",
    "Caddyfile"
)
foreach ($File in $DeployFiles) {
    Copy-Item (Join-Path $Root "deploy\$File") (Join-Path $Stage $File)
}
Copy-Item (Join-Path $Root ".env.example") (Join-Path $Stage ".env.example")
Copy-Item (Join-Path $Root "LICENSE") (Join-Path $Stage "LICENSE")
Copy-Item (Join-Path $Root "static\htmx.LICENSE") (Join-Path $Stage "THIRD_PARTY_NOTICES.txt")

$Docs = Join-Path $Stage "docs"
New-Item -ItemType Directory -Force -Path $Docs | Out-Null
foreach ($File in @("DEPLOYMENT.md", "KEY_MANAGEMENT.md", "CADDY_SETUP.md", "TEAM_LEADER_DEMO.md")) {
    Copy-Item (Join-Path $Root "docs\$File") (Join-Path $Docs $File)
}

$QuickStart = @'
FileDrop - Windows x64 production bundle
========================================

1. Extract this folder to C:\filedrop (or any folder).

2. Generate the master key and open the firewall.
   Open PowerShell as Administrator in this folder and run:

   .\install-service.ps1 -BindAddress "0.0.0.0:8082"

   The script generates a unique 256-bit master.key (if missing) and opens
   Windows Firewall TCP 8082 (and 443 for optional Caddy HTTPS).

   Protect the key (recommended), still as Administrator:

   .\filedrop.exe key protect

   This creates key.json, wraps the key with the machine TPM (or DPAPI as a
   fallback), and prints a one-time recovery secret. Store the secret offline.
   Verify FileDrop starts, then delete master.key.migrated.
   See docs\KEY_MANAGEMENT.md.

3. Start FileDrop:

   start-filedrop.bat

   It loads key.json (or master.key while that file exists), starts
   filedrop.exe hidden, and writes filedrop.log / filedrop.err.log. Open
   http://<host-ip>:8082 from another PC.

4. First login:

   admin / Admin@1234
   Change the password immediately and create real users in /admin/users.

Optional: .env
   Copy .env.example to .env to override host, port, storage paths, upload
   limit, or reaper interval. Environment variables always win over .env.

Optional: Windows service (NSSM) - not required
   1. Download nssm.exe from https://nssm.cc/ and put it in this folder or PATH.
   2. As Administrator:
      .\install-service.ps1 -BindAddress "0.0.0.0:8082" -InstallService
   3. Do not use start-filedrop.bat after installing the service; both would
      compete for port 8082.

Optional: HTTPS with Caddy
   See docs\CADDY_SETUP.md. Caddy is not bundled; download caddy.exe separately.

Security
   - Change the default accounts on first login.
   - Back up key.json (or master.key before protection), the recovery secret
     offline, .env, storage\filedrop.db, and storage\blobs\.
   - Use HTTPS if clients use WebDAV; Basic auth is cleartext over HTTP.
   - This bundle never contains master.key, key.json, .env, storage/, or user data.

Checksums
   SHA256SUMS.txt contains the SHA-256 of every file in this folder.
   The release also publishes a .sha256 file for the zip itself.
'@
Set-Content -Path (Join-Path $Stage "QUICKSTART.txt") -Value $QuickStart -Encoding ASCII

$Files = Get-ChildItem -Path $Stage -Recurse -File -Force |
    Where-Object { $_.Name -ne "SHA256SUMS.txt" } |
    Sort-Object FullName
$Lines = foreach ($File in $Files) {
    $Relative = $File.FullName.Substring($Stage.Length + 1).Replace("\", "/")
    $Hash = (Get-FileHash -Path $File.FullName -Algorithm SHA256).Hash.ToLower()
    "$Hash  $Relative"
}
$Sums = ($Lines -join "`n") + "`n"
[System.IO.File]::WriteAllText(
    (Join-Path $Stage "SHA256SUMS.txt"),
    $Sums,
    [System.Text.Encoding]::ASCII
)

$Zip = [System.IO.Path]::GetFullPath((Join-Path $OutputDir "$Name.zip"))
if (Test-Path $Zip) { Remove-Item -Force $Zip }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $Stage,
    $Zip,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false
)

$ZipHash = (Get-FileHash -Path $Zip -Algorithm SHA256).Hash.ToLower()
[System.IO.File]::WriteAllText(
    "$Zip.sha256",
    "$ZipHash  $Name.zip`n",
    [System.Text.Encoding]::ASCII
)

Write-Host ""
Write-Host "Bundle:   $Zip"
Write-Host "SHA-256:  $ZipHash"
Write-Host "Checksum: $Zip.sha256"
Write-Host "Contents:"
Get-ChildItem -Path $Stage -Recurse -File -Force | ForEach-Object {
    Write-Host ("  " + $_.FullName.Substring($Stage.Length + 1))
}
