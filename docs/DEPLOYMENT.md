# FileDrop — Step-by-Step LAN Deployment Guide

This guide explains how to deploy `filedrop.exe` on a host Windows PC or Windows Server so all PCs on your local network (LAN) can access it.

---

## 1. Prepare the Deployment Folder

On the host PC, create a deployment folder (for example `C:\FileDrop\` or use `d:\projects\filesystem\filedrop\dist\`) and place these files inside it:
- `filedrop.exe` (from `target\release\filedrop.exe`)
- `deploy\install-service.ps1`
- `deploy\Caddyfile` *(only needed if using Caddy HTTPS)*

---

## 2. Generate the Master Key & Open Windows Firewall

1. Open **PowerShell as Administrator**.
2. Navigate to your deployment folder and run:
   ```powershell
   cd d:\projects\filesystem\filedrop\dist
   .\install-service.ps1 -BindAddress "0.0.0.0:8082"
   ```
   This script will:
   - Generate a 256-bit random encryption key in `master.key` (if one doesn't exist yet).
   - Open **Windows Firewall** inbound TCP ports `8082` and `443` for **Private** and **Domain** network profiles.

> [!IMPORTANT]
> Back up `master.key` in a safe offline location. All uploaded files are encrypted with this key—if it is lost, existing files in `storage\blobs\` cannot be decrypted.

> [!NOTE]
> Make sure the host PC's Windows network profile is set to **Private** (or **Domain**), not **Public**, otherwise Windows Firewall will block incoming LAN connections.

---

## 3. Start FileDrop

### Option A: Manual Start (Direct LAN HTTP)
Run `start-filedrop.ps1` (or set the environment variables and run `filedrop.exe`):
```powershell
$env:FILEDROP_MASTER_KEY = (Get-Content ".\master.key" -Raw).Trim()
$env:FILEDROP_BIND = "0.0.0.0:8082"
.\filedrop.exe
```

### Option B: Auto-Start Windows Service on Boot (Recommended for Servers)
1. Download **NSSM** (`nssm.exe`) and place it in `C:\Windows\System32\` or in your deployment folder.
2. Run in **PowerShell as Administrator**:
   ```powershell
   .\install-service.ps1 -BindAddress "0.0.0.0:8082" -InstallService
   ```
   *(If using Caddy in front of FileDrop, use `-BindAddress "127.0.0.1:8082"` instead.)*

---

## 4. Connect from Other PCs on the Network

1. Find the host PC's LAN IP address (`ipconfig`, e.g., `192.168.1.100`).
2. On any other PC in the same network, open a browser and go to:
   ```text
   http://192.168.1.100:8082
   ```
   *(Or `https://transfer.lan` if you enabled Caddy—see `docs/CADDY_SETUP.md`.)*

---

## 5. First-Time Login & Security Hardening

1. Sign in with the seeded administrator account:
   - **Username:** `admin`
   - **Password:** `Admin@1234`
2. Go to **Users** (`/admin/users`) and create real accounts for your team, then disable or replace default accounts (`ahmed`, `youssef`).
3. Keep regular backups of:
   - `master.key`
   - `storage\filedrop.db`
   - `storage\blobs\`
