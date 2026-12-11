# FileDrop — Step-by-Step LAN Deployment Guide

This guide explains how to deploy `filedrop.exe` on a host Windows PC or Windows Server so all PCs on your local network (LAN) can access it.

---

## 1. Prepare the Deployment Folder (Pure IP / No Caddy)

On the host PC, create a deployment folder (for example `C:\filedrop\`) and place these files inside it (all available in `dist\`):
- `filedrop.exe` (from `target\release\filedrop.exe`)
- `.env` (port, host, upload limit, DB/blob paths — see `.env.example`)
- `master.key` *(generated on first setup via `install-service.ps1`, or generated as a 64-char hex string; delete `master.key.migrated` after `key protect`)*
- `key.json` *(created by `filedrop key protect`; TPM/DPAPI-wrapped master key plus the recovery blob — keep it with the deployment and back it up)*
- `start-filedrop.bat` *(starts `filedrop.exe` hidden in the background and writes `filedrop.log` / `filedrop.err.log`)*
- `stop-filedrop.bat` *(cleanly stops the background process)*
- `start-filedrop.ps1` *(optional: foreground PowerShell launcher)*
- `start-with-caddy.bat` *(optional: starts FileDrop together with Caddy HTTPS)*
- `install-service.ps1` *(optional: generates `master.key`, opens Windows Firewall, or installs as an NSSM service)*
- `Caddyfile` & `caddy.exe` *(only needed if using Caddy HTTPS — skip for pure IP LAN access)*

### `.env` Configuration
Edit `.env` next to `filedrop.exe` to customize settings without recompiling:
```env
FILEDROP_HOST=0.0.0.0
FILEDROP_PORT=8082
FILEDROP_DB_PATH=storage/filedrop.db
FILEDROP_BLOB_DIR=storage/blobs
FILEDROP_MAX_UPLOAD_MB=250
FILEDROP_REAPER_INTERVAL_SECS=60
```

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
3. Protect the key (recommended). Still in the elevated PowerShell:
   ```powershell
   .\filedrop.exe key protect
   ```
   This creates `key.json`, wraps the master key with a non-exportable TPM key (or DPAPI if no TPM/Administrator), and prints a one-time recovery secret. Store the secret offline. After verifying that FileDrop starts, delete `master.key.migrated`.

> [!IMPORTANT]
> Back up `key.json` **and** the recovery secret in separate safe locations. All uploaded files are encrypted with the master key; if the TPM/DPAPI context is lost and the recovery secret is also lost, `storage\blobs\` cannot be decrypted. See [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md) for the full threat model and restore procedure.

> [!NOTE]
> Make sure the host PC's Windows network profile is set to **Private** (or **Domain**), not **Public**, otherwise Windows Firewall will block incoming LAN connections.

---

## 3. Start FileDrop

### Option A: Background `.bat` Launcher (Recommended for Pure IP Deployment)
Double-click `start-filedrop.bat` (or run it from CMD/Task Scheduler):
- Automatically stops any previous `filedrop.exe` instance.
- Loads `master.key` into `FILEDROP_MASTER_KEY` while that file exists; after `filedrop key protect`, the app loads `key.json` directly and the launcher does not need the plaintext key.
- Starts `filedrop.exe` hidden in the background (`filedrop.log` / `filedrop.err.log`).

To stop it later, double-click `stop-filedrop.bat`.

### Option B: Foreground PowerShell Start
Run `start-filedrop.ps1`:
```powershell
.\start-filedrop.ps1
```

### Option C (optional): Auto-Start Windows Service on Boot (NSSM)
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
   - `key.json`
   - the one-time recovery secret (offline, never on the FileDrop host)
   - `.env`
   - `storage\filedrop.db`
   - `storage\blobs\`

---

## 6. Network Identity & Live UI Updates

- **LAN IP & MAC Tracking:** FileDrop prioritizes `1.55.2.*` (first) and `192.168.1.*` (second) client IPs and resolves/saves each workstation's **MAC address** (`users.mac_address`, `transfers.sender_mac`, `transfer_audit_logs.actor_mac`). Wildcard IP restrictions such as `1.55.2.*, 192.168.1.*` are supported in `/admin/users`.
- **Live UI Refresh:** Dashboard, Drop Gate (`/d/{id}`), Shared Drives (`/drives`), and Folder views subscribe to Server-Sent Events at `/api/events`. An `O(1)` `X-State-Ver` check avoids unnecessary work, and the server pushes an update when the version changes.
