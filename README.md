# FileDrop — Air-Gapped Secure File Transfer Portal

Offline-first encrypted file transfer vault and shared-drive replacement built with Rust:
`Axum` + `SQLite (WAL)` + `AES-256-GCM` + `Argon2id` + `Askama` + `HTMX` + `rust-embed`.

![CI](https://github.com/itzAnubis/filedrop/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

---

## Download (Windows)

Prebuilt Windows x64 bundle: [GitHub Releases](https://github.com/itzAnubis/filedrop/releases/latest).

The bundle contains `filedrop.exe`, deployment scripts, `.env.example`, and a quickstart. It never contains `master.key`, `key.json`, or `storage/` — `install-service.ps1` generates a unique key on first run, and `filedrop key protect` wraps it with the machine TPM or DPAPI.

> [!NOTE]
> The published `v0.1.0` bundle predates `filedrop key protect`. Build from the current `master` to use TPM/DPAPI key protection; the next release bundle will include it.

---

## Key Capabilities

- **Encrypted Transfers (`/d/{id}`):** Per-file `AES-256-GCM` encryption, PIN protection with brute-force lockout, visibility scopes (`specific_users`, `department`, `link_only`), archive/restore/revoke lifecycle, and per-recipient open & download tracking.
- **Encrypted Shared Drives (`/drives`):** Department-based role access (`read_only`, `upload_only`, `editor`, `manager`), nested subfolders with optional per-folder PINs, file versioning, in-browser password/PIN-gated preview, rename with `(formerly: ...)` history, soft-delete and per-folder recycle bins, quota bars, and streaming ZIP downloads.
- **Live UI over SSE:** Dashboard, drop gate, shared-drive, and folder views subscribe to `/api/events`. An `O(1)` `X-State-Ver` check avoids unnecessary work, and the server pushes changes when state changes.
- **LAN IP & MAC Identity:** Prioritizes `1.55.2.*` and `192.168.1.*` client IPs, saves workstation MAC addresses in user records, transfers, and the tamper-evident SHA-256 audit log, and supports wildcard IP bindings (`1.55.2.*, 192.168.1.*`).
- **Tamper-Evident Audit Log:** Append-only SHA-256 hash chain, verified by `/api/health` and visible at `/admin/audit`.
- **WebDAV:** Read/write access to shared drives at `/dav` for Windows Explorer and other WebDAV clients.
- **Single Binary:** Templates, CSS, fonts, and htmx are embedded with `rust-embed`; deploy one `filedrop.exe` plus `.env` and `key.json` (`master.key` during first setup).
- **Bilingual UI:** Arabic RTL by default, English via the `filedrop_lang` cookie.

---

## Screenshots

| Dashboard | Shared Drives |
| :---: | :---: |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Shared Drives](docs/screenshots/drives.png) |

| Drive Contents | Tamper-Evident Audit Log |
| :---: | :---: |
| ![Drive contents](docs/screenshots/drive-view.png) | ![Audit log](docs/screenshots/audit.png) |

| Login | Arabic RTL Dashboard |
| :---: | :---: |
| ![Login](docs/screenshots/login.png) | ![Arabic dashboard](docs/screenshots/dashboard-ar.png) |

---

## Tech Stack

Rust 2024 · Axum 0.8 · Tokio · rusqlite (bundled SQLite, WAL) · AES-256-GCM · Argon2id · SHA-256 · infer (magic-byte inspection) · Askama · HTMX · rust-embed.

---

## Quick Start (From Source)

Prerequisites:
- Rust 1.85+ (the crate uses edition 2024). On Windows, use either the MSVC toolchain or `x86_64-pc-windows-gnu` with WinLibs.
- Node.js 22+ only for the HTTP end-to-end tests.

```bash
git clone https://github.com/itzAnubis/filedrop.git
cd filedrop
cp .env.example .env
# Put a 64-hex-character FILEDROP_MASTER_KEY in .env, then:
cargo run
```

Generate a key:

```bash
openssl rand -hex 32
```

or in PowerShell:

```powershell
$b = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
($b | ForEach-Object { $_.ToString('x2') }) -join ''
```

Windows + `x86_64-pc-windows-gnu`:

```bash
cp .cargo/config.toml.example .cargo/config.toml
# edit the three paths to your WinLibs mingw64\bin directory
```

Open <http://127.0.0.1:8082> and sign in as `admin` / `Admin@1234`.

> Release builds refuse to start without a valid `FILEDROP_MASTER_KEY`. Debug builds print a warning and fall back to an insecure development key — never point a debug build at real data.

---

## Tests

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build
node --test e2e/app.test.mjs
```

CI runs the same checks on Ubuntu (`.github/workflows/ci.yml`).

---

## Windows LAN Deployment

1. Build the release binary:
   ```bash
   cargo build --release
   ```
2. Create a deployment folder, e.g. `C:\filedrop`, and copy:
   - `target\release\filedrop.exe`
   - `.env.example` as `.env` (edit host/port/limits)
   - the scripts from `deploy\` (`start-filedrop.bat`, `stop-filedrop.bat`, `install-service.ps1`, and the optional `start-filedrop.ps1` / `start-with-caddy.bat` / `Caddyfile`)
3. Run `install-service.ps1` once as Administrator to generate `master.key` and open the firewall:
   ```powershell
   cd C:\filedrop
   .\install-service.ps1 -BindAddress "0.0.0.0:8082"
   ```
4. Protect the master key (recommended). Run **as Administrator** for the TPM machine key:
   ```powershell
   .\filedrop.exe key protect
   ```
   This creates `key.json`, wraps the key with the TPM (or DPAPI as a fallback), and prints a one-time recovery secret. Store that secret offline, verify FileDrop starts, then delete `master.key.migrated`.
5. Start it:
   ```cmd
   start-filedrop.bat
   ```
   The script loads `master.key` while it exists; after key protection, FileDrop loads `key.json` and the launcher does not need the plaintext key.
6. From another PC on the LAN: `http://<host-ip>:8082`.

### Optional: Run as a Windows Service (NSSM)

Running FileDrop as a service is **optional**. The `.bat` launcher is enough for most PCs.

If you want it to start automatically before login:

1. Download `nssm.exe` from <https://nssm.cc/> and put it in `C:\filedrop` or on `PATH`.
2. As Administrator:
   ```powershell
   .\install-service.ps1 -BindAddress "0.0.0.0:8082" -InstallService
   ```
3. Verify:
   ```powershell
   sc query FileDrop
   ```
   Do not use `start-filedrop.bat` after installing the service — both would compete for port 8082.

For HTTPS with Caddy, see [docs/CADDY_SETUP.md](docs/CADDY_SETUP.md).

---

## Default Seeded Users

On first startup (when the `users` table is empty), FileDrop seeds the following default accounts:

| Username | Password | Role | Department | Description |
| :--- | :--- | :--- | :--- | :--- |
| `admin` | `Admin@1234` | `admin` | `IT_Systems` | Full access: transfers, audit log (`/admin/audit`), and user management (`/admin/users`) |
| `ahmed` | `FileDrop@123` | `officer` | `IT_Systems` | Transfers + tamper-evident audit log viewer (`/admin/audit`) |
| `youssef` | `FileDrop@123` | `user` | `Logistics` | Standard encrypted file send/receive & own drop revocation |

> [!IMPORTANT]
> Sign in as `admin` immediately after deployment, create your real team accounts in `/admin/users`, and disable the default accounts.

---

## Security Notes

- Back up `key.json` **and** the one-time recovery secret separately. After `filedrop key protect`, the blobs are encrypted with a master key wrapped by the machine TPM (or DPAPI); losing both the host and the recovery secret makes them unrecoverable. See [docs/KEY_MANAGEMENT.md](docs/KEY_MANAGEMENT.md).
- Use HTTPS (Caddy) if clients use WebDAV or if credentials/session cookies must not cross the LAN in clear text. WebDAV uses Basic auth, which is cleartext over HTTP.
- The audit log is append-only and hash-chained; `/api/health` reports `audit_chain_intact`.
- Executables are quarantined and never executed; files are encrypted at rest (`*.enc`, quarantined `*.qenc`).
- Change the default accounts and do not reuse `Admin@1234`.

---

## Documentation

- **LAN Deployment Guide:** [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- **Master Key Protection (TPM/DPAPI + recovery):** [docs/KEY_MANAGEMENT.md](docs/KEY_MANAGEMENT.md)
- **Team Leader Demo & Use-Case Checklist:** [docs/TEAM_LEADER_DEMO.md](docs/TEAM_LEADER_DEMO.md)
- **Caddy HTTPS (`https://transfer.lan`) Setup:** [docs/CADDY_SETUP.md](docs/CADDY_SETUP.md)
- **Build & Restart After Code Changes:** [docs/BUILD_AND_RUN.md](docs/BUILD_AND_RUN.md)
- **Shared Drives Plan & Status:** [docs/SHARED_FOLDERS_PLAN.md](docs/SHARED_FOLDERS_PLAN.md)
- **Archived Build Roadmap:** [docs/archive/BUILD_ROADMAP.md](docs/archive/BUILD_ROADMAP.md)

## License

MIT — see [LICENSE](LICENSE). Bundled htmx is BSD-2-Clause; see [static/htmx.LICENSE](static/htmx.LICENSE).
