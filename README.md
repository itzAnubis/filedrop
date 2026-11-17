# FileDrop — Air-Gapped Secure File Transfer Portal

Offline-first encrypted file transfer vault built in Rust (`Axum` + `SQLite WAL` + `AES-256-GCM` + `Argon2id` + `Askama` + `HTMX` + `rust-embed`).

---

## Key Capabilities

- **Encrypted Transfers (`/d/{id}`):** Per-file `AES-256-GCM` encryption, PIN protection with brute-force lockout, visibility scopes (`specific_users`, `department`, `link_only`), archive/restore/revoke lifecycle, and per-recipient open & download tracking.
- **Encrypted Shared Drives (`/drives`):** Department-based role access (`read_only`, `upload_only`, `editor`, `manager`), nested subfolders with optional per-folder PINs, file versioning, in-browser password/PIN-gated preview, rename with `(formerly: ...)` history, and soft-delete.
- **Zero-Overhead Live UI Refresh:** Conditional 5-second HTMX polling using `O(1)` `X-State-Ver` checks (`204 No Content` when unchanged) plus immediate post-download counter updates.
- **LAN IP & MAC Identity:** Prioritizes `1.55.2.*` and `192.168.1.*` client IPs, saves workstation MAC addresses in user records, transfers, and the tamper-evident SHA-256 audit log, and supports wildcard IP bindings (`1.55.2.*, 192.168.1.*`).
- **Simple `.env` & Background `.bat` Deployment:** Configure host/port/limits via `.env` and run hidden in the background with `start-filedrop.bat` / `stop-filedrop.bat`.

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

## Documentation

- **LAN Deployment Guide:** [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- **Team Leader Demo & Use-Case Checklist:** [docs/TEAM_LEADER_DEMO.md](docs/TEAM_LEADER_DEMO.md)
- **Caddy HTTPS (`https://transfer.lan`) Setup:** [docs/CADDY_SETUP.md](docs/CADDY_SETUP.md)
- **Build & Restart After Code Changes:** [docs/BUILD_AND_RUN.md](docs/BUILD_AND_RUN.md)
- **Build Roadmap:** [filedrop_rust_build_roadmap.md](filedrop_rust_build_roadmap.md)
