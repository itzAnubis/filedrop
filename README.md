# FileDrop — Air-Gapped Secure File Transfer Portal

Offline-first encrypted file transfer vault built in Rust (`Axum` + `SQLite WAL` + `AES-256-GCM` + `Argon2id` + `Askama` + `HTMX` + `rust-embed`).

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
- **Caddy HTTPS (`https://transfer.lan`) Setup:** [docs/CADDY_SETUP.md](docs/CADDY_SETUP.md)
- **Build & Restart After Code Changes:** [docs/BUILD_AND_RUN.md](docs/BUILD_AND_RUN.md)
- **Build Roadmap:** [filedrop_rust_build_roadmap.md](filedrop_rust_build_roadmap.md)
