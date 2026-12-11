# FileDrop Roadmap

Status of the project and the backlog I would tackle next.

- **Current release:** `v0.1.0` (public, Windows x64 production bundle)
- **Last updated:** 2026-12-11
- **Scope:** air-gapped LAN file transfer, shared drives, Windows service PCs, single binary

---

## How to use this document

- IDs (`ROAD-xx`) are stable. Use them as GitHub issue titles, e.g. `ROAD-01: Protect master.key at rest`.
- Effort: **S** = under one 45-minute session, **M** = 1–3 sessions, **L** = multi-session project.
- Impact: **Critical**, **High**, **Medium**, **Low**.
- When an item is finished, move it to **Recently done** instead of deleting it.
- Keep the “Not planned” list explicit; it prevents scope creep.

## Guiding principles

- Single binary, offline-first, no cloud dependency.
- Windows LAN deployment first; the Linux build stays CI-green.
- Security claims must be backed by code, tests, and documentation.
- Prefer boring, auditable designs over clever ones.
- The app must remain usable on a 1080p LAN workstation with no internet access.

## Where the project stands

Shipped in `v0.1.0`:

- Encrypted transfers, encrypted shared drives, WebDAV, SSE live updates, bilingual AR/EN UI.
- AES-256-GCM blobs, Argon2id secrets, append-only SHA-256 audit chain, IP/MAC identity.
- 40 unit/integration tests plus 4 HTTP end-to-end tests.
- CI runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and the e2e suite.
- Windows production bundle with checksums, quickstart, deployment docs, screenshots, MIT license.

Unreleased on `master` (not in the `v0.1.0` bundle):

- Master-key protection: TPM/CNG machine key, DPAPI fallback, recovery secret, and the `filedrop key` CLI.
- 43 unit/integration tests (3 key-protection tests).

Known gaps already scoped in `docs/SHARED_FOLDERS_PLAN.md`:

- Named folder checkpoints / restore (`drive_snapshots` table exists but has no code).
- Per-file activity timeline (the current feed is drive-wide).
- Pinned favorite drives.
- Short internal links to files and subfolders.

---

## Priority 0 — Data safety

Do these before adding new features. They are the only gaps that can lose data.

| ID | Item | Why it matters | Effort | Impact |
| :-- | :--- | :--- | :--- | :--- |
| ROAD-01 | Protect `master.key` at rest | The key sits in plaintext next to `storage/blobs`; copying the folder defeats encryption at rest | M | Critical |
| ROAD-02 | Backup and restore | No consistent backup; copying a WAL SQLite DB while running can be inconsistent | M | Critical |
| ROAD-03 | Envelope encryption and key rotation | Rotating the current master key would require re-encrypting every blob and would break audit verification | L | High |

### ROAD-01 — Protect `master.key` at rest

**Status:** implemented in the working tree (not yet released). `filedrop key protect` wraps the master key with a TPM/CNG machine key, falls back to DPAPI machine scope, and writes a recovery blob. Remaining: ACL hardening, an elevated TPM-machine-key test on a clean host, and making `install-service.ps1` call `key protect` automatically.

**Options, weakest to strongest:**

1. **DPAPI machine scope** — encrypt `master.key` with `CryptProtectData` tied to the service account/machine. Easy; protects against casual disk theft, not a local administrator.
2. **TPM/CNG non-exportable key** — the key never leaves the TPM. Stronger; more code and hardware assumptions.
3. **Startup passphrase** — strongest; breaks unattended reboot unless combined with a TPM or an operator present.
4. **Minimum:** strict ACLs on `master.key` (service account + Administrators only) and keep it off the blob disk.

**Acceptance criteria:**

- The plaintext key is not stored in the deployment folder after `install-service.ps1` runs.
- The service can unprotect the key at startup without an interactive prompt.
- ACLs restrict the key to the service account and Administrators.
- Documentation states the threat model and the DPAPI/TPM limitations honestly.
- A restore path exists if the machine is replaced (export the key securely before decommissioning).

### ROAD-02 — Backup and restore

Add a `filedrop backup` CLI/admin action:

- Use SQLite’s `.backup` API or `VACUUM INTO` to get a consistent DB snapshot while the server runs.
- Copy `storage/blobs` and write a manifest with SHA-256 hashes and file sizes.
- Optionally encrypt the bundle with a passphrase (Argon2id + AES-GCM).
- Keep `master.key` **out** of the blob backup by default, or encrypt the whole bundle and store the passphrase separately.
- Add `docs/RESTORE.md` and a test that restores into a fresh folder and decrypts a known file.

**Acceptance criteria:**

- A backup taken while a transfer is in progress restores to a working instance.
- The manifest verifies every blob hash.
- The restore test runs in CI or as a scripted local check.
- Backup and restore are documented in `docs/DEPLOYMENT.md`.

### ROAD-03 — Envelope encryption and key rotation

Long-term design:

- Generate a random **data encryption key (DEK)**; encrypt blobs with the DEK.
- Wrap the DEK with the **master key (KEK)**; store the wrapped DEK and a key version.
- Rotating the KEK re-wraps only the DEK, not every blob.
- Version the audit HMAC key so old audit rows still verify after rotation.
- Migrate existing blobs with a versioned format (new nonce/header). Keep a read path for the old format during migration.

This is a format and migration project, not a one-session change. Do it after ROAD-01/02, before the data volume grows.

---

## Priority 1 — Production deployment

| ID | Item | Why it matters | Effort | Impact |
| :-- | :--- | :--- | :--- | :--- |
| ROAD-04 | Native Windows service mode | NSSM is optional; a true service is more robust and removes an external dependency | M | High |
| ROAD-05 | Windows installer | One-click install of binary, service, firewall rule, ACLs, and Start Menu shortcut | M | High |
| ROAD-06 | Built-in TLS | Removes the Caddy dependency and keeps the single-binary story; HTTPS matters for WebDAV Basic auth | M | High |

### ROAD-04 — Native Windows service mode

- Use the `windows-service` crate to run under the Service Control Manager.
- Add `filedrop.exe --service` (or `install` / `uninstall` subcommands).
- Log to a file with rotation and to the Windows Event Log.
- Keep `install-service.ps1` as a wrapper, but the binary should own the service lifecycle.
- Update `docs/DEPLOYMENT.md` and the production bundle quickstart.

**Acceptance criteria:**

- `sc query FileDrop` shows a running service after install.
- The service survives reboot and logs startup failures clearly.
- No NSSM requirement in the default path.

### ROAD-05 — Windows installer

- Inno Setup or WiX.
- Install to `C:\Program Files\FileDrop` (or a chosen folder).
- Register the service, open firewall ports, set ACLs, create Start Menu entries.
- Upgrade in place without touching `storage/`, `.env`, or `master.key`.
- Uninstall preserves data by default; a separate “remove data” option is explicit.

### ROAD-06 — Built-in TLS

- Use `axum-server` + `rustls`.
- Generate an internal CA and server certificate on first run, or accept `FILEDROP_TLS_CERT` / `FILEDROP_TLS_KEY`.
- Redirect HTTP to HTTPS, add HSTS, and document client trust installation.
- Keep Caddy as an optional alternative for organizations that already run it.

---

## Priority 2 — Product completeness

| ID | Item | Why it matters | Effort | Impact |
| :-- | :--- | :--- | :--- | :--- |
| ROAD-07 | File request inbox (reverse drop) | The app can send files but cannot request them from someone without an account | M | High |
| ROAD-08 | Quotas and automatic retention | Videos bypass the per-file cap; one user can fill the disk; purge is manual | M | High |
| ROAD-09 | Named drive checkpoints / restore | `drive_snapshots` exists but is unused; protects against bulk mistakes | L | High |

### ROAD-07 — File request inbox

- `file_requests` table: id, requester, title, description, expires_at, max_files, pin_hash, status.
- Public or internal upload page `/request/{id}` with PIN/expiry/max-files enforcement.
- Requester dashboard: see uploads, download, close the request.
- Audit events: `REQUEST_CREATED`, `REQUEST_UPLOAD`, `REQUEST_CLOSED`.
- Decide whether guest uploads are allowed or internal-only; make it a policy setting.

### ROAD-08 — Quotas and automatic retention

- Global disk reserve and per-user / per-department storage quotas.
- Enforce quotas in the upload handler before writing the blob.
- Automatic purge of expired/revoked transfers after N days, with an audit event.
- Show disk free, blob count, and purgeable bytes in `/admin/stats` and `/api/health`.
- Keep the manual purge button as an override.

### ROAD-09 — Named drive checkpoints / restore

- Implement `create_drive_snapshot`, `list_drive_snapshots`, `restore_drive_snapshot`.
- Manifest: folder IDs, file IDs, current version IDs, SHA-256 hashes, timestamps.
- Manager-only restore with a confirmation step.
- Audit `SNAPSHOT` and `ROLLBACK` events (already allowed by the schema).
- Test: create snapshot → mutate files → restore → verify versions and hashes.

---

## Priority 3 — Security proof and portfolio

| ID | Item | Why it matters | Effort | Impact |
| :-- | :--- | :--- | :--- | :--- |
| ROAD-10 | Dependency and supply-chain checks | CI currently does not check advisories or licenses | S | High |
| ROAD-11 | Threat model and architecture diagram | Makes the security design reviewable; high portfolio value | S | High |
| ROAD-12 | Signed audit export and verifier CLI | The chain is verifiable only on the host today | M | High |
| ROAD-13 | 2FA, session management, password policy | Admin accounts are the highest-value target | M | High |
| ROAD-14 | Metadata encryption | The SQLite DB stores usernames, file names, notes, IPs, MACs in plaintext | L | High |
| ROAD-15 | Fuzzing | File inspection, WebDAV XML, and token parsing are parser surfaces | M | Medium |

### ROAD-10 — Dependency and supply-chain checks

- Add `cargo audit` (or `cargo deny check advisories licenses`) to CI.
- Generate a CycloneDX SBOM with `cargo cyclonedx` and attach it to releases.
- Add `cargo fmt --check` and `clippy --all-targets` (already done).
- Consider a scheduled weekly advisory check, not only on push.

### ROAD-11 — Threat model and architecture diagram

- `docs/THREAT_MODEL.md` with STRIDE categories: assets (blobs, master key, audit log, sessions), trust boundaries (LAN, reverse proxy, WebDAV clients, browser), mitigations, residual risks.
- A Mermaid architecture diagram in the README or `docs/ARCHITECTURE.md`.
- Explicitly document what the app does **not** protect against (stolen host with admin access, compromised browser, etc.).

### ROAD-12 — Signed audit export and verifier CLI

- `filedrop audit verify` CLI command that checks the SHA-256 chain and HMAC.
- Export a JSON bundle with the chain, key version, and a detached HMAC signature.
- Document offline verification on a separate machine.
- Keep the existing CSV export for humans; the signed bundle is for evidence.

### ROAD-13 — 2FA, sessions, password policy

- TOTP enrollment with recovery codes (RFC 6238; no external service).
- Session list with device/IP/last-seen and “revoke all” (the `session_epoch` field already exists).
- Configurable password policy and a local common-password blocklist.
- Admin-only enforcement option for 2FA.

### ROAD-14 — Metadata encryption

- Option A: SQLCipher via `rusqlite`’s `bundled-sqlcipher` feature. Large change; protects the whole DB.
- Option B: application-level encryption of sensitive columns (file names, notes, user names, IPs, MACs). More code, better control.
- Either way, document the key management and migration path.

### ROAD-15 — Fuzzing

- Targets for `crypto::inspect_file_security`, WebDAV XML parsing, session-token parsing, and multipart field handling.
- Run nightly or manually; do not block every PR on fuzzing.
- Add corpus seeds from the existing tests.

---

## Priority 4 — UX and maintainability

| ID | Item | Why it matters | Effort | Impact |
| :-- | :--- | :--- | :--- | :--- |
| ROAD-16 | Per-file activity timeline | The current feed is drive-wide; users need “what happened to this file?” | S | Medium |
| ROAD-17 | Pinned favorite drives | Fast access for daily workspaces | S | Medium |
| ROAD-18 | Short internal links | Long `/drives/{id}/folder/{id}/files/{id}` URLs are hard to share verbally | S | Medium |
| ROAD-19 | FTS5 search | Current search is `LIKE`-based; FTS5 scales better and ranks results | S | Medium |
| ROAD-20 | QR codes and mobile/PWA pass | LAN users on phones; share links are easier to open via QR | S | Medium |
| ROAD-21 | LAN SMTP notifications | In-app alerts exist; email is missing for expiring/incoming files | M | Medium |
| ROAD-22 | Resumable uploads | Large files over flaky Wi-Fi restart from zero today | M | Medium |
| ROAD-23 | Observability | Health lacks version, uptime, disk free; logs are unstructured | S | Medium |
| ROAD-24 | Migration framework | Inline `ALTER TABLE` with ignored errors will not scale | M | Medium |
| ROAD-25 | Department normalization | Departments are comma-separated strings in users and drives | M | Medium |

Notes:

- `ROAD-16`: add `list_drive_events_for_file(conn, drive_id, file_id, limit)` and a modal on the file row.
- `ROAD-17`: `drive_favorites(user_id, drive_id, created_at)` plus a pin toggle and a Favorites section.
- `ROAD-18`: `short_links(token, kind, drive_id, file_id, folder_id, created_by)` and `/s/{token}` with permission checks.
- `ROAD-19`: FTS5 virtual table over drive file names, transfer notes, and program titles; triggers to keep it in sync.
- `ROAD-20`: bundle a QR library locally (no CDN), add a “Copy/QR” action on `/d/{id}`, and test 390/768/1440 widths.
- `ROAD-21`: SMTP settings in `.env` (`FILEDROP_SMTP_*`), notifications for new incoming transfers and expiring links. Never send file content, only metadata.
- `ROAD-22`: chunked upload sessions with a resumable offset; keep the current streaming path as the fast path.
- `ROAD-23`: add `version`, `git_sha`, `uptime_secs`, `disk_free_bytes`, `blob_count`, and `purgeable_bytes` to `/api/health`; add `tracing` with JSON logs and rotation; add `/metrics` if a LAN dashboard is wanted.
- `ROAD-24`: introduce `rusqlite_migration` or `refinery`; baseline the current schema; make new CHECK values real migrations.
- `ROAD-25`: `departments(id, name, display_name)`; migrate user/drive comma strings; admin CRUD; keep the old parser for compatibility during migration.

---

## Domain-specific (optional)

| ID | Item | Why it matters | Effort | Impact |
| :-- | :--- | :--- | :--- | :--- |
| ROAD-26 | Classification labels and clearance levels | Fits the military use case; policy enforcement beyond departments | L | High (domain) |

- Classification levels (e.g. Internal / Confidential / Restricted) on transfers and drive files.
- User clearance level and department membership; policy check on upload/download/preview.
- Watermarked previews (username, timestamp, classification) for sensitive files.
- Audit every denied attempt.
- This is a significant access-control model; only pursue it if the deployment needs formal classification.

---

## Suggested milestones

| Milestone | Scope | Outcome |
| :-- | :--- | :--- |
| M1 — Data safety | ROAD-01, ROAD-02, ROAD-03 | Key theft and disk loss are addressed; backups are tested |
| M2 — Production install | ROAD-04, ROAD-05, ROAD-06 | One-click install, native service, HTTPS without Caddy |
| M3 — Product | ROAD-07, ROAD-08, ROAD-09 | File requests, quotas/retention, named checkpoints |
| M4 — Security proof | ROAD-10 to ROAD-15 | CI advisories/SBOM, threat model, signed audit export, 2FA, fuzzing |
| M5 — UX and maintenance | ROAD-16 to ROAD-25 | Timeline, favorites, short links, FTS5, mobile, observability, migrations |

Recommended order: **M1 → M2 → M3 → M4 → M5**. M1 is small but prevents the worst outcomes. M2 removes the most deployment friction. M3 adds the features users will actually ask for.

## Not planned

- Cloud sync or a hosted version.
- Chat or comments beyond the existing transfer reply threads.
- Microservices or a separate frontend build.
- A native mobile app (responsive web/PWA is enough).
- Heavy Office document preview (LibreOffice conversion is a large dependency; PDF/image/text preview covers the common cases).
- Blockchain or “web3” anything.

## Open decisions

1. **Key protection:** DPAPI machine scope (simple) vs TPM/CNG (stronger) vs startup passphrase (strongest, unattended reboot problem).
2. **Encryption model:** keep direct master-key encryption vs move to envelope encryption with a wrapped DEK.
3. **Installer technology:** Inno Setup (simpler) vs WiX (MSI-native).
4. **TLS:** built-in rustls vs keep Caddy optional.
5. **Guest uploads:** allow unauthenticated file requests or internal-only.
6. **Classification:** is formal classification/clearance needed, or are departments sufficient?

## Recently done

- Master-key protection: `filedrop key status|protect|recover`, TPM/CNG RSA-OAEP machine key, DPAPI machine-scope fallback, Argon2id + AES-256-GCM recovery blob, `key.json`, startup precedence, and plaintext-key migration. 43 tests.
- `install-service.ps1` detects `key.json` and does not inject `FILEDROP_MASTER_KEY` into the service environment.
- `docs/KEY_MANAGEMENT.md`: threat model, migration, backup, and disaster recovery.
- `v0.1.0` public release with the Windows production bundle, SHA-256 checksums, quickstart, and release notes.
- CI: fmt, clippy `--all-targets`, unit/integration tests, and HTTP e2e on Ubuntu.
- Rustfmt across the crate; clippy test-target fixes.
- README/AGENTS corrections (SSE, `DbPool`, CI, toolchain).
- Deployment scripts synced; NSSM documented as optional.
- Machine-specific Cargo config untracked; example added.
- `.env.example` tracked; `.gitattributes`; MIT license; htmx license.
- README screenshots (English dashboard, drives, drive view, audit, login, Arabic RTL).
- `deploy/package-release.ps1` and `docs/RELEASING.md` for repeatable releases.
