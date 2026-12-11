# FileDrop: Air-Gapped Secure File Transfer Portal — Day-by-Day Build Roadmap

> **Archived historical plan.** It still refers to `src/db.rs` and the original Day 1–6 build; the current source tree and `AGENTS.md` are authoritative.

**Tech Stack:** Rust (`Axum` + `Tokio`), Embedded SQLite (`rusqlite` + `WAL`), `AES-256-GCM`, `Argon2id`, `SHA-256`, `infer` (Magic-Byte Inspection), `Askama` + `HTMX` + `rust-embed`.  
**Deployment Target:** Single standalone `filedrop.exe` behind **Caddy** reverse proxy + **NSSM** Windows Service on an air-gapped LAN.

---

## Day 1: Toolchain & Core Database Foundation ✅ *(Completed)*
* **Goal:** Configure the Rust + MinGW compilation environment and verify SQLite schema constraints.
* **Tasks Completed:**
  * Installed Rust (`x86_64-pc-windows-gnu`) and WinLibs MinGW-w64 toolchain (`gcc.exe`, `dlltool.exe`, `ar.exe`) configured via `.cargo/config.toml`.
  * Installed and cached all core crates (`axum`, `tokio`, `rusqlite`, `aes-gcm`, `argon2`, `sha2`, `infer`, `uuid`, `chrono`).
  * Created `src/db.rs` with `WAL` mode, `foreign_keys = ON`, and initial `users` and `transfers` tables.
  * Verified foreign-key enforcement with `cargo test`.
* **Verification:** `cargo test` passes and `cargo run` initializes `storage/filedrop.db`.

---

## Day 2: Hardened Schema, Recipients & Tamper-Evident Audit Ledger
* **Goal:** Complete the database layer with strict constraints, recipient allow-lists, and an append-only cryptographic audit chain.
* **Tasks:**
  1. Enable `synchronous = FULL`, `secure_delete = ON`, and `STRICT` tables in `src/db.rs`.
  2. Add `transfer_recipients` (`transfer_id`, `user_id`) for `specific_users` visibility mode.
  3. Add `transfer_audit_logs` with `BEFORE UPDATE` and `BEFORE DELETE` SQLite triggers (`RAISE(ABORT, ...)`).
  4. Implement `log_audit_event()` and `verify_audit_chain()` using chained `SHA-256` hashes (`prev_hash` $\rightarrow$ `row_hash`).
  5. Write unit tests proving that `UPDATE`/`DELETE` on audit logs fail and hash tampering is detected.
* **Deliverable:** `src/db.rs` with 100% passing unit tests (`cargo test`).

---

## Day 3: Cryptography, File Inspection & Sanitization Module (`src/crypto.rs`)
* **Goal:** Build the zero-trust security engine that inspects, fingerprints, and encrypts files before they ever touch disk.
* **Tasks:**
  1. **Magic-Byte Inspection (`infer`):** Read file header bytes to verify true MIME types and block dangerous extensions/executables (`.exe`, `.bat`, `.ps1`, `.vbs`, `.lnk`, `.msi`).
  2. **File Fingerprinting (`sha2`):** Compute the canonical `SHA-256` hex hash of every uploaded file.
  3. **Encryption at Rest (`aes-gcm`):** Generate a unique 96-bit nonce per upload and encrypt file bytes using `AES-256-GCM` before writing UUID blobs to `storage/blobs/`.
  4. **PIN & Password Hashing (`argon2`):** Implement `hash_secret()` and `verify_secret()` using `Argon2id` for user logins and per-drop PINs.
  5. **Unit Tests:** Test encrypt $\rightarrow$ decrypt round-trips, tampered ciphertext rejection, PIN verification, and disguised `.exe` rejection.
* **Deliverable:** `src/crypto.rs` with passing crypto and inspection tests.

---

## Day 4: Axum Web Server, Auth & Core Upload/Download API (`src/main.rs`)
* **Goal:** Wire the database and crypto modules into an HTTP server supporting authenticated uploads, visibility rules, and PIN-gated downloads.
* **Tasks:**
  1. Set up `Axum` router with `AppState` (thread-safe SQLite connection + 256-bit Master Encryption Key).
  2. Build `/login` and `/logout` endpoints using signed/HTTP-only session cookies and workstation IP tracking.
  3. Build `POST /upload` (`multipart/form-data`):
     * Inspect magic bytes $\rightarrow$ encrypt blob $\rightarrow$ save to `storage/blobs/<uuid>.bin` $\rightarrow$ insert metadata + recipients $\rightarrow$ log `UPLOAD` event.
  4. Build `GET /d/:id` and `POST /d/:id/download`:
     * Enforce visibility rules (`specific_users`, `department`, `link_only`), check `expires_at` / `revoked_at`, verify Argon2id PIN (locking after 5 failed attempts), decrypt in memory, stream file with `Content-Disposition`, increment `download_count`, and log `DOWNLOAD_OK`.
  5. Build `POST /d/:id/revoke` (Sender kill-switch).
* **Deliverable:** Working backend tested via `curl` or PowerShell `Invoke-WebRequest`.

---

## Day 5: Offline Frontend UI (`Askama` + `HTMX` + `rust-embed`) & Background Reaper
* **Goal:** Build a fast, Arabic-RTL-ready web interface bundled inside `filedrop.exe` with zero external internet dependencies, plus automatic file self-destruct.
* **Tasks:**
  1. Add `askama` and `rust-embed` crates and download local copies of `htmx.min.js` and CSS into `static/`.
  2. Create `templates/base.html` (RTL layout, logged-in user badge, workstation IP indicator).
  3. Create `templates/dashboard.html`:
     * **Upload Drop Form** (file picker, visibility selector, recipient checkboxes, optional PIN, expiry & max-downloads selector).
     * **Incoming Drops** (files shared with the user or their department).
     * **Sent Drops** (download counter, status badges, instant **Revoke** button via HTMX).
  4. Create `templates/drop_gate.html` (clean PIN entry & download card).
  5. Spawn a background `tokio::spawn` task running every 60 seconds to delete expired or maxed-out blobs from `storage/blobs/` and log `EXPIRED_WIPE`.
* **Deliverable:** Complete interactive web portal running on `http://localhost:8082`.

---

## Day 6: Hardening, Command Audit Viewer & Air-Gapped Server Deployment
* **Goal:** Add administrative audit tools, compile the optimized release binary, and deploy on Windows Server behind Caddy and NSSM.
* **Tasks:**
  1. Build `/admin/audit` view showing the append-only audit log and a live **"Verify Hash Chain Integrity"** status badge.
  2. Add request body size limits (`tower_http::limit::RequestBodyLimitLayer`) and PIN brute-force rate limiting.
  3. Compile optimized single-file release binary:
     ```powershell
     cargo build --release
     ```
     *(Output: `target/release/filedrop.exe`)*
  4. Configure **Caddy** reverse proxy (`transfer.lan` $\rightarrow$ `127.0.0.1:8082`) and register `filedrop.exe` as an auto-starting Windows Service using **NSSM** with the `FILEDROP_MASTER_KEY` environment variable set.
  5. **Final Verification:** Test end-to-end file transfer between two LAN workstations, verify encrypted blob unreadability on disk, verify burn-after-1-download deletion, and confirm audit chain verification.
* **Deliverable:** Production-ready `filedrop.exe` deployed on the unit LAN.