# AGENTS.md

FileDrop: single-binary, offline-first encrypted file transfer + shared drives. Rust (Axum 0.8, Tokio, rusqlite/SQLite WAL, AES-256-GCM, Argon2id, Askama, HTMX, rust-embed). Windows LAN deployment.

## Commands

- `cargo clippy -- -D warnings` then `cargo test` before finishing changes.
- `cargo test` runs unit tests plus integration-style tests under `src/tests/`.
- Single test: `cargo test test_shared_drive_end_to_end`.
- HTTP end-to-end tests (real server, throwaway DB, Node built-ins only): `cargo build` then `node --test e2e/app.test.mjs`.
- `cargo build --release` -> `target\release\filedrop.exe`. Templates and `static/` are embedded, so template/asset edits require a rebuild, not just a restart.
- Deployment flow (stop running exe, copy binary to `dist\`, restart) is in `docs/BUILD_AND_RUN.md`.

## Toolchain

- Target is `x86_64-pc-windows-gnu`; the MinGW linker/ar/dlltool paths are pinned in `.cargo/config.toml` to a WinGet WinLibs install. Don't "fix" those paths unless the toolchain actually moved.
- No CI, no workspace: one binary crate.

## Runtime config & secrets

- Config comes from env vars, then `.env`. It checks `.env` in the current directory first and only falls back to the exe's directory; if a cwd `.env` exists, the exe-dir one is ignored. Env vars always win.
- `FILEDROP_MASTER_KEY` must be 64 hex chars. If missing/invalid the app silently uses a hardcoded dev key (`[0x5A; 32]`), which will make existing blobs undecryptable later. `master.key` is *not* read by the app itself: `start-filedrop.bat` / NSSM set the env var from it.
- Default bind `0.0.0.0:8082`. DB and blob paths are relative to the working directory (`storage/filedrop.db`, `storage/blobs`).
- Never commit `.env`, `master.key`, `storage/`, `dist/`, or `*.db`; they are gitignored and contain secrets/user data.

## Architecture

- `src/main.rs`: router + app wiring. `src/state.rs`: `AppState`/`AppConfig`, default-user seeding.
- `src/api.rs` (JSON endpoints), `src/auth.rs` (login/session/IP-MAC), `src/crypto.rs` (encryption, Argon2, file inspection), `src/transfer_service.rs` (core upload/download logic), `src/security.rs` (headers + same-origin middleware), `src/util.rs` (shared helpers such as safe `Content-Disposition`).
- `src/db/mod.rs` plus focused modules: `db/users.rs`, `db/programs.rs`, `db/audit.rs`, and the `db/drives/` and `db/transfers/` directories (schema, access, files, folders, versions, trash, zip, stats, lifecycle, lists, threads). `src/ui/` mirrors the same split, with `src/ui/drives/` as a directory. Askama templates live in `templates/`.
- Tests live under `src/tests/` (declared from `main.rs`), split by feature.
- Keep handlers thin: business logic belongs in `transfer_service`, SQL in `db/*`.

## Non-obvious constraints

- One SQLite connection shared as `Arc<Mutex<Connection>>`. Never lock `state.db` while already holding the lock (std Mutex is not reentrant).
- Schema "migrations" are inline: `CREATE TABLE IF NOT EXISTS` plus best-effort `ALTER TABLE` statements whose errors are ignored in `db::init_schema`. Add new columns there; there is no migration framework. New CHECK-constrained values (e.g. audit actions) need a real migration because existing tables won't be recreated.
- Tables are `STRICT`, and triggers forbid hard-deleting users/transfers/recipients and updating/deleting audit logs. Use soft-delete (`is_active`, `deleted_at`), never `DELETE`.
- Audit log is an append-only SHA-256 hash chain; `/api/health` verifies it.
- Auth is a stateless signed cookie (`filedrop_session`, 12h) signed with the master key; drive/folder unlocks use similar signed tokens. `X-User-Id` is honored only under `#[cfg(test)]` (`auth.rs`), which is how the tests authenticate.
- Departments are comma-separated strings in one column, and both ASCII `,` and Arabic comma `،` (U+060C) are accepted as separators.
- Global body limit is disabled; the per-file cap (`FILEDROP_MAX_UPLOAD_MB`) is enforced in the upload handler and videos bypass it. Keep Caddy's `max_size` in sync if using the reverse proxy.
- UI is bilingual, Arabic RTL by default and English via the `filedrop_lang` cookie. User-facing flash messages are centralized in `translate_flash` (`src/ui/mod.rs`); add both languages for new messages.
- Uploaded files are encrypted at rest (`*.enc`, quarantined `*.qenc`); executables are quarantined, never executed.
- Empty DB seeds `admin` / `Admin@1234`, `ahmed` and `youssef` / `FileDrop@123`.
- Tests use in-memory SQLite, `tower::ServiceExt::oneshot`, and must attach `ConnectInfo` to requests. Temp blob dirs are created under the system temp dir and removed at the end of each test.
- `filedrop_rust_build_roadmap.md` is a historical plan (it still refers to `src/db.rs`); trust the current source tree over it. `edit.md` is a scratch todo list.
