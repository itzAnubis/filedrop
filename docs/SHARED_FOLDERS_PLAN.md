# FileDrop Extension Plan — Encrypted Multi-Department Shared Folders

This document outlines the architecture for extending **FileDrop** with persistent, password-protected **Shared Folders** shared across multiple departments (for example, a shared workspace between 3 departments).

---

## 1. Core Capabilities

- **Multi-Department Access:** A folder can be shared with 1 or more departments (e.g., `IT_Systems`, `Logistics`, `Finance`).
- **Folder-Level Password / PIN:** Optional `Argon2id` password per folder; unlocking sets a short-lived signed `HttpOnly` folder-unlock cookie (e.g., 30 minutes).
- **Per-Department Permissions:** Each assigned department can have `read_only` or `read_write` (upload + view) permission.
- **Zero-Trust Encryption at Rest:** Every file inside a shared folder uses the exact same `crypto::inspect_file()` + `AES-256-GCM` encryption into `storage/blobs/` and is logged to `transfer_audit_logs`.
- **No Hard Deletes:** Removing a file from a folder performs a soft-delete (`deleted_at`), preserving audit integrity.

---

## 2. Database Schema Additions (`src/db/folders.rs`)

```sql
CREATE TABLE IF NOT EXISTS shared_folders (
    id              TEXT PRIMARY KEY,              -- short 7-char code
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    created_by      INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    password_hash   TEXT,                          -- optional Argon2id folder password
    is_archived     INTEGER NOT NULL DEFAULT 0 CHECK (is_archived IN (0, 1)),
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
) STRICT;

CREATE TABLE IF NOT EXISTS shared_folder_departments (
    folder_id       TEXT NOT NULL REFERENCES shared_folders(id) ON DELETE RESTRICT,
    department      TEXT NOT NULL,
    permission      TEXT NOT NULL DEFAULT 'read_write' CHECK (permission IN ('read_only', 'read_write')),
    PRIMARY KEY (folder_id, department)
) STRICT;

CREATE TABLE IF NOT EXISTS shared_folder_files (
    id              TEXT PRIMARY KEY,
    folder_id       TEXT NOT NULL REFERENCES shared_folders(id) ON DELETE RESTRICT,
    uploaded_by     INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    original_filename TEXT NOT NULL,
    mime_type       TEXT NOT NULL,
    file_size_bytes INTEGER NOT NULL CHECK (file_size_bytes > 0),
    stored_blob_name TEXT NOT NULL UNIQUE,
    sha256_hash     TEXT NOT NULL,
    nonce_hex       TEXT NOT NULL,
    download_count  INTEGER NOT NULL DEFAULT 0,
    deleted_at      TEXT,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
) STRICT;
```

---

## 3. Routes & UI (`src/ui/folders.rs`)

| Route | Purpose |
| :--- | :--- |
| `GET /folders` | List all shared folders accessible to the user's department (plus Create Folder form for `admin`/`officer`). |
| `POST /folders` | Create a new shared folder with multi-selected departments and optional folder password. |
| `GET /folders/{id}` | If password-protected and not yet unlocked, show password prompt; otherwise list files + upload form (if `read_write`). |
| `POST /folders/{id}/unlock` | Verify `Argon2id` folder password and set signed folder-unlock cookie. |
| `POST /folders/{id}/upload` | Inspect magic bytes, encrypt file, insert into `shared_folder_files`, log `UPLOAD`. |
| `GET /folders/{id}/files/{fid}/download` | Decrypt & stream file, increment `download_count`, log `DOWNLOAD_OK`. |
| `POST /folders/{id}/files/{fid}/delete` | Soft-delete file (`deleted_at`), log `SOFT_DELETED`. |

---

## 4. Implementation Order

1. **Step 1:** Add `src/db/folders.rs` + schema tables & unit tests.
2. **Step 2:** Add folder unlock cookie helpers in `src/auth.rs` and shared blob storage helper in `src/transfer_service.rs`.
3. **Step 3:** Add `src/ui/folders.rs` and bilingual templates (`templates/folders.html`, `templates/folder_view.html`).
4. **Step 4:** Add `Folders / المجلدات المشتركة` link to `templates/base.html` and update `templates/manual.html`.
