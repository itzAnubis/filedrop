# FileDrop v2 Plan — Encrypted Shared Drives (Windows-Share Replacement)

This document defines the architecture and phased rollout for **FileDrop v2**, adding persistent, encrypted **Shared Drives** that replace traditional Windows Network Shares (SMB) with stronger security, version control, and full per-file/per-folder auditability.

---

## 1. Why FileDrop v2 > Windows Shares (SMB)

- **Zero Ransomware / Lateral Spread:** No mounted SMB drive (`\\server\share`) or exposed port 445. Every file is magic-byte inspected (`crypto::inspect_file`), encrypted at rest (`AES-256-GCM`), and served over HTTPS.
- **No Silent Overwrites or Permanent Accidents:** Built-in **File Versioning**, **Folder Revision Control / Snapshots**, and a **Per-Folder Recycle Bin**.
- **Complete Timeline & Accountability:** Every preview, download, upload, rename, move, delete, restore, and failed unlock attempt is recorded in both the HMAC-chained audit log and a human-readable **File & Folder Timeline**.

---

## 2. Core Capabilities & Approved Scope

### A. Hierarchy & Navigation
- **Shared Drives (Root Shares):** Created by `admin` / `officer` (e.g., `Logistics-Ops`, `IT-Finance-Joint`).
- **Nested Subfolders & Breadcrumbs:** Unlimited folder depth (`Shared Drives / Logistics-Ops / 2026 / Manifests`) with create, rename, and move operations.
- **Short Internal Links:** Copyable short link/code to any file or subfolder (still enforces user login + drive permissions + optional drive password).

### B. Access Control & Security
- **Multi-Department & Per-User Roles:**
  - `read_only`: Browse, preview, and download (unless Preview-Only mode is enabled on the drive).
  - `contribute`: Browse, download, and upload new files (cannot delete or overwrite others' files).
  - `editor`: Upload, upload new versions, rename, move, and soft-delete files/subfolders.
  - `manager`: Full drive control — manage department/user permissions, set/reset folder password/PIN, view full logs, and restore/purge Recycle Bin items.
- **Optional Per-Folder Password / PIN:** Set by `admin` or drive `manager` (`Argon2id` hash). Includes brute-force lockout after repeated failed attempts, configurable auto-lock timeout (`HttpOnly` signed cookie), and a **"Lock Now"** button.
- **Preview-Only / Block-Download Mode:** Optional per-drive flag for sensitive drives so `read_only` users can inspect PDFs/images/text in the browser without downloading raw files.

### C. File Versioning, Folder Version Control & Recycle Bin
- **File Versioning (`v1`, `v2`, `v3`...):** Uploading a filename that already exists in the same subfolder automatically creates a new version instead of overwriting. Users can inspect version history and download or restore any previous version.
- **Folder-Level Version Control (Drive Revisions & Checkpoints):**
  - Every structural or file change in a drive increments the drive's **Revision Number (`rev #1`, `rev #2`, ...)** and records a **Folder Activity Log** entry.
  - Managers can create named **Checkpoints / Snapshots** (e.g., `Q1-Audit-Baseline`) and **Restore Folder State** to any checkpoint or revision (instant, zero-copy metadata restore since encrypted blobs are immutable).
- **Per-File Activity Log:** Each file has a **History / Log** drawer showing who uploaded each version, who previewed/downloaded it, when, and how many times, plus renames, moves, deletes, and restores.
- **Per-Folder Recycle Bin:** Soft-deleted files/subfolders (`deleted_at`, `deleted_by`) move to the drive's Recycle Bin for 1-click recovery.

### D. Usability
- **Drag-and-Drop Multi-File Upload** with progress indicator.
- **In-Browser Quick Preview** modal for PDFs, images, and plain text.
- **Multi-File / Subfolder ZIP Download** (streams decrypted files into a ZIP on the fly).
- **Search, Sort & Pinned Favorites** across accessible drives.

---

## 3. Database Schema Design (`src/db/drives.rs`)

> All tables use `STRICT` mode, foreign keys, and immutable encrypted blobs in `storage/blobs/`.

1. **`shared_drives`**: `id` (7-char code), `name`, `description`, `created_by`, `password_hash` (nullable `Argon2id`), `preview_only` (0/1), `quota_bytes`, `current_revision` (integer), `is_archived` (0/1), `created_at`.
2. **`shared_drive_access`**: `(drive_id, subject_type ['department'|'user'], subject_id, role ['read_only'|'contribute'|'editor'|'manager'])`.
3. **`drive_folders`**: `id`, `drive_id`, `parent_id` (nullable for root), `name`, `created_by`, `deleted_at`, `deleted_by`, `created_at`.
4. **`drive_files`**: `id`, `drive_id`, `folder_id` (nullable for drive root), `name`, `current_version`, `created_by`, `deleted_at`, `deleted_by`, `created_at`, `updated_at`.
5. **`drive_file_versions`**: `id`, `file_id`, `version_num`, `uploaded_by`, `mime_type`, `file_size_bytes`, `stored_blob_name`, `sha256_hash`, `nonce_hex`, `download_count`, `preview_count`, `created_at`.
6. **`drive_events`** (Folder & File Timeline): `id`, `drive_id`, `revision_num`, `file_id` (nullable), `folder_id` (nullable), `version_num` (nullable), `actor_user_id`, `action` (`UPLOAD`, `NEW_VERSION`, `PREVIEW`, `DOWNLOAD`, `RENAME`, `MOVE`, `DELETE`, `RESTORE`, `MKDIR`, `SNAPSHOT`, `ROLLBACK`, `UNLOCK_OK`, `UNLOCK_FAIL`), `details_json`, `created_at`.
7. **`drive_snapshots`** (Named Folder Checkpoints): `id`, `drive_id`, `revision_num`, `label`, `created_by`, `manifest_json` (mapping of `file_id -> version_num, folder_id, name` at that revision), `created_at`.

---

## Status (December 2026)

- **Implemented:** Phase 2A; Phase 2B file versioning, per-folder recycle bin, per-drive quota, and the drive activity feed; Phase 2C preview + `preview_only`, streaming ZIP, and global search/sort.
- **Remaining:** named folder checkpoints / restore-to-checkpoint (`drive_snapshots` table exists but has no logic), per-file activity timeline (the current feed is drive-wide), pinned favorite drives, and short internal links to files/subfolders.

---

## 4. Phased Implementation Roadmap

### Phase 2A — Core Shared Drives & Hierarchy (First Build)
- **Backend (`src/db/drives.rs`, `src/auth.rs`, `src/transfer_service.rs`):**
  - Schema creation for drives, access rules, subfolders, files, versions, and events.
  - Multi-department + per-user role resolution (`read_only`, `contribute`, `editor`, `manager`).
  - Optional `Argon2id` folder password/PIN with failed-attempt rate limiting + signed `HttpOnly` unlock cookie + manual lock endpoint.
  - Drag-and-drop multi-file upload into any subfolder using existing `crypto::inspect_file` + `AES-256-GCM` encryption.
- **UI (`src/ui/drives.rs`, `templates/drives.html`, `templates/drive_view.html`):**
  - Bilingual AR/EN semi-sharp military UI matching v1.
  - Drive list + Create Drive form (multi-select departments, optional password/PIN, preview-only toggle).
  - Subfolder creation, breadcrumb navigation, and drag-and-drop upload.
  - Automated unit & integration tests.

### Phase 2B — Versioning, Folder Version Control, Recycle Bin & Activity Logs
- Automatic `v1`, `v2`, `v3` file versioning on duplicate filename upload + version history modal.
- Per-file activity timeline (who viewed/downloaded/uploaded/renamed/deleted and when).
- Per-folder Recycle Bin (soft-delete + 1-click restore for files and subfolders).
- Folder Revision Timeline + Named Checkpoints (`drive_snapshots`) with 1-click **Restore Folder to Checkpoint**.
- Per-drive storage quota enforcement & usage bar.

### Phase 2C — Power Usability
- In-browser safe preview modal (PDF, images, plain text) + enforcement of `preview_only` mode.
- Multi-file and subfolder streaming ZIP download.
- Global search across accessible drives, sorting, and pinned favorite drives.
- Short internal links to specific files/subfolders.
