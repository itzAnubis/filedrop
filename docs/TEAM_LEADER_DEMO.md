# FileDrop Vault — Pre-Demo Setup & Complete Use-Case Checklist

Use this checklist before presenting to your Team Leader so the database has realistic, live data across **every feature**, and you can walk through every scenario smoothly.

---

## 0. Pre-Flight: Start & Verify the Server

1. If you updated the binary, stop the old server (`C:\filedrop\stop-filedrop.bat` as Administrator), copy `dist\filedrop.exe` to `C:\filedrop\filedrop.exe`, and run **`C:\filedrop\start-filedrop.bat`** (**Run as administrator**).
2. Verify the health endpoint:
   ```powershell
   Invoke-RestMethod -Uri "http://127.0.0.1:8082/api/health"
   ```
   Expected: `status: ok`, `audit_chain_intact: True`.
3. Open `http://<SERVER-LAN-IP>:8082` (e.g. `http://1.55.2.xx:8082` or `http://192.168.1.xx:8082`).

---

## 1. Users, Departments, IP & MAC Binding (`/admin/users`)

Log in as **`admin`** (`Admin@1234`):

- [ x ] **Create realistic team accounts** across different departments (e.g., `IT_Systems`, `Logistics`, `Operations`, `Finance`):
  - One **Officer** account (can view `/admin/stats` & `/admin/audit`).
  - Two or three **User** accounts in different departments.
  - One **Multi-Department** user (select 2+ department checkboxes or add a new department).
- [ x ] **Workstation IP & MAC Tracking**:
  - Verify the top navigation bar shows your `1.55.2.*` or `192.168.1.*` IP and `MAC:` badge.
  - Open `/admin/users` and confirm `Saved / Bound IP` and `MAC` columns populated automatically.
  - *(Optional demo)* Set a user's `Bound Workstation IP` to `1.55.2.*, 192.168.1.*` (wildcard subnet) or an exact IP, and verify login from an unauthorized IP is blocked.
- [ x ] **Edit / Reset Password / Disable & Enable**:
  - Click **Edit** on a test user, update their full name or departments, and save.
  - Test **Disable** → confirm they cannot log in → **Enable** again.

---

## 2. Encrypted File Transfers (`/`)

### A. Visibility Modes & Multi-File Upload
- [ x ] **Specific Users Drop (with PIN + Note + Max Downloads)**:
  - Upload a `.pdf` or `.txt` file, select `Specific Users`, pick 1–2 recipients, set a `PIN` (e.g. `1234`), add a `Note`, set `Max Downloads = 2`.
- [ x ] **Department Drop (Multi-Department)**:
  - Upload a file, choose `Department`, select 2 departments (e.g. `IT_Systems` + `Logistics`).
- [ x ] **Link-Only Drop**:
  - Upload a file with `Any Logged-in User with Link` and copy the short link `/d/<id>`.
- [ x ] **Multi-File Upload in One Go**:
  - Select **2–3 files at once** in the file picker, pick a recipient, and click **Encrypt & Upload** → confirm all files appear in **Sent Drops (Vault)** and the recipient's **Incoming Drops**.

### B. Unlimited Video Size, `.exe` Quarantine & Suspicious File Scanner
- [ ] **Large Video Upload (No Size Limit)**:
  - Upload a video file (`.mp4` / `.mkv`, even > 250 MB) → confirm it succeeds without hitting the non-video size limit.
- [ x ] **`.exe` Quarantine (Never Executed on Server)**:
  - Upload a `.exe` installer → confirm it succeeds, gets a **`QUARANTINED` (`حجر أمني`)** badge, and shows the security flag to **both the sender (Sent Vault) and receiver (Incoming Drops & `/d/<id>`)**.
- [ ] **Suspicious Content Detection**:
  - Upload a `.txt` / `.ps1` / `.pdf` containing a suspicious pattern (e.g. `powershell -enc ...` or a double extension like `invoice.pdf.exe`) → confirm it is flagged with **`SUSPICIOUS` / `QUARANTINED`** and shows the exact detected reason on both sender and receiver screens.

### C. Recipient Gate, Live 5s Refresh & Lifecycle (`/d/{id}`)
- [ ] **Open & Download as Recipient**:
  - Log in as a recipient in another browser/incognito window.
  - Open `/d/<id>` → notice the **Visibility Scope** badge, sender **IP / MAC**, and security alert (if flagged).
  - Keep the **Sender's** browser open on `/` or `/d/<id>` → download the file as the **Recipient** → within ~5 seconds (without refreshing the page), confirm the Sender sees:
    - `First Opened` timestamp
    - `Downloads` counter incremented
    - `Last Downloaded` timestamp
- [ ] **Wrong PIN Brute-Force Lockout**:
  - Enter wrong PIN repeatedly on a PIN-protected drop until locked (`LOCKED_BRUTE_FORCE`).
- [ ] **Archive → Restore → Revoke → Delete**:
  - On the Sender's **Sent Drops (Vault)**, click **Archive** (hidden from recipient) → click **Restore** (back to `ACTIVE`).
  - On another test drop, click **Revoke** (permanent) and **Delete** (soft delete).

---

## 3. Encrypted Shared Drives (`/drives`)

- [ ] **Create a Multi-Department Shared Drive**:
  - Create a drive (e.g. `Operations-Vault`), assign departments, set a **Drive Password**, and leave `Preview-Only` unchecked.
- [ ] **Create a Preview-Only Shared Drive**:
  - Create a second drive (e.g. `Policies-ReadOnly`) with `read_only` role and **Preview-Only** enabled → confirm `read_only` users can preview files in-browser but cannot download them.
- [ ] **Folders, Folder PINs & Rename History**:
  - Unlock the drive and create a subfolder (e.g. `Reports 2026`).
  - Create a **PIN-locked subfolder** (e.g. `Confidential` with PIN `4455`) inside it.
  - **Rename** a folder or drive → confirm the **`(formerly: ...)` / `(سابقاً: ...)`** badge appears beside the new name.
- [ ] **File Versioning, Preview & Quarantine**:
  - Upload a `.txt`, `.png`, or `.pdf` file (`v1`), then upload a file with the **exact same filename** → confirm it automatically becomes **`v2`**.
  - Click **Preview** (`👁`) → confirm it requires Drive/Folder PINs if set, then renders cleanly in the browser.
  - Upload a `.exe` into the Shared Drive → confirm it shows the `QUARANTINED` badge and blocks inline browser preview (`403`), while still allowing download for authorized roles.
- [ ] **Soft-Delete**:
  - Delete a test file and a test subfolder to confirm soft-delete works cleanly.

---

## 4. Programs / Software Library (`/programs`)

- [ ] **Create Program Folders (Admin Only)**:
  - As `admin`, open **Programs** (`/programs` / **البرامج**).
  - Create folders such as:
    - `برامج الأوفيس` (or `Microsoft Office`)
    - `المتصفحات` (or `Browsers`)
    - `قارئات المستندات` (or `PDF Readers`)
- [ ] **Upload Programs with Custom Categories & Target Folders (Admin Only)**:
  - Upload installers (e.g. Office, Chrome, PDF Reader) into their matching folders (`Target Folder` dropdown).
  - Type **custom category names** directly into the Category field (e.g. `حزم مكتبية`, `أدوات الشبكة`).
  - Add Version and Description/Install Notes.
- [ ] **Test Sorting, Filtering & Search**:
  - Switch the **Sort** dropdown (`Name A-Z`, `Newest`, `Most Downloaded`, `Largest Size`, `Category`).
  - Filter by a **Category** and type in the **Search** box.
- [ ] **Verify Non-Admin Permissions**:
  - Log in as a normal `user` → open `/programs` → confirm they **cannot** see Upload, Create Folder, or Delete buttons, and **can** browse folders and download programs.

---

## 5. Command Stats, Audit Ledger & Bilingual UI

- [ ] **Command Stats (`/admin/stats`)**:
  - Open as `admin` or `officer` → review Total Transfers, Active/Archived/Revoked counts, Total Downloads, Total Encrypted Bytes, Top Senders, and Department Statistics.
- [ ] **Tamper-Evident Audit Log (`/admin/audit`)**:
  - Verify the green banner: **`Hash Chain Integrity Verified — 100%`**.
  - Confirm all actions are logged with **Actor**, **IP**, **MAC**, and **Row Hash**:
    - File uploads, views, downloads, failed PINs, revokes, soft-deletes
    - **Programs page events**: `PROGRAMS_PAGE`, `PROG:<id>`, `PROG_FOLDER:<id>`
  - Test the **Filter by Action** dropdown (`UPLOAD`, `VIEW`, `DOWNLOAD_OK`, `SOFT_DELETED`, etc.).
- [ ] **Arabic (RTL) / English (LTR) Toggle**:
  - Switch between **العربية** and **English** from the top bar and confirm every page—including `/programs`—renders cleanly in both directions.
