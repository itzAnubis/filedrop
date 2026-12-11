# How to Build, Update, and Restart FileDrop After Code Changes

Follow these steps whenever you modify any Rust code (`src/*.rs`), HTML templates (`templates/*.html`), or static assets (`static/*`).

---

## 1. Run Lints & Tests

Verify Clippy and all unit/integration tests pass before building:
```powershell
cd d:\projects\filesystem\filedrop
cargo clippy -- -D warnings
cargo test
```

---

## 2. Build the Optimized Release Binary

Compile the standalone `filedrop.exe` (Askama templates and `static/` assets are embedded inside the `.exe`):
```powershell
cargo build --release
```
Output binary: `target\release\filedrop.exe`.

---

## 3. Stop the Running App

Before overwriting `dist\filedrop.exe`, stop the currently running instance:
- **Using the batch script:** Double-click `dist\stop-filedrop.bat` (or `C:\filedrop\stop-filedrop.bat`).
- **If running in a terminal:** Press `Ctrl + C`.
- **If running in PowerShell:**
  ```powershell
  Get-Process filedrop -ErrorAction SilentlyContinue | Stop-Process -Force
  ```
- **If installed as an NSSM Windows Service:**
  ```powershell
  nssm stop FileDrop
  ```

---

## 4. Update the Deployment Binary

Copy the new release binary to `dist\`:
```powershell
Copy-Item "d:\projects\filesystem\filedrop\target\release\filedrop.exe" "d:\projects\filesystem\filedrop\dist\filedrop.exe" -Force
```
*(Your `dist\master.key`, `dist\storage\filedrop.db`, and `dist\storage\blobs\` remain untouched.)*

---

## 5. Start the App Again

- **Background `.bat` start (LAN HTTP via `.env`):**
  ```cmd
  .\dist\start-filedrop.bat
  ```
- **Foreground PowerShell start:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File "d:\projects\filesystem\filedrop\deploy\start-filedrop.ps1"
  ```
  *(Copy `deploy\start-filedrop.ps1` into `dist\` if you run everything from the dist folder.)*
- **If installed as an NSSM Windows Service:**
  ```powershell
  nssm start FileDrop
  ```

---

## 6. Verify It Is Running

Check the health endpoint:
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8082/api/health"
```
Expected response: `status = "ok"` and `audit_chain_intact = True`.
