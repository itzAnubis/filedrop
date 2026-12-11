# Releasing

1. Ensure the working tree is clean and CI is green.
2. Build the release binary:
   ```bash
   cargo build --release
   ```
3. Package the Windows production bundle:
   ```powershell
   .\deploy\package-release.ps1 -Version v0.2.0
   ```
   Output: `dist\release\FileDrop-v0.2.0-windows-x64.zip` and `.sha256`.
   The bundle contains `filedrop.exe`, deployment scripts, `.env.example`,
   quickstart, license notices, and selected docs. It never contains
   `master.key`, `.env`, `storage/`, logs, or user data.
4. Write release notes under `docs/releases/<version>.md`.
5. Tag and push:
   ```bash
   git tag -a v0.2.0 -m "FileDrop v0.2.0"
   git push github v0.2.0
   ```
6. Create the release and upload assets:
   ```bash
   gh release create v0.2.0 --notes-file docs/releases/v0.2.0.md
   gh release upload v0.2.0 dist/release/FileDrop-v0.2.0-windows-x64.zip dist/release/FileDrop-v0.2.0-windows-x64.zip.sha256
   ```
   If the release already exists, use `gh release edit` and
   `gh release upload --clobber`.
7. Verify the download and checksum:
   ```bash
   gh release view v0.2.0
   gh release download v0.2.0 --pattern "*.sha256" --dir /tmp/filedrop-release
   ```
