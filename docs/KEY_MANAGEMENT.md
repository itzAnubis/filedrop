# Key Management

FileDrop encrypts blobs with a 32-byte master key. That key must not sit in
plaintext next to `storage/blobs`, or a disk copy defeats encryption at rest.

This document covers the protected-key workflow in the current working tree:

- TPM/CNG machine key (preferred)
- Windows DPAPI machine-scope fallback
- Argon2id + AES-256-GCM recovery secret
- `filedrop key` CLI
- migration from the legacy plaintext `master.key`

---

## Key precedence

At startup the application resolves the master key in this order:

1. `FILEDROP_MASTER_KEY` environment variable (64 hex characters)
2. `FILEDROP_MASTER_KEY` in `.env`
3. protected `key.json` in the current directory, then next to the exe
4. legacy plaintext `master.key` in the current directory, then next to the exe
5. development key `[0x5A; 32]` — **debug builds only**

Release builds fail to start if none of 1–4 is available.

> If `key.json` exists but cannot be unwrapped, FileDrop **does not** fall back to
> `master.key`. A failed unwrap is an error, not a reason to use the wrong key.

## Protection providers

### TPM/CNG (preferred)

- Creates or opens a persisted RSA-2048 key named `FileDrop-KEK-v1` in the
  **Microsoft Platform Crypto Provider**.
- The key is machine-scoped and non-exportable.
- RSA-OAEP with SHA-256 wraps the 32-byte master key.
- Creating the machine key requires Administrator. Run `filedrop key protect`
  from an elevated PowerShell.
- The service runs as LocalSystem and can open the machine key at startup.

TPM keys are tied to the machine. If the motherboard, TPM, or Windows
installation is lost, the TPM cannot unwrap the key. **The recovery secret is
mandatory**, not optional.

### DPAPI (fallback)

- Uses `CryptProtectData` with `CRYPTPROTECT_LOCAL_MACHINE`.
- Works without a TPM and without Administrator.
- Protects against copying the folder to another machine or disk theft.
- Weaker than TPM: a local administrator (and potentially other users on the
  machine, depending on Windows policy) can unprotect machine-scope DPAPI data.
  Treat it as a fallback, not equivalent to TPM.

`filedrop key protect` tries TPM first and falls back to DPAPI with a warning.
`filedrop key status` shows which provider was used.

### Recovery secret

- 32 random bytes, printed as 64 hex characters **once**.
- The key file stores an Argon2id-derived AES-256-GCM blob that can unwrap the
  master key with that secret.
- The secret is **not** written into `key.json`.
- Store it offline: a safe, a password manager, or printed paper in a secure
  location. Do not keep it on the FileDrop host.
- Losing both the TPM and the recovery secret makes the blobs unrecoverable.

## Files

| File | Purpose | Secret? |
|---|---|---|
| `key.json` | provider metadata, wrapped master key, recovery blob | No, but back it up |
| `master.key.migrated` | old plaintext key, kept for rollback | **Yes — delete after verification** |
| `master.key` | legacy plaintext key (pre-migration) | **Yes — protect or delete** |
| `RECOVERY` secret | offline recovery material | **Yes — never on this host** |

Restrict the deployment folder to the service account and Administrators. The
app needs read/write access to `storage/`, `key.json`, and logs.

## Commands

Run from the deployment folder (for example `C:\filedrop`).

```powershell
# Show which provider protects the current key
.\filedrop.exe key status

# Protect master.key (or FILEDROP_MASTER_KEY / .env)
# Run as Administrator for the TPM machine key.
.\filedrop.exe key protect
# or write the recovery secret directly to removable/offline storage:
.\filedrop.exe key protect --recovery-out X:\filedrop-recovery.txt

# Recover on a replacement machine, then protect again
.\filedrop.exe key recover --out master.key
.\filedrop.exe key protect
```

`key recover` reads the 64-hex recovery secret from stdin. It writes the
recovered master key to `--out` (default `master.key`) and reminds you to
re-protect and delete the plaintext file.

## Migrating the current deployment

> **Upgrade the binary first.** The old `filedrop.exe` does not understand
> `key.json`. If you migrate the key while the old binary is still in place,
> the next restart will not find a key.

1. Build or copy the new `filedrop.exe` into `C:\filedrop`.
2. Stop the running FileDrop process.
3. Run an elevated PowerShell in `C:\filedrop`:
   ```powershell
   .\filedrop.exe key protect
   ```
   TPM is used if the process is elevated; otherwise you will see a warning and
   DPAPI will be used.
4. Store the printed recovery secret offline.
5. Start FileDrop with `start-filedrop.bat` (or the service) and verify the
   login and an existing file download.
6. After verification, delete `master.key.migrated`.
7. If you use the optional NSSM service, re-run:
   ```powershell
   .\install-service.ps1 -BindAddress "0.0.0.0:8082" -InstallService
   ```
   The updated script detects `key.json` and will not put
   `FILEDROP_MASTER_KEY` in the service environment.

If `FILEDROP_MASTER_KEY` is in `.env` or the process environment, remove it
after migration; otherwise it overrides `key.json` at startup.

## Backup and disaster recovery

Back up **separately**:

- `key.json` (safe to store with the encrypted backups; it is wrapped)
- the recovery secret (offline, never with the blobs)
- `storage/filedrop.db`
- `storage/blobs/`

Restore procedure:

1. Copy the database and blobs to the new host.
2. Copy `key.json` into the deployment folder.
3. If the TPM/DPAPI context is unavailable, run:
   ```powershell
   .\filedrop.exe key recover --out master.key
   ```
   and enter the recovery secret.
4. Run `key protect` to create a new machine-bound key and a new recovery
   secret.
5. Verify the audit chain via `GET /api/health` and download a known file.

A backup that stores the recovery secret next to the blobs is not a secure
backup; treat it as a full compromise.

## Threat model and limitations

Protected by this design:

- Copying `C:\filedrop` or the disk to another machine without the TPM/DPAPI
  context.
- Casual inspection of the deployment folder (no plaintext key).
- TPM key extraction (non-exportable; the key material stays in the TPM).

Not protected:

- A compromised running service or an attacker with Administrator/SYSTEM on
  the host while the service is running.
- A lost or cleared TPM without the recovery secret.
- A weak or leaked recovery secret.
- Metadata in the SQLite database (usernames, filenames, notes, IPs, MACs).
  Database metadata encryption is a separate roadmap item.
- Audit-log HMAC key rotation. The audit key is derived from the master key;
  rotating it requires key versioning, planned with envelope encryption.

## Future work

- Envelope encryption: a random data encryption key wrapped by the TPM/DPAPI
  key, so the KEK can rotate without re-encrypting blobs.
- Audit-log key versioning.
- SQLCipher or column-level metadata encryption.
- Audit events for `KEY_PROTECT` and `KEY_RECOVER` (requires a schema migration
  for the audit action CHECK constraint).
- A `key verify` command that unwraps and confirms the key without starting the
  server.
