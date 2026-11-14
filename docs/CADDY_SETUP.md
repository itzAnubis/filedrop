# Enabling Caddy HTTPS Reverse Proxy (`transfer.lan`)

Using **Caddy** in front of FileDrop gives all LAN PCs a clean domain name (`https://transfer.lan`) and encrypted HTTPS traffic—even on an air-gapped network with no internet access.

---

## 1. Prerequisites

- `caddy.exe` (download the Windows `amd64` binary from Caddy's releases and copy it to your deployment folder, e.g. `d:\projects\filesystem\filedrop\dist\caddy.exe`).
- `Caddyfile` (already included in `deploy\Caddyfile` and `dist\Caddyfile`).

---

## 2. Bind FileDrop to Localhost Only

When Caddy handles incoming LAN traffic on port `443`, FileDrop only needs to listen locally on `127.0.0.1:8082`:

- If running **manually**:
  ```powershell
  $env:FILEDROP_MASTER_KEY = (Get-Content ".\master.key" -Raw).Trim()
  $env:FILEDROP_BIND = "127.0.0.1:8082"
  .\filedrop.exe
  ```
- If running as an **NSSM Windows Service**:
  ```powershell
  .\install-service.ps1 -BindAddress "127.0.0.1:8082" -InstallService
  ```

---

## 3. Review `Caddyfile`

The included `Caddyfile` is preconfigured for offline LAN HTTPS:

```caddyfile
transfer.lan {
    tls internal
    reverse_proxy 127.0.0.1:8082 {
        header_up X-Forwarded-For {remote_host}
    }
    request_body {
        max_size 260MB
    }
}
```
- `tls internal`: Generates an offline self-signed internal CA certificate automatically (no internet needed).
- `header_up X-Forwarded-For {remote_host}`: Passes each client PC's real LAN IP to FileDrop for audit logs and `bound_ip` checks.
- `max_size 260MB`: Matches FileDrop's 250 MB upload limit.

---

## 4. Start Caddy

Open **PowerShell as Administrator** in the deployment folder and run:
```powershell
.\caddy.exe run --config .\Caddyfile
```

*(Optional: Register Caddy as a Windows Service with NSSM too:)*
```powershell
nssm install FileDropCaddy "D:\projects\filesystem\filedrop\dist\caddy.exe" "run --config D:\projects\filesystem\filedrop\dist\Caddyfile"
nssm set FileDropCaddy Start SERVICE_AUTO_START
nssm start FileDropCaddy
```

---

## 5. Point Client PCs to `transfer.lan`

On your local DNS server, add an `A` record pointing `transfer.lan` to the host PC's LAN IP (e.g. `192.168.1.100`).

If you don't have a local DNS server, add this line to `C:\Windows\System32\drivers\etc\hosts` (as Administrator) on each client PC:
```text
192.168.1.100   transfer.lan
```

*(Optional: To remove browser certificate warnings for `tls internal`, export Caddy's root certificate from `%AppData%\Caddy\pki\authorities\local\root.crt` on the host PC and install it into **Trusted Root Certification Authorities** on client PCs.)*
