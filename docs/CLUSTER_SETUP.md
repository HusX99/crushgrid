# Cluster Setup Guide

`crushgrid` scales to as many nodes as you configure (LAN, WireGuard/Tailscale, or cloud instances) across Linux, Windows, and macOS.

Every node runs the same executable:
- Contributing hosts run `crushgrid worker`
- The host holding the source files runs `crushgrid pack`, `compress`, `unpack`, or `decompress`

## 1. Generate a Shared Cluster Token

All connections perform mutual `BLAKE3` challenge-response authentication using a pre-shared token and 32-byte OS CSPRNG nonces, deriving a per-session 256-bit `AES-256-GCM` key (note: PSK derivation does not provide forward secrecy; rotate tokens periodically or run over WireGuard/Tailscale).

The fastest way to create a `0600` `cluster.conf` with a 256-bit OS CSPRNG token is `crushgrid init --nodes 'host1:7878,host2:7878'` (replace the example hostnames). To generate a token manually:

```bash
# Linux / macOS
openssl rand -hex 32
```

```powershell
# Windows PowerShell (5.1 and 7+, cryptographically secure)
$b = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
($b | ForEach-Object { $_.ToString("x2") }) -join ""
```

`token = ...` in a `chmod 600` `cluster.conf` file configures the coordinator. Each remote `crushgrid worker` does not load `cluster.conf` and must receive the same secret via `CRUSHGRID_TOKEN` (recommended) or `--token`. Avoid passing `--token` on the command line, which exposes the token in process listings and shell history.

## 2. LAN Deployment (Ethernet or Wi-Fi)

### Start workers

```bash
# Linux / macOS (bash & zsh: prompt cleanly without writing the token to interactive shell history;
# only starts the worker when the prompt succeeds and returns a non-empty token)
if printf 'CRUSHGRID_TOKEN: ' && IFS= read -rs CRUSHGRID_TOKEN && printf '\n' && [ -n "$CRUSHGRID_TOKEN" ]; then
  export CRUSHGRID_TOKEN
  crushgrid worker --bind 0.0.0.0:7878 --max-threads 16 --max-mem 8G
fi
```

```powershell
# Windows PowerShell (prompt securely without keeping the literal token in PSReadLine history)
$cred = Read-Host -AsSecureString "CRUSHGRID_TOKEN"
$env:CRUSHGRID_TOKEN = [System.Net.NetworkCredential]::new("", $cred).Password
.\crushgrid.exe worker --bind 0.0.0.0:7878 --max-threads 10 --max-mem 4G
```

### Firewall rules (LAN subnet only)

```bash
# Linux (ufw)
sudo ufw allow from 192.168.0.0/16 to any port 7878 proto tcp
```

```powershell
# Windows (Admin PowerShell)
powershell -ExecutionPolicy Bypass -File .\scripts\tune-windows.ps1 -Firewall -Port 7878
```

## 3. Over the Internet via Tailscale or WireGuard (Recommended)

A WireGuard/Tailscale mesh connects home PCs, remote laptops, and cloud VMs without router port-forwarding or public exposure of port 7878.

1. Install Tailscale or WireGuard on each host.
2. Bind each worker strictly to its VPN interface IP:
   ```bash
   if printf 'CRUSHGRID_TOKEN: ' && IFS= read -rs CRUSHGRID_TOKEN && printf '\n' && [ -n "$CRUSHGRID_TOKEN" ]; then
     export CRUSHGRID_TOKEN
     # Tailscale:
     VPN_IP=$(tailscale ip -4)
     # WireGuard (replace wg0 if your interface name differs; fail if multiple IPv4s are assigned instead of binding a wildcard):
     # mapfile -t WG_IPS < <(ip -4 -o addr show dev wg0 | awk '{split($4,a,"/"); print a[1]}')
     # if [ "${#WG_IPS[@]}" -ne 1 ]; then echo "Expected 1 IPv4 on wg0 (found ${#WG_IPS[@]}); set VPN_IP explicitly" >&2; exit 1; fi
     # VPN_IP="${WG_IPS[0]}"
     crushgrid worker --bind "${VPN_IP}:7878" --max-threads 20 --max-mem 16G --allow-auth-only
   fi
   ```
3. List all VPN peers in `cluster.conf`:
   ```ini
   token = REPLACE_WITH_YOUR_64_CHAR_HEX_TOKEN
   security = auth-only   # WireGuard already encrypts packets; keep `aead` for defense-in-depth
   wire_codec = zstd1     # Shrinks slabs before traversing WAN links
   streams = 4

   node = local:threads=auto,mem=4G
   node = 100.64.0.10:7878:threads=max,mem=16G
   node = 100.64.0.11:7878:threads=max,mem=32G
   ```

## 4. Direct Over the Public Internet (Cloud VMs)

When connecting to workers on AWS, Hetzner, GCP, DigitalOcean, or VPS providers over the public Internet:

1. **Enforce AEAD encryption:** Never pass `--allow-auth-only` on public-facing workers. Default worker mode rejects unencrypted sessions.
2. **Allowlist coordinator IPs:** Restrict TCP port `7878` in your cloud Security Group or host firewall to your coordinator's public IP:
   ```bash
   sudo ufw allow from YOUR_PUBLIC_IP/32 to any port 7878 proto tcp
   ```
3. **Configure WAN options in `cluster.conf`:**
   - Set `wire_codec = zstd1` to shrink compressible slabs before upload.
   - Set `streams = 4` to `8` (`1..=8` supported) to fill high-RTT WAN Bandwidth-Delay Product.
   - Set per-node `bw=10M` inside a `node = ...` line if you want to cap uplink usage (`bw=` is in **bytes/sec**, so `10M` = 10 MiB/s ≈ 84 Mbps). `bw` is a per-node option, not a top-level config key.
   - Use CPU-heavy presets (`--preset small` / `--preset max`) or explicit codec/level flags (e.g., `--codec zstd --level 19`, supported `1..=22`; `--codec lzma2 --level 7`, supported `0..=9`) so remote compute outweighs WAN latency.

## 5. Persistent Background Services

### Linux (`systemd`)

Store the 64-character hexadecimal token produced by Section 1 in a root-only environment file so it is never readable in the unit file:

```bash
(
  set -euo pipefail
  sudo mkdir -p /etc/crushgrid
  printf 'CRUSHGRID_TOKEN (64 hex chars): '
  IFS= read -rs CRUSHGRID_TOK && printf '\n'
  if ! printf '%s' "$CRUSHGRID_TOK" | grep -Eq '^[0-9a-fA-F]{64}$'; then
    echo "ERROR: CRUSHGRID_TOKEN must be a 64-character hexadecimal token (from openssl rand -hex 32 or crushgrid init); /etc/crushgrid/worker.env was left unchanged." >&2
    exit 1
  fi
  tmp_env="$(sudo mktemp /etc/crushgrid/.worker.env.XXXXXX)"
  if ! (
    sudo chown root:root "$tmp_env" &&
    sudo chmod 600 "$tmp_env" &&
    printf 'CRUSHGRID_TOKEN="%s"\n' "$CRUSHGRID_TOK" | sudo tee "$tmp_env" >/dev/null &&
    sudo mv -fT -- "$tmp_env" /etc/crushgrid/worker.env
  ); then
    sudo rm -f "$tmp_env"
    echo "ERROR: failed to update /etc/crushgrid/worker.env; existing file was left unchanged." >&2
    exit 1
  fi
)
```

Create `/etc/systemd/system/squiz-worker.service`:

```ini
[Unit]
Description=crushgrid distributed compression worker
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
EnvironmentFile=/etc/crushgrid/worker.env
ExecStart=/usr/local/bin/crushgrid worker --bind 0.0.0.0:7878 --max-threads 32 --max-mem 16G
Restart=always
RestartSec=3
LimitNOFILE=65536
NoNewPrivileges=yes
ProtectSystem=strict

[Install]
WantedBy=multi-user.target
```

Enable and start (for first installation):

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now squiz-worker
sudo journalctl -u squiz-worker -f
```

If `squiz-worker` is already active and you just updated `/etc/crushgrid/worker.env`, restart the service so the running worker loads the new `CRUSHGRID_TOKEN`:

```bash
sudo systemctl restart squiz-worker
```

### Windows (Scheduled Task — Interactive Login Session)

This setup starts the worker automatically **when the dedicated service account logs in interactively** (`-AtLogOn -User ...` + `-LogonType Interactive`); after an unattended reboot, the worker remains offline until that account logs in (unattended startup requires configuring a separate `-AtStartup` service/task as Administrator).

Run these commands directly inside the **dedicated service account's own PowerShell session** so `"User"` sets `CRUSHGRID_TOKEN` under that exact service account's environment without writing a literal token into PowerShell session history (never set `"User"` under a different admin session while pointing `$principal` at another user, or the worker will start without `CRUSHGRID_TOKEN` unless provisioned inside the target user's registry hive / profile):

```powershell
# Run as the dedicated worker account (reads token securely without storing a literal secret in Task Scheduler or PowerShell history):
$cred = Read-Host -AsSecureString "CRUSHGRID_TOKEN"
[Environment]::SetEnvironmentVariable("CRUSHGRID_TOKEN", [System.Net.NetworkCredential]::new("", $cred).Password, "User")
$action = New-ScheduledTaskAction -Execute "C:\crushgrid\crushgrid.exe" `
  -Argument "worker --bind 0.0.0.0:7878 --max-threads 10 --max-mem 4G"
$workerUser = "$env:USERDOMAIN\$env:USERNAME"
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $workerUser
$principal = New-ScheduledTaskPrincipal -UserId $workerUser -LogonType Interactive
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName "CrushGridWorker" -Action $action -Trigger $trigger -Principal $principal -Settings $settings
```

> **Upgrading from an earlier release (e.g., `SquizWorker` or `SquizArchiveWorker`):** Because `Register-ScheduledTask -TaskName "CrushGridWorker"` creates a new task name rather than updating an older task, run the migration commands below **as the old task owner or an Administrator** (non-admin worker accounts cannot stop, disable, or remove a task registered by another account or Administrator) and verify that both `SquizWorker` and `SquizArchiveWorker` are disabled/removed and their worker processes have stopped before starting `CrushGridWorker` (keep the `CRUSHGRID_TOKEN` provisioning and `CrushGridWorker` registration above inside the new worker account's own session):
>
> ```powershell
> # Step 1 — Run as the old task owner or an Administrator to stop and disable legacy worker tasks
> # (leaves any disabled task registered so you can re-enable it for rollback if needed):
> foreach ($oldTask in @("SquizWorker", "SquizArchiveWorker")) {
>   if (Get-ScheduledTask -TaskName $oldTask -ErrorAction SilentlyContinue) {
>     Stop-ScheduledTask -TaskName $oldTask -ErrorAction Stop
>     Disable-ScheduledTask -TaskName $oldTask -ErrorAction Stop
>   }
> }
> # Verify legacy tasks are disabled and no old worker still holds port 7878 before starting CrushGridWorker:
> Get-ScheduledTask -TaskName "SquizWorker", "SquizArchiveWorker" -ErrorAction SilentlyContinue | Format-Table TaskName, State
> Get-NetTCPConnection -LocalPort 7878 -State Listen -ErrorAction SilentlyContinue
> ```
>
> Because `CrushGridWorker` uses an `-AtLogOn` trigger, registering it does not start it in the already-active session. Sign out and sign back in as the dedicated worker account so Task Scheduler starts `CrushGridWorker`, then verify that it is listening on port `7878` and accepting coordinator probes (`crushgrid probe`) before removing the old task.
>
> After `CrushGridWorker` is verified healthy, you can optionally remove any disabled legacy task permanently:
>
> ```powershell
> # Optional cleanup (run only after verifying CrushGridWorker; removes rollback ability):
> foreach ($oldTask in @("SquizWorker", "SquizArchiveWorker")) {
>   if (Get-ScheduledTask -TaskName $oldTask -ErrorAction SilentlyContinue) {
>     Unregister-ScheduledTask -TaskName $oldTask -Confirm:$true -ErrorAction Stop
>   }
> }
> ```

## 6. OS Network Tuning Scripts

Optional one-command scripts tune kernel TCP parameters (Linux BBR + `fq` + 16 MiB autotuning, Windows RFC 1323 timestamps + firewall + NIC options). Both support `--status` / `-Status` and `--revert` / `-Revert`.

```bash
# Linux: apply BBR + 16 MiB buffers and persist across reboots
sudo ./scripts/tune-linux.sh --persist

# Wired Ethernet Jumbo Frames (runtime-only MTU 9000; requires MTU 9000 on switch and all peer NICs,
# and must also be set in your distribution's network settings to persist across reboots or NIC resets)
sudo ./scripts/tune-linux.sh --jumbo eth0

# Wireless Linux host: disable Wi-Fi power_save
sudo ./scripts/tune-linux.sh --persist --wifi wlan0

# Revert persisted Linux configs and restore the saved pre-tune runtime baseline
sudo ./scripts/tune-linux.sh --revert
```

```powershell
# Windows (Admin PowerShell)
powershell -ExecutionPolicy Bypass -File .\scripts\tune-windows.ps1 -Firewall
powershell -ExecutionPolicy Bypass -File .\scripts\tune-windows.ps1 -Wifi -WifiAdapter "Wi-Fi"
powershell -ExecutionPolicy Bypass -File .\scripts\tune-windows.ps1 -Jumbo "Ethernet"
powershell -ExecutionPolicy Bypass -File .\scripts\tune-windows.ps1 -Revert -Firewall
```

Measure live multi-stream wire speed after tuning (bare `net-bench` discovers configuration by location using the CLI reference search order—`$XDG_CONFIG_HOME/crushgrid/cluster.conf`, `~/.config/crushgrid/cluster.conf` / `%APPDATA%\crushgrid\cluster.conf`, `/etc/crushgrid/cluster.conf`, and legacy `~/.config/squiz-archive/cluster.conf`—regardless of how the file was created; for files outside those discovery directories, including `./cluster.conf`, pass `--cluster <path>`):

```bash
crushgrid net-bench --streams 4 --mib 32
```
