# CrushGrid Cluster Sizing, Security & Services Reference

## Transport Security Modes (`--security`)

- **`aead` *(default)***: Mutually authenticates coordinator and workers with the 256-bit `CRUSHGRID_TOKEN` and encrypts every framed slab with `AES-256-GCM`.
- **`auth-only`**: Authenticates without wire encryption; requires explicit opt-in on **both** coordinator (`--security "auth-only"`) and worker (`--allow-auth-only`). Use strictly over an already-encrypted WireGuard or Tailscale mesh.

## Worker Memory & Concurrency Sizing

- Workers stay strictly in memory (never writing temp archives or executing shell commands) and admit only slabs that fit within `--max-mem`.
- On mixed clusters (for example a 64-core server plus an 8 GiB laptop), set `--max-mem` to `50%–70%` of each host's free RAM and cap `--max-threads` on shared interactive workstations.
- Use `crushgrid probe` to check RTT/link ceilings and `crushgrid net-bench --streams "4"` (supports `1..=8` streams per node) to benchmark TCP framing saturation before tuning OS socket buffers.

## Persistent Worker Deployment & Troubleshooting

- **Linux (`systemd`)**: Store `CRUSHGRID_TOKEN` in a `0600` `EnvironmentFile=` (never inline in `ExecStart=`), bind to your LAN/Tailscale IP (`--bind "100.64.0.10:7878"`), and restart automatically on failure.
- **Windows (Task Scheduler / service)**: Set `CRUSHGRID_TOKEN` via protected user/service environment variables and verify firewall inbound TCP access on the worker port (`7878`).
- **Handshake mismatch**: If `crushgrid probe` rejects a worker after an upgrade, verify `crushgrid --version` matches across coordinator and every worker.
- **Source verification**: Run `cargo test --locked` from a CrushGrid source checkout to confirm full suite health.
