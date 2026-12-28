---
name: crushgrid-cluster
description: >-
  Cluster operations playbook for CrushGrid 2-to-100+ host LAN and VPN
  compression clusters (init, worker, doctor, probe, net-bench, distributed
  pack/unpack). Use when setting up CRUSHGRID_TOKEN and 0600 cluster.conf,
  choosing AES-256-GCM vs WireGuard/Tailscale auth-only transport, sizing
  worker --max-mem RAM ceilings, or troubleshooting remote workers.
compatibility: Single native binary on Linux, macOS, and Windows; coordinator and workers must run matching CrushGrid releases.
license: Apache-2.0
---

# CrushGrid Multi-Node Cluster Operations

Distribute `.sqz` compression and extraction across 2 to 100+ LAN, cloud, or Tailscale/WireGuard worker hosts with hard per-worker memory ceilings and authenticated `AES-256-GCM` TCP framing.

## Verified Cluster Commands

Every command and flag below matches live `crushgrid --help` output:

```bash
# Initialize a 256-bit CSPRNG token and cluster.conf (~/.config/crushgrid/cluster.conf 0600 on Unix; %APPDATA%\crushgrid\cluster.conf on Windows)
crushgrid init --nodes "192.168.1.40:7878,100.64.0.10:7878"

# Start a worker daemon bound to a private LAN/VPN IP (never expose 0.0.0.0 publicly; pass token via env var, never --token argv)
export CRUSHGRID_TOKEN="<token-from-init>"
crushgrid worker --bind "100.64.0.10:7878" --max-mem "8G"

# Verify hardware, cluster.conf, codecs, TCP stack, live links & raw wire speed
crushgrid doctor
crushgrid probe
crushgrid net-bench --streams "4"

# Run a distributed multi-node pack using discovered cluster.conf
crushgrid pack "./dataset" --preset "small" -o "./dataset.sqz"
```

## Non-Negotiable Cluster Security & Operational Guardrails

- **Keep cluster tokens off CLI argv**: Always supply `CRUSHGRID_TOKEN` via environment variable or `cluster.conf` (`0600` `~/.config/crushgrid/cluster.conf` on Unix; `%APPDATA%\crushgrid\cluster.conf` on Windows) created by `crushgrid init`, never via `--token` on the command line.
- **Keep AES-256-GCM enabled by default**: Use `--security "aead"` on LAN or cloud links. Only pass `--security "auth-only"` (paired with worker `--allow-auth-only`) inside an already-encrypted WireGuard or Tailscale VPN tunnel.
- **Set explicit worker RAM caps**: Pass `--max-mem` (for example `"8G"`) and optional `--max-threads` on every `crushgrid worker` so heterogeneous hosts never OOM under `small`/`max` presets.
- **Upgrade coordinator and workers together**: Keep all nodes on matching CrushGrid releases to maintain `HelloServer` protocol compatibility.
- **Transport vs at-rest archive boundary**: Cluster encryption protects TCP traffic in flight only (derived from a static shared token without forward secrecy — run over WireGuard/Tailscale or rotate tokens on untrusted links). `.sqz` archives written to disk are **unencrypted**; pair with `vibe-slayer-vault` (`vibe-slayer vault seal`) whenever at-rest archive encryption is required.

See [references/cluster-operations.md](references/cluster-operations.md) for memory sizing, `--streams` tuning, systemd/Windows service deployment, and troubleshooting.
