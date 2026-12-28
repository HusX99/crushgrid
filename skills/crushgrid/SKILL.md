---
name: crushgrid
description: >-
  Router and local archival playbook for CrushGrid, a single-binary Rust
  multi-codec compressor with 6 statically bundled codecs (Zstd, Bzip3, PPMd7,
  LZMA2, LZMA2+BCJ, LZ4) and BLAKE3 slab deduplication. Use when archiving or
  extracting multi-GB directories or files locally (.sqz v3 or seekable .zst),
  picking presets or codecs, benchmarking compression, or routing to
  crushgrid-cluster for 2-to-100+ host LAN/VPN clusters.
compatibility: Single native binary on Linux, macOS, and Windows (Rust 1.88+ and libclang only needed to build from source).
license: Apache-2.0
---

# CrushGrid Skill Router & Local Archival

Pick the right compression preset and codec for local `.sqz v3` or seekable `.zst` archives, verify integrity deterministically, and load `crushgrid-cluster` when scaling across 2 to 100+ remote worker hosts.

## Choosing Preset (`-m` / `--preset`)

| Preset | Per-Slab Routing | When to Use |
| :--- | :--- | :--- |
| `fast` | `Zstd L3` + BLAKE3 slab dedup | Scratch backups, high-speed links, peak local speed |
| `balanced` *(default)* | `Zstd L9 + LDM` + BLAKE3 slab dedup | Everyday balance of compression ratio and speed |
| `small` | Auto per slab: `Bzip3` (text/CSV), `LZMA2+BCJ` (x86 binaries), `LZMA2 L6` (mixed), raw bypass | High ratio without slow monolithic `xz` wall times |
| `max` | Auto per slab: `Bzip3 16M` (text/code), `LZMA2+BCJ L9` (binaries), `LZMA2 L9` (mixed) | Cold archival where smallest output size matters |

Full 6-codec selection, slab sizing, and format flags live in [references/presets-and-codecs.md](references/presets-and-codecs.md).

## Modular Skill Routing

Install all CrushGrid modules together (`npx skills add "HusX99/crushgrid"`) or pick one module with `--skill "<name>"`:

| Task | Focused Skill Module |
| :--- | :--- |
| Local `pack`, `unpack`, `compress`, `decompress`, `inspect`, `do --dry-run`, `bench` | `crushgrid` *(this skill)* |
| Multi-node LAN/VPN clusters (`init`, `worker`, `doctor`, `probe`, `net-bench`), `CRUSHGRID_TOKEN`, RAM ceilings | `crushgrid-cluster` |

## Verified Local Commands

Every command and flag below matches live `crushgrid --help` output:

```bash
# Local high-ratio directory archive, metadata inspection & parallel extraction
crushgrid pack "./dataset" --local --preset "small" -o "./dataset.sqz"
crushgrid inspect "./dataset.sqz" --list
crushgrid unpack "./dataset.sqz" --local -o "./dataset-restored"

# Preview natural-language intent safely without modifying files
crushgrid do "compress ./logs locally as small as possible using 50% cpu" --dry-run

# Verify binary version, local host health & BLAKE3 round-trip benchmark
crushgrid --version
crushgrid bench "./sample.bin" --local
```

## Local Archival Guardrails

- **At-rest encryption boundary**: `.sqz` files written to disk are unencrypted; pair with `vibe-slayer-vault` (`vibe-slayer vault seal`) if encryption at rest is required.
- **Directory scope**: `pack` archives regular files and directories only (symlinks are skipped, permissions/timestamps are not restored, and empty 0-byte directories or non-UTF-8 paths are rejected).
- **Binary redistribution notices**: Prebuilt CrushGrid binaries statically bundle `libbzip3` (`LGPL-3.0-only`); keep `LICENSE`, `THIRD_PARTY_NOTICES.md`, and `LICENSES/*.txt` in redistributed packages.
