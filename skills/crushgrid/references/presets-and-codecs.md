# CrushGrid Presets, Codecs & Formats Reference

## Six Statically Bundled Codecs (`--codec`)

When `--codec` is omitted, CrushGrid follows `--preset`: `zstd` for `fast` (`L3`) and `balanced` (`L9 + LDM`, the default preset), and per-slab `auto` for `small` and `max`.

| Codec Flag | Strengths | Notes |
| :--- | :--- | :--- |
| `auto` *(default on `small`/`max` presets)* | Per-slab content classifier + zero-CPU incompressible raw bypass | Routes text/code, executables, and incompressible media cleanly |
| `zstd` | High speed + solid ratio (`--level` `1..22`, LDM on `balanced`) | Standard seekable `.zst` or `.sqz` |
| `bzip3` | Top ratio on text, JSON, logs, CSV, and source code (`1..16` MiB blocks) | Bundled statically (`LGPL-3.0-only` in prebuilt binaries) |
| `ppmd` | Strong ratio on structured prose/text (`--level` `4..12`) | Higher single-slab memory; mind worker `--max-mem` |
| `lzma2` / `lzma2-bcj` | Maximum ratio on mixed blobs and x86/x64 binaries (`--level` `0..9`) | BCJ filter boosts executable compression |
| `lz4` | Ultra-fast scratch/network pipelines (fixed; `--level` ignored) | Lowest CPU usage |

## Single-File Compression & Tuning Flags

```bash
# Compress a single file into seekable .zst or deduplicated .sqz
crushgrid compress "./weights.bin" --local --preset "balanced" --format "sqz" -o "./weights.sqz"
crushgrid decompress "./weights.sqz" --local -o "./weights.restored"
```

- Pass `--exclude "node_modules"` (repeatable) on `pack` to skip top-level build/cache directories.
- Pass `--block-size "8M"` (or `"auto"`) to tune slab granularity; keep `--no-dedup` and `--no-raw-bypass` off unless benchmarking raw codec throughput.
