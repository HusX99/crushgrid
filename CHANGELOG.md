# Changelog

All notable changes to `crushgrid` (formerly `squiz-archive`) follow Semantic Versioning (`MAJOR.MINOR.PATCH`).

## [1.2.7] - 2026-12-28

### Changed
- **Single-Provider GitHub Actions CI & Speed Optimization:** Removed duplicate `.circleci/config.yml`, added `CARGO_INCREMENTAL=0`, conditional `libclang-dev` install, and explicit job `timeout-minutes` across `.github/workflows/{ci,security}.yml`.
- **Repository Root Cleanup:** Consolidated `deny.toml` and `renovate.json` into `.github/`, removed unused root files (`flake.nix`, `cluster.conf.example`), synced `packaging/{homebrew,scoop,aur}` templates, and pruned stale `.gitattributes`/`.dockerignore` entries.
- **Modular Agent Skills:** Split Agent Skills into 2 self-contained `agentskills.io` modules (`crushgrid` and `crushgrid-cluster`) with live CLI/enum contract tests.

### Fixed
- Resolved Rust 1.98+ `clippy::collapsible_if` lints in `src/tests.rs` using Rust 2024 let-chains.

## [1.2.6] - 2026-12-11

### Added
- Added standards-compliant `agentskills.io` AI Agent Skill (`skills/crushgrid/SKILL.md`, Apache-2.0 `skills/crushgrid/LICENSE`), concise one-command install section in `README.md` (`npx skills add HusX99/crushgrid` + `skills.sh` registry link), and automated skill contract tests.

## [1.2.5] - 2026-12-11

### Fixed
- Eliminated macOS VM scheduler-jitter flakiness in `test_v120_hardening_regressions` scaled RX body deadline test by using a 1 MiB payload (1120ms scaled deadline vs 120ms base timeout across 4 × 55ms chunks).

### Changed
- Eliminated redundant `brew install llvm` (~40s per run) on macOS CI and release runners by probing Xcode's preinstalled `XcodeDefault.xctoolchain/usr/lib/libclang.dylib` and Command Line Tools paths first.
- Accelerated GitHub Actions and CircleCI builds without weakening shipped binaries or security: upgraded GitHub Actions to Node 24 native pinned releases, added `CARGO_PROFILE_DEV_DEBUG: line-tables-only` in `ci.yml`, raised thin-LTO `codegen-units` to `16` for release validation and CircleCI packaging smoke tests (preserving full LTO on shipped GitHub Release binaries), parallelized Debian 13 / Fedora 42 / Alpine 3.21 release smoke containers, shared the Trivy DB cache (`skip-setup-trivy` + `cache: 'false'` on the second OCI arch scan), and trimmed redundant apt/dnf metadata overhead.
- Added automated CI/CD, macOS libclang fast-path, and SemVer lockstep contract regression tests (`ci_cd_and_lockstep_contract_regressions`).

## [1.2.4] - 2026-12-10

### Fixed
- Fixed Windows directory-handle-relative unpack rename (`ERROR_INVALID_PARAMETER` / os error 87) by invoking `ntdll::NtSetInformationFile(FileRenameInformation)` with `RootDirectory` instead of Win32 `SetFileInformationByHandle(FileRenameInfo)`.
- Fixed Windows `WSAPoll` peer-disconnect detection (`is_peer_disconnected`) to peek `POLLRDNORM` before treating `POLLHUP` as disconnect so half-closed client TCP streams with unread buffered frames are never truncated early.

### Changed
- Eliminated CI/CD duplication between GitHub Actions and CircleCI: GitHub Actions runs cached Ubuntu, Windows (`windows-2025`), and macOS ARM64 (`macos-15`) test suites with `Swatinem/rust-cache` and `concurrency` guards, while CircleCI builds static musl packages directly inside `rust:1-alpine3.22` (`clang20` + `clang20-libclang`) with `rustc`-keyed caches and verifies all 5 Linux distros.
- Enabled full `cargo test --locked` execution on Windows and macOS runners and updated cross-platform test guards for Windows CRLF and macOS APFS/BSD behavior.
- Hardened release and security pipelines: added 5-second `preflight` SemVer tag check, parallel thin-LTO release test validation, `release`-gated `publish-oci` with dual-arch Trivy scans, prerelease guards on stable publish jobs, 100% SHA-pinned GitHub Actions, single-pass Trivy SARIF CRITICAL gate, full-history Gitleaks fallback, pinned Arch AUR Ed25519 host key with deterministic `.SRCINFO`, and SHA-256-verified Komac v2.17.2.

## [1.2.3] - 2026-12-10

### Changed
- Updated the repository emblem (`assets/crushgrid-emblem-{light,dark}.svg`) with the simplified multi-node compression mark tuned for both light and dark backgrounds.

## [1.2.2] - 2026-12-10

### Changed
- Cleaned up `.gitignore` to retain only project build and archive ignore patterns.

## [1.2.1] - 2026-12-10

### Changed
- Updated `LICENSE` copyright holder and packaging maintainer metadata (`packaging/nfpm.yaml`, `packaging/aur/PKGBUILD`) to `HusX <95679389+HusX99@users.noreply.github.com>`.

## [1.2.0] - 2026-12-03

### Security
- Enforced mandatory non-zero `XXH3-64` frame integrity verification on all non-empty `AuthOnly` wire frames (mapping `0` digests onto `1` and rejecting `xxh3 == 0` or mismatched digests unconditionally).
- Hardened `scripts/tune-linux.sh` to reject symlinks and non-regular paths for `/etc/modules-load.d` and NetworkManager drop-ins and publish all persisted drop-in files atomically via same-directory `mktemp`, `0644` permissions, and `mv -f`.
- Hardened `scripts/tune-windows.ps1` against adapter-name wildcard expansion (`-ieq` filtering), missing Wi-Fi registry properties during `-Revert -Wifi`, empty `MIMOPowerSaveMode` valid-value sets, leftover `jumboReverted` state after full rollback, and unrequested subsystem baselines remaining on `-Revert`.

### Fixed
- Failed fast in `MultiFileStreamReader::read_slab` when a planned input file shrinks during directory `pack` instead of silently NUL-padding and desynchronizing stream offsets.
- Scaled coordinator TX request and post-header RX response body deadlines proportionally to frame byte length (`frame_io_timeout_for_len`) so `32 MiB`–`136 MiB` slabs complete reliably over slower Wi-Fi/WAN links.
- Updated `BandwidthPacer::pace` to sleep in cancellable `<= 25 ms` slices until the full bandwidth target elapses and run before stamping `dispatched_at` telemetry.
- Routed natural-language `extract` / `restore` / `unzip` / `open archive` commands to `decompress` when an existing `.sqz` / `.hsq` input file has a single-file header (`SQZA` with `hdr[7] == 0` or `HSQZ`).
- Prevented `u32` MiB wraparound when clamping memory limits above `4 PiB` (`usize` -> `u32`).

### Changed
- Hardened CI and release workflows with `--locked` builds, `macos-latest` and Windows clippy/PowerShell parser checks, scoped release `contents: write` permissions, clean `crushgrid-windows-x86_64.zip` naming, `SHA256SUMS.txt` generation, and bundled `LICENSES/APACHE-2.0.txt` notices (`HusX99/crushgrid`).

## [1.1.0] - 2026-11-24

### Changed
- Rebranded CLI and package from `squiz-archive` to **`crushgrid`** (`CRUSHGRID_TOKEN`, `~/.config/crushgrid/cluster.conf`) while keeping 100% `.sqz` archive format compatibility, wire-protocol PSK compatibility, and automatic fallback discovery for legacy `~/.config/squiz-archive/cluster.conf`.
- Added adaptive Light/Dark fine-line SVG hero, compact self-hosted badges, Features-first README, and unbiased single-host benchmarks against `tar+gzip`, `tar+bzip2`, `tar+zstd`, and `tar+xz`.

## [1.0.0] - 2026-11-24

### Added
- Complete documentation suite: `docs/ALGORITHMS.md`, `docs/ARCHITECTURE.md`, `docs/CLI_REFERENCE.md`, `docs/CLUSTER_SETUP.md`, and `CHANGELOG.md`.
- Unit and integration test suite (`cargo test`) covering all 6 codecs (1 B to 100 KiB + incompressible), OOM header rejection, path-traversal defense, `.sqz` v3 multi-codec `pack`/`unpack`, natural-language parser edge cases, AEAD handshake/auth, and config parsing.
- Flattened `ClusterArgs` so every CLI flag across all subcommands includes help documentation in `-h`.
- `init --force` flag to prevent accidental overwrite of an existing `cluster.conf`.

### Security
- Enforced 64 MiB hard bounds checks on PPMd7 `mem_size`, Bzip3 header block size, and worker `JobReq.orig_len` before memory allocation, plus a 256 MiB cap on `.sqz` manifests and integer-overflow / file-bounds checks on seek tables.
- Removed CWD `./cluster.conf` from implicit config auto-discovery to prevent untrusted-directory data redirection (explicit `--cluster ./cluster.conf` still supported).
- Created `cluster.conf` atomically with `0600` mode on Unix (`OpenOptionsExt::mode`) to eliminate TOCTOU permission windows during `init`.

### Fixed
- Fixed `squiz-archive do` parsing of `"as small as possible"` / `"to maximum"` (no longer misparsed as `-o possible`), filename keyword collisions (`audit.log`), `"big ram"` validation, `"decompress foo.sqz"` routing, and quoted paths with spaces.
- Preserved explicit `--node local:...` thread/RAM overrides when `--local` is passed.
- Added per-chunk retry cap (`MAX_CHUNK_RETRIES = 3`) on remote `MsgType::Error` to prevent infinite re-queue loops on corrupt slabs.
- Extended `classify_slab_content` to recognize multi-byte UTF-8 text (not just ASCII) and made `select_active_nodes` inspect actual per-slab codecs on extraction.

## [0.8.0] - 2026-11-24

### Added
- Offline natural-language CLI abstraction (`squiz-archive do "<request>"`, alias `ask`) with `--dry-run` preview.
- `squiz-archive init` setup wizard generating 256-bit OS CSPRNG tokens and `0600` `cluster.conf` files.
- `squiz-archive doctor` system, config, and OS TCP stack diagnostics.
- Automatic user/system `cluster.conf` discovery plus `--local` override.
- Device-aware default `--mem-limit` (1/3 available RAM, clamped to `256 MiB..4 GiB`).
- Optional `-o` output paths across `pack`, `unpack`, `compress`, and `decompress`, plus command aliases (`archive`/`zip`, `extract`/`unzip`).

## [0.7.0] - 2026-11-24

### Added
- Three new empirically validated codec families: `bzip3` (BWT+LZP+CM, statically bundled `libbzip3`), `ppmd` (PPMd7, pure Rust), and `lzma2-bcj` (x86 BCJ filter + LZMA2).
- `.sqz` v3 container with per-slab 1-byte codec IDs (zero header overhead, backwards-compatible with v1/v2).
- Fast `<0.05 ms` content classifier and human-friendly presets (`-m` / `--preset fast|balanced|small|max`) with automatic per-slab multi-codec routing (`--codec auto`).
- Per-codec slab breakdown in `squiz-archive inspect`.

## [0.6.2] - 2026-11-23

### Security & Fixes
- Moved `WorkerCaps` out of unauthenticated `HelloServer` into encrypted `AuthOk` to prevent pre-auth host metadata disclosure.
- Switched constant-time MAC check to `blake3::Hash` equality (`constant_time_eq`).
- Added hardened one-command OS tuning scripts (`scripts/tune-linux.sh`, `scripts/tune-windows.ps1`) with `--revert`/`-Revert` and `--status`/`-Status`.
- Fixed `decompress --no-verify` toggle and added singular `--node` to `net-bench`.

## [0.6.1] - 2026-11-23

### Added
- N-node `--cluster <file>` configuration support (`cluster.conf.example`) and `docs/CLUSTER_SETUP.md`.
- 3-second connect timeout during cluster probing so offline nodes never stall discovery.

## [0.6.0] - 2026-11-23

### Added
- Initial public release of `squiz-archive` with pull-based work stealing, `AES-256-GCM` framing, Zstd LDM, LZMA2, LZ4, `BLAKE3` slab dedup, entropy raw bypass, directory `pack`/`unpack`/`inspect`, adaptive wire pre-shrink (`zstd1`/`lz4`), airtime-weighted AIMD credits, roaming re-queue, and `net-bench`.
