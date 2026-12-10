# CrushGrid Packaging & Distribution Guide

CrushGrid ships prebuilt, zero-runtime-dependency static `musl` Linux binaries (`amd64` and `arm64`), a baseline `glibc` Linux binary (`debian:12` / glibc 2.36+), native `.deb` / `.rpm` / `.apk` packages, macOS (`arm64`), and Windows (`x86_64`) archives on [GitHub Releases](https://github.com/HusX99/crushgrid/releases).

## Release Artifact Matrix

| Target / Format | Build Environment | Runtime Requirement | Artifact Name |
| :--- | :--- | :--- | :--- |
| Linux `x86_64` static (`musl`) | `alpine:3.21` (`+crt-static`) | None (static ELF) | `crushgrid-linux-x86_64-musl.tar.gz` |
| Linux `aarch64` static (`musl`) | `alpine:3.21` on `ubuntu-24.04-arm` | None (static ELF) | `crushgrid-linux-arm64-musl.tar.gz` |
| Linux `x86_64` baseline (`glibc`) | `debian:12` (`glibc 2.36`) | `glibc >= 2.36` | `crushgrid-linux-x86_64-gnu.tar.gz` |
| Debian / Ubuntu `.deb` (`amd64`, `arm64`) | `nFPM v2.49.0` (static `musl` CLI) | None | `crushgrid_<ver>_<arch>.deb` |
| Fedora / RHEL / Rocky `.rpm` (`x86_64`, `aarch64`) | `nFPM v2.49.0` (static `musl` CLI) | None | `crushgrid-<ver>-1.<arch>.rpm` |
| Alpine Linux `.apk` (`x86_64`, `aarch64`) | `nFPM v2.49.0` (static `musl` CLI) | None | `crushgrid_<ver>_<arch>.apk` |
| Windows `x86_64` | `windows-2025` (`msvc`) | Windows 10/11 / Server | `crushgrid-windows-x86_64.zip` |
| macOS `arm64` | `macos-15` (`aarch64-apple-darwin`) | macOS 13+ (Apple Silicon) | `crushgrid-macos-arm64.tar.gz` |
| Bundled `libbzip3` Corresponding Source | `cargo vendor --locked` | LGPL-3.0-only Section 4 | `crushgrid-third-party-bzip3-source.tar.gz` |
| Checksums | SHA-256 over all release assets | — | `SHA256SUMS.txt` |

## LGPL-3.0 Compliance Requirement

CrushGrid statically links `bzip3` / `libbzip3-sys` (`LGPL-3.0-only`) alongside MIT/BSD/Apache-2.0 codecs (`libzstd`, `liblzma`, `blake3`, etc.). **Every** binary package (`.deb`, `.rpm`, `.apk`, `.tar.gz`, `.zip`, AUR, Homebrew, Scoop, Nix) **must** include:

- `LICENSE` (CrushGrid MIT license)
- `THIRD_PARTY_NOTICES.md` (relocation/relinking instructions & corresponding-source offer)
- `LICENSES/` (full license texts including `LGPL-3.0.txt`, `GPL-3.0.txt`, `APACHE-2.0.txt`, and bundled codec notices)

Every GitHub Release also publishes `crushgrid-third-party-bzip3-source.tar.gz` containing the exact vendored `bzip3` and `libbzip3-sys` crate sources matching `Cargo.lock`.

---

## Installing Packages (Users)

### Debian 13 (Trixie) / Debian 12 / Ubuntu 24.04 (`.deb`)

```bash
VERSION=1.2.2
curl -fsSLO "https://github.com/HusX99/crushgrid/releases/download/v${VERSION}/crushgrid_${VERSION}_amd64.deb"
curl -fsSLO "https://github.com/HusX99/crushgrid/releases/download/v${VERSION}/SHA256SUMS.txt"
sha256sum -c --ignore-missing SHA256SUMS.txt
sudo apt-get install -y "./crushgrid_${VERSION}_amd64.deb"
```

### Fedora 42 / Rocky Linux 9 / RHEL 9 (`.rpm`)

```bash
VERSION=1.2.2
curl -fsSLO "https://github.com/HusX99/crushgrid/releases/download/v${VERSION}/crushgrid-${VERSION}-1.x86_64.rpm"
curl -fsSLO "https://github.com/HusX99/crushgrid/releases/download/v${VERSION}/SHA256SUMS.txt"
sha256sum -c --ignore-missing SHA256SUMS.txt
sudo dnf install -y "./crushgrid-${VERSION}-1.x86_64.rpm"
```

### Alpine Linux 3.21+ (`.apk`)

```bash
VERSION=1.2.2
curl -fsSLO "https://github.com/HusX99/crushgrid/releases/download/v${VERSION}/crushgrid_${VERSION}_x86_64.apk"
curl -fsSLO "https://github.com/HusX99/crushgrid/releases/download/v${VERSION}/SHA256SUMS.txt"
sha256sum -c --ignore-missing SHA256SUMS.txt
apk add --allow-untrusted "./crushgrid_${VERSION}_x86_64.apk"
```

### Cargo Binstall (Zero-Compile Rust Install)

`Cargo.toml` defines `[package.metadata.binstall]` overrides for all release targets:

```bash
cargo binstall crushgrid
```

### Nix / NixOS (Flake)

Install directly from the root `flake.nix` across Linux and macOS:

```bash
nix profile install github:HusX99/crushgrid
# Or run ephemerally:
nix run github:HusX99/crushgrid -- --version
```

### Arch Linux (AUR)

Template located at [`packaging/aur/PKGBUILD`](../packaging/aur/PKGBUILD) (`crushgrid-bin`). Once published to AUR:

```bash
yay -S crushgrid-bin
```

### Homebrew Tap (macOS & Linux)

Formula template located at [`packaging/homebrew/crushgrid.rb`](../packaging/homebrew/crushgrid.rb) for `HusX99/homebrew-tap`:

```bash
brew tap HusX99/tap
brew install crushgrid
```

### Scoop (Windows)

Manifest template located at [`packaging/scoop/crushgrid.json`](../packaging/scoop/crushgrid.json) for `HusX99/scoop-bucket`:

```powershell
scoop bucket add husx99 https://github.com/HusX99/scoop-bucket
scoop install husx99/crushgrid
```

---

## Maintainer Workflows

### Building `.deb`, `.rpm`, and `.apk` Locally with `nFPM v2.49.0`

`packaging/nfpm.yaml` packages the static `musl` binary at `/usr/bin/crushgrid` (`0755`) and places `LICENSE`, `README.md`, `THIRD_PARTY_NOTICES.md`, and `LICENSES/*.txt` into `/usr/share/doc/crushgrid/`.

```bash
# 1. Build static x86_64 musl binary inside alpine:3.21 (host build scripts dynamically linked for bindgen/libclang)
mkdir -p /tmp/cg-musl-target /tmp/cg-musl-cargo
printf '%s\n' \
  '#!/bin/sh' \
  'rustc="$1"; shift' \
  'for arg in "$@"; do' \
  '  case "$arg" in --target|--target=*|-vV|--version|--print|--print=*) exec "$rustc" "$@" ;; esac' \
  'done' \
  'exec "$rustc" "$@" -C target-feature=-crt-static' \
  > /tmp/cg-musl-cargo/rustc-host-dyn.sh
chmod +x /tmp/cg-musl-cargo/rustc-host-dyn.sh

docker run --rm \
  -v "$PWD:/src:ro" -v /tmp/cg-musl-target:/target -v /tmp/cg-musl-cargo:/cargo \
  -e CARGO_HOME=/cargo -e RUSTUP_HOME=/cargo/rustup -e CARGO_TARGET_DIR=/target \
  -e RUSTC_WRAPPER=/cargo/rustc-host-dyn.sh -e LIBCLANG_PATH=/usr/lib \
  -e RUSTFLAGS="-C target-feature=+crt-static" -w /src alpine:3.21 sh -euxc '
    apk add --no-cache build-base musl-dev clang19-dev clang19-libclang pkgconf curl ca-certificates
    if [ ! -x /cargo/bin/cargo ]; then
      curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable --no-modify-path
    fi
    export PATH="/cargo/bin:$PATH"
    rustup target add x86_64-unknown-linux-musl
    cargo build --locked --release --target x86_64-unknown-linux-musl
  '

# 2. Package with pinned nFPM v2.49.0
mkdir -p /tmp/cg-dist
for pkg in deb rpm apk; do
  VERSION=1.2.2 ARCH=amd64 \
    CRUSHGRID_BIN=/tmp/cg-musl-target/x86_64-unknown-linux-musl/release/crushgrid \
    nfpm package -f packaging/nfpm.yaml -p "$pkg" -t /tmp/cg-dist/
done
```

### Registry & Repository Publishing Options

1. **Hosted APT / RPM / APK Registries:**
   - **Cloudsmith** (free OSS tier): Push `.deb`, `.rpm`, and `.apk` directly from `.github/workflows/release.yml` via `cloudsmith push` to provide signed `apt`, `dnf`, and `apk` repositories.
   - **openSUSE Build Service (OBS):** Mirrors source + spec across Debian, Ubuntu, Fedora, RHEL/Rocky, and openSUSE.
   - **GitHub Pages `reprepro` / `createrepo_c`:** Self-hosted static APT/RPM repository signed with a dedicated GPG release key.
2. **AUR (`crushgrid-bin`):** Copy `packaging/aur/PKGBUILD` into the AUR Git repo, update `pkgver` and `sha256sums_*` from `SHA256SUMS.txt`, run `makepkg --printsrcinfo > .SRCINFO`, and push.
3. **Homebrew Tap (`HusX99/homebrew-tap`):** Sync `packaging/homebrew/crushgrid.rb` to `Formula/crushgrid.rb` with release SHA-256 hashes from `SHA256SUMS.txt`.
4. **Scoop (`HusX99/scoop-bucket`) & WinGet:** Sync `packaging/scoop/crushgrid.json` (supports `checkver`/`autoupdate` against `SHA256SUMS.txt`), and optionally submit a `winget-pkgs` manifest referencing `crushgrid-windows-x86_64.zip`.
5. **GHCR OCI Container (`ghcr.io/husx99/crushgrid`):** Wrap the static `musl` binary (`FROM scratch` or `gcr.io/distroless/static`) along with `/usr/share/doc/crushgrid/` license notices for Kubernetes/Docker worker nodes.
