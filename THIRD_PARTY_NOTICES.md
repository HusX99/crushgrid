# Third-Party Licenses and Notices

`crushgrid` itself is licensed under the MIT License (see [`LICENSE`](LICENSE)).

Prebuilt release binaries statically link the third-party native codecs listed below. When redistributing compiled binaries, all applicable third-party license terms apply alongside the MIT License.

## 1. `libbzip3` / `bzip3` (LGPL-3.0-only)

- **Crates:** `bzip3` (`0.13.x`), `libbzip3-sys` (`0.5.x+1.5.4`)
- **Upstream C library:** <https://github.com/kspalaiologos/bzip3>
- **Rust wrapper & FFI crates (`bzip3`, `libbzip3-sys`):** <https://github.com/bczhc/bzip3-rs>
- **License:** GNU Lesser General Public License v3.0 only (`LGPL-3.0-only`), incorporating the GNU General Public License v3.0 (`GPL-3.0`).
- **Full license texts:** [`LICENSES/LGPL-3.0.txt`](LICENSES/LGPL-3.0.txt) and [`LICENSES/GPL-3.0.txt`](LICENSES/GPL-3.0.txt).

### Corresponding Source & Relinking Notice (LGPL-3.0 Section 4)

Because default builds statically link `libbzip3` via `bzip3`'s `bundled` feature, distributed executables are a Combined Work under Section 4 of the GNU LGPLv3:

1. **Corresponding Application Code & Build Instructions:** Complete MIT-licensed source for `crushgrid` is included in this repository (and tagged on GitHub Releases alongside each binary release).
2. **Corresponding `libbzip3` Source:** Each GitHub Release publishes the bundled `bzip3` / `libbzip3-sys` Minimal Corresponding Source archive (`crushgrid-third-party-bzip3-source.tar.gz`). You may also obtain a copy via written request for at least three years following any binary release by opening an issue at <https://github.com/HusX99/crushgrid/issues>.
3. **Modifying and Relinking `libbzip3`:** To build or relink `crushgrid` against a custom or modified `libbzip3` or `bczhc/bzip3-rs` crate, choose either method:
   - **Unbundled system/custom library (recommended):** Remove the `bundled` feature from `bzip3` in `Cargo.toml` (e.g., `bzip3 = { version = "0.13", default-features = false }`), export `BZIP3_LIB_DIR=/path/to/lib` and `BZIP3_INCLUDE_DIR=/path/to/include` pointing to your compiled `libbzip3` library and `libbz3.h` header, and rebuild with `cargo build --release`.
   - **Patched `bzip3` / `libbzip3-sys` Rust crates (`bczhc/bzip3-rs`):** Unpack the `bzip3-*` and/or `libbzip3-sys-*` crate directories from `crushgrid-third-party-bzip3-source.tar.gz`, modify the Rust wrapper or bundled C sources inside those crate directories, add `[patch.crates-io]` entries in `Cargo.toml` pointing at those Rust crate directories (not a bare native C library directory), and rebuild with `cargo build --release`:
     ```toml
     [patch.crates-io]
     bzip3 = { path = "/path/to/patched-bzip3-crate" }
     libbzip3-sys = { path = "/path/to/patched-libbzip3-sys-crate" }
     ```

## 2. Other Bundled Codecs and Dependencies

- **`zstd-safe` / `zstd-sys` (`libzstd`, BSD-3-Clause / BSD-2-Clause legacy decoders):** Full license texts, copyright notices, conditions, and disclaimers are bundled in [`LICENSES/ZSTD-RS-BSD-3-Clause.txt`](LICENSES/ZSTD-RS-BSD-3-Clause.txt) (Rust `zstd-safe` / `zstd-sys` wrappers, Copyright (c) 2026, Alexandre Bury), [`LICENSES/ZSTD-LICENSE.txt`](LICENSES/ZSTD-LICENSE.txt), and [`LICENSES/ZSTD-BSD-2-Clause.txt`](LICENSES/ZSTD-BSD-2-Clause.txt).
- **`xz2` / `lzma-sys` (`liblzma`):** The `xz2` and `lzma-sys` Rust bindings are dual-licensed `MIT OR Apache-2.0` (see [`LICENSES/LZMA-MIT.txt`](LICENSES/LZMA-MIT.txt), [`LICENSES/LZMA-APACHE-2.0.txt`](LICENSES/LZMA-APACHE-2.0.txt), and [`LICENSES/APACHE-2.0.txt`](LICENSES/APACHE-2.0.txt)); the bundled native `liblzma` (XZ Utils) source is in the **public domain**.
- **`blake3` (`CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception`):** Official BLAKE3 cryptographic hash implementation (<https://github.com/BLAKE3-team/BLAKE3>), distributed under Apache License 2.0 / CC0-1.0 (see [`LICENSES/APACHE-2.0.txt`](LICENSES/APACHE-2.0.txt)).
- **`bytesize` (`Apache-2.0`):** Transitive byte-formatting dependency (via `sysinfo`), licensed under Apache License 2.0 (see [`LICENSES/APACHE-2.0.txt`](LICENSES/APACHE-2.0.txt)).
- **`lz4_flex` (`MIT`):** Copyright (c) 2020 Pascal Seitz (see [`LICENSES/LZ4-FLEX-MIT.txt`](LICENSES/LZ4-FLEX-MIT.txt)).
- **`sysinfo` (`MIT`):** Copyright (c) 2015 Guillaume Gomez (see [`LICENSES/SYSINFO-MIT.txt`](LICENSES/SYSINFO-MIT.txt)).
- **`xxhash-rust` (`BSL-1.0`):** Boost Software License 1.0 (see [`LICENSES/XXHASH-BSL-1.0.txt`](LICENSES/XXHASH-BSL-1.0.txt)).
- **`subtle` (`BSD-3-Clause`):** Transitive cryptographic dependency (via `aes-gcm`/`aead`/`ghash`); full BSD-3-Clause notice is bundled in [`LICENSES/SUBTLE-BSD-3-Clause.txt`](LICENSES/SUBTLE-BSD-3-Clause.txt).
- **`ppmd-rust`, `arrayvec`, `aead`, `aes`, `aes-gcm`, `cipher`, `crypto-common`, `generic-array`, `clap`, `strsim`, `anyhow`, `rayon`, `crossbeam-channel`, `socket2`, `libc`, `walkdir`, `rand`:** Permissively licensed open-source Rust crates distributed under their MIT / MIT-0 / permissive license options (`MIT`, `MIT-0`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `CC0-1.0`, `Unlicense`, or combinations thereof; see [`LICENSES/MIT-NOTICES.txt`](LICENSES/MIT-NOTICES.txt) and [`LICENSES/APACHE-2.0.txt`](LICENSES/APACHE-2.0.txt) for bundled license texts and copyright notices, including `aead` (`0.5.2`), `aes`, `aes-gcm`, `arrayvec`, `cipher`, `crypto-common` (`0.1.7`), `generic-array`, and `strsim`). Run `cargo metadata --format-version 1` to inspect exact per-package license fields from `Cargo.lock`.
