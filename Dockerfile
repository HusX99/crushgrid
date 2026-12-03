# syntax=docker/dockerfile:1.7
# Multi-stage static musl build for CrushGrid (supports amd64 and arm64)
# Runtime: gcr.io/distroless/static-debian12:nonroot with full LGPL-3.0 compliance notices

FROM alpine:3.21 AS builder

ENV CARGO_HOME=/root/.cargo \
    RUSTUP_HOME=/root/.rustup \
    PATH="/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Install static musl C/C++ toolchain, libclang (required by libbzip3-sys bindgen), and Rust stable
RUN apk add --no-cache \
      build-base \
      musl-dev \
      clang19-dev \
      clang19-libclang \
      pkgconf \
      curl \
      ca-certificates \
      file \
    && curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
      | sh -s -- -y --profile minimal --default-toolchain stable --no-modify-path

# Host proc-macros & build scripts (libbzip3-sys bindgen -> libclang.so) must link dynamically
# on Alpine musl, while the target crushgrid binary compiles fully statically (+crt-static).
RUN printf '%s\n' \
      '#!/bin/sh' \
      'rustc="$1"; shift' \
      'for arg in "$@"; do' \
      '  case "$arg" in' \
      '    --target|--target=*|-vV|--version|--print|--print=*) exec "$rustc" "$@" ;;' \
      '  esac' \
      'done' \
      'exec "$rustc" "$@" -C target-feature=-crt-static' \
      > /usr/local/bin/rustc-host-dyn.sh \
    && chmod 0755 /usr/local/bin/rustc-host-dyn.sh

WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY LICENSE THIRD_PARTY_NOTICES.md ./
COPY LICENSES ./LICENSES

RUN set -eux; \
    case "$(uname -m)" in \
      x86_64)  BUILD_TARGET="x86_64-unknown-linux-musl" ;; \
      aarch64) BUILD_TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    rustup target add "$BUILD_TARGET"; \
    RUSTC_WRAPPER=/usr/local/bin/rustc-host-dyn.sh \
    LIBCLANG_PATH=/usr/lib \
    RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --locked --release --target "$BUILD_TARGET"; \
    bin="/build/target/${BUILD_TARGET}/release/crushgrid"; \
    file "$bin"; \
    file "$bin" | grep -qiE "statically linked|static-pie linked"; \
    "$bin" --version; \
    install -Dm0755 "$bin" /out/usr/local/bin/crushgrid; \
    install -Dm0644 LICENSE /out/usr/share/licenses/crushgrid/LICENSE; \
    install -Dm0644 THIRD_PARTY_NOTICES.md /out/usr/share/licenses/crushgrid/THIRD_PARTY_NOTICES.md; \
    install -dm0755 /out/usr/share/licenses/crushgrid/LICENSES; \
    install -Dm0644 LICENSES/*.txt /out/usr/share/licenses/crushgrid/LICENSES/

FROM gcr.io/distroless/static-debian12:nonroot

ARG VERSION="1.2.0"
ARG REVISION=""
ARG CREATED=""

LABEL org.opencontainers.image.title="CrushGrid" \
      org.opencontainers.image.description="Distributed multi-node compression and archival CLI (Zstd, Bzip3, PPMd, LZMA2+BCJ, LZ4) with BLAKE3 dedup and AES-256-GCM" \
      org.opencontainers.image.url="https://github.com/HusX99/crushgrid" \
      org.opencontainers.image.source="https://github.com/HusX99/crushgrid" \
      org.opencontainers.image.documentation="https://husx99.github.io/crushgrid/" \
      org.opencontainers.image.vendor="HusX99" \
      org.opencontainers.image.licenses="MIT AND LGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

COPY --from=builder /out/usr/local/bin/crushgrid /usr/local/bin/crushgrid
COPY --from=builder /out/usr/share/licenses/crushgrid /usr/share/licenses/crushgrid

USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/crushgrid"]
CMD ["--help"]
