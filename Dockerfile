# syntax=docker/dockerfile:1.7
# Multi-stage static musl build for CrushGrid (supports amd64 and arm64)
# Runtime: gcr.io/distroless/static-debian12:nonroot with full LGPL-3.0 compliance notices

FROM rust:1-alpine3.22 AS builder

# Install libclang (required by libbzip3-sys bindgen), pkgconf, and file
RUN apk add --no-cache \
      clang20 \
      clang20-libclang \
      pkgconf \
      file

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
    RUSTC_WRAPPER=/usr/local/bin/rustc-host-dyn.sh \
    LIBCLANG_PATH=/usr/lib \
    RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --locked --release --target "$BUILD_TARGET"; \
    bin="/build/target/${BUILD_TARGET}/release/crushgrid"; \
    file "$bin"; \
    file "$bin" | grep -qiE "static(ally|-pie)? linked"; \
    "$bin" --version; \
    install -Dm0755 "$bin" /out/usr/local/bin/crushgrid; \
    install -Dm0644 LICENSE /out/usr/share/licenses/crushgrid/LICENSE; \
    install -Dm0644 THIRD_PARTY_NOTICES.md /out/usr/share/licenses/crushgrid/THIRD_PARTY_NOTICES.md; \
    install -dm0755 /out/usr/share/licenses/crushgrid/LICENSES; \
    install -Dm0644 LICENSES/*.txt /out/usr/share/licenses/crushgrid/LICENSES/

FROM gcr.io/distroless/static-debian12:nonroot

ARG VERSION="1.2.6"
ARG REVISION=""
ARG CREATED=""

LABEL org.opencontainers.image.title="CrushGrid" \
      org.opencontainers.image.description="Distributed multi-node compression and archival CLI in Rust" \
      org.opencontainers.image.url="https://github.com/HusX99/crushgrid" \
      org.opencontainers.image.source="https://github.com/HusX99/crushgrid" \
      org.opencontainers.image.documentation="https://github.com/HusX99/crushgrid#readme" \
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
