# syntax=docker/dockerfile:1.7
# Minimal multi-arch Alpine image for `latch hub serve` (`libstdc++` + `libgcc` required for Luau C++ FFI unwind).

FROM rust:1.89-alpine AS builder
ARG TARGETARCH
RUN apk add --no-cache musl-dev cmake make gcc g++ perl linux-headers
WORKDIR /src
COPY Cargo.toml Cargo.lock clippy.toml ./
COPY crates ./crates
COPY xtask ./xtask
COPY seam ./seam
# Workspace members, so Cargo needs them; never built into the image.
COPY spec/kani ./spec/kani
COPY spec/connect ./spec/connect
RUN case "${TARGETARCH:-amd64}" in \
      amd64) TARGET="x86_64-unknown-linux-musl" ;; \
      arm64) TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    RUSTFLAGS="--remap-path-prefix=/src=." cargo build --release --locked --bin latch --target "$TARGET" && \
    cp "/src/target/${TARGET}/release/latch" /tmp/latch

FROM alpine:3.21
LABEL org.opencontainers.image.source="https://github.com/machineyearningengineer/latch" \
      org.opencontainers.image.description="Zero-secret credential proxy, MCP gateway, and Remote Hub" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
RUN apk add --no-cache ca-certificates libstdc++ libgcc
COPY --from=builder /tmp/latch /latch
RUN /latch --version
VOLUME ["/var/lib/latch"]
EXPOSE 8443
ENTRYPOINT ["/latch", "hub", "serve", "--state-dir", "/var/lib/latch"]
