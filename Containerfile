# syntax=docker/dockerfile:1
# MAST — multi-stage container build (Podman / Docker).
#
#   podman build -t mast -f Containerfile .
#   podman run -d -p 127.0.0.1:8443:8443 -v mast-data:/data mast
#
# Stage 1 builds the embedded Web UI, stage 2 compiles the single `mast` binary
# (which embeds web/apps/ui/dist at compile time), stage 3 is a minimal runtime.
#
# Base image digests name multi-arch manifest lists, so every platform builds from them.

# --- 1. Web UI -------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM docker.io/library/node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS web
WORKDIR /src/web
RUN corepack enable
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
COPY web/apps/ui/package.json apps/ui/package.json
COPY web/packages/sdk/package.json packages/sdk/package.json
RUN --mount=type=cache,id=mast-pnpm-store,target=/pnpm/store,sharing=locked \
    pnpm install --frozen-lockfile --store-dir=/pnpm/store
# Copy sources explicitly so a host checkout's node_modules/ and dist/ never leak in.
COPY web/packages/sdk/src packages/sdk/src
COPY web/packages/sdk/tsconfig.json web/packages/sdk/tsconfig.build.json packages/sdk/
COPY web/apps/ui/src apps/ui/src
COPY web/apps/ui/public apps/ui/public
COPY web/apps/ui/index.html web/apps/ui/tsconfig.json web/apps/ui/vite.config.ts apps/ui/
RUN pnpm build

# --- 2. Rust binary --------------------------------------------------------------
FROM docker.io/library/rust:1-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS build
ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake clang lld pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY --from=web /src/web/apps/ui/dist web/apps/ui/dist
RUN --mount=type=cache,id=mast-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=mast-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=mast-cargo-target-${TARGETARCH},target=/src/target,sharing=locked \
    set -eu; \
    RUST_HASH=$( { sha256sum Cargo.toml Cargo.lock; find crates -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum; } | sha256sum | cut -d' ' -f1 ); \
    if [ -f /src/target/.mast-crates.sha256 ] && [ "$(cat /src/target/.mast-crates.sha256)" = "$RUST_HASH" ]; then \
        cargo clean --release -p mast-server -p mast; \
    else \
        rm -f /src/target/.mast-crates.sha256; \
        cargo clean --release --workspace; \
    fi; \
    RUSTFLAGS="-C linker=clang -C link-arg=-fuse-ld=lld" cargo build --release --locked --no-default-features -p mast; \
    printf '%s\n' "$RUST_HASH" > /src/target/.mast-crates.sha256; \
    install -m 0755 target/release/mast /usr/local/bin/mast

# --- 3. Runtime ------------------------------------------------------------------
FROM docker.io/library/debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 mast \
    && useradd --uid 1000 --gid 1000 --home-dir /data --no-create-home --shell /usr/sbin/nologin mast \
    && mkdir -p /data \
    && chown mast:mast /data \
    && chmod 0700 /data
COPY --from=build /usr/local/bin/mast /usr/local/bin/mast
USER 1000:1000
WORKDIR /data
VOLUME /data
# 8443: HTTP API + Web UI + MCP gateway. 8446: optional HTTPS CONNECT (MITM) proxy
# (enable with `-e MAST_PROXY_BIND=0.0.0.0:8446`).
EXPOSE 8443 8446
ENV RUST_LOG=info,sqlx=warn \
    MAST_PUBLIC_URL=http://localhost:8443
# `podman build` needs `--format docker` to keep this. The Compose file and the Quadlet unit
# set their own health check.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["mast", "health"]
ENTRYPOINT ["mast"]
CMD ["serve", "--bind", "0.0.0.0:8443", "--db", "/data/mast.db", "--host-key", "/data/mast-host.key", "--ca-dir", "/data/ca"]
