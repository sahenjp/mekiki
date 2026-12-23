# Multi-stage build for local `docker build` usage.
FROM rust:1.100-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY config ./config
COPY src ./src

RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.source="https://github.com/sahenjp/mekiki" \
      org.opencontainers.image.description="Read-only OSS discovery, comparison, inspection, and anti-slopsquatting verification MCP server and CLI" \
      org.opencontainers.image.licenses="MIT"

ENV XDG_CACHE_HOME=/tmp/mekiki-cache \
    XDG_CONFIG_HOME=/tmp/mekiki-config

COPY --from=builder /src/target/release/mekiki /usr/local/bin/mekiki

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/mekiki"]
