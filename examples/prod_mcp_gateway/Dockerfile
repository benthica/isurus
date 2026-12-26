# Multi-stage production Dockerfile for prod_mcp_gateway (Isurus MCP Firewall / API Gateway)
#
# Stage 1: Build the zero-dependency Pure Rust `isurus` compiler and compile
#          examples/prod_mcp_gateway to a native hardened ISO C99 binary.
# Stage 2: Minimal non-root Debian slim runtime image with read-only friendly layout.

FROM rust:1.83-slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        libsqlite3-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

# Build the Isurus compiler
RUN cargo build --release --locked

# Generate lockfile and build the production gateway binary
WORKDIR /src/examples/prod_mcp_gateway
RUN /src/target/release/isurus lock --manifest isurus.toml \
    && /src/target/release/isurus build --manifest isurus.toml --hardened -o /out/prod_mcp_gateway

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libsqlite3-0 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 isurus \
    && useradd --system --uid 10001 --gid isurus --home /var/lib/isurus-gateway --shell /usr/sbin/nologin isurus \
    && mkdir -p /var/lib/isurus-gateway \
    && chown -R isurus:isurus /var/lib/isurus-gateway

COPY --from=builder /out/prod_mcp_gateway /usr/local/bin/prod_mcp_gateway

USER 10001:10001
WORKDIR /var/lib/isurus-gateway

ENV GATEWAY_HOST=0.0.0.0 \
    GATEWAY_PORT=18090 \
    GATEWAY_RATE_CAPACITY=100 \
    GATEWAY_RATE_REFILL_PER_SEC=20 \
    GATEWAY_AUDIT_PATH=/var/lib/isurus-gateway/audit.jsonl \
    GATEWAY_JWT_ISS=https://auth.benthica.local \
    GATEWAY_JWT_AUD=isurus-mcp-gateway \
    GATEWAY_LOG_LEVEL=info

EXPOSE 18090

# Matches signal_trap_int() in src/main.isr for graceful drain + shutdown.
STOPSIGNAL SIGINT

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD ["sh", "-c", "exec 3<>/dev/tcp/127.0.0.1/${GATEWAY_PORT:-18090} && printf 'GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' >&3 && grep -q '200 OK' <&3"]

ENTRYPOINT ["/usr/local/bin/prod_mcp_gateway"]
