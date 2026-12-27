# Multi-stage static musl build for Isurus services on distroless:nonroot.
# Build from the repository root:
#   docker build -f deploy/Dockerfile --build-arg APP_SRC=examples/production_service/server.isr -t isurus-service:latest .

FROM rust:1.85-alpine AS builder

RUN apk add --no-cache musl-dev gcc

WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY runtime ./runtime
COPY packages ./packages
COPY examples ./examples

ARG APP_SRC=examples/production_service/server.isr
ARG APP_NAME=app

# Build the Isurus compiler (zero external Rust crate dependencies)
RUN cargo build --release --bin isurus

# Compile the target Isurus application into a single hardened static musl ELF binary
RUN ./target/release/isurus build "${APP_SRC}" \
    --hardened \
    --static \
    -o "/tmp/${APP_NAME}" \
    && strip "/tmp/${APP_NAME}" || true

FROM gcr.io/distroless/static-debian12:nonroot

ARG APP_NAME=app
COPY --from=builder "/tmp/${APP_NAME}" /usr/local/bin/app

EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/app"]
