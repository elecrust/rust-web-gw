# Standalone multi-stage Dockerfile for local builds (`docker build -t rust-web-gw .`)
FROM rust:1-alpine AS builder

RUN apk add --no-cache build-base musl-dev pkgconfig perl make cmake linux-headers

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY ui ./ui

RUN cargo build --release --locked

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata

WORKDIR /app
COPY --from=builder /src/target/release/rust-web-gw /usr/local/bin/rust-web-gw
RUN chmod +x /usr/local/bin/rust-web-gw && mkdir -p /app/data

EXPOSE 28080 28443 28082 28083
VOLUME ["/app/data"]

ENTRYPOINT ["rust-web-gw"]
