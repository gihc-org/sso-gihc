# ── Builder ───────────────────────────────────────────────────────────────────
FROM rust:1-slim-bookworm AS builder
WORKDIR /app

RUN apt-get update && apt-get install -y pkg-config && rm -rf /var/lib/apt/lists/*

# Cache afhængigheder separat
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && echo "" > src/lib.rs
RUN cargo build --release
RUN rm src/main.rs src/lib.rs

COPY src ./src
COPY migrations ./migrations
RUN touch src/main.rs src/lib.rs && cargo build --release

# ── Runtime ───────────────────────────────────────────────────────────────────
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1001 appuser

USER appuser
WORKDIR /app

COPY --from=builder /app/target/release/sso-gihc ./sso-gihc
COPY --from=builder /app/migrations ./migrations

EXPOSE 3000
CMD ["./sso-gihc"]
