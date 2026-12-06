FROM rust:1-bookworm AS builder

WORKDIR /usr/src/app

COPY Cargo.toml Cargo.lock build.rs ./
COPY database ./database
COPY src ./src

RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system app \
    && useradd --system --gid app --home /app --shell /usr/sbin/nologin app

WORKDIR /app

RUN mkdir -p /app/storage && chown -R app:app /app

COPY --from=builder --chown=app:app /usr/src/app/target/release/paygate-rs /app/paygate-rs

USER app

ENV APP_ENV=production \
    APP_DEBUG=false \
    DB_CONNECTION=sqlite \
    DATABASE_URL=sqlite:///app/storage/paygate.sqlite?mode=rwc

EXPOSE 8000

CMD ["sh", "-c", "./paygate-rs migrate && exec ./paygate-rs serve --host 0.0.0.0 --port 8000"]
