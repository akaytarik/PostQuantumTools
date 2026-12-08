# syntax=docker/dockerfile:1
# Build:  docker build -t pqtools .
# Run:    docker run --rm -v "$PWD:/src:ro" pqtools scan /src
FROM rust:1-slim-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY kb ./kb
COPY rules ./rules
COPY locales ./locales
RUN cargo build --release --locked && strip target/release/pqtools

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin pqtools
COPY --from=build /app/target/release/pqtools /usr/local/bin/pqtools
USER 10001
WORKDIR /src
ENTRYPOINT ["pqtools"]
CMD ["scan", "."]
