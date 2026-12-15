# syntax=docker/dockerfile:1
# Build:  docker build -t pqtools .
# Run:    docker run --rm -v "$PWD:/src:ro" pqtools scan /src
#
# The dependencies are compiled in their own layer, from Cargo.toml and
# Cargo.lock alone, so changing the sources rebuilds only pqtools itself.
FROM rust:1-slim-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
 && echo 'fn main() {}' > src/main.rs \
 && touch src/lib.rs \
 && cargo build --release --locked \
 && cargo clean --release --package pqtools \
 && rm -rf src
COPY src ./src
COPY kb ./kb
COPY rules ./rules
COPY locales ./locales
RUN cargo build --release --locked && strip target/release/pqtools

FROM debian:bookworm-slim
LABEL org.opencontainers.image.title="pqtools" \
      org.opencontainers.image.description="Post-quantum cryptography migration toolkit: discover, assess and plan the move to PQC" \
      org.opencontainers.image.source="https://github.com/akaytarik/PostQuantumTools" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
COPY LICENSE-MIT LICENSE-APACHE /usr/share/doc/pqtools/
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin pqtools
COPY --from=build /app/target/release/pqtools /usr/local/bin/pqtools
USER 10001
WORKDIR /src
ENTRYPOINT ["pqtools"]
CMD ["scan", "."]
