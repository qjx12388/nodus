FROM rust:bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN cargo build --release --locked -p nodus-server --bin nodusd

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /data nodus

COPY --from=builder /src/target/release/nodusd /usr/local/bin/nodusd

USER nodus
WORKDIR /data
VOLUME ["/data"]

ENV NODUS_BIND=0.0.0.0:8787
ENV DATABASE_URL=sqlite:///data/nodus-server.db

EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/nodusd"]
