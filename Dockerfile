# Spiderfootplus CLI image.
#
#   docker run --rm -v "$PWD:/data" ghcr.io/<owner>/spiderfootplus scan example.com -p quick
#
# The scan database (spiderfootplus.db) and HTML reports are written to /data.

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p spiderfootplus-cli

FROM debian:bookworm-slim
# ca-certificates is left unpinned on purpose: it must track Debian's updates.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/spiderfootplus /usr/local/bin/spiderfootplus
RUN useradd --create-home --uid 10001 spider
USER 10001
WORKDIR /data
# Keep the scan database in the volume rather than the home folder.
ENV SPIDERFOOTPLUS_DATA_DIR=/data
VOLUME ["/data"]
ENTRYPOINT ["spiderfootplus"]
CMD ["--help"]
