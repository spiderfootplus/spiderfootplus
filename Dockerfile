# Spiderfootplus image: the web UI and API by default, any command on request.
#
#   docker run -d -p 5001:5001 -v spiderfootplus:/data ghcr.io/<owner>/spiderfootplus
#   docker run --rm -v "$PWD:/data" ghcr.io/<owner>/spiderfootplus scan example.com -p quick
#
# Everything it keeps is in /data: the scan database (spiderfootplus.db), the
# API keys and sign-in token (config/), and the HTML reports a command writes.
# docs/guides/deploying.md has Docker Compose and the hosting platforms.

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p spiderfootplus

FROM debian:bookworm-slim
# ca-certificates is left unpinned on purpose: it must track Debian's updates.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/spiderfootplus /usr/local/bin/spiderfootplus
COPY scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
# The data folder belongs to the unprivileged user, and so does a volume
# Docker makes for it.
RUN chmod 755 /usr/local/bin/docker-entrypoint.sh \
 && useradd --create-home --uid 10001 spider \
 && install -d -o spider -g spider /data
WORKDIR /data
# The scan database and the key store both live in the data folder. In a
# container the server has to listen on every interface to be reachable; the
# port is $PORT where a platform sets it, else 5001.
ENV SPIDERFOOTPLUS_DATA_DIR=/data \
    SPIDERFOOTPLUS_CONFIG_DIR=/data/config \
    SPIDERFOOTPLUS_BIND=0.0.0.0
EXPOSE 5001
# No USER and no VOLUME, both on purpose. The entry point starts as root only
# to see who owns /data, then runs Spiderfootplus as that user: "spider"
# unless a mounted folder belongs to someone else (docker run --user 10001
# skips even that). Mount a volume at /data yourself; a VOLUME line here
# would make an anonymous one on every run, and some platforms (Railway)
# refuse to build a Dockerfile that has one.
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["serve"]
