#!/usr/bin/env bash
# Smoke test of a built Docker image:  bash scripts/image-smoke.sh <image>
#
# The image starts the web UI and API by default. This checks what a
# deployment relies on: the server listens where it is told to, answers its
# health check without a token, keeps its data in /data, runs as the owner
# of that folder, and keeps a token the operator chose out of its log.
#
# CI runs it on the legacy image, and the release on both images before it
# pushes them. It needs Docker on Linux, curl and sudo (to make a folder
# that belongs to root, as a hosting platform's volume does).
set -euo pipefail

image="${1:?usage: image-smoke.sh <image>}"
name="sfp-smoke-$$"
work="$(mktemp -d)"

cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm "$name" >/dev/null 2>&1 || true
  sudo rm -rf "$work" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
  echo "image smoke test: $*" >&2
  docker logs "$name" 2>&1 | tail -30 >&2 || true
  exit 1
}

# Wait for the health check to answer on a local port.
up() {
  for _ in $(seq 1 60); do
    if [ "$(curl -fsS "http://127.0.0.1:$1/healthz" 2>/dev/null)" = ok ]; then
      return 0
    fi
    sleep 1
  done
  fail "nothing answered /healthz on port $1"
}

# The user the server (process 1 of the container) runs as.
server_uid() {
  docker exec "$name" grep '^Uid:' /proc/1/status | cut -f2
}

status() {
  curl -s -o /dev/null -w '%{http_code}' "$@"
}

echo "== a Docker volume: the unprivileged user, port 5001, a token made on first start"
docker run -d --name "$name" -p 127.0.0.1:5001:5001 -v "$name:/data" "$image" >/dev/null
up 5001
[ "$(server_uid)" = 10001 ] || fail "the server runs as uid $(server_uid), not 10001"
[ "$(status http://127.0.0.1:5001/api/version)" = 401 ] || fail "the API answered without a token"
docker logs "$name" 2>&1 | grep -q '#token=' || fail "no sign-in link in the log"
docker exec "$name" test -f /data/spiderfootplus.db || fail "the scan database is not in /data"
docker exec "$name" test -f /data/config/keys.enc || fail "the key store is not in /data/config"
docker rm -f "$name" >/dev/null

echo "== the same volume, started as the unprivileged user: the token is the one from before"
docker run -d --name "$name" --user 10001:10001 -p 127.0.0.1:5001:5001 -v "$name:/data" "$image" >/dev/null
up 5001
[ "$(server_uid)" = 10001 ] || fail "the server runs as uid $(server_uid), not 10001"
docker logs "$name" 2>&1 | grep -q 'kept from last time' || fail "the sign-in token did not survive a new container"
docker rm -f "$name" >/dev/null

echo "== a hosting platform: its port in PORT, a token of its own, a volume that belongs to root"
token="smoke-$$-0123456789abcdef"
mkdir "$work/root"
sudo chown 0:0 "$work/root"
docker run -d --name "$name" -e PORT=8080 -e SPIDERFOOTPLUS_API_TOKEN="$token" \
  -p 127.0.0.1:8080:8080 -v "$work/root:/data" "$image" >/dev/null
up 8080
[ "$(server_uid)" = 0 ] || fail "the server runs as uid $(server_uid) on a volume that belongs to root"
[ "$(status -H "Authorization: Bearer $token" http://127.0.0.1:8080/api/version)" = 200 ] \
  || fail "the token in SPIDERFOOTPLUS_API_TOKEN did not sign in"
if docker logs "$name" 2>&1 | grep -q "$token"; then
  fail "the operator's token is in the log"
fi
docker rm -f "$name" >/dev/null

echo "== a folder of your own: your user, your files"
mkdir "$work/mine"
docker run -d --name "$name" -p 127.0.0.1:5001:5001 -v "$work/mine:/data" "$image" >/dev/null
up 5001
[ "$(server_uid)" = "$(id -u)" ] || fail "the server runs as uid $(server_uid), not the folder's owner $(id -u)"
[ "$(stat -c %u "$work/mine/spiderfootplus.db")" = "$(id -u)" ] \
  || fail "the scan database does not belong to the folder's owner"
docker rm -f "$name" >/dev/null

echo "== a command instead of the server"
docker run --rm "$image" --version

echo "image smoke test passed: $image"
