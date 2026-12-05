#!/usr/bin/env bash
# Package a release build of spiderfootplus for one target.
#
#   scripts/package.sh <rust-target> [out-dir]
#
# Expects target/<rust-target>/release/spiderfootplus[.exe] to exist (cargo build
# --release --target <rust-target> -p spiderfootplus-cli). Writes
# <out-dir>/spiderfootplus-<rust-target>.tar.gz (or .zip on Windows) containing the
# binary, LICENSE, NOTICE and README.md, and prints its path.
set -euo pipefail

target="${1:?usage: scripts/package.sh <rust-target> [out-dir]}"
out="${2:-dist}"
root="$(cd "$(dirname "$0")/.." && pwd)"

exe="spiderfootplus"
case "$target" in
  *windows*) exe="spiderfootplus.exe" ;;
esac
bin="$root/target/$target/release/$exe"
[ -f "$bin" ] || { echo "missing $bin; build it first" >&2; exit 1; }

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
cp "$bin" "$root/LICENSE" "$root/NOTICE" "$root/README.md" "$stage/"

mkdir -p "$out"
out="$(cd "$out" && pwd)"
name="spiderfootplus-$target"
case "$target" in
  *windows*)
    archive="$out/$name.zip"
    rm -f "$archive"
    if command -v 7z >/dev/null 2>&1; then
      (cd "$stage" && 7z a -tzip -bso0 "$archive" "$exe" LICENSE NOTICE README.md)
    else
      (cd "$stage" && zip -q "$archive" "$exe" LICENSE NOTICE README.md)
    fi
    ;;
  *)
    archive="$out/$name.tar.gz"
    chmod 755 "$stage/$exe"
    # Name the files rather than "." so the archive has no root-directory
    # entry: extracting it must not change the permissions of the folder
    # it is extracted into.
    tar -C "$stage" -czf "$archive" "$exe" LICENSE NOTICE README.md
    ;;
esac
echo "$archive"
