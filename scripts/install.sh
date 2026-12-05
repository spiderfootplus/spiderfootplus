#!/bin/sh
# Install Spiderfootplus from a GitHub release on Linux or macOS.
#
#   curl -fsSL https://github.com/spiderfootplus/spiderfootplus/releases/latest/download/install.sh | sh
#
# Environment:
#   SPIDERFOOTPLUS_VERSION      release tag to install, e.g. v0.1.0 (default: latest)
#   SPIDERFOOTPLUS_INSTALL_DIR  where to put the binary (default: ~/.local/bin)
#   SPIDERFOOTPLUS_REPO         owner/repo to download from
#   SPIDERFOOTPLUS_RELEASE_BASE download from this URL instead of GitHub (mirrors)
#
# The download is checked against the release's SHA256SUMS before install.
set -eu

REPO="${SPIDERFOOTPLUS_REPO:-spiderfootplus/spiderfootplus}"
VERSION="${SPIDERFOOTPLUS_VERSION:-latest}"
DEST="${SPIDERFOOTPLUS_INSTALL_DIR:-$HOME/.local/bin}"
RELEASE_BASE="${SPIDERFOOTPLUS_RELEASE_BASE:-}"

say() { printf '%s\n' "$*"; }
die() { printf 'install: %s\n' "$*" >&2; exit 1; }

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64 | Linux-amd64) target=x86_64-unknown-linux-gnu ;;
  Darwin-arm64 | Darwin-aarch64) target=aarch64-apple-darwin ;;
  Darwin-x86_64) target=x86_64-apple-darwin ;;
  *) die "no prebuilt binary for $(uname -s) $(uname -m); build from source with: cargo install --path crates/spiderfootplus-cli" ;;
esac

if [ -n "$RELEASE_BASE" ]; then
  base="$RELEASE_BASE"
elif [ "$VERSION" = latest ]; then
  base="https://github.com/$REPO/releases/latest/download"
else
  base="https://github.com/$REPO/releases/download/$VERSION"
fi

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -qO "$2" "$1"; }
else
  die "need curl or wget"
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  die "need sha256sum or shasum to verify the download"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "download failed: $base/SHA256SUMS"
listed() { awk -v a="$1" '$2 == a || $2 == "*" a { print $1 }' "$tmp/SHA256SUMS"; }

asset="spiderfootplus-$target.tar.gz"
want="$(listed "$asset")"
[ -n "$want" ] || die "no archive for $target is listed in SHA256SUMS"

say "downloading $asset"
fetch "$base/$asset" "$tmp/$asset" || die "download failed: $base/$asset"
got="$(sha "$tmp/$asset")"
[ "$want" = "$got" ] || die "checksum mismatch for $asset (expected $want, got $got); not installing"
say "checksum ok"

tar -xzf "$tmp/$asset" -C "$tmp"
mkdir -p "$DEST"
install -m 755 "$tmp/spiderfootplus" "$DEST/spiderfootplus" 2>/dev/null || {
  cp "$tmp/spiderfootplus" "$DEST/spiderfootplus" && chmod 755 "$DEST/spiderfootplus"
}
say "installed $("$DEST/spiderfootplus" --version) to $DEST/spiderfootplus"

case ":$PATH:" in
  *":$DEST:"*) ;;
  *) say "note: $DEST is not on your PATH; add this to your shell profile:"
     say "  export PATH=\"$DEST:\$PATH\"" ;;
esac
