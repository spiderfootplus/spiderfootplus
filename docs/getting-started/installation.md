# Installation

## Prebuilt binary

Each release on GitHub ships binaries for Linux (x86-64), macOS (Apple
silicon and Intel) and Windows (x86-64), a `SHA256SUMS` file and two install
scripts that check the download against it before installing.

Linux and macOS (installs to `~/.local/bin`):

```sh
curl -fsSL https://github.com/spiderfootplus/spiderfootplus/releases/latest/download/install.sh | sh
```

Windows PowerShell (installs to `%LOCALAPPDATA%\Programs\spiderfootplus` and
adds it to your user PATH):

```powershell
irm https://github.com/spiderfootplus/spiderfootplus/releases/latest/download/install.ps1 | iex
```

Set `SPIDERFOOTPLUS_VERSION=v0.14.0` to install a specific release, or
`SPIDERFOOTPLUS_INSTALL_DIR` to choose the folder.

### Check a download yourself

Release archives from v0.12.0 on carry a build-provenance attestation: a
signed record, kept by GitHub, that the file was built by this repository's
release workflow from the tagged commit. With the
[GitHub CLI](https://cli.github.com):

```sh
gh attestation verify spiderfootplus-x86_64-unknown-linux-gnu.tar.gz --repo spiderfootplus/spiderfootplus
```

Without it, compute the archive's SHA-256 (`sha256sum`, `shasum -a 256`, or
`Get-FileHash` in PowerShell) and compare it with the line for that file in
the release's `SHA256SUMS`.

## Homebrew (macOS, Linux)

```sh
brew install spiderfootplus/tap/spiderfootplus
```

## Scoop (Windows)

```powershell
scoop bucket add spiderfootplus https://github.com/spiderfootplus/scoop-bucket
scoop install spiderfootplus/spiderfootplus
```

## With Cargo

```sh
cargo install --locked spiderfootplus
```

## Docker

```sh
docker run --rm -v "$PWD:/data" ghcr.io/spiderfootplus/spiderfootplus scan example.com -p quick
```

The scan database and reports are written to the mounted folder, as the user
who owns it.

With no command the image starts the web UI and API, with its data in a
volume:

```sh
docker run -d --name spiderfootplus -p 127.0.0.1:5001:5001 -v spiderfootplus:/data \
  ghcr.io/spiderfootplus/spiderfootplus
docker logs spiderfootplus      # the sign-in link
```

[Deploying to a server or the cloud](../guides/deploying.md) covers Docker
Compose with HTTPS, Railway, Render and Fly.io.

The `legacy` tag adds Python and the [legacy modules](../guides/legacy-modules.md),
already loaded:

```sh
docker run --rm -v "$PWD:/data" ghcr.io/spiderfootplus/spiderfootplus:legacy modules
```

## From source

You need Rust 1.89 or newer ([rustup.rs](https://rustup.rs)).

```sh
git clone https://github.com/spiderfootplus/spiderfootplus
cd spiderfootplus
cargo build --release -p spiderfootplus
./target/release/spiderfootplus --help
```

On Windows, call the binary with a leading `.\`:

```powershell
.\target\release\spiderfootplus.exe --help
```

The default build is a single binary with no runtime dependencies.

## Optional: legacy module runtime

Hundreds of community modules are written in Python. To run them while they are
being ported to native Rust, build with the `legacy` feature (needs Python 3.10+
and headers):

```sh
pip install -r modules/requirements.txt
cargo build --release -p spiderfootplus --features legacy
./target/release/spiderfootplus --legacy modules/legacy scan example.com
```

## Verify

```sh
spiderfootplus modules      # list modules
spiderfootplus providers    # list data providers and their status
spiderfootplus rules        # list correlation rules
```
