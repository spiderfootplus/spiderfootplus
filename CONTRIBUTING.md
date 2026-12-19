# Contributing to Spiderfootplus

Thanks for your interest in improving Spiderfootplus. This guide covers how to
build, test, and submit changes.

## Ground rules

- Be respectful — this project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
- Spiderfootplus is a tool for **authorised** security work. Do not contribute
  features whose primary purpose is to enable unauthorised access, mass
  exploitation, or handling of stolen credentials in plaintext. New modules must
  be **detect-only** by default.
- Found a security vulnerability? Follow [SECURITY.md](SECURITY.md) — do not open
  a public issue.

## Development setup

```sh
git clone https://github.com/spiderfootplus/spiderfootplus
cd spiderfootplus
cargo build --locked
cargo test --workspace
```

Rust 1.89+ is required.

## Before you open a pull request

Run the same gate CI enforces:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

All three must pass. If you changed the web UI, also run its checks (Node 20
or newer; the second needs Chrome, Edge or Chromium):

```sh
node --test crates/spiderfootplus-api/tests/ui/lint.test.mjs crates/spiderfootplus-api/tests/ui/lib.test.mjs
cargo build -p spiderfootplus && node crates/spiderfootplus-api/tests/ui/smoke.mjs
```

Please also:

- Keep changes focused; one logical change per PR.
- Add or update tests for new behaviour.
- Update `CHANGELOG.md` under the `[Unreleased]` section.
- Update docs/README if you change user-facing behaviour.

## Writing a module

Modules react only to event types — they never call each other. The contract and
a worked example are in [Add an integration](docs/guides/add-an-integration.md)
and [Modules](docs/concepts/modules.md); the existing modules are under
`crates/spiderfootplus-modules/src/`. Every event type a module emits or
watches must exist in `data/event_types.json`. Register the module in
`crates/spiderfootplus-modules/src/lib.rs`.

Design principles:

- **Detect-only** by default; never auto-exploit.
- Query third-party sources with the **user's own API key** (declare an
  `api_key` option); never ship a shared key.
- Mask secrets and never print plaintext credentials.
- Respect rate limits; prefer passive sources where possible.

## Sign-off (DCO)

We use the [Developer Certificate of Origin](https://developercertificate.org/).
Sign off each commit to certify you wrote the patch or have the right to submit
it under the project's licence:

```sh
git commit -s -m "your message"
```

This adds a `Signed-off-by: Your Name <you@example.com>` line.

## Licence

By contributing, you agree that your contributions are licensed under the
project's [Apache-2.0](LICENSE) licence.
