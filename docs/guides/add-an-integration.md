# Add an integration

An "integration" is a **module**: a small piece of code that watches some event
types and produces others. Adding a data source — a new API, a new technique — is
almost always just a new module. This page shows the whole path, from idea to a
submitted pull request.

## 1. Decide what it watches and produces

Two questions define a module:

* **What does it consume?** The event types it reacts to, e.g. `DOMAIN_NAME` or
  `IP_ADDRESS`. Run `spiderfootplus types` for the full list.
* **What does it emit?** The event types it creates. Reuse existing types where
  you can — findings and correlation rules are built on them.

If your source needs a new kind of fact that no type covers, add it to
`data/event_types.json` first.

## 2. Write the module

Native modules live in `crates/spiderfootplus-modules/src/`. A module is a struct that
implements the `Module` trait. Here is a complete, minimal example:

```rust
use crate::module_meta;
use async_trait::async_trait;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use once_cell::sync::Lazy;

pub struct ExampleRep;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "example_rep",
        summary: "Reputation lookup for a domain via example.com's API",
        categories: ["Reputation"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey"],                 // mark it if it needs a key
        watched: ["DOMAIN_NAME"],
        produced: ["MALICIOUS_INTERNET_NAME", "RAW_RIR_DATA"],
        options: [("api_key", "", "API key for example.com")],
        source: "example.com"
    }
});

#[async_trait]
impl Module for ExampleRep {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let key = ctx.opt("api_key").unwrap_or_default();
        if key.is_empty() {
            return Ok(()); // no key: opt out quietly
        }
        let url = format!("https://api.example.com/v1/domain/{}", event.data);
        let resp = ctx.http.get(&url).await?;
        if resp.status != 200 {
            return Ok(());
        }
        // Emit a raw record, and a finding-worthy event if the source says so.
        let raw = ctx.emit("RAW_RIR_DATA", &resp.body, event).await;
        if resp.body.contains("\"malicious\":true") {
            ctx.emit("MALICIOUS_INTERNET_NAME", &event.data, &raw).await;
        }
        Ok(())
    }
}
```

Key points:

* `module_meta!` keeps the metadata next to the code. `flags: ["apikey"]` makes the
  module show a `[key]` marker and appear in `spiderfootplus providers` thinking.
* `ctx.opt("name")` reads an option (and any configured API key). `ctx.http` is the
  shared, rate-limited HTTP client. `ctx.emit(type, data, parent)` creates a new
  event and returns it, so you can hang further events off it to build the graph.
* Return `Ok(())` and emit nothing when you have no key or no result. **Never panic**
  and never block — everything is async.
* Respect `ctx.is_cancelled()` in long loops so stop/pause works.
* Keep per-scan state on the context, never on the struct. One module instance
  serves every scan in the process (the server, monitors), and up to eight of its
  handlers run at once. `ctx.first_time(key)` de-duplicates work within a scan,
  `ctx.take_budget("fetch", max)` caps it, and `ctx.state::<T>()` holds anything
  else. A cache of public data that doesn't depend on the target (a feed, a DNS
  resolver) may live on the struct.
* If the source is rate-limited, or one handler already fans out (a port sweep, a
  wordlist), ask for fewer parallel handlers:
  `fn concurrency(&self) -> usize { 1 }`. Requests to one host are capped across all
  modules either way, and a 429 or 503 is retried after its `Retry-After`.

## 3. Register it

Add it to `crates/spiderfootplus-modules/src/lib.rs`:

```rust
pub mod example_rep;
// ...
reg.register(Arc::new(example_rep::ExampleRep));
```

## 4. Record the data source

If the module talks to a third-party API, add it to `data/providers.yaml` with its
current status and whether it has a free tier. This is what `spiderfootplus providers`
shows, and it keeps dead sources visible instead of silently failing.

```yaml
- { id: example_rep, name: ExampleRep, url: https://example.com/,
    category: Reputation, status: alive, access: freemium,
    free_trial: "yes", checked: knowledge, note: "Free tier 1k/mo." }
```

## 5. Test it

Add a unit test for any parsing logic (no network), then try it live:

```sh
cargo test -p spiderfootplus-modules
cargo clippy -p spiderfootplus-modules
spiderfootplus try example_rep DOMAIN_NAME example.com
```

`spiderfootplus try` runs one module against one input and prints what it emits — the
fastest way to confirm a module or an API key works.

## 6. Submit it

1. Fork the repo and create a branch: `git checkout -b module/example-rep`.
2. Keep the change to your module, its registration, its provider entry and its
   tests. One module per pull request.
3. Make sure `cargo test` and `cargo clippy` are clean.
4. In the PR description, say what the module consumes and produces, whether it
   needs a key, and whether the source has a free tier.

### Checklist

- [ ] Module implements `Module` and is registered in `lib.rs`
- [ ] `watched` and `produced` types are correct (new types added to `data/event_types.json` if needed)
- [ ] API key read from options, module opts out quietly without one
- [ ] Per-scan state on `ctx`, not on `self`; `concurrency()` lowered for a rate-limited source
- [ ] Data source added to `data/providers.yaml`
- [ ] Unit test for parsing; `cargo test` and `cargo clippy` pass
- [ ] Verified with `spiderfootplus try`

## Legacy Python modules

The engine can also run legacy Python modules unchanged through the `legacy`
feature, which is how hundreds of community modules keep working while they are
ported to native Rust. Porting one to Rust follows exactly the steps above; the
event types and options are already defined, so you are mostly re-implementing
`handle`.
