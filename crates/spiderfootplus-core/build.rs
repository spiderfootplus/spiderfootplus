//! Embeds correlations/*.yaml into the binary as `BUNDLED`, and points the
//! `include_str!`s of repository files (data/, the starter config) at the
//! right copy: the repository's own in a checkout, or `bundled/` in a
//! published crate, which `scripts/vendor-crate-data.py` fills before
//! `cargo publish`.
use std::path::{Path, PathBuf};

/// `bundled/<name>` inside the crate if it exists, else `<repo>/<rel>`.
fn locate(manifest: &Path, rel: &str) -> PathBuf {
    let name = Path::new(rel).file_name().unwrap();
    let vendored = manifest.join("bundled").join(name);
    let p = if vendored.exists() {
        vendored
    } else {
        manifest.join("../..").join(rel)
    };
    if !p.exists() {
        panic!("{rel} not found (run scripts/vendor-crate-data.py before packaging)");
    }
    println!("cargo:rerun-if-changed={}", p.display());
    p
}

fn embed(manifest: &Path, rel: &str, var: &str) {
    let p = locate(manifest, rel);
    println!("cargo:rustc-env={var}={}", p.display());
}

fn main() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    embed(manifest, "data/event_types.json", "SFP_EVENT_TYPES_JSON");
    embed(manifest, "data/providers.yaml", "SFP_PROVIDERS_YAML");
    embed(
        manifest,
        "spiderfootplus.example.yaml",
        "SFP_EXAMPLE_CONFIG",
    );

    let dir = locate(manifest, "correlations");
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .expect("read correlations")
        .flatten()
        .map(|e| e.path())
        .collect();
    paths.sort();
    for p in paths {
        if p.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        let name = p.file_stem().unwrap().to_string_lossy().to_string();
        if name == "template" {
            continue;
        }
        println!("cargo:rerun-if-changed={}", p.display());
        let src = std::fs::read_to_string(&p).unwrap();
        entries.push((name, src));
    }
    assert!(
        !entries.is_empty(),
        "no correlation rules in {}",
        dir.display()
    );
    let mut out = String::from("pub static BUNDLED: &[(&str, &str)] = &[\n");
    for (name, src) in entries {
        out.push_str(&format!("    ({name:?}, {src:?}),\n"));
    }
    out.push_str("];\n");
    let dest = Path::new(&std::env::var("OUT_DIR").unwrap()).join("bundled_rules.rs");
    std::fs::write(dest, out).unwrap();
}
