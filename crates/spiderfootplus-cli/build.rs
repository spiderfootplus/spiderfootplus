//! Points the `include_str!`s of repository files at the right copy: the
//! repository's own in a checkout, or `bundled/` in a published crate, which
//! `scripts/vendor-crate-data.py` fills before `cargo publish`.
use std::path::Path;

fn embed(manifest: &Path, rel: &str, var: &str) {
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
    println!("cargo:rustc-env={var}={}", p.display());
}

fn main() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    embed(
        manifest,
        "spiderfootplus.example.yaml",
        "SFP_EXAMPLE_CONFIG",
    );
    embed(
        manifest,
        ".github/ISSUE_TEMPLATE/bug_report.yml",
        "SFP_BUG_FORM",
    );
    embed(
        manifest,
        ".github/ISSUE_TEMPLATE/feature_request.yml",
        "SFP_FEATURE_FORM",
    );
}
