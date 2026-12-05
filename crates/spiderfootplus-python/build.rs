//! Points the `include_str!` of the bridge shim at the right copy: the
//! repository's own in a checkout, or `bundled/` in a published crate, which
//! `scripts/vendor-crate-data.py` fills before `cargo publish`.
use std::path::Path;

fn main() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let vendored = manifest.join("bundled/bridge.py");
    let p = if vendored.exists() {
        vendored
    } else {
        manifest.join("../../modules/shim/bridge.py")
    };
    if !p.exists() {
        panic!(
            "modules/shim/bridge.py not found (run scripts/vendor-crate-data.py before packaging)"
        );
    }
    println!("cargo:rerun-if-changed={}", p.display());
    println!("cargo:rustc-env=SFP_BRIDGE_PY={}", p.display());
}
