//! Embeds templates/*.yaml into the binary as `BUNDLED`.
use std::path::Path;

fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut entries: Vec<(String, String)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        let mut paths: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.extension().and_then(|e| e.to_str()) != Some("yaml") {
                continue;
            }
            let name = p.file_stem().unwrap().to_string_lossy().to_string();
            println!("cargo:rerun-if-changed={}", p.display());
            let src = std::fs::read_to_string(&p).unwrap();
            entries.push((name, src));
        }
    }
    let mut out = String::from("pub static BUNDLED: &[(&str, &str)] = &[\n");
    for (name, src) in entries {
        out.push_str(&format!("    ({name:?}, {src:?}),\n"));
    }
    out.push_str("];\n");
    let dest = Path::new(&std::env::var("OUT_DIR").unwrap()).join("bundled_templates.rs");
    std::fs::write(dest, out).unwrap();
}
