//! `adapters::build` — embeds migration IDs for the gateway readiness probe.
//! Depends-on: crates=[]; services=[]; env=[CARGO_MANIFEST_DIR, OUT_DIR]; modules=[]
//! Called-by: [cargo-build]
//! Invariants: [the IDs come from the same sorted SQL filenames as the maintenance migrator]
//! Spec: Baseline §46; §78.1; ADR-0061 D-F

use std::path::Path;

fn main() {
    let root = std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    let dir = Path::new(&root).join("../../migrations");
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut ids: Vec<_> = std::fs::read_dir(dir)
        .expect("migration directory")
        .map(|entry| entry.expect("migration entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "sql"))
        .map(|path| {
            path.file_stem()
                .and_then(|stem| stem.to_str())
                .expect("migration ID")
                .to_owned()
        })
        .collect();
    ids.sort();
    assert!(!ids.is_empty(), "migration directory is empty");
    let out = std::env::var("OUT_DIR").expect("cargo sets OUT_DIR");
    std::fs::write(
        Path::new(&out).join("migration_ids.rs"),
        format!("&{ids:?}"),
    )
    .expect("write migration IDs");
}
