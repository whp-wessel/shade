use std::{env, fs, path::PathBuf};

/// `rust-embed` needs `ui/dist` to exist at compile time. Create it if someone deleted the built UI,
/// and rebuild when the UI changes.
fn main() -> std::io::Result<()> {
    let dist =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default()).join("../../ui/dist");
    fs::create_dir_all(&dist)?;
    println!("cargo:rerun-if-changed={}", dist.display());
    Ok(())
}
