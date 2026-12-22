use std::{env, fs, path::PathBuf};

/// `rust-embed` needs `ui/dist` to exist at compile time, and the built UI is not in git.
/// An empty folder lets a fresh clone compile and run its tests before `just build-ui`.
fn main() -> std::io::Result<()> {
    let dist =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default()).join("../../ui/dist");
    fs::create_dir_all(&dist)?;
    println!("cargo:rerun-if-changed={}", dist.display());
    Ok(())
}
