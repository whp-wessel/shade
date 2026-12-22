use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use shade_common::{Result, ShadeError};

/// Read either plain JSON or gzip-compressed JSON (`.json.gz`) seamlessly.
/// If `path` ends with `.json` and does not exist, automatically tries `<path>.gz`.
/// Conversely, if `<path>.gz` exists alongside `<path>`, prefers `.json.gz` when explicitly passed
/// or resolves whichever artifact is present in `models/`.
pub fn resolve_model_path(dir: &Path, stem: &str) -> Option<PathBuf> {
    let gz = dir.join(format!("{stem}.json.gz"));
    if gz.exists() {
        return Some(gz);
    }
    let plain = dir.join(format!("{stem}.json"));
    if plain.exists() {
        return Some(plain);
    }
    None
}

pub fn read_json_or_gz<P: AsRef<Path>>(path: P, label: &str) -> Result<String> {
    let p = path.as_ref();
    let effective = if p.exists() {
        p.to_path_buf()
    } else {
        let mut gz_os = p.as_os_str().to_os_string();
        gz_os.push(".gz");
        let gz_path = PathBuf::from(gz_os);
        if gz_path.exists() {
            gz_path
        } else {
            p.to_path_buf()
        }
    };

    let bytes = std::fs::read(&effective).map_err(|e| {
        ShadeError::Classifier(format!("read {label} {}: {e}", effective.display()))
    })?;

    let is_gzip = bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b;
    if is_gzip {
        let mut decoder = GzDecoder::new(&bytes[..]);
        let mut out = String::new();
        decoder.read_to_string(&mut out).map_err(|e| {
            ShadeError::Classifier(format!("gunzip {label} {}: {e}", effective.display()))
        })?;
        Ok(out)
    } else {
        String::from_utf8(bytes).map_err(|e| {
            ShadeError::Classifier(format!("utf8 {label} {}: {e}", effective.display()))
        })
    }
}
