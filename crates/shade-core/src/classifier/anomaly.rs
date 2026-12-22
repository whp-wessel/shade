use std::path::Path;

use serde::Deserialize;
use shade_common::{FEATURE_COUNT, Result, ShadeError};

use crate::io::read_json_or_gz;

const LEAF_SENTINEL: u16 = u16::MAX;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum IsoNodeWire {
    Leaf {
        n: usize,
    },
    Split {
        f: usize,
        thr: f64,
        l: usize,
        r: usize,
    },
}

#[derive(Debug, Deserialize)]
struct IsoTreeWire {
    nodes: Vec<IsoNodeWire>,
}

#[derive(Debug, Deserialize)]
struct IsoForestWire {
    max_samples: usize,
    #[serde(default = "default_pivot")]
    raw_pivot: f64,
    #[serde(default = "default_slope")]
    raw_slope: f64,
    trees: Vec<IsoTreeWire>,
}

fn default_pivot() -> f64 {
    0.55
}
fn default_slope() -> f64 {
    12.0
}

/// Cache-compact 16-byte Isolation Forest node packed into one flat array across all trees.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct PackedIsoNode {
    thr: f32,
    left: u32,
    right_or_n: u32,
    feature: u16,
    _pad: u16,
}

/// Pure-Rust, zero-allocation Isolation Forest loaded from `models/isoforest.json.gz`.
#[derive(Debug, Clone)]
pub struct IsolationForest {
    raw_pivot: f64,
    raw_slope: f64,
    inv_c_n: f64,
    inv_n_trees: f64,
    nodes: Vec<PackedIsoNode>,
    roots: Vec<u32>,
}

impl IsolationForest {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let raw = read_json_or_gz(path.as_ref(), "isoforest")?;
        Self::from_json_str(&raw).map_err(|e| {
            ShadeError::Classifier(format!("parse isoforest {}: {e}", path.as_ref().display()))
        })
    }

    pub fn from_json_str(raw: &str) -> std::result::Result<Self, serde_json::Error> {
        let wire: IsoForestWire = serde_json::from_str(raw)?;
        let total_nodes: usize = wire.trees.iter().map(|t| t.nodes.len()).sum();
        let mut nodes = Vec::with_capacity(total_nodes);
        let mut roots = Vec::with_capacity(wire.trees.len());

        for tree in wire.trees {
            if tree.nodes.is_empty() {
                continue;
            }
            let base = nodes.len() as u32;
            roots.push(base);
            for nd in tree.nodes {
                match nd {
                    IsoNodeWire::Leaf { n } => {
                        nodes.push(PackedIsoNode {
                            thr: 0.0,
                            left: 0,
                            right_or_n: n as u32,
                            feature: LEAF_SENTINEL,
                            _pad: 0,
                        });
                    }
                    IsoNodeWire::Split { f, thr, l, r } => {
                        nodes.push(PackedIsoNode {
                            thr: thr as f32,
                            left: base + l as u32,
                            right_or_n: base + r as u32,
                            feature: f as u16,
                            _pad: 0,
                        });
                    }
                }
            }
        }

        let inv_n_trees = if roots.is_empty() {
            0.0
        } else {
            1.0 / (roots.len() as f64)
        };
        let inv_c_n = 1.0 / average_path_length(wire.max_samples).max(1e-6);

        Ok(Self {
            raw_pivot: wire.raw_pivot,
            raw_slope: wire.raw_slope,
            inv_c_n,
            inv_n_trees,
            nodes,
            roots,
        })
    }

    pub fn raw_anomaly_score(&self, features: &[f64]) -> f64 {
        if self.roots.is_empty() {
            return 0.0;
        }
        let mut f32_feats = [0.0_f32; 27];
        for (dst, &v) in f32_feats.iter_mut().zip(features.iter()) {
            *dst = if v.is_finite() { v as f32 } else { 0.0_f32 };
        }

        let nodes = self.nodes.as_slice();
        let mut path_sum = 0.0_f64;

        for &root in &self.roots {
            let mut idx = root as usize;
            let mut depth = 0usize;
            while let Some(&node) = nodes.get(idx) {
                if node.feature == LEAF_SENTINEL {
                    path_sum += (depth as f64) + average_path_length(node.right_or_n as usize);
                    break;
                }
                let val = f32_feats.get(node.feature as usize).copied().unwrap_or(0.0);
                idx = if val <= node.thr {
                    node.left as usize
                } else {
                    node.right_or_n as usize
                };
                depth += 1;
                if depth > 64 {
                    path_sum += depth as f64;
                    break;
                }
            }
        }
        let mean_depth = path_sum * self.inv_n_trees;
        2.0_f64.powf(-mean_depth * self.inv_c_n).clamp(0.0, 1.0)
    }

    pub fn calibrate_raw(&self, raw: f64) -> f64 {
        let z = self.raw_slope * (raw - self.raw_pivot);
        (1.0 / (1.0 + (-z).exp())).clamp(0.0, 1.0)
    }
}

#[inline]
pub fn average_path_length(n: usize) -> f64 {
    if n <= 1 {
        0.0
    } else if n == 2 {
        1.0
    } else {
        let nf = n as f64;
        2.0 * ((nf - 1.0).ln() + std::f64::consts::EULER_GAMMA) - (2.0 * (nf - 1.0) / nf)
    }
}

pub struct AnomalyScorer;

impl AnomalyScorer {
    pub fn score(z_scores: &[f64; FEATURE_COUNT], pmu_available: bool) -> f64 {
        let mut sq_sum = 0.0_f64;
        let mut active_dims = 0.0_f64;
        let mut max_abs = 0.0_f64;

        for (i, &z) in z_scores.iter().enumerate() {
            if !pmu_available && (8..=10).contains(&i) {
                continue;
            }
            let az = z.abs().min(8.0);
            sq_sum += az * az;
            active_dims += 1.0;
            if az > max_abs {
                max_abs = az;
            }
        }

        let rms_z = (sq_sum / active_dims.max(1.0)).sqrt();
        let combined = 0.65 * rms_z + 0.35 * (max_abs / 2.5);
        let raw = 1.0 / (1.0 + (-1.35 * (combined - 2.4)).exp());
        raw.clamp(0.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isoforest_scores_outlier_higher_than_inlier() {
        let json = r#"{
            "max_samples": 256,
            "raw_pivot": 0.55,
            "raw_slope": 12.0,
            "trees": [
                {"nodes": [
                    {"f": 0, "thr": 5.0, "l": 1, "r": 2},
                    {"f": 0, "thr": 2.0, "l": 3, "r": 4},
                    {"n": 1},
                    {"n": 120},
                    {"n": 135}
                ]}
            ]
        }"#;
        let iso = IsolationForest::from_json_str(json).unwrap();
        let inlier = iso.raw_anomaly_score(&[1.0]);
        let outlier = iso.raw_anomaly_score(&[99.0]);
        assert!(
            outlier > inlier + 0.3,
            "expected outlier ({outlier}) >> inlier ({inlier})"
        );
    }
}
