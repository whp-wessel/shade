use std::path::Path;

use serde::Deserialize;
use shade_common::{FEATURE_COUNT, Result, ShadeError};

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum IsoNode {
    /// External leaf storing training subsample node count `n` (for Liu et al. `c(n)` adjustment).
    Leaf { n: usize },
    Split {
        f: usize,
        thr: f64,
        l: usize,
        r: usize,
    },
}

#[derive(Debug, Clone, Deserialize)]
struct IsoTree {
    nodes: Vec<IsoNode>,
}

/// Pure-Rust Isolation Forest loaded from `models/isoforest.json` (1:1 match to `sklearn.ensemble.IsolationForest`).
/// Trained strictly on benign + hard-negative windows to flag unseen zero-day / OOD workloads.
#[derive(Debug, Clone, Deserialize)]
pub struct IsolationForest {
    pub max_samples: usize,
    /// Optional quantile calibration pivot so normal benign scores map cleanly into `[0.0, 0.5)`
    /// and true anomalies map into `(0.65, 1.0]`.
    #[serde(default = "default_pivot")]
    pub raw_pivot: f64,
    #[serde(default = "default_slope")]
    pub raw_slope: f64,
    trees: Vec<IsoTree>,
}

fn default_pivot() -> f64 {
    0.55
}
fn default_slope() -> f64 {
    12.0
}

impl IsolationForest {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            ShadeError::Classifier(format!("read isoforest {}: {e}", path.as_ref().display()))
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            ShadeError::Classifier(format!("parse isoforest {}: {e}", path.as_ref().display()))
        })
    }

    /// Raw Liu et al. (2008) anomaly score `2^(-E(h(x)) / c(max_samples))` ∈ `(0, 1]`.
    /// Matches `sklearn.ensemble.IsolationForest._compute_chunked_score_samples` (i.e. `-score_samples`).
    pub fn raw_anomaly_score(&self, features: &[f64]) -> f64 {
        if self.trees.is_empty() {
            return 0.0;
        }
        let mut path_sum = 0.0_f64;
        for tree in &self.trees {
            let mut idx = 0usize;
            let mut depth = 0usize;
            while let Some(node) = tree.nodes.get(idx) {
                match node {
                    IsoNode::Leaf { n } => {
                        path_sum += (depth as f64) + average_path_length(*n);
                        break;
                    }
                    IsoNode::Split { f, thr, l, r } => {
                        let val = features.get(*f).copied().unwrap_or(0.0);
                        let clean = if val.is_finite() { val } else { 0.0 };
                        // Match scikit-learn IsolationForest's internal float32 split comparison
                        idx = if (clean as f32) <= (*thr as f32) { *l } else { *r };
                        depth += 1;
                        if depth > 64 {
                            path_sum += depth as f64;
                            break;
                        }
                    }
                }
            }
        }
        let mean_depth = path_sum / (self.trees.len() as f64);
        let c_n = average_path_length(self.max_samples).max(1e-6);
        2.0_f64.powf(-mean_depth / c_n).clamp(0.0, 1.0)
    }

    /// Calibrated anomaly probability in `[0, 1]` via sigmoid around benign p99 pivot.
    pub fn calibrated_score(&self, features: &[f64]) -> f64 {
        let raw = self.raw_anomaly_score(features);
        let z = self.raw_slope * (raw - self.raw_pivot);
        (1.0 / (1.0 + (-z).exp())).clamp(0.0, 1.0)
    }
}

/// Average path length of unsuccessful search in a BST of `n` elements (Liu et al. 2008).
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

/// Regularized Mahalanobis + outlier-tail unsupervised anomaly scorer returning `score ∈ [0, 1]`.
/// Operates directly on sibling-normalized Z-scores (ignoring PMU columns when `pmu_available == false`).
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
        let iso: IsolationForest = serde_json::from_str(json).unwrap();
        let inlier = iso.raw_anomaly_score(&[1.0]);
        let outlier = iso.raw_anomaly_score(&[99.0]);
        assert!(
            outlier > inlier + 0.3,
            "expected outlier ({outlier}) >> inlier ({inlier})"
        );
    }
}
