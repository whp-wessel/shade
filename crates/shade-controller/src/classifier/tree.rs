use std::path::Path;

use serde::Deserialize;
use shade_common::{Result, ShadeError};

/// Legacy Random Forest node (leaf stores full 5-class probability vector).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum RfNode {
    Leaf {
        leaf: [f64; 5],
    },
    Split {
        f: usize,
        thr: f64,
        l: usize,
        r: usize,
    },
}

#[derive(Debug, Clone, Deserialize)]
struct RfTree {
    nodes: Vec<RfNode>,
}

/// LightGBM / GBDT node (scalar additive leaf log-odds value + NaN routing).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum GbdtNode {
    Leaf {
        v: f64,
    },
    Split {
        f: usize,
        thr: f64,
        l: usize,
        r: usize,
        #[serde(default = "default_true")]
        dl: bool, // default_left for NaN/non-finite
    },
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
struct GbdtTree {
    /// Target class index `0..5` that this additive tree contributes to.
    cls: usize,
    nodes: Vec<GbdtNode>,
}

/// Pure-Rust decision-tree ensemble supporting BOTH:
///   - `"model_type": "gbdt"` (LightGBM multi-class additive log-odds + temperature softmax)
///   - `"model_type": "rf"`   (legacy Random Forest leaf-averaged probabilities)
///
/// Supports arbitrary feature vector lengths (e.g., 28 raw + derived physics/log features),
/// executes in < 50 µs with zero native dependencies, and computes per-feature attributions.
#[derive(Debug, Clone, Deserialize)]
pub struct TreeEnsemble {
    pub head: String,
    #[serde(default = "default_model_type")]
    pub model_type: String,
    #[serde(default)]
    pub feature_indices: Vec<usize>,
    /// Optional class-wise initial log-odds bias for GBDT models.
    #[serde(default)]
    pub init_scores: [f64; 5],
    /// Optional temperature scaling applied to GBDT logits (`probs = softmax(logits / temperature)`).
    #[serde(default = "default_one")]
    pub temperature: f64,
    /// Legacy RF trees (populated when `model_type == "rf"`).
    #[serde(default)]
    trees: Vec<RfTree>,
    /// LightGBM GBDT trees (populated when `model_type == "gbdt"`).
    #[serde(default)]
    gbdt_trees: Vec<GbdtTree>,
}

fn default_model_type() -> String {
    "rf".to_string()
}

fn default_one() -> f64 {
    1.0
}

#[derive(Debug, Clone)]
pub struct EnsemblePrediction {
    pub probs: [f64; 5],
    /// Raw GBDT logits (or log-probabilities for RF) for downstream stacking/calibration.
    pub raw_logits: [f64; 5],
    /// Relative split contribution weight per feature index (sized to input feature vector).
    pub feature_weights: Vec<f64>,
}

impl TreeEnsemble {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            ShadeError::Classifier(format!("read model {}: {e}", path.as_ref().display()))
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            ShadeError::Classifier(format!("parse model {}: {e}", path.as_ref().display()))
        })
    }

    pub fn predict_slice(&self, features: &[f64]) -> EnsemblePrediction {
        if self.model_type == "gbdt" {
            self.predict_gbdt(features)
        } else {
            self.predict_rf(features)
        }
    }

    /// Convenience wrapper for legacy fixed-size arrays.
    pub fn predict(&self, features: &[f64]) -> EnsemblePrediction {
        self.predict_slice(features)
    }

    fn predict_gbdt(&self, features: &[f64]) -> EnsemblePrediction {
        let n_feat = features.len();
        let mut logits = self.init_scores;
        let mut feature_weights = vec![0.0_f64; n_feat];

        if self.gbdt_trees.is_empty() {
            return EnsemblePrediction {
                probs: [1.0, 0.0, 0.0, 0.0, 0.0],
                raw_logits: logits,
                feature_weights,
            };
        }

        let mut visited: Vec<usize> = Vec::with_capacity(16);
        for tree in &self.gbdt_trees {
            if tree.cls >= 5 {
                continue;
            }
            let mut idx = 0usize;
            let mut depth = 0usize;
            visited.clear();

            while let Some(node) = tree.nodes.get(idx) {
                match node {
                    GbdtNode::Leaf { v } => {
                        logits[tree.cls] += *v;
                        // Attribute magnitude of log-odds contribution evenly across path splits
                        let mag = v.abs();
                        if mag > 1e-9 && !visited.is_empty() {
                            // Weight non-benign class contributions more strongly for explainability
                            let cls_w = if tree.cls == 0 { 0.5 } else { 1.0 };
                            let step = (mag * cls_w) / (visited.len() as f64);
                            for &f_idx in &visited {
                                if f_idx < n_feat {
                                    feature_weights[f_idx] += step;
                                }
                            }
                        }
                        break;
                    }
                    GbdtNode::Split { f, thr, l, r, dl } => {
                        if *f < n_feat {
                            visited.push(*f);
                        }
                        let val = features.get(*f).copied().unwrap_or(f64::NAN);
                        idx = if !val.is_finite() {
                            if *dl { *l } else { *r }
                        } else if val <= *thr {
                            *l
                        } else {
                            *r
                        };
                        depth += 1;
                        if depth > 64 {
                            break;
                        }
                    }
                }
            }
        }

        let temp = self.temperature.max(1e-4);
        let scaled = [
            logits[0] / temp,
            logits[1] / temp,
            logits[2] / temp,
            logits[3] / temp,
            logits[4] / temp,
        ];
        let probs = softmax5(&scaled);

        EnsemblePrediction {
            probs,
            raw_logits: logits,
            feature_weights,
        }
    }

    fn predict_rf(&self, features: &[f64]) -> EnsemblePrediction {
        let n_feat = features.len();
        let mut probs = [0.0_f64; 5];
        let mut feature_weights = vec![0.0_f64; n_feat];

        if self.trees.is_empty() {
            probs[0] = 1.0;
            return EnsemblePrediction {
                probs,
                raw_logits: [0.0; 5],
                feature_weights,
            };
        }

        let inv_n = 1.0 / (self.trees.len() as f64);
        let mut visited: Vec<usize> = Vec::with_capacity(16);

        for tree in &self.trees {
            let mut idx = 0usize;
            let mut depth = 0usize;
            visited.clear();

            while let Some(node) = tree.nodes.get(idx) {
                match node {
                    RfNode::Leaf { leaf } => {
                        let abuse_mass = 1.0 - leaf[0];
                        for (p, l) in probs.iter_mut().zip(leaf.iter()) {
                            *p += l * inv_n;
                        }
                        let w_step = (abuse_mass.max(0.1)) * inv_n / (visited.len().max(1) as f64);
                        for &f_idx in &visited {
                            if f_idx < n_feat {
                                feature_weights[f_idx] += w_step;
                            }
                        }
                        break;
                    }
                    RfNode::Split { f, thr, l, r } => {
                        if *f < n_feat {
                            visited.push(*f);
                        }
                        let raw_val = features.get(*f).copied().unwrap_or(0.0);
                        let val = if raw_val.is_finite() { raw_val } else { 0.0 };
                        // Match scikit-learn's internal float32 split comparison bit-for-bit
                        idx = if (val as f32) <= (*thr as f32) { *l } else { *r };
                        depth += 1;
                        if depth > 64 {
                            break;
                        }
                    }
                }
            }
        }

        let sum: f64 = probs.iter().sum();
        if sum > 1e-9 {
            for p in &mut probs {
                *p /= sum;
            }
        } else {
            probs[0] = 1.0;
        }
        let mut raw_logits = [0.0_f64; 5];
        for (o, &p) in raw_logits.iter_mut().zip(probs.iter()) {
            *o = p.max(1e-7).ln();
        }

        EnsemblePrediction {
            probs,
            raw_logits,
            feature_weights,
        }
    }
}

pub fn softmax5(logits: &[f64; 5]) -> [f64; 5] {
    let max_l = logits
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);
    let mut exps = [0.0_f64; 5];
    let mut sum = 0.0_f64;
    for (o, &l) in exps.iter_mut().zip(logits.iter()) {
        let e = (l - max_l).exp();
        *o = e;
        sum += e;
    }
    if sum > 1e-12 {
        for o in &mut exps {
            *o /= sum;
        }
    } else {
        exps[0] = 1.0;
    }
    exps
}

#[cfg(test)]
mod tests {
    use super::*;
    use shade_common::FEATURE_COUNT;

    #[test]
    fn evaluates_legacy_rf_ensemble() {
        let json = r#"{
            "head": "network",
            "model_type": "rf",
            "feature_indices": [21],
            "trees": [
                {"nodes": [
                    {"f": 21, "thr": 3.0, "l": 1, "r": 2},
                    {"leaf": [0.95, 0.01, 0.02, 0.01, 0.01]},
                    {"leaf": [0.02, 0.02, 0.92, 0.02, 0.02]}
                ]}
            ]
        }"#;
        let ens: TreeEnsemble = serde_json::from_str(json).unwrap();
        let mut benign = [0.0; FEATURE_COUNT];
        benign[21] = 0.5;
        let p_b = ens.predict(&benign);
        assert!(p_b.probs[0] > 0.9);

        let mut scan = [0.0; FEATURE_COUNT];
        scan[21] = 15.0;
        let p_s = ens.predict(&scan);
        assert!(p_s.probs[2] > 0.9);
        assert!(p_s.feature_weights[21] > 0.5);
    }

    #[test]
    fn evaluates_lightgbm_gbdt_ensemble() {
        let json = r#"{
            "head": "network",
            "model_type": "gbdt",
            "feature_indices": [21],
            "init_scores": [0.0, 0.0, 0.0, 0.0, 0.0],
            "temperature": 1.0,
            "gbdt_trees": [
                {"cls": 0, "nodes": [
                    {"f": 21, "thr": 3.0, "l": 1, "r": 2, "dl": true},
                    {"v": 2.5},
                    {"v": -2.5}
                ]},
                {"cls": 2, "nodes": [
                    {"f": 21, "thr": 3.0, "l": 1, "r": 2, "dl": true},
                    {"v": -2.0},
                    {"v": 3.5}
                ]}
            ]
        }"#;
        let ens: TreeEnsemble = serde_json::from_str(json).unwrap();
        let mut scan = [0.0; FEATURE_COUNT];
        scan[21] = 12.0;
        let p = ens.predict(&scan);
        assert!(p.probs[2] > 0.90, "expected scanner > 0.90, got {:?}", p.probs);
        assert!(p.feature_weights[21] > 0.0);
    }
}
