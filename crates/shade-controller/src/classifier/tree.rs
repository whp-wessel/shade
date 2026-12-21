use std::path::Path;

use serde::Deserialize;
use shade_common::{FEATURE_COUNT, Result, ShadeError};

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum TreeNode {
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
struct DecisionTree {
    nodes: Vec<TreeNode>,
}

/// Pure-Rust decision-tree ensemble loaded from `models/model_*.json`.
/// Executes in < 50 microseconds with zero C++/ONNX native shared-library friction
/// and returns exact path-frequency feature attributions alongside class probabilities.
#[derive(Debug, Clone, Deserialize)]
pub struct TreeEnsemble {
    pub head: String,
    pub feature_indices: Vec<usize>,
    trees: Vec<DecisionTree>,
}

#[derive(Debug, Clone)]
pub struct EnsemblePrediction {
    pub probs: [f64; 5],
    /// Relative split contribution weight per global feature index (0..28).
    pub feature_weights: [f64; FEATURE_COUNT],
}

impl TreeEnsemble {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            ShadeError::Classifier(format!(
                "read model {}: {e}",
                path.as_ref().display()
            ))
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            ShadeError::Classifier(format!(
                "parse model {}: {e}",
                path.as_ref().display()
            ))
        })
    }

    pub fn predict(&self, features: &[f64; FEATURE_COUNT]) -> EnsemblePrediction {
        let mut probs = [0.0_f64; 5];
        let mut feature_weights = [0.0_f64; FEATURE_COUNT];

        if self.trees.is_empty() {
            probs[0] = 1.0;
            return EnsemblePrediction {
                probs,
                feature_weights,
            };
        }

        let inv_n = 1.0 / (self.trees.len() as f64);

        for tree in &self.trees {
            let mut idx = 0usize;
            let mut depth = 0usize;
            let mut visited: Vec<usize> = Vec::with_capacity(12);

            while let Some(node) = tree.nodes.get(idx) {
                match node {
                    TreeNode::Leaf { leaf } => {
                        let abuse_mass = 1.0 - leaf[0];
                        for (p, l) in probs.iter_mut().zip(leaf.iter()) {
                            *p += l * inv_n;
                        }
                        let w_step = (abuse_mass.max(0.1)) * inv_n / (visited.len().max(1) as f64);
                        for &f_idx in &visited {
                            if f_idx < FEATURE_COUNT {
                                feature_weights[f_idx] += w_step;
                            }
                        }
                        break;
                    }
                    TreeNode::Split { f, thr, l, r } => {
                        if *f < FEATURE_COUNT {
                            visited.push(*f);
                        }
                        let val = features.get(*f).copied().unwrap_or(0.0);
                        idx = if val <= *thr { *l } else { *r };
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

        EnsemblePrediction {
            probs,
            feature_weights,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_json_tree_ensemble() {
        let json = r#"{
            "head": "network",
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
}
