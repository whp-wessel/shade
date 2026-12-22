use std::path::Path;

use serde::Deserialize;
use shade_common::{Result, ShadeError, V4_FEATURE_COUNT};

use crate::io::read_json_or_gz;

const LEAF_SENTINEL: u16 = u16::MAX;

/// Deserialization wire format for Random Forest / ExtraTrees nodes.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RfNodeWire {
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

#[derive(Debug, Deserialize)]
struct RfTreeWire {
    nodes: Vec<RfNodeWire>,
}

/// Deserialization wire format for LightGBM / GBDT nodes.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum GbdtNodeWire {
    Leaf {
        v: f64,
    },
    Split {
        f: usize,
        thr: f64,
        l: usize,
        r: usize,
        #[serde(default = "default_true")]
        dl: bool,
    },
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct GbdtTreeWire {
    cls: usize,
    nodes: Vec<GbdtNodeWire>,
}

#[derive(Debug, Deserialize)]
struct TreeEnsembleWire {
    head: String,
    #[serde(default = "default_model_type")]
    model_type: String,
    #[serde(default)]
    init_scores: [f64; 5],
    #[serde(default = "default_one")]
    temperature: f64,
    #[serde(default)]
    trees: Vec<RfTreeWire>,
    #[serde(default)]
    gbdt_trees: Vec<GbdtTreeWire>,
}

fn default_model_type() -> String {
    "rf".to_string()
}

fn default_one() -> f64 {
    1.0
}

/// Cache-compact 16-byte RF/ExtraTrees node packed into one contiguous array for all trees.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct PackedRfNode {
    thr: f32,
    left: u32,
    right_or_leaf: u32,
    feature: u16,
    _pad: u16,
}

/// Contiguous packed GBDT node (exact `f64` threshold & leaf value parity with LightGBM).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct PackedGbdtNode {
    val_or_thr: f64,
    left: u32,
    right: u32,
    feature: u16,
    default_left: u8,
    _pad: u8,
}

#[derive(Debug, Clone, Copy)]
struct GbdtTreeRoot {
    root: u32,
    cls: u8,
}

/// Cache-compact, zero-allocation pure-Rust decision-tree ensemble supporting:
///   - `"model_type": "gbdt"` (LightGBM additive log-odds + temperature softmax)
///   - `"model_type": "rf"`   (Random Forest / ExtraTrees leaf-averaged probabilities)
///
/// Compiles deserialized `.json(.gz)` trees once at load time into flat contiguous arrays so
/// inference runs with zero heap allocations and minimal L1/L2 cache misses.
#[derive(Debug, Clone)]
pub struct TreeEnsemble {
    pub head: String,
    is_gbdt: bool,
    init_scores: [f64; 5],
    inv_temperature: f64,
    // Packed RF / ExtraTrees storage
    rf_nodes: Vec<PackedRfNode>,
    rf_leaves: Vec<[f64; 5]>,
    rf_roots: Vec<u32>,
    // Packed GBDT storage
    gbdt_nodes: Vec<PackedGbdtNode>,
    gbdt_roots: Vec<GbdtTreeRoot>,
}

#[derive(Debug, Clone)]
pub struct EnsemblePrediction {
    pub probs: [f64; 5],
    pub feature_weights: [f64; V4_FEATURE_COUNT],
}

impl TreeEnsemble {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let raw = read_json_or_gz(path.as_ref(), "model")?;
        Self::from_json_str(&raw).map_err(|e| {
            ShadeError::Classifier(format!("parse model {}: {e}", path.as_ref().display()))
        })
    }

    pub fn from_json_str(raw: &str) -> std::result::Result<Self, serde_json::Error> {
        let wire: TreeEnsembleWire = serde_json::from_str(raw)?;
        Ok(Self::compile(wire))
    }

    fn compile(wire: TreeEnsembleWire) -> Self {
        let is_gbdt = wire.model_type == "gbdt";
        let inv_temperature = 1.0 / wire.temperature.max(1e-4);

        let mut rf_nodes = Vec::new();
        let mut rf_leaves = Vec::new();
        let mut rf_roots = Vec::with_capacity(wire.trees.len());

        if !is_gbdt {
            let total_nodes: usize = wire.trees.iter().map(|t| t.nodes.len()).sum();
            rf_nodes.reserve(total_nodes);
            for tree in wire.trees {
                if tree.nodes.is_empty() {
                    continue;
                }
                let base = rf_nodes.len() as u32;
                rf_roots.push(base);
                for node in tree.nodes {
                    match node {
                        RfNodeWire::Leaf { leaf } => {
                            let leaf_idx = rf_leaves.len() as u32;
                            rf_leaves.push(leaf);
                            rf_nodes.push(PackedRfNode {
                                thr: 0.0,
                                left: 0,
                                right_or_leaf: leaf_idx,
                                feature: LEAF_SENTINEL,
                                _pad: 0,
                            });
                        }
                        RfNodeWire::Split { f, thr, l, r } => {
                            rf_nodes.push(PackedRfNode {
                                thr: thr as f32,
                                left: base + l as u32,
                                right_or_leaf: base + r as u32,
                                feature: f as u16,
                                _pad: 0,
                            });
                        }
                    }
                }
            }
        }

        let mut gbdt_nodes = Vec::new();
        let mut gbdt_roots = Vec::with_capacity(wire.gbdt_trees.len());

        if is_gbdt {
            let total_nodes: usize = wire.gbdt_trees.iter().map(|t| t.nodes.len()).sum();
            gbdt_nodes.reserve(total_nodes);
            for tree in wire.gbdt_trees {
                if tree.cls >= 5 || tree.nodes.is_empty() {
                    continue;
                }
                let base = gbdt_nodes.len() as u32;
                gbdt_roots.push(GbdtTreeRoot {
                    root: base,
                    cls: tree.cls as u8,
                });
                for node in tree.nodes {
                    match node {
                        GbdtNodeWire::Leaf { v } => {
                            gbdt_nodes.push(PackedGbdtNode {
                                val_or_thr: v,
                                left: 0,
                                right: 0,
                                feature: LEAF_SENTINEL,
                                default_left: 0,
                                _pad: 0,
                            });
                        }
                        GbdtNodeWire::Split { f, thr, l, r, dl } => {
                            gbdt_nodes.push(PackedGbdtNode {
                                val_or_thr: thr,
                                left: base + l as u32,
                                right: base + r as u32,
                                feature: f as u16,
                                default_left: u8::from(dl),
                                _pad: 0,
                            });
                        }
                    }
                }
            }
        }

        Self {
            head: wire.head,
            is_gbdt,
            init_scores: wire.init_scores,
            inv_temperature,
            rf_nodes,
            rf_leaves,
            rf_roots,
            gbdt_nodes,
            gbdt_roots,
        }
    }

    #[inline]
    pub fn predict_v4(&self, features: &[f64; V4_FEATURE_COUNT]) -> EnsemblePrediction {
        if self.is_gbdt {
            self.predict_gbdt(features)
        } else {
            self.predict_rf(features)
        }
    }

    fn predict_gbdt(&self, features: &[f64; V4_FEATURE_COUNT]) -> EnsemblePrediction {
        let mut logits = self.init_scores;
        let mut feature_weights = [0.0_f64; V4_FEATURE_COUNT];

        if self.gbdt_roots.is_empty() {
            return EnsemblePrediction {
                probs: [1.0, 0.0, 0.0, 0.0, 0.0],
                feature_weights,
            };
        }

        let nodes = self.gbdt_nodes.as_slice();
        let mut visited = [0u16; 64];

        for tr in &self.gbdt_roots {
            let cls = tr.cls as usize;
            let mut idx = tr.root as usize;
            let mut depth = 0usize;

            while let Some(&node) = nodes.get(idx) {
                if node.feature == LEAF_SENTINEL {
                    let v = node.val_or_thr;
                    logits[cls] += v;
                    let mag = v.abs();
                    if mag > 1e-9 && depth > 0 {
                        let cls_w = if cls == 0 { 0.5 } else { 1.0 };
                        let step = (mag * cls_w) / (depth as f64);
                        for &f_idx in &visited[..depth] {
                            let fi = f_idx as usize;
                            if fi < V4_FEATURE_COUNT {
                                feature_weights[fi] += step;
                            }
                        }
                    }
                    break;
                }
                let f = node.feature as usize;
                if depth < visited.len() {
                    visited[depth] = node.feature;
                }
                let val = features.get(f).copied().unwrap_or(f64::NAN);
                idx = if !val.is_finite() {
                    if node.default_left != 0 {
                        node.left as usize
                    } else {
                        node.right as usize
                    }
                } else if val <= node.val_or_thr {
                    node.left as usize
                } else {
                    node.right as usize
                };
                depth += 1;
                if depth >= 64 {
                    break;
                }
            }
        }

        let inv_t = self.inv_temperature;
        let scaled = [
            logits[0] * inv_t,
            logits[1] * inv_t,
            logits[2] * inv_t,
            logits[3] * inv_t,
            logits[4] * inv_t,
        ];
        EnsemblePrediction {
            probs: softmax5(&scaled),
            feature_weights,
        }
    }

    fn predict_rf(&self, features: &[f64; V4_FEATURE_COUNT]) -> EnsemblePrediction {
        let mut probs = [0.0_f64; 5];
        let mut feature_weights = [0.0_f64; V4_FEATURE_COUNT];

        if self.rf_roots.is_empty() {
            probs[0] = 1.0;
            return EnsemblePrediction {
                probs,
                feature_weights,
            };
        }

        // Pre-sanitize & cast to f32 once (matches sklearn float32 split comparison bit-for-bit)
        let mut f32_feats = [0.0_f32; V4_FEATURE_COUNT];
        for (dst, &v) in f32_feats.iter_mut().zip(features.iter()) {
            *dst = if v.is_finite() { v as f32 } else { 0.0_f32 };
        }

        let inv_n = 1.0 / (self.rf_roots.len() as f64);
        let nodes = self.rf_nodes.as_slice();
        let leaves = self.rf_leaves.as_slice();
        let mut visited = [0u16; 64];

        for &root in &self.rf_roots {
            let mut idx = root as usize;
            let mut depth = 0usize;

            while let Some(&node) = nodes.get(idx) {
                if node.feature == LEAF_SENTINEL {
                    if let Some(leaf) = leaves.get(node.right_or_leaf as usize) {
                        let abuse_mass = 1.0 - leaf[0];
                        for (p, l) in probs.iter_mut().zip(leaf.iter()) {
                            *p += l * inv_n;
                        }
                        if depth > 0 {
                            let w_step = (abuse_mass.max(0.1)) * inv_n / (depth as f64);
                            for &f_idx in &visited[..depth] {
                                let fi = f_idx as usize;
                                if fi < V4_FEATURE_COUNT {
                                    feature_weights[fi] += w_step;
                                }
                            }
                        }
                    }
                    break;
                }
                let f = node.feature as usize;
                if depth < visited.len() {
                    visited[depth] = node.feature;
                }
                let val = f32_feats.get(f).copied().unwrap_or(0.0_f32);
                idx = if val <= node.thr {
                    node.left as usize
                } else {
                    node.right_or_leaf as usize
                };
                depth += 1;
                if depth >= 64 {
                    break;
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

pub fn softmax5(logits: &[f64; 5]) -> [f64; 5] {
    let max_l = logits.iter().copied().fold(f64::NEG_INFINITY, f64::max);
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

    #[test]
    fn evaluates_packed_rf_ensemble() {
        let json = r#"{
            "head": "network",
            "model_type": "rf",
            "trees": [
                {"nodes": [
                    {"f": 20, "thr": 3.0, "l": 1, "r": 2},
                    {"leaf": [0.95, 0.01, 0.02, 0.01, 0.01]},
                    {"leaf": [0.02, 0.02, 0.92, 0.02, 0.02]}
                ]}
            ]
        }"#;
        let ens = TreeEnsemble::from_json_str(json).unwrap();
        let mut benign = [0.0; V4_FEATURE_COUNT];
        benign[20] = 0.5;
        let p_b = ens.predict_v4(&benign);
        assert!(p_b.probs[0] > 0.9);

        let mut scan = [0.0; V4_FEATURE_COUNT];
        scan[20] = 15.0;
        let p_s = ens.predict_v4(&scan);
        assert!(p_s.probs[2] > 0.9);
        assert!(p_s.feature_weights[20] > 0.5);
    }

    #[test]
    fn evaluates_packed_lightgbm_gbdt_ensemble() {
        let json = r#"{
            "head": "network",
            "model_type": "gbdt",
            "init_scores": [0.0, 0.0, 0.0, 0.0, 0.0],
            "temperature": 1.0,
            "gbdt_trees": [
                {"cls": 0, "nodes": [
                    {"f": 20, "thr": 3.0, "l": 1, "r": 2, "dl": true},
                    {"v": 2.5},
                    {"v": -2.5}
                ]},
                {"cls": 2, "nodes": [
                    {"f": 20, "thr": 3.0, "l": 1, "r": 2, "dl": true},
                    {"v": -2.0},
                    {"v": 3.5}
                ]}
            ]
        }"#;
        let ens = TreeEnsemble::from_json_str(json).unwrap();
        let mut scan = [0.0; V4_FEATURE_COUNT];
        scan[20] = 12.0;
        let p = ens.predict_v4(&scan);
        assert!(
            p.probs[2] > 0.90,
            "expected scanner > 0.90, got {:?}",
            p.probs
        );
        assert!(p.feature_weights[20] > 0.0);
    }
}
