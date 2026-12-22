use std::path::Path;

use serde::Deserialize;
use shade_common::{Result, ShadeError};

use super::tree::softmax5;

/// Single calibrated multinomial linear meta-stacker head (6-dim compact Bayes logit schema).
#[derive(Debug, Clone, Deserialize)]
pub struct LinearMetaHead {
    pub meta_dim: usize,
    #[serde(default)]
    pub mean: Vec<f64>,
    #[serde(default)]
    pub std: Vec<f64>,
    pub weights: [Vec<f64>; 5],
    pub bias: [f64; 5],
    #[serde(default = "default_one")]
    pub temperature: f64,
}

fn default_one() -> f64 {
    1.0
}

impl LinearMetaHead {
    pub fn predict_probs(&self, meta_x: &[f64]) -> [f64; 5] {
        let mut logits = self.bias;
        for c in 0..5 {
            let w = &self.weights[c];
            let mut dot = 0.0_f64;
            for (i, &wi) in w.iter().enumerate() {
                let raw_x = meta_x.get(i).copied().unwrap_or(0.0);
                let x = if raw_x.is_finite() { raw_x } else { 0.0 };
                let x_norm = if i < self.mean.len() && i < self.std.len() {
                    let s = self.std[i].max(1e-6);
                    (x - self.mean[i]) / s
                } else {
                    x
                };
                dot += wi * x_norm;
            }
            logits[c] += dot;
        }
        let temp = self.temperature.max(1e-4);
        let scaled = [
            logits[0] / temp,
            logits[1] / temp,
            logits[2] / temp,
            logits[3] / temp,
            logits[4] / temp,
        ];
        softmax5(&scaled)
    }
}

/// Dual PMU / No-PMU Calibrated Stacking Meta-Learner loaded from `models/meta_fusion.json`.
/// Combines Dual Network Heads (`net_lgb_weight * P_net_gbdt + (1 - net_lgb_weight) * P_net_et`)
/// and the Binary Specialist Host-Physics Head (`P_host_miner`) via separate strictly nested-OOF
/// 6-dim Bayes logit stackers with independent `T_pmu` and `T_nopmu` calibration temperatures.
#[derive(Debug, Clone, Deserialize)]
pub struct MetaFusionModel {
    #[serde(default = "default_schema")]
    pub schema: String,
    #[serde(default = "default_net_w")]
    pub net_lgb_weight: f64,
    #[serde(default = "default_eps")]
    pub clip_eps: f64,
    pub pmu: LinearMetaHead,
    pub nopmu: LinearMetaHead,
}

fn default_schema() -> String {
    "v4b_dual_6dim".to_string()
}
fn default_net_w() -> f64 {
    0.50
}
fn default_eps() -> f64 {
    1e-3
}

impl MetaFusionModel {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            ShadeError::Classifier(format!("read meta_fusion {}: {e}", path.as_ref().display()))
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            ShadeError::Classifier(format!("parse meta_fusion {}: {e}", path.as_ref().display()))
        })
    }

    pub fn predict_fused(&self, p_net: &[f64; 5], p_host_miner: f64, pmu_used: bool) -> [f64; 5] {
        let meta_x = build_compact_meta_x(p_net, p_host_miner, self.clip_eps);
        if pmu_used {
            self.pmu.predict_probs(&meta_x)
        } else {
            self.nopmu.predict_probs(&meta_x)
        }
    }
}

/// Exact 6-dim non-collinear Bayes logit vector matching `ml/run_pass2.py::make_compact_meta_x`:
///   `[centered_clipped_log(p_net)[0..5], clipped_logit(p_host_miner)]`
pub fn build_compact_meta_x(p_net: &[f64; 5], p_host_miner: f64, eps: f64) -> [f64; 6] {
    let lo = eps.clamp(1e-7, 0.1);
    let hi = 1.0 - lo;
    let mut ln = [0.0_f64; 5];
    let mut sum = 0.0_f64;
    for c in 0..5 {
        let v = p_net[c].clamp(lo, hi).ln();
        ln[c] = v;
        sum += v;
    }
    let mean = sum / 5.0;
    let ph = p_host_miner.clamp(lo, hi);
    let lh = (ph / (1.0 - ph)).ln();
    [
        ln[0] - mean,
        ln[1] - mean,
        ln[2] - mean,
        ln[3] - mean,
        ln[4] - mean,
        lh,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_fusion_computes_calibrated_softmax() {
        let head = LinearMetaHead {
            meta_dim: 6,
            mean: vec![0.0; 6],
            std: vec![1.0; 6],
            weights: [
                vec![1.0, 0.0, 0.0, 0.0, 0.0, -1.5],
                vec![0.0, 1.0, 0.0, 0.0, 0.0, 2.0],
                vec![0.0, 0.0, 1.0, 0.0, 0.0, 0.0],
                vec![0.0, 0.0, 0.0, 1.0, 0.0, 0.0],
                vec![0.0, 0.0, 0.0, 0.0, 1.0, 0.0],
            ],
            bias: [0.0; 5],
            temperature: 1.0,
        };
        let model = MetaFusionModel {
            schema: "v4b_dual_6dim".into(),
            net_lgb_weight: 0.5,
            clip_eps: 1e-3,
            pmu: head.clone(),
            nopmu: head,
        };
        let p = model.predict_fused(&[0.85, 0.05, 0.03, 0.04, 0.03], 0.96, true);
        assert!(p[1] > 0.7, "expected host miner specialist to fire, got {p:?}");
        let sum: f64 = p.iter().sum();
        assert!((sum - 1.0).abs() < 1e-9);
    }
}
