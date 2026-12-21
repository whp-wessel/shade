use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use serde::Deserialize;
use shade_common::{
    FEATURE_COUNT, FEATURE_NAMES, FeatureAttribution, FeatureVector, NET_FEATURE_INDICES, Result,
    RiskTier, ShadeError, ThreatClass, TwoHeadScores,
};

use super::anomaly::AnomalyScorer;
use super::normalizer::SiblingNormalizer;
use super::tree::TreeEnsemble;

#[derive(Debug, Clone, Deserialize)]
pub struct FusionConfig {
    pub fusion_weights: BTreeMap<String, [f64; 2]>,
    pub amber_threshold: f64,
    pub red_threshold: f64,
    pub disagreement_threshold: f64,
    pub anomaly_threshold: f64,
    pub benign_baseline_mean: Vec<f64>,
    pub benign_baseline_std: Vec<f64>,
}

impl Default for FusionConfig {
    fn default() -> Self {
        let mut w = BTreeMap::new();
        w.insert("benign".into(), [0.50, 0.50]);
        w.insert("cryptominer".into(), [0.20, 0.80]);
        w.insert("net_scanner".into(), [0.90, 0.10]);
        w.insert("c2_beacon".into(), [0.85, 0.15]);
        w.insert("data_exfil".into(), [0.90, 0.10]);
        Self {
            fusion_weights: w,
            amber_threshold: 0.50,
            red_threshold: 0.90,
            disagreement_threshold: 0.45,
            anomaly_threshold: 0.80,
            benign_baseline_mean: vec![0.0; FEATURE_COUNT],
            benign_baseline_std: vec![1.0; FEATURE_COUNT],
        }
    }
}

#[derive(Debug, Default)]
struct HysteresisState {
    consec_amber: u32,
    consec_red: u32,
    consec_anomaly: u32,
    consec_disagreement: u32,
    consec_green: u32,
    current_tier: Option<RiskTier>,
}

#[derive(Debug, Clone)]
pub struct ClassificationOutput {
    pub scores: TwoHeadScores,
    pub risk_tier: RiskTier,
    pub trigger_shadow_fork: bool,
    pub trigger_reason: Option<String>,
    pub top_attributions: Vec<FeatureAttribution>,
    pub baseline_means: BTreeMap<String, f64>,
}

/// Two-Head Fusion Classification Engine (spec.md Section 5.3):
///   - Network Head (`model_net.json`, trained on Public PCAPs + Virtax live captures)
///   - Host-Physics Head (`model_host_pmu.json` / `model_host_nopmu.json`, trained on Virtax KVM/PMU)
///   - Template-Aware Per-`Point` Sibling Normalizer + Anomaly Scorer
///   - Head-Disagreement Escalation + Anti-Flapping Hysteresis
pub struct TwoHeadClassifier {
    model_net: Option<TreeEnsemble>,
    model_host_pmu: Option<TreeEnsemble>,
    model_host_nopmu: Option<TreeEnsemble>,
    config: FusionConfig,
    normalizer: SiblingNormalizer,
    hysteresis: HashMap<String, HysteresisState>,
}

impl TwoHeadClassifier {
    pub fn load_from_dir<P: AsRef<Path>>(models_dir: P) -> Result<Self> {
        let dir = models_dir.as_ref();
        let cfg_path = dir.join("fusion_config.json");
        let config: FusionConfig = if cfg_path.exists() {
            let raw = std::fs::read_to_string(&cfg_path)
                .map_err(|e| ShadeError::Classifier(format!("read fusion_config: {e}")))?;
            serde_json::from_str(&raw)
                .map_err(|e| ShadeError::Classifier(format!("parse fusion_config: {e}")))?
        } else {
            FusionConfig::default()
        };

        let model_net = load_optional(&dir.join("model_net.json"));
        let model_host_pmu = load_optional(&dir.join("model_host_pmu.json"));
        let model_host_nopmu = load_optional(&dir.join("model_host_nopmu.json"));

        let mut f_mean = [0.0; FEATURE_COUNT];
        let mut f_std = [1.0; FEATURE_COUNT];
        for (i, v) in config
            .benign_baseline_mean
            .iter()
            .take(FEATURE_COUNT)
            .enumerate()
        {
            f_mean[i] = *v;
        }
        for (i, v) in config
            .benign_baseline_std
            .iter()
            .take(FEATURE_COUNT)
            .enumerate()
        {
            f_std[i] = v.max(1e-3);
        }

        tracing::info!(
            net_loaded = model_net.is_some(),
            host_pmu_loaded = model_host_pmu.is_some(),
            host_nopmu_loaded = model_host_nopmu.is_some(),
            "initialized Two-Head Fusion classifier"
        );

        Ok(Self {
            model_net,
            model_host_pmu,
            model_host_nopmu,
            config,
            normalizer: SiblingNormalizer::new(f_mean, f_std),
            hysteresis: HashMap::new(),
        })
    }

    /// Evaluate one 10-second feature window for a production VM.
    pub fn evaluate(
        &mut self,
        machine_id: &str,
        source_point_id: Option<&str>,
        pmu_available: bool,
        fv: &FeatureVector,
    ) -> ClassificationOutput {
        let arr = fv.to_array();

        // 1. Network Head inference (or physics heuristic fallback if models haven't been trained yet)
        let (p_net, net_w) = match &self.model_net {
            Some(m) => {
                let pred = m.predict(&arr);
                (pred.probs, pred.feature_weights)
            }
            None => heuristic_net_fallback(fv),
        };

        // 2. Host-Physics Head inference (auto-select PMU vs No-PMU model)
        let (host_model, pmu_used) = if pmu_available && self.model_host_pmu.is_some() {
            (self.model_host_pmu.as_ref(), true)
        } else {
            (self.model_host_nopmu.as_ref(), false)
        };
        let (p_host, host_w) = match host_model {
            Some(m) => {
                let pred = m.predict(&arr);
                (pred.probs, pred.feature_weights)
            }
            None => heuristic_host_fallback(fv, pmu_available),
        };

        // 3. Per-Point sibling normalization & anomaly scoring
        let (template_drift_score, z_scores, baseline_arr) =
            self.normalizer.score_drift(source_point_id, &arr);
        let anomaly_score = AnomalyScorer::score(&z_scores, pmu_available);

        // 4. Class-aware Two-Head Fusion
        let mut p_fused = [0.0_f64; 5];
        for cls in ThreatClass::ALL {
            let idx = cls.index();
            let [wn, wh] = self
                .config
                .fusion_weights
                .get(cls.as_str())
                .copied()
                .unwrap_or([0.5, 0.5]);
            p_fused[idx] = wn * p_net[idx] + wh * p_host[idx];
        }
        let sum: f64 = p_fused.iter().sum();
        if sum > 1e-9 {
            for p in &mut p_fused {
                *p /= sum;
            }
        } else {
            p_fused[0] = 1.0;
        }

        // Predicted class & abuse confidence
        let (best_idx, best_prob) = p_fused
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(i, &p)| (i, p))
            .unwrap_or((0, 1.0));
        let predicted_class = ThreatClass::from_index(best_idx).unwrap_or(ThreatClass::Benign);

        let max_abuse_prob = p_fused[1..]
            .iter()
            .copied()
            .fold(0.0_f64, f64::max);

        // Head disagreement: |P_net(abuse) - P_host(abuse)|
        let net_abuse = 1.0 - p_net[0];
        let host_abuse = 1.0 - p_host[0];
        let head_disagreement = (net_abuse - host_abuse).abs();

        // 5. Hysteresis state update (2 consecutive 10s windows for AMBER, 3 for RED)
        let h = self.hysteresis.entry(machine_id.to_string()).or_default();
        if max_abuse_prob >= self.config.red_threshold {
            h.consec_red += 1;
            h.consec_amber += 1;
            h.consec_green = 0;
        } else if max_abuse_prob >= self.config.amber_threshold {
            h.consec_amber += 1;
            h.consec_red = 0;
            h.consec_green = 0;
        } else {
            h.consec_red = 0;
            h.consec_amber = 0;
            h.consec_green += 1;
        }

        if anomaly_score >= self.config.anomaly_threshold {
            h.consec_anomaly += 1;
        } else {
            h.consec_anomaly = 0;
        }

        if head_disagreement >= self.config.disagreement_threshold
            && (net_abuse >= 0.55 || host_abuse >= 0.55)
        {
            h.consec_disagreement += 1;
        } else {
            h.consec_disagreement = 0;
        }

        let (risk_tier, trigger_shadow_fork, trigger_reason) = if h.consec_red >= 3 {
            (
                RiskTier::Red,
                true,
                Some(format!(
                    "High-confidence {} ({:.0}% fused across 3 windows)",
                    predicted_class,
                    max_abuse_prob * 100.0
                )),
            )
        } else if h.consec_amber >= 2 {
            (
                RiskTier::Amber,
                true,
                Some(format!(
                    "Suspected {} ({:.0}% fused across 2 windows)",
                    predicted_class,
                    max_abuse_prob * 100.0
                )),
            )
        } else if h.consec_disagreement >= 2 {
            (
                RiskTier::Amber,
                true,
                Some(format!(
                    "Two-Head disagreement ({:.0}% net vs {:.0}% host) — escalating to Shadow-Fork",
                    net_abuse * 100.0,
                    host_abuse * 100.0
                )),
            )
        } else if h.consec_anomaly >= 3 {
            (
                RiskTier::Amber,
                true,
                Some(format!(
                    "Sustained template drift anomaly ({:.0}%)",
                    anomaly_score * 100.0
                )),
            )
        } else if h.consec_green >= 2 {
            (RiskTier::Green, false, None)
        } else {
            (h.current_tier.unwrap_or(RiskTier::Green), false, None)
        };
        h.current_tier = Some(risk_tier);

        // Feed confirmed GREEN windows into per-Point sibling baseline
        if risk_tier == RiskTier::Green && max_abuse_prob < 0.25 && anomaly_score < 0.55 {
            self.normalizer.observe_green(source_point_id, &arr);
        }

        // 6. Top-3 explainability attributions combining tree path weight & Z-score deviation
        let mut contribs: Vec<(usize, f64, &str)> = (0..FEATURE_COUNT)
            .filter(|&i| pmu_used || !(8..=10).contains(&i))
            .map(|i| {
                let is_net = NET_FEATURE_INDICES.contains(&i);
                let head = if is_net { "network" } else { "host_physics" };
                let tree_w = if is_net { net_w[i] } else { host_w[i] };
                let score = tree_w * (1.0 + z_scores[i].abs().min(6.0)) + 0.05 * z_scores[i].abs();
                (i, score, head)
            })
            .collect();
        contribs.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

        let top_attributions: Vec<FeatureAttribution> = contribs
            .into_iter()
            .take(3)
            .map(|(idx, score, head)| FeatureAttribution {
                feature: FEATURE_NAMES[idx].to_string(),
                value: arr[idx],
                baseline_mean: baseline_arr[idx],
                z_score: z_scores[idx],
                contribution: score,
                head: head.to_string(),
            })
            .collect();

        let scores = TwoHeadScores {
            p_net,
            p_host,
            p_fused,
            predicted_class,
            confidence: best_prob,
            max_abuse_prob,
            head_disagreement,
            anomaly_score,
            template_drift_score,
            pmu_used,
        };

        ClassificationOutput {
            scores,
            risk_tier,
            trigger_shadow_fork,
            trigger_reason,
            top_attributions,
            baseline_means: self.normalizer.baseline_map(source_point_id),
        }
    }

    pub fn clear_hysteresis(&mut self, machine_id: &str) {
        self.hysteresis.remove(machine_id);
    }
}

fn load_optional(path: &Path) -> Option<TreeEnsemble> {
    if !path.exists() {
        return None;
    }
    match TreeEnsemble::load(path) {
        Ok(m) => Some(m),
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "failed to load tree model");
            None
        }
    }
}

/// Safe deterministic physics fallback when JSON models are absent (e.g. unit tests before `ml/train.py`).
fn heuristic_net_fallback(fv: &FeatureVector) -> ([f64; 5], [f64; FEATURE_COUNT]) {
    let mut p = [0.85, 0.03, 0.04, 0.04, 0.04];
    let mut w = [0.0; FEATURE_COUNT];
    if fv.net_syn_ack_ratio > 4.0 && fv.net_unique_dst_ports_10s >= 12.0 {
        p = [0.05, 0.02, 0.88, 0.03, 0.02];
        w[21] = 0.6;
        w[20] = 0.4;
    } else if fv.net_iat_cv_60s < 0.25 && fv.net_pkt_size_mean_egress > 40.0 && fv.net_pkt_size_mean_egress < 350.0 {
        p = [0.08, 0.05, 0.02, 0.82, 0.03];
        w[25] = 0.6;
        w[23] = 0.4;
    } else if fv.net_egress_ingress_ratio > 8.0 && fv.net_egress_bps > 100_000.0 {
        p = [0.06, 0.02, 0.02, 0.02, 0.88];
        w[17] = 0.6;
        w[15] = 0.4;
    } else if fv.net_long_lived_low_bw_flows >= 1.0 && fv.net_pkt_size_mean_egress < 300.0 {
        p = [0.15, 0.72, 0.03, 0.08, 0.02];
        w[27] = 0.6;
        w[23] = 0.4;
    }
    (p, w)
}

fn heuristic_host_fallback(
    fv: &FeatureVector,
    _pmu_available: bool,
) -> ([f64; 5], [f64; FEATURE_COUNT]) {
    let mut p = [0.88, 0.03, 0.03, 0.03, 0.03];
    let mut w = [0.0; FEATURE_COUNT];
    if fv.cpu_util_mean_10s > 0.75
        && fv.cpu_util_stddev_10s < 0.06
        && fv.kvm_hlt_ratio < 0.05
        && fv.disk_write_bps < 50_000.0
    {
        p = [0.08, 0.86, 0.02, 0.02, 0.02];
        w[0] = 0.4;
        w[1] = 0.3;
        w[5] = 0.3;
    }
    (p, w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hysteresis_requires_two_windows_before_amber_and_flags_scanner() {
        let mut clf = TwoHeadClassifier::load_from_dir(Path::new("/nonexistent")).unwrap();
        let scanner = FeatureVector {
            net_syn_ack_ratio: 18.0,
            net_unique_dst_ports_10s: 120.0,
            net_unique_dst_ips_10s: 15.0,
            ..Default::default()
        };
        let r1 = clf.evaluate("mch_scan", None, true, &scanner);
        assert_eq!(r1.risk_tier, RiskTier::Green, "first window must not flap");
        assert!(!r1.trigger_shadow_fork);

        let r2 = clf.evaluate("mch_scan", None, true, &scanner);
        assert_eq!(r2.risk_tier, RiskTier::Amber);
        assert!(r2.trigger_shadow_fork);
        assert_eq!(r2.scores.predicted_class, ThreatClass::NetScanner);
        assert_eq!(r2.top_attributions.len(), 3);
    }
}
