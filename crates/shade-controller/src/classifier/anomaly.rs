use shade_common::FEATURE_COUNT;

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
        // Smooth logistic mapping: normal sibling RMS Z ~ 0.5-1.2 -> < 0.35; strong multi-feature drift -> > 0.80
        let combined = 0.65 * rms_z + 0.35 * (max_abs / 2.5);
        let raw = 1.0 / (1.0 + (-1.35 * (combined - 2.4)).exp());
        raw.clamp(0.0, 1.0)
    }
}
