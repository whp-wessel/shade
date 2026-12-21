use std::collections::{BTreeMap, HashMap};

use shade_common::{FEATURE_COUNT, FEATURE_NAMES};

/// Welford online mean & variance tracker per feature index.
#[derive(Debug, Clone)]
struct WelfordStats {
    count: u64,
    mean: [f64; FEATURE_COUNT],
    m2: [f64; FEATURE_COUNT],
}

impl WelfordStats {
    fn new() -> Self {
        Self {
            count: 0,
            mean: [0.0; FEATURE_COUNT],
            m2: [0.0; FEATURE_COUNT],
        }
    }

    fn update(&mut self, x: &[f64; FEATURE_COUNT]) {
        self.count = self.count.saturating_add(1);
        let n = self.count as f64;
        for i in 0..FEATURE_COUNT {
            let delta = x[i] - self.mean[i];
            self.mean[i] += delta / n;
            let delta2 = x[i] - self.mean[i];
            self.m2[i] += delta * delta2;
        }
    }

    fn stddevs(&self) -> [f64; FEATURE_COUNT] {
        let mut out = [1.0; FEATURE_COUNT];
        if self.count < 2 {
            return out;
        }
        let denom = (self.count - 1) as f64;
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = (self.m2[i] / denom).sqrt().max(1e-3);
        }
        out
    }
}

/// Template-aware per-`Point` sibling baseline normalizer (spec.md Section 5.2).
/// Maintains online Welford mean/variance across `GREEN` VMs sharing the same `source_point_id`,
/// falling back to the global/trained benign baseline when `< 3` sibling observations exist.
pub struct SiblingNormalizer {
    per_point: HashMap<String, WelfordStats>,
    global_green: WelfordStats,
    fallback_mean: [f64; FEATURE_COUNT],
    fallback_std: [f64; FEATURE_COUNT],
}

impl SiblingNormalizer {
    pub fn new(fallback_mean: [f64; FEATURE_COUNT], fallback_std: [f64; FEATURE_COUNT]) -> Self {
        Self {
            per_point: HashMap::new(),
            global_green: WelfordStats::new(),
            fallback_mean,
            fallback_std,
        }
    }

    /// Record a confirmed `GREEN` window into its `source_point_id` sibling pool + global pool.
    pub fn observe_green(&mut self, source_point_id: Option<&str>, x: &[f64; FEATURE_COUNT]) {
        self.global_green.update(x);
        if let Some(pid) = source_point_id {
            self.per_point
                .entry(pid.to_string())
                .or_insert_with(WelfordStats::new)
                .update(x);
        }
    }

    /// Returns `(template_drift_score, z_scores, baseline_means)`.
    /// `template_drift_score` is the capped mean absolute Z-score across the top-5 deviating features.
    pub fn score_drift(
        &self,
        source_point_id: Option<&str>,
        x: &[f64; FEATURE_COUNT],
    ) -> (f64, [f64; FEATURE_COUNT], [f64; FEATURE_COUNT]) {
        let (means, stds) = if let Some(pid) = source_point_id
            && let Some(st) = self.per_point.get(pid)
            && st.count >= 3
        {
            (st.mean, st.stddevs())
        } else if self.global_green.count >= 6 {
            (self.global_green.mean, self.global_green.stddevs())
        } else {
            (self.fallback_mean, self.fallback_std)
        };

        let mut z = [0.0_f64; FEATURE_COUNT];
        let mut abs_z = [0.0_f64; FEATURE_COUNT];
        for i in 0..FEATURE_COUNT {
            let s = stds[i].max(self.fallback_std[i] * 0.25).max(1e-3);
            let zi = ((x[i] - means[i]) / s).clamp(-10.0, 10.0);
            z[i] = zi;
            abs_z[i] = zi.abs();
        }

        abs_z.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
        let top5_mean = abs_z.iter().take(5).sum::<f64>() / 5.0;
        let drift_score = (top5_mean / 5.0).clamp(0.0, 1.0);
        (drift_score, z, means)
    }

    pub fn baseline_map(&self, source_point_id: Option<&str>) -> BTreeMap<String, f64> {
        let means = if let Some(pid) = source_point_id
            && let Some(st) = self.per_point.get(pid)
            && st.count >= 3
        {
            st.mean
        } else if self.global_green.count >= 6 {
            self.global_green.mean
        } else {
            self.fallback_mean
        };
        let mut map = BTreeMap::new();
        for (name, val) in FEATURE_NAMES.iter().zip(means.iter()) {
            map.insert((*name).to_string(), *val);
        }
        map
    }
}
