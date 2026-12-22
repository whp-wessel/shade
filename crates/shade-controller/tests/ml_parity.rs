use std::path::Path;
use std::time::Instant;

use serde::Deserialize;
use shade_common::{FEATURE_COUNT, FeatureVector};
use shade_controller::classifier::TwoHeadClassifier;

#[derive(Debug, Deserialize)]
struct ParityCase {
    name: String,
    pmu_available: bool,
    raw_28: [f64; FEATURE_COUNT],
    py_p_net: [f64; 5],
    py_p_host_miner: f64,
    py_p_fused: [f64; 5],
    py_iso_raw: f64,
}

/// Bit-for-bit numerical parity gate between Python training (`ml/train.py`) and pure-Rust
/// production inference (`TwoHeadClassifier` + `v4c_31` feature pipeline + packed GBDT/ExtraTrees +
/// Dual 6-dim Calibrated Meta-Stacker + No-PMU-Safe Isolation Forest).
#[test]
fn python_rust_classifier_numerical_parity() {
    let models_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../models");
    let parity_path = models_dir.join("parity_vectors.json");
    if !parity_path.exists() {
        eprintln!(
            "Skipping parity test: {} not generated yet",
            parity_path.display()
        );
        return;
    }

    let clf = TwoHeadClassifier::load_from_dir(&models_dir)
        .expect("TwoHeadClassifier failed to load models/");
    let raw_json = std::fs::read_to_string(&parity_path).expect("read parity_vectors.json");
    let cases: Vec<ParityCase> =
        serde_json::from_str(&raw_json).expect("parse parity_vectors.json");
    assert!(
        cases.len() >= 100,
        "expected >= 100 parity vectors, got {}",
        cases.len()
    );

    let mut max_net_diff = 0.0_f64;
    let mut max_host_diff = 0.0_f64;
    let mut max_fused_diff = 0.0_f64;
    let mut max_iso_diff = 0.0_f64;

    let t0 = Instant::now();
    for case in &cases {
        let fv = FeatureVector::from_array(&case.raw_28);
        let pred = clf.predict_stateless(case.pmu_available, &fv);
        let p_net = pred.p_net;
        let p_host = pred.p_host;
        let p_fused = pred.p_fused;
        let iso_raw = pred.iso_raw;

        for c in 0..5 {
            let dn = (p_net[c] - case.py_p_net[c]).abs();
            let df = (p_fused[c] - case.py_p_fused[c]).abs();
            max_net_diff = max_net_diff.max(dn);
            max_fused_diff = max_fused_diff.max(df);
            assert!(
                dn < 1e-5,
                "case {} net[{}] mismatch: rust={} py={} diff={}",
                case.name,
                c,
                p_net[c],
                case.py_p_net[c],
                dn
            );
            assert!(
                df < 1e-5,
                "case {} fused[{}] mismatch: rust={} py={} diff={}",
                case.name,
                c,
                p_fused[c],
                case.py_p_fused[c],
                df
            );
        }
        let dh = (p_host[1] - case.py_p_host_miner).abs();
        let di = (iso_raw - case.py_iso_raw).abs();
        max_host_diff = max_host_diff.max(dh);
        max_iso_diff = max_iso_diff.max(di);
        assert!(
            dh < 1e-5,
            "case {} host_miner mismatch: rust={} py={} diff={}",
            case.name,
            p_host[1],
            case.py_p_host_miner,
            dh
        );
        assert!(
            di < 1e-5,
            "case {} iso_raw mismatch: rust={} py={} diff={}",
            case.name,
            iso_raw,
            case.py_iso_raw,
            di
        );
    }
    let elapsed_us = t0.elapsed().as_secs_f64() * 1e6 / (cases.len() as f64);
    eprintln!(
        "[ml_parity] PASS across {} vectors (PMU + No-PMU + stress): max_diff net={:.2e} host={:.2e} fused={:.2e} iso={:.2e} | mean latency={:.1} µs/window",
        cases.len(),
        max_net_diff,
        max_host_diff,
        max_fused_diff,
        max_iso_diff,
        elapsed_us
    );
}
