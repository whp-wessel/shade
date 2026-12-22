//! `shade-core`: Embeddable, zero-inspection behavioral abuse engine for Virtax microVMs.
//!
//! Designed with zero HTTP, SQLite, or CLI dependencies so it can be embedded directly inside
//! `virtax-ctl` / `virtax-worker` (via `cargo add shade-core`) or driven by `shade-controller`.

pub mod classifier;
pub mod io;
pub mod policy;
pub mod traits;
pub mod verdict;

pub use classifier::{ClassificationOutput, StatelessPrediction, TwoHeadClassifier};
pub use policy::{ContainmentProfileConfig, describe_egress_policy, select_containment_policy};
pub use traits::{CaseStore, TelemetrySource, VirtaxControlPlane};
pub use verdict::{ShadowTelemetrySample, evaluate_early_exit, evaluate_shadow_verdict};
