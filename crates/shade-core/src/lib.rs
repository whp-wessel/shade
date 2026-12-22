//! `shade-core`: Embeddable, zero-inspection behavioral abuse engine for Virtax microVMs.
//!
//! Designed with zero HTTP (`axum`), SQLite (`rusqlite`), CLI (`clap`), or Virtax SDK
//! dependencies so it can be embedded directly inside `virtax-ctl` / `virtax-worker`
//! (via `cargo add shade-core`) or hosted by `shade-controller`.

pub mod classifier;
pub mod io;
pub mod policy;
pub mod shadow;
pub mod traits;
pub mod verdict;

pub use classifier::{ClassificationOutput, StatelessPrediction, TwoHeadClassifier};
pub use policy::{ContainmentProfileConfig, describe_egress_policy, select_containment_policy};
pub use shadow::{GuardrailConfig, ShadowGuardrails, ShadowOrchestrator, ShadowPermit};
pub use traits::{
    CaseStore, MachineInfo, NetAttachment, PointCapture, QUARANTINE_NETWORK_CIDR,
    QUARANTINE_NETWORK_NAME, ShadowBootRequest, ShadowBootResult, TelemetrySource,
    VirtaxControlPlane, build_quarantine_egress, verify_quarantine_egress_policy,
};
pub use verdict::{ShadowTelemetrySample, evaluate_early_exit, evaluate_shadow_verdict};
