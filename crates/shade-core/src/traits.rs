use async_trait::async_trait;
use shade_common::{
    EgressPolicy, FeatureIngestBatch, Result, ShadowCase, ThreatClass, VmFeatureWindow,
};

/// Embeddable telemetry source abstraction (implemented by `shade-agent` standalone or
/// natively inside `virtax-worker` without `/proc` scraping).
#[async_trait]
pub trait TelemetrySource: Send + Sync {
    async fn next_batch(&mut self) -> Result<Option<FeatureIngestBatch>>;
}

/// Embeddable Virtax control-plane abstraction for upstream integration.
/// Enforces zero-inspection by design: NEVER exposes `exec` or `fs` APIs.
#[async_trait]
pub trait VirtaxControlPlane: Send + Sync {
    async fn capture_live_point(
        &self,
        machine_id: &str,
        name: &str,
    ) -> Result<(String, String, u64)>;
    async fn set_egress(
        &self,
        machine_id: &str,
        net_name: &str,
        policy: EgressPolicy,
    ) -> Result<()>;
    async fn destroy_shadow(&self, shadow_machine_id: &str) -> Result<()>;
    async fn delete_point(&self, point_id: &str) -> Result<()>;
}

/// Embeddable persistence boundary for Shadow-Fork cases and telemetry windows.
pub trait CaseStore: Send + Sync {
    fn save_case(&self, case: &ShadowCase) -> Result<()>;
    fn get_case(&self, case_id: &str) -> Result<Option<ShadowCase>>;
    fn record_window_hook(&self, _win: &VmFeatureWindow, _pred: ThreatClass) {}
}
