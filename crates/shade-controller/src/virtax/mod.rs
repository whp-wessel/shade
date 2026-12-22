pub mod live;
pub mod mock;

use std::time::Duration;

pub use live::LiveVirtaxClient;
pub use mock::MockVirtaxClient;
pub use shade_core::traits::{
    MachineInfo, NetAttachment, PointCapture, QUARANTINE_NETWORK_CIDR, QUARANTINE_NETWORK_NAME,
    ShadowBootRequest, ShadowBootResult, VirtaxControlPlane as VirtaxClient,
    build_quarantine_egress, verify_quarantine_egress_policy,
};

/// Default timeout for Virtax control-plane operations.
pub const DEFAULT_VIRTAX_TIMEOUT: Duration = Duration::from_secs(30);
