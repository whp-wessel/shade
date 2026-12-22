use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::Utc;
use shade_common::{
    EgressPolicy, LABEL_SHADE_CASE, LABEL_SHADE_PARENT, LABEL_SHADE_ROLE, LABEL_SHADE_ROLE_SHADOW,
    Result, ShadeError,
};
use uuid::Uuid;

use super::{
    MachineInfo, NetAttachment, PointCapture, ShadowBootRequest, ShadowBootResult, VirtaxClient,
    verify_quarantine_egress_policy,
};

#[derive(Debug, Default)]
struct MockState {
    machines: BTreeMap<String, MachineInfo>,
    networks: BTreeMap<String, (String, String)>, // name -> (id, cidr)
    points: BTreeMap<String, String>,             // point_id -> machine_id
    next_ip_octet: u8,
    pub captured_points_count: usize,
    pub booted_shadows_count: usize,
    pub destroyed_machines: Vec<String>,
    pub deleted_points: Vec<String>,
    pub egress_changes: Vec<(String, String, EgressPolicy)>,
    pub fail_egress_nets: std::collections::HashSet<String>,
}

/// Deterministic in-memory mock implementation of `VirtaxClient` for unit & integration tests.
#[derive(Debug, Clone, Default)]
pub struct MockVirtaxClient {
    state: Arc<Mutex<MockState>>,
}

impl MockVirtaxClient {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_machine(&self, info: MachineInfo) {
        let mut s = self.state.lock().expect("mock lock poisoned");
        s.machines.insert(info.id.clone(), info);
    }

    pub fn seed_production_vm(&self, id: &str, name: &str, ip: &str, point_id: Option<&str>) {
        self.insert_machine(MachineInfo {
            id: id.to_string(),
            name: name.to_string(),
            worker: "worker-0".to_string(),
            phase: "running".to_string(),
            labels: BTreeMap::new(),
            source_point_id: point_id.map(ToString::to_string),
            cpus: 2,
            memory_bytes: 512 * 1024 * 1024,
            nets: vec![NetAttachment {
                name: "eth0".to_string(),
                network_id: "net_prod".to_string(),
                address: ip.to_string(),
                egress: EgressPolicy::Everything,
            }],
            made_at: Some(Utc::now()),
        });
    }

    pub fn add_nic_to_vm(&self, id: &str, nic: NetAttachment) {
        let mut s = self.state.lock().expect("mock lock poisoned");
        if let Some(m) = s.machines.get_mut(id) {
            m.nets.push(nic);
        }
    }

    pub fn fail_egress_for_net(&self, net_name: &str) {
        let mut s = self.state.lock().expect("mock lock poisoned");
        s.fail_egress_nets.insert(net_name.to_string());
    }

    pub fn active_shadow_count(&self) -> usize {
        let s = self.state.lock().expect("mock lock poisoned");
        s.machines.values().filter(|m| m.is_shadow_clone()).count()
    }

    pub fn destroyed_machines(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("mock lock poisoned")
            .destroyed_machines
            .clone()
    }

    pub fn deleted_points(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("mock lock poisoned")
            .deleted_points
            .clone()
    }

    pub fn egress_changes(&self) -> Vec<(String, String, EgressPolicy)> {
        self.state
            .lock()
            .expect("mock lock poisoned")
            .egress_changes
            .clone()
    }
}

#[async_trait]
impl VirtaxClient for MockVirtaxClient {
    async fn list_machines(&self) -> Result<Vec<MachineInfo>> {
        let s = self.state.lock().expect("mock lock poisoned");
        Ok(s.machines.values().cloned().collect())
    }

    async fn get_machine(&self, machine_id: &str) -> Result<MachineInfo> {
        let s = self.state.lock().expect("mock lock poisoned");
        s.machines
            .get(machine_id)
            .cloned()
            .ok_or_else(|| ShadeError::NotFound(format!("machine {machine_id}")))
    }

    async fn ensure_quarantine_network(&self, name: &str, cidr: &str) -> Result<String> {
        let mut s = self.state.lock().expect("mock lock poisoned");
        if let Some((id, _)) = s.networks.get(name) {
            return Ok(id.clone());
        }
        let id = format!("net_mock_{}", &Uuid::new_v4().simple().to_string()[..12]);
        s.networks
            .insert(name.to_string(), (id.clone(), cidr.to_string()));
        Ok(id)
    }

    async fn capture_point(&self, machine_id: &str, _point_name: &str) -> Result<PointCapture> {
        let mut s = self.state.lock().expect("mock lock poisoned");
        if !s.machines.contains_key(machine_id) {
            return Err(ShadeError::NotFound(format!("machine {machine_id}")));
        }
        let suffix = &Uuid::new_v4().simple().to_string()[..12];
        let point_id = format!("pnt_mock_{suffix}");
        let boot_disk_id = format!("dsk_mock_{suffix}");
        s.points.insert(point_id.clone(), machine_id.to_string());
        s.captured_points_count += 1;
        Ok(PointCapture {
            point_id,
            boot_disk_id,
            capture_latency_ms: 95,
        })
    }

    async fn boot_shadow_clone(
        &self,
        req: ShadowBootRequest,
        allowed_sinkhole_cidr: Option<&str>,
    ) -> Result<ShadowBootResult> {
        verify_quarantine_egress_policy(&req.quarantine_egress, allowed_sinkhole_cidr)?;

        let mut s = self.state.lock().expect("mock lock poisoned");
        let suffix = &Uuid::new_v4().simple().to_string()[..12];
        let shadow_machine_id = format!("mch_shadow_{suffix}");
        let copied_disk_id = format!("dsk_shadow_{suffix}");
        s.next_ip_octet = s.next_ip_octet.wrapping_add(1).max(10);
        let shadow_ip = format!("10.70.254.{}", s.next_ip_octet);

        let mut labels = BTreeMap::new();
        labels.insert(
            LABEL_SHADE_ROLE.to_string(),
            LABEL_SHADE_ROLE_SHADOW.to_string(),
        );
        labels.insert(
            LABEL_SHADE_PARENT.to_string(),
            req.parent_machine_id.clone(),
        );
        labels.insert(LABEL_SHADE_CASE.to_string(), req.case_id.clone());

        let case_suffix = req.case_id.strip_prefix("case_").unwrap_or(&req.case_id);
        let short_id = &case_suffix[..12.min(case_suffix.len())];
        let info = MachineInfo {
            id: shadow_machine_id.clone(),
            name: format!("shade-shadow-{short_id}"),
            worker: "worker-0".to_string(),
            phase: "running".to_string(),
            labels,
            source_point_id: Some(req.point_id),
            cpus: 2,
            memory_bytes: 512 * 1024 * 1024,
            nets: vec![NetAttachment {
                name: req.net_name,
                network_id: req.quarantine_network_id,
                address: shadow_ip.clone(),
                egress: req.quarantine_egress,
            }],
            made_at: Some(Utc::now()),
        };
        s.machines.insert(shadow_machine_id.clone(), info);
        s.booted_shadows_count += 1;

        Ok(ShadowBootResult {
            shadow_machine_id,
            copied_disk_id,
            shadow_ip,
            boot_latency_ms: 88,
        })
    }

    async fn set_machine_egress(
        &self,
        machine_id: &str,
        net_name: &str,
        policy: EgressPolicy,
    ) -> Result<MachineInfo> {
        let mut s = self.state.lock().expect("mock lock poisoned");
        if s.fail_egress_nets.contains(net_name) {
            return Err(ShadeError::Virtax(format!(
                "injected Virtax API failure on {machine_id}:{net_name}"
            )));
        }
        let machine = s
            .machines
            .get_mut(machine_id)
            .ok_or_else(|| ShadeError::NotFound(format!("machine {machine_id}")))?;
        let net = machine
            .nets
            .iter_mut()
            .find(|n| n.name == net_name)
            .ok_or_else(|| ShadeError::NotFound(format!("net {net_name} on {machine_id}")))?;
        net.egress = policy.clone();
        let updated = machine.clone();
        s.egress_changes
            .push((machine_id.to_string(), net_name.to_string(), policy));
        Ok(updated)
    }

    async fn destroy_machine_and_disks(&self, machine_id: &str) -> Result<()> {
        let mut s = self.state.lock().expect("mock lock poisoned");
        s.machines.remove(machine_id);
        s.destroyed_machines.push(machine_id.to_string());
        Ok(())
    }

    async fn delete_point(&self, point_id: &str) -> Result<()> {
        let mut s = self.state.lock().expect("mock lock poisoned");
        s.points.remove(point_id);
        s.deleted_points.push(point_id.to_string());
        Ok(())
    }
}
