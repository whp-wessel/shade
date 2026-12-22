use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use shade_common::{
    EgressPolicy, EgressProtocol, EgressRuleSpec, LABEL_SHADE_CASE, LABEL_SHADE_PARENT,
    LABEL_SHADE_ROLE, LABEL_SHADE_ROLE_SHADOW, PortRangeSpec, Result, ShadeError, source_point_id,
};
use tokio::time::timeout;
use virtax::{Action, Arrival, Client, Egress, Net, Ports, Protocol, RemoveDisks, Rule};

use super::{
    DEFAULT_VIRTAX_TIMEOUT, MachineInfo, NetAttachment, PointCapture, ShadowBootRequest,
    ShadowBootResult, VirtaxClient, verify_quarantine_egress_policy,
};

/// Live Virtax control-plane client backed by the official `virtax` 0.1.16 Rust SDK.
/// Never exposes or invokes `MachineHandle::exec` or `MachineHandle::fs`.
#[derive(Clone)]
pub struct LiveVirtaxClient {
    client: Client,
    timeout_dur: Duration,
}

impl LiveVirtaxClient {
    pub async fn from_env() -> Result<Self> {
        let client = timeout(DEFAULT_VIRTAX_TIMEOUT, Client::from_env())
            .await
            .map_err(|_| ShadeError::Timeout("connecting to Virtax API".into()))?
            .map_err(|e| ShadeError::Virtax(e.to_string()))?;
        Ok(Self {
            client,
            timeout_dur: DEFAULT_VIRTAX_TIMEOUT,
        })
    }

    pub fn with_timeout(mut self, dur: Duration) -> Self {
        self.timeout_dur = dur;
        self
    }

    pub fn inner(&self) -> &Client {
        &self.client
    }
}

fn egress_from_virtax(e: &Egress) -> EgressPolicy {
    match e {
        Egress::Everything => EgressPolicy::Everything,
        Egress::Nothing => EgressPolicy::Nothing,
        Egress::Rules(rules) => EgressPolicy::Rules {
            rules: rules
                .iter()
                .map(|r| EgressRuleSpec {
                    allow: matches!(r.action, Action::Allow),
                    to_cidr: r.to.clone(),
                    protocol: r.protocol.and_then(|p| match p {
                        Protocol::Tcp => Some(EgressProtocol::Tcp),
                        Protocol::Udp => Some(EgressProtocol::Udp),
                        Protocol::Icmp => Some(EgressProtocol::Icmp),
                        _ => None,
                    }),
                    ports: r
                        .ports
                        .iter()
                        .map(|p| match *p {
                            Ports::One(port) => PortRangeSpec {
                                from: port,
                                to: port,
                            },
                            Ports::Span(from, to) => PortRangeSpec { from, to },
                        })
                        .collect(),
                })
                .collect(),
        },
    }
}

fn egress_to_virtax(p: &EgressPolicy) -> Egress {
    match p {
        EgressPolicy::Everything => Egress::Everything,
        EgressPolicy::Nothing => Egress::Nothing,
        EgressPolicy::Rules { rules } => Egress::Rules(
            rules
                .iter()
                .map(|r| {
                    let mut vr = if r.allow {
                        Rule::allow(r.to_cidr.clone())
                    } else {
                        Rule::deny(r.to_cidr.clone())
                    };
                    if let Some(proto) = r.protocol {
                        vr = vr.protocol(match proto {
                            EgressProtocol::Tcp => Protocol::Tcp,
                            EgressProtocol::Udp => Protocol::Udp,
                            EgressProtocol::Icmp => Protocol::Icmp,
                        });
                    }
                    for span in &r.ports {
                        vr = vr.ports(if span.from == span.to {
                            Ports::One(span.from)
                        } else {
                            Ports::Span(span.from, span.to)
                        });
                    }
                    vr
                })
                .collect(),
        ),
    }
}

fn machine_from_virtax(m: virtax::Machine) -> MachineInfo {
    let nets = m
        .shape
        .nets()
        .map(|n| NetAttachment {
            name: n.name.clone(),
            network_id: n.network.to_string(),
            address: n.address.clone().unwrap_or_default(),
            egress: egress_from_virtax(&n.egress),
        })
        .collect();
    let made_at = m.made.map(DateTime::<Utc>::from);
    MachineInfo {
        id: m.id.to_string(),
        name: m.name,
        worker: m
            .on
            .map(|w| w.to_string())
            .unwrap_or_else(|| "unplaced".into()),
        phase: format!("{:?}", m.phase).to_lowercase(),
        source_point_id: source_point_id(&m.labels, m.from.map(|p| p.to_string())),
        labels: m.labels,
        cpus: m.shape.cpus,
        memory_bytes: m.shape.memory.get(),
        nets,
        made_at,
    }
}

#[async_trait]
impl VirtaxClient for LiveVirtaxClient {
    async fn list_machines(&self) -> Result<Vec<MachineInfo>> {
        let machines = timeout(self.timeout_dur, self.client.machines().list())
            .await
            .map_err(|_| ShadeError::Timeout("list_machines".into()))?
            .map_err(|e| ShadeError::Virtax(e.to_string()))?;
        Ok(machines.into_iter().map(machine_from_virtax).collect())
    }

    async fn get_machine(&self, machine_id: &str) -> Result<MachineInfo> {
        let m = timeout(self.timeout_dur, self.client.machines().get(machine_id))
            .await
            .map_err(|_| ShadeError::Timeout(format!("get_machine({machine_id})")))?
            .map_err(|e| {
                let msg = e.to_string();
                let lower = msg.to_lowercase();
                if lower.contains("not found")
                    || lower.contains("no such")
                    || lower.contains("invalid")
                    || lower.contains("unknown machine")
                {
                    ShadeError::NotFound(format!("machine {machine_id}: {msg}"))
                } else {
                    ShadeError::Virtax(msg)
                }
            })?;
        Ok(machine_from_virtax(m))
    }

    async fn ensure_quarantine_network(&self, name: &str, cidr: &str) -> Result<String> {
        let existing = timeout(self.timeout_dur, self.client.networks().list())
            .await
            .map_err(|_| ShadeError::Timeout("list_networks".into()))?
            .map_err(|e| ShadeError::Virtax(e.to_string()))?;
        if let Some(net) = existing.into_iter().find(|n| n.name == name) {
            return Ok(net.id.to_string());
        }
        let created = timeout(
            self.timeout_dur,
            self.client.networks().create().name(name).range(cidr),
        )
        .await
        .map_err(|_| ShadeError::Timeout(format!("create_network({name})")))?
        .map_err(|e| ShadeError::Virtax(e.to_string()))?;
        Ok(created.id.to_string())
    }

    async fn capture_point(&self, machine_id: &str, point_name: &str) -> Result<PointCapture> {
        let t0 = Instant::now();
        let point = timeout(
            self.timeout_dur,
            self.client
                .machine(machine_id)
                .capture()
                .name(point_name)
                .wait(),
        )
        .await
        .map_err(|_| ShadeError::Timeout(format!("capture_point({machine_id})")))?
        .map_err(|e| ShadeError::Virtax(e.to_string()))?;

        let capture_latency_ms = t0.elapsed().as_millis() as u64;
        let boot_disk_id = point
            .disks
            .iter()
            .find(|d| d.name == "boot")
            .or_else(|| point.disks.first())
            .map(|d| d.disk.to_string())
            .ok_or_else(|| ShadeError::Virtax(format!("point {} has no disks", point.id)))?;

        Ok(PointCapture {
            point_id: point.id.to_string(),
            boot_disk_id,
            capture_latency_ms,
        })
    }

    async fn boot_shadow_clone(
        &self,
        req: ShadowBootRequest,
        allowed_sinkhole_cidr: Option<&str>,
    ) -> Result<ShadowBootResult> {
        // Hard invariant: never boot a shadow clone without verified deny-all-except-sinkhole egress.
        verify_quarantine_egress_policy(&req.quarantine_egress, allowed_sinkhole_cidr)?;

        let case_suffix = req.case_id.strip_prefix("case_").unwrap_or(&req.case_id);
        let short_id = &case_suffix[..12.min(case_suffix.len())];
        let copy_name = format!("shade-shadow-disk-{short_id}");
        let copied_disk = timeout(
            self.timeout_dur,
            self.client
                .disk(req.boot_disk_id.as_str())
                .copy()
                .name(&copy_name)
                .wait(),
        )
        .await
        .map_err(|_| ShadeError::Timeout("copy point boot disk".into()))?
        .map_err(|e| ShadeError::Virtax(e.to_string()))?;

        let t0 = Instant::now();
        let shadow_name = format!("shade-shadow-{short_id}");
        let net = Net::new(&req.net_name, req.quarantine_network_id.as_str())
            .egress(egress_to_virtax(&req.quarantine_egress));

        let arrival = match timeout(
            self.timeout_dur,
            self.client
                .machines()
                .create_from_point(req.point_id.as_str(), &copied_disk.id)
                .name(&shadow_name)
                .label(LABEL_SHADE_ROLE, LABEL_SHADE_ROLE_SHADOW)
                .label(LABEL_SHADE_PARENT, &req.parent_machine_id)
                .label(LABEL_SHADE_CASE, &req.case_id)
                .net(net)
                .wait(),
        )
        .await
        {
            Ok(Ok(arr)) => arr,
            Ok(Err(e)) => {
                // Guaranteed cleanup of cloned CoW disk on Virtax API boot error
                let _ = timeout(
                    Duration::from_secs(10),
                    self.client.disk(&copied_disk.id).remove(),
                )
                .await;
                return Err(ShadeError::Virtax(e.to_string()));
            }
            Err(_) => {
                // Guaranteed cleanup of cloned CoW disk on boot timeout
                let _ = timeout(
                    Duration::from_secs(10),
                    self.client.disk(&copied_disk.id).remove(),
                )
                .await;
                return Err(ShadeError::Timeout("boot shadow clone".into()));
            }
        };

        let boot_latency_ms = t0.elapsed().as_millis() as u64;
        let machine = match arrival {
            Arrival::Arrived(m) => m,
            other => {
                let _ = timeout(
                    Duration::from_secs(10),
                    self.client.disk(&copied_disk.id).remove(),
                )
                .await;
                return Err(ShadeError::Virtax(format!(
                    "shadow clone failed to arrive: {other:?}"
                )));
            }
        };

        let shadow_ip = machine
            .shape
            .nets()
            .next()
            .and_then(|n| n.address.clone())
            .unwrap_or_default();

        Ok(ShadowBootResult {
            shadow_machine_id: machine.id.to_string(),
            copied_disk_id: copied_disk.id.to_string(),
            shadow_ip,
            boot_latency_ms,
        })
    }

    async fn set_machine_egress(
        &self,
        machine_id: &str,
        net_name: &str,
        policy: EgressPolicy,
    ) -> Result<MachineInfo> {
        let updated = timeout(
            self.timeout_dur,
            self.client
                .machine(machine_id)
                .egress(net_name, egress_to_virtax(&policy)),
        )
        .await
        .map_err(|_| ShadeError::Timeout(format!("set_machine_egress({machine_id})")))?
        .map_err(|e| ShadeError::Virtax(e.to_string()))?;
        Ok(machine_from_virtax(updated))
    }

    async fn destroy_machine_and_disks(&self, machine_id: &str) -> Result<()> {
        // Force stop (ignore error if already stopped), then remove machine + all attached disks.
        let _ = timeout(
            self.timeout_dur,
            self.client.machine(machine_id).stop().force().wait(),
        )
        .await;

        timeout(
            self.timeout_dur,
            self.client
                .machine(machine_id)
                .remove()
                .disks(RemoveDisks::All),
        )
        .await
        .map_err(|_| ShadeError::Timeout(format!("remove_machine({machine_id})")))?
        .map_err(|e| ShadeError::Virtax(e.to_string()))?;
        Ok(())
    }

    async fn delete_point(&self, point_id: &str) -> Result<()> {
        timeout(self.timeout_dur, self.client.point(point_id).remove())
            .await
            .map_err(|_| ShadeError::Timeout(format!("delete_point({point_id})")))?
            .map_err(|e| ShadeError::Virtax(e.to_string()))?;
        Ok(())
    }
}
