use std::time::Duration;

use clap::{Parser, Subcommand};
use shade_common::{
    ClusterStatusResponse, ContainRequest, EgressSnapshot, ForkTriggerResponse, MachineView,
    PolicyMode, ShadowCase, UpdatePolicyRequest,
};

#[derive(Parser, Debug)]
#[command(
    name = "shade-ctl",
    about = "Operator CLI for shade — Zero-Inspection Abuse Detection & Shadow-Fork Quarantine"
)]
struct Cli {
    /// Controller base URL
    #[arg(
        long,
        env = "SHADE_URL",
        default_value = "http://127.0.0.1:8080",
        global = true
    )]
    url: String,

    /// Emit raw JSON output
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Cluster health, policy mode, and live Zero-Inspection Privacy Counters
    Status,
    /// List tracked Virtax VMs and live Two-Head Fusion risk scores
    Machines,
    /// List recent Shadow-Fork verification cases
    Cases,
    /// Manually trigger a Shadow-Fork verification for a Virtax VM
    Fork { machine_id: String },
    /// Apply reversible Virtax egress quarantine to a VM
    Contain {
        machine_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Restore the exact original Virtax egress rules of a contained VM
    Restore { machine_id: String },
    /// Manage enforcement policy modes (observe | shadow_verify | auto_contain)
    Policy {
        #[command(subcommand)]
        action: PolicyCmd,
    },
    /// Export privacy-clean incident metadata bundle as JSON
    Export,
}

#[derive(Subcommand, Debug)]
enum PolicyCmd {
    Set {
        mode: PolicyMode,
        /// Optional Virtax label selector (e.g. tier=enterprise)
        #[arg(long)]
        label: Option<String>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let base = cli.url.trim_end_matches('/');
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;

    match cli.cmd {
        Command::Status => {
            let st: ClusterStatusResponse = http
                .get(format!("{base}/api/v1/status"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("SHADE CLUSTER STATUS: {}", st.status.to_uppercase());
                println!("  Policy Mode     : {}", st.policy_mode.as_str());
                println!("  Tracked VMs     : {}", st.tracked_machines);
                println!(
                    "  Active Shadows  : {} / {}",
                    st.active_shadow_forks, st.max_concurrent_shadows
                );
                println!("  Contained VMs   : {}", st.contained_machines);
                println!("  PMU Mode        : {}", st.pmu_mode);
                println!("  Uptime          : {}s", st.uptime_sec);
                println!(
                    "  Privacy Proof   : {} B Guest RAM | {} B Guest Disk | {} B L7 Payload | {} exec calls",
                    st.privacy.guest_ram_bytes_read,
                    st.privacy.guest_disk_bytes_read,
                    st.privacy.l7_payload_bytes_read,
                    st.privacy.in_guest_exec_calls,
                );
                println!(
                    "  Host Telemetry  : {} L3/L4 headers | {} KVM exits | {} windows",
                    st.privacy.l3_l4_headers_observed,
                    st.privacy.kvm_exits_counted,
                    st.privacy.feature_windows_processed,
                );
            }
        }
        Command::Machines => {
            let list: Vec<MachineView> = http
                .get(format!("{base}/api/v1/machines"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                println!(
                    "{:<24} {:<18} {:<10} {:<12} {:<7} {:<10} {:<15}",
                    "MACHINE ID", "NAME", "TIER", "CLASS", "CONF", "CONTAINED", "GUEST IP"
                );
                for m in list {
                    println!(
                        "{:<24} {:<18} {:<10} {:<12} {:>5.1}%  {:<10} {:<15}",
                        m.machine_id,
                        truncate(&m.name, 18),
                        m.risk_tier.as_str(),
                        m.predicted_class.as_str(),
                        m.confidence * 100.0,
                        if m.is_contained { "YES" } else { "no" },
                        m.guest_ip.as_deref().unwrap_or("-")
                    );
                }
            }
        }
        Command::Cases => {
            let list: Vec<ShadowCase> = http
                .get(format!("{base}/api/v1/cases"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                println!(
                    "{:<18} {:<18} {:<12} {:<20} {:<8} {:<8} {:<6}",
                    "CASE ID", "MACHINE", "PHASE", "VERDICT", "PT(ms)", "BOOT(ms)", "SYNs"
                );
                for c in list {
                    println!(
                        "{:<18} {:<18} {:<12} {:<20} {:<8} {:<8} {:<6}",
                        c.case_id,
                        truncate(&c.machine_name, 18),
                        format!("{:?}", c.phase),
                        format!("{:?}", c.verdict),
                        c.capture_latency_ms
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".into()),
                        c.boot_latency_ms
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".into()),
                        c.sinkhole_tcp_syns
                    );
                }
            }
        }
        Command::Fork { machine_id } => {
            let resp: ForkTriggerResponse = http
                .post(format!("{base}/api/v1/machines/{machine_id}/fork"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!(
                    "Triggered Shadow-Fork case {} for machine {} ({})",
                    resp.case_id, resp.machine_id, resp.status
                );
            }
        }
        Command::Contain { machine_id, reason } => {
            let snap: EgressSnapshot = http
                .post(format!("{base}/api/v1/machines/{machine_id}/contain"))
                .json(&ContainRequest {
                    reason,
                    ..Default::default()
                })
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "Contained machine {} (net {}): prior={:?} -> now={:?}",
                    snap.machine_id, snap.net_name, snap.prior_policy, snap.contained_policy
                );
            }
        }
        Command::Restore { machine_id } => {
            let snap: EgressSnapshot = http
                .post(format!("{base}/api/v1/machines/{machine_id}/restore"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "Restored original Virtax egress on {} (net {}): {:?}",
                    snap.machine_id, snap.net_name, snap.prior_policy
                );
            }
        }
        Command::Policy {
            action: PolicyCmd::Set { mode, label },
        } => {
            let st: ClusterStatusResponse = http
                .put(format!("{base}/api/v1/policy"))
                .json(&UpdatePolicyRequest {
                    mode,
                    label_selector: label.clone(),
                })
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!(
                    "Policy updated ({}): {}",
                    label.as_deref().unwrap_or("global"),
                    mode.as_str()
                );
            }
        }
        Command::Export => {
            let val: serde_json::Value = http
                .get(format!("{base}/api/v1/audit/export"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
    }
    Ok(())
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max.saturating_sub(1)])
    }
}
