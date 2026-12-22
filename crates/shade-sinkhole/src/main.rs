mod dns;
mod nat;
mod tarpit;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use shade_common::{SinkholeEvent, SinkholeIngestBatch};
use tokio::sync::{Semaphore, mpsc};
use tracing_subscriber::EnvFilter;

use crate::nat::ShadowNatLookup;

const MAX_CONCURRENT_TARPIT_CONNS: usize = 512;
const MAX_CONCURRENT_TCP_DNS_CONNS: usize = 128;

#[derive(Parser, Debug)]
#[command(
    name = "shade-sinkhole",
    about = "Isolated quarantine Honey-Sinkhole (Fake DNS + Transparent Catch-All TCP Tarpit, zero L7 logging)"
)]
struct Args {
    /// Controller base URL to stream SinkholeEvents to
    #[arg(
        long,
        env = "SHADE_CONTROLLER_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    controller_url: String,

    /// Optional Bearer token for controller ingest authentication
    #[arg(long, env = "SHADE_INGEST_KEY")]
    ingest_key: Option<String>,

    /// Sinkhole bind IP address (default RFC-2544 non-routable sinkhole IP on shade-sk1)
    #[arg(long, env = "SHADE_SINKHOLE_BIND", default_value = "198.18.254.1")]
    bind_ip: IpAddr,

    /// Automatically create/configure the isolated shade-sk0 <-> shade-sk1 veth pair on Linux
    #[arg(long, env = "SHADE_SINKHOLE_SETUP_VETH", default_value_t = true)]
    setup_veth: bool,

    /// DNS sinkhole port (UDP + TCP)
    #[arg(long, env = "SHADE_SINKHOLE_DNS_PORT", default_value_t = 5353)]
    dns_port: u16,

    /// Transparent catch-all TCP tarpit port (receives ALL shadow TCP ports via shadow-only eBPF DNAT)
    #[arg(long, env = "SHADE_SINKHOLE_TCP_PORT", default_value_t = 19443)]
    tarpit_catchall_port: u16,

    /// Path to pinned eBPF SHADOW_NAT map for original dst_port & dst_ip_hash recovery
    #[arg(
        long,
        env = "SHADE_SHADOW_NAT_PIN",
        default_value = "/sys/fs/bpf/shade/SHADOW_NAT"
    )]
    nat_map_pin: PathBuf,

    /// Synthetic IPv4 returned by the DNS sinkhole for all A queries
    #[arg(
        long,
        env = "SHADE_SINKHOLE_SYNTHETIC_IP",
        default_value = "10.70.254.129"
    )]
    synthetic_ip: Ipv4Addr,

    /// Optional extra direct TCP tarpit ports (legacy direct-dial fallback)
    #[arg(long, env = "SHADE_SINKHOLE_TCP_PORTS", default_value = "")]
    tcp_ports: String,

    /// Seconds to hold open accepted TCP tarpit connections
    #[arg(long, default_value_t = 15)]
    tarpit_hold_sec: u64,

    /// Sinkhole instance identifier
    #[arg(long, default_value = "sinkhole-0")]
    sinkhole_id: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,shade=debug")),
        )
        .init();

    let args = Args::parse();
    raise_nofile_limit(65_536);
    if args.setup_veth
        && let IpAddr::V4(v4) = args.bind_ip
        && !v4.is_loopback()
        && !v4.is_unspecified()
        && let Err(err) = ensure_sinkhole_veth(v4)
    {
        tracing::warn!(error = %err, ip = %v4, "failed to configure shade-sk0/shade-sk1 veth (continuing)");
    }

    let (tx, mut rx) = mpsc::channel::<SinkholeEvent>(8192);
    let nat = ShadowNatLookup::new(args.nat_map_pin.clone());
    let tarpit_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TARPIT_CONNS));
    let tcp_dns_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_DNS_CONNS));

    // Spawn DNS UDP & TCP sinkhole responders
    let dns_addr = SocketAddr::new(args.bind_ip, args.dns_port);
    {
        let tx_u = tx.clone();
        let nat_u = nat.clone();
        let ip = args.synthetic_ip;
        tokio::spawn(async move {
            if let Err(err) = dns::run_udp_dns_sinkhole(dns_addr, ip, nat_u, tx_u).await {
                tracing::warn!(error = %err, addr = %dns_addr, "UDP DNS sinkhole exited");
            }
        });
    }
    {
        let tx_t = tx.clone();
        let nat_t = nat.clone();
        let sem_t = tcp_dns_sem.clone();
        let ip = args.synthetic_ip;
        tokio::spawn(async move {
            if let Err(err) = dns::run_tcp_dns_sinkhole(dns_addr, ip, sem_t, nat_t, tx_t).await {
                tracing::warn!(error = %err, addr = %dns_addr, "TCP DNS sinkhole exited");
            }
        });
    }

    // Spawn transparent catch-all TCP tarpit listener (handles ANY destination port!)
    {
        let tx_c = tx.clone();
        let nat_c = nat.clone();
        let sem_c = tarpit_sem.clone();
        let bind_ip = args.bind_ip;
        let port = args.tarpit_catchall_port;
        let hold = args.tarpit_hold_sec;
        tokio::spawn(async move {
            if let Err(err) =
                tarpit::run_tcp_tarpit_port(bind_ip, port, hold, sem_c, nat_c, tx_c).await
            {
                tracing::warn!(error = %err, port, "catch-all TCP tarpit listener exited");
            }
        });
    }

    // Spawn any optional direct extra TCP tarpit ports
    for p_str in args.tcp_ports.split(',') {
        let Ok(port) = p_str.trim().parse::<u16>() else {
            continue;
        };
        if port == args.tarpit_catchall_port {
            continue;
        }
        let tx_p = tx.clone();
        let nat_p = nat.clone();
        let sem_p = tarpit_sem.clone();
        let bind_ip = args.bind_ip;
        let hold = args.tarpit_hold_sec;
        tokio::spawn(async move {
            if let Err(err) =
                tarpit::run_tcp_tarpit_port(bind_ip, port, hold, sem_p, nat_p, tx_p).await
            {
                tracing::warn!(error = %err, port, "TCP tarpit listener exited");
            }
        });
    }

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()?;
    let ingest_url = format!(
        "{}/api/v1/ingest/sinkhole",
        args.controller_url.trim_end_matches('/')
    );
    tracing::info!(
        id = %args.sinkhole_id,
        bind = %args.bind_ip,
        dns_port = args.dns_port,
        catchall_tcp_port = args.tarpit_catchall_port,
        ingest_url = %ingest_url,
        "shade-sinkhole active (transparent zero-payload detonation chamber)"
    );

    let mut flush_interval = tokio::time::interval(Duration::from_secs(1));
    let mut batch: Vec<SinkholeEvent> = Vec::new();

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("shade-sinkhole shutting down cleanly");
                break;
            }
            Some(ev) = rx.recv() => {
                batch.push(ev);
                if batch.len() >= 128 {
                    flush_events(&http, &ingest_url, args.ingest_key.as_deref(), &args.sinkhole_id, &mut batch).await;
                }
            }
            _ = flush_interval.tick() => {
                if !batch.is_empty() {
                    flush_events(&http, &ingest_url, args.ingest_key.as_deref(), &args.sinkhole_id, &mut batch).await;
                }
            }
        }
    }

    Ok(())
}

/// Idempotently creates the isolated host sinkhole veth pair (`shade-sk0` <-> `shade-sk1`)
/// with `arp off` and assigns `<bind_ip>/32` on `shade-sk1`. Return traffic to shadow clones
/// follows Virtax's per-VM `/32` routes directly to the shadow TAP, where `shade_shadow_dnat_egress`
/// performs reverse-NAT.
fn ensure_sinkhole_veth(bind_ip: Ipv4Addr) -> anyhow::Result<()> {
    let ip_cidr = format!("{bind_ip}/32");
    if !Path::new("/sys/class/net/shade-sk0").exists() {
        run_ip(&[
            "link",
            "add",
            "shade-sk0",
            "type",
            "veth",
            "peer",
            "name",
            "shade-sk1",
        ])?;
    }
    run_ip(&["link", "set", "shade-sk0", "arp", "off", "up"])?;
    run_ip(&["link", "set", "shade-sk1", "arp", "off", "up"])?;
    let _ = run_ip(&["addr", "replace", &ip_cidr, "dev", "shade-sk1"]);
    Ok(())
}

#[cfg(target_os = "linux")]
fn raise_nofile_limit(target: u64) {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 && lim.rlim_cur < target {
            let new_max = lim.rlim_max.max(target);
            let req = libc::rlimit {
                rlim_cur: target.min(new_max),
                rlim_max: new_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &req) == 0 {
                tracing::info!(
                    rlim_cur = req.rlim_cur,
                    "raised shade-sinkhole RLIMIT_NOFILE"
                );
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn raise_nofile_limit(_target: u64) {}

fn run_ip(args: &[&str]) -> anyhow::Result<()> {
    let status = std::process::Command::new("ip").args(args).status()?;
    if !status.success() {
        anyhow::bail!("ip {} exited with {status}", args.join(" "));
    }
    Ok(())
}

async fn flush_events(
    http: &reqwest::Client,
    url: &str,
    ingest_key: Option<&str>,
    sinkhole_id: &str,
    batch: &mut Vec<SinkholeEvent>,
) {
    let events = std::mem::take(batch);
    let payload = SinkholeIngestBatch {
        sinkhole_id: sinkhole_id.to_string(),
        events,
    };
    let mut req = http.post(url).json(&payload);
    if let Some(key) = ingest_key {
        req = req.bearer_auth(key);
    }
    if let Err(err) = req.send().await {
        tracing::debug!(error = %err, "failed to flush SinkholeEvents to controller");
    }
}
