mod dns;
mod tarpit;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use clap::Parser;
use shade_common::{SinkholeEvent, SinkholeIngestBatch};
use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "shade-sinkhole",
    about = "Isolated quarantine Honey-Sinkhole (Fake DNS + Multi-Port TCP Tarpit, zero L7 logging)"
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

    /// Sinkhole bind IP address
    #[arg(long, env = "SHADE_SINKHOLE_BIND", default_value = "0.0.0.0")]
    bind_ip: IpAddr,

    /// DNS sinkhole port (UDP + TCP)
    #[arg(long, env = "SHADE_SINKHOLE_DNS_PORT", default_value_t = 5353)]
    dns_port: u16,

    /// Synthetic IPv4 returned by the DNS sinkhole for all A queries
    #[arg(
        long,
        env = "SHADE_SINKHOLE_SYNTHETIC_IP",
        default_value = "10.70.254.129"
    )]
    synthetic_ip: Ipv4Addr,

    /// Comma-separated TCP tarpit ports (Stratum, C2, HTTP, HTTPS, Exfil, catch-all)
    #[arg(
        long,
        env = "SHADE_SINKHOLE_TCP_PORTS",
        default_value = "3333,4444,8081,8443,9999,14444"
    )]
    tcp_ports: String,

    /// Seconds to hold open accepted TCP tarpit connections
    #[arg(long, default_value_t = 10)]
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
    let (tx, mut rx) = mpsc::channel::<SinkholeEvent>(8192);

    // Spawn DNS UDP & TCP sinkhole responders
    let dns_addr = SocketAddr::new(args.bind_ip, args.dns_port);
    {
        let tx_u = tx.clone();
        let ip = args.synthetic_ip;
        tokio::spawn(async move {
            if let Err(err) = dns::run_udp_dns_sinkhole(dns_addr, ip, tx_u).await {
                tracing::warn!(error = %err, addr = %dns_addr, "UDP DNS sinkhole exited");
            }
        });
    }
    {
        let tx_t = tx.clone();
        let ip = args.synthetic_ip;
        tokio::spawn(async move {
            if let Err(err) = dns::run_tcp_dns_sinkhole(dns_addr, ip, tx_t).await {
                tracing::warn!(error = %err, addr = %dns_addr, "TCP DNS sinkhole exited");
            }
        });
    }

    // Spawn multi-port TCP tarpit listeners
    for p_str in args.tcp_ports.split(',') {
        let Ok(port) = p_str.trim().parse::<u16>() else {
            continue;
        };
        let tx_p = tx.clone();
        let bind_ip = args.bind_ip;
        let hold = args.tarpit_hold_sec;
        tokio::spawn(async move {
            if let Err(err) = tarpit::run_tcp_tarpit_port(bind_ip, port, hold, tx_p).await {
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
        ingest_url = %ingest_url,
        "shade-sinkhole active (zero payload inspection)"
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
