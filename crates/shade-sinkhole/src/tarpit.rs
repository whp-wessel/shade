use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use chrono::Utc;
use shade_common::{SinkholeEvent, SinkholeEventKind};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc::Sender;
use tokio::time::timeout;

use crate::nat::ShadowNatLookup;

/// Catch-all & multi-port TCP tarpit responder for quarantined shadow clones.
///
/// Accepts real 3-way TCP handshakes cleanly, recovers the original destination port & keyed
/// `dst_ip_hash` via `SHADOW_NAT` (without logging raw external IPs), streams live 1-second
/// byte-count deltas so active `DataExfil` streams confirm in 4–6s, and discards 100% of
/// payload bytes (`0 B` L7 content stored or logged).
pub async fn run_tcp_tarpit_port(
    bind_ip: IpAddr,
    port: u16,
    hold_sec: u64,
    nat: ShadowNatLookup,
    tx: Sender<SinkholeEvent>,
) -> anyhow::Result<()> {
    let addr = SocketAddr::new(bind_ip, port);
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(addr = %addr, "TCP sinkhole tarpit listening (zero payload logging)");

    loop {
        let (mut stream, peer) = listener.accept().await?;
        let tx_c = tx.clone();
        let peer_ip = peer.ip().to_string();
        let (orig_port, dst_ip_hash) = nat.lookup(peer, 6).unwrap_or((port, 0));

        // Emit immediate handshake confirmation event with true original destination port
        let _ = tx_c.try_send(SinkholeEvent {
            timestamp: Utc::now(),
            shadow_machine_id: None,
            shadow_ip: peer_ip.clone(),
            kind: SinkholeEventKind::TcpHandshake,
            dst_port: orig_port,
            dst_ip_hash,
            handshake_completed: true,
            bytes_count: 0,
            rcode: None,
        });

        tokio::spawn(async move {
            let mut pending_bytes = 0u64;
            let mut discard_buf = [0u8; 8192];
            let deadline = Instant::now() + Duration::from_secs(hold_sec);
            let mut last_flush = Instant::now();

            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let step = remaining.min(Duration::from_secs(1));
                match timeout(step, stream.read(&mut discard_buf)).await {
                    Ok(Ok(0)) | Ok(Err(_)) => break,
                    Ok(Ok(n)) => {
                        // Count bytes only — discard buffer immediately without parsing/logging L7
                        pending_bytes = pending_bytes.saturating_add(n as u64);
                        if last_flush.elapsed() >= Duration::from_secs(1) && pending_bytes > 0 {
                            let _ = tx_c.try_send(SinkholeEvent {
                                timestamp: Utc::now(),
                                shadow_machine_id: None,
                                shadow_ip: peer_ip.clone(),
                                kind: SinkholeEventKind::TcpDataAttempt,
                                dst_port: orig_port,
                                dst_ip_hash,
                                handshake_completed: true,
                                bytes_count: pending_bytes,
                                rcode: None,
                            });
                            pending_bytes = 0;
                            last_flush = Instant::now();
                        }
                    }
                    Err(_) => {
                        if pending_bytes > 0 {
                            let _ = tx_c.try_send(SinkholeEvent {
                                timestamp: Utc::now(),
                                shadow_machine_id: None,
                                shadow_ip: peer_ip.clone(),
                                kind: SinkholeEventKind::TcpDataAttempt,
                                dst_port: orig_port,
                                dst_ip_hash,
                                handshake_completed: true,
                                bytes_count: pending_bytes,
                                rcode: None,
                            });
                            pending_bytes = 0;
                            last_flush = Instant::now();
                        }
                    }
                }
            }

            if pending_bytes > 0 {
                let _ = tx_c.try_send(SinkholeEvent {
                    timestamp: Utc::now(),
                    shadow_machine_id: None,
                    shadow_ip: peer_ip,
                    kind: SinkholeEventKind::TcpDataAttempt,
                    dst_port: orig_port,
                    dst_ip_hash,
                    handshake_completed: true,
                    bytes_count: pending_bytes,
                    rcode: None,
                });
            }
        });
    }
}
