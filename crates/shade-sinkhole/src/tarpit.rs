use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use chrono::Utc;
use shade_common::{SinkholeEvent, SinkholeEventKind};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc::Sender;
use tokio::time::timeout;

/// Multi-port TCP tarpit & handshake responder for quarantined shadow clones.
///
/// Accepts handshakes cleanly, keeps sockets open up to `hold_sec` (default 10s),
/// and counts ONLY bytes received & connection cadence — NEVER parses, stores,
/// or logs L7 payload contents.
pub async fn run_tcp_tarpit_port(
    bind_ip: IpAddr,
    port: u16,
    hold_sec: u64,
    tx: Sender<SinkholeEvent>,
) -> anyhow::Result<()> {
    let addr = SocketAddr::new(bind_ip, port);
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(addr = %addr, "TCP sinkhole tarpit listening");

    loop {
        let (mut stream, peer) = listener.accept().await?;
        let tx_c = tx.clone();
        let peer_ip = peer.ip().to_string();

        // Emit immediate handshake confirmation event
        let _ = tx_c.try_send(SinkholeEvent {
            timestamp: Utc::now(),
            shadow_machine_id: None,
            shadow_ip: peer_ip.clone(),
            kind: SinkholeEventKind::TcpHandshake,
            dst_port: port,
            dst_ip_hash: 0,
            handshake_completed: true,
            bytes_count: 0,
            rcode: None,
        });

        tokio::spawn(async move {
            let mut total_bytes = 0u64;
            let mut discard_buf = [0u8; 4096];
            let deadline = Duration::from_secs(hold_sec);
            let _ = timeout(deadline, async {
                loop {
                    match stream.read(&mut discard_buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            total_bytes = total_bytes.saturating_add(n as u64);
                            // Intentionally discard buffer without reading/storing payload content
                        }
                    }
                }
            })
            .await;

            if total_bytes > 0 {
                let _ = tx_c.try_send(SinkholeEvent {
                    timestamp: Utc::now(),
                    shadow_machine_id: None,
                    shadow_ip: peer_ip,
                    kind: SinkholeEventKind::TcpDataAttempt,
                    dst_port: port,
                    dst_ip_hash: 0,
                    handshake_completed: true,
                    bytes_count: total_bytes,
                    rcode: None,
                });
            }
        });
    }
}
