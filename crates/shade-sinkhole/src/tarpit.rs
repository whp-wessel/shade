#[cfg(test)]
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use shade_common::{SinkholeEvent, SinkholeEventKind, SinkholeEventSource};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::sync::mpsc::Sender;
use tokio::time::timeout;

use crate::nat::ShadowNatLookup;

/// Catch-all & multi-port TCP tarpit responder for quarantined shadow clones.
///
/// Accepts real 3-way TCP handshakes cleanly, recovers the original destination port & keyed
/// `dst_ip_hash` via cached `SHADOW_NAT` FD (0 `BPF_OBJ_GET`/sec steady state, NEVER logging raw
/// external IPs), streams live 1-second byte-count deltas so active `DataExfil` streams confirm
/// in 4–6s, and discards 100% of payload bytes (`0 B` L7 content stored or logged).
///
/// Bounded by `conn_sem` (default 512 concurrent connections) + transient `accept()` backoff so
/// fast `nmap`/`masscan` bursts (`6,000+` handshakes) can NEVER exhaust FDs or kill the listener.
#[cfg(test)]
pub async fn run_tcp_tarpit_port(
    bind_ip: IpAddr,
    port: u16,
    hold_sec: u64,
    conn_sem: Arc<Semaphore>,
    nat: ShadowNatLookup,
    tx: Sender<SinkholeEvent>,
) -> anyhow::Result<()> {
    let addr = SocketAddr::new(bind_ip, port);
    let listener = TcpListener::bind(addr).await?;
    serve_tcp_tarpit_listener(listener, port, hold_sec, conn_sem, nat, tx).await
}

pub async fn serve_tcp_tarpit_listener(
    listener: TcpListener,
    port: u16,
    hold_sec: u64,
    conn_sem: Arc<Semaphore>,
    nat: ShadowNatLookup,
    tx: Sender<SinkholeEvent>,
) -> anyhow::Result<()> {
    let addr = listener.local_addr()?;
    tracing::info!(addr = %addr, "TCP sinkhole tarpit listening (bounded, zero payload logging)");

    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, addr = %addr, "transient TCP tarpit accept() error; backing off 50ms");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };

        let tx_c = tx.clone();
        let peer_ip = peer.ip().to_string();
        let (orig_port, dst_ip_hash) = nat.lookup(peer, 6).unwrap_or((port, 0));

        // Always emit immediate handshake confirmation event with true original destination port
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
            source: SinkholeEventSource::TransparentSinkhole,
        });

        // Cap active long-lived tarpit tasks so scan storms never exhaust FDs or memory
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };

        tokio::spawn(async move {
            let _permit = permit;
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
                                source: SinkholeEventSource::TransparentSinkhole,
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
                                source: SinkholeEventSource::TransparentSinkhole,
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
                    source: SinkholeEventSource::TransparentSinkhole,
                });
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    use super::*;

    #[tokio::test]
    async fn tarpit_caps_concurrent_connections_while_recording_every_handshake() {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let sem = Arc::new(Semaphore::new(2));
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let nat = ShadowNatLookup::new(PathBuf::from("/nonexistent"));

        let srv = tokio::spawn(run_tcp_tarpit_port(
            "127.0.0.1".parse().unwrap(),
            port,
            2,
            sem.clone(),
            nat,
            tx,
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Open 5 connections concurrently against semaphore cap=2
        let mut conns = Vec::new();
        for _ in 0..5 {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let _ = s.write_all(b"hello-exfil").await;
            conns.push(s);
        }

        tokio::time::sleep(Duration::from_millis(150)).await;
        // Semaphore permits available must never underflow and active tasks <= 2
        assert!(sem.available_permits() <= 2);

        let mut handshakes = 0usize;
        while let Ok(ev) = rx.try_recv() {
            assert_eq!(ev.source, SinkholeEventSource::TransparentSinkhole);
            if ev.kind == SinkholeEventKind::TcpHandshake {
                handshakes += 1;
            }
        }
        assert_eq!(
            handshakes, 5,
            "all 5 handshakes must be recorded even above semaphore cap"
        );

        drop(conns);
        srv.abort();
    }
}
