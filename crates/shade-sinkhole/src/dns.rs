use std::net::Ipv4Addr;
#[cfg(test)]
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use shade_common::{SinkholeEvent, SinkholeEventKind, SinkholeEventSource};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;
use tokio::sync::mpsc::Sender;
use tokio::time::timeout;

use crate::nat::ShadowNatLookup;

/// Hard read/write timeout on TCP:53 connections to prevent slowloris task pinning.
const TCP_DNS_IO_TIMEOUT: Duration = Duration::from_secs(3);

/// Build a minimal valid DNS A-record response pointing any query to a synthetic
/// quarantine IP (`synthetic_ip`).
///
/// HARD PRIVACY INVARIANT: Never logs, stores, or parses QNAME text strings.
pub fn build_synthetic_dns_response(query: &[u8], synthetic_ip: Ipv4Addr) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let tx_id = &query[0..2];
    let rd_flag = query[2] & 0x01;
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    while pos < query.len() {
        let len = query[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            pos += 2;
            break;
        }
        if (len & 0xC0) != 0 {
            // Reserved DNS label length bits (RFC 1035: labels <= 63 bytes)
            return None;
        }
        pos = pos.checked_add(1 + len)?;
        if pos > query.len() {
            return None;
        }
    }
    let q_end = pos.checked_add(4)?;
    if q_end > query.len() {
        return None;
    }

    // Inspect 2-byte QTYPE only (never parses or logs QNAME strings):
    // return synthetic A record for A (1) / ANY (255), and NOERROR with ANCOUNT=0 for AAAA (28) / others.
    let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
    let emit_a_answer = qtype == 1 || qtype == 255;

    let mut resp = Vec::with_capacity(q_end + if emit_a_answer { 16 } else { 0 });
    resp.extend_from_slice(tx_id);
    resp.push(0x81 | rd_flag);
    resp.push(0x80);
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&(if emit_a_answer { 1u16 } else { 0u16 }).to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&query[12..q_end]);

    if emit_a_answer {
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&5u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&synthetic_ip.octets());
    }
    Some(resp)
}

pub async fn serve_udp_dns_sinkhole(
    sock: UdpSocket,
    synthetic_ip: Ipv4Addr,
    nat: ShadowNatLookup,
    tx: Sender<SinkholeEvent>,
) -> anyhow::Result<()> {
    let bind_addr = sock.local_addr()?;
    tracing::info!(addr = %bind_addr, synthetic_ip = %synthetic_ip, "DNS UDP sinkhole listening");
    let mut buf = [0u8; 1500];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "transient UDP DNS recv_from error; backing off 50ms");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if n < 12 {
            continue;
        }
        let query = &buf[..n];
        if let Some(resp) = build_synthetic_dns_response(query, synthetic_ip) {
            let _ = sock.send_to(&resp, peer).await;
        }
        let (orig_port, dst_ip_hash) = nat.lookup(peer, 17).unwrap_or((53, 0));
        let ev = SinkholeEvent {
            timestamp: Utc::now(),
            shadow_machine_id: None,
            shadow_ip: peer.ip().to_string(),
            kind: SinkholeEventKind::DnsQuery,
            dst_port: orig_port,
            dst_ip_hash,
            handshake_completed: true,
            bytes_count: n as u64,
            rcode: Some(0),
            source: SinkholeEventSource::TransparentSinkhole,
        };
        let _ = tx.try_send(ev);
    }
}

#[cfg(test)]
pub async fn run_tcp_dns_sinkhole(
    bind_addr: SocketAddr,
    synthetic_ip: Ipv4Addr,
    conn_sem: Arc<Semaphore>,
    nat: ShadowNatLookup,
    tx: Sender<SinkholeEvent>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    serve_tcp_dns_sinkhole(listener, synthetic_ip, conn_sem, nat, tx).await
}

pub async fn serve_tcp_dns_sinkhole(
    listener: TcpListener,
    synthetic_ip: Ipv4Addr,
    conn_sem: Arc<Semaphore>,
    nat: ShadowNatLookup,
    tx: Sender<SinkholeEvent>,
) -> anyhow::Result<()> {
    let bind_addr = listener.local_addr()?;
    tracing::info!(addr = %bind_addr, "DNS TCP sinkhole listening (3s timeout, bounded)");
    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "transient TCP DNS accept() error; backing off 50ms");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let tx_c = tx.clone();
        let nat_c = nat.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut len_buf = [0u8; 2];
            if matches!(
                timeout(TCP_DNS_IO_TIMEOUT, stream.read_exact(&mut len_buf)).await,
                Ok(Ok(_))
            ) {
                let qlen = u16::from_be_bytes(len_buf) as usize;
                if (12..=2048).contains(&qlen) {
                    let mut q = vec![0u8; qlen];
                    if matches!(
                        timeout(TCP_DNS_IO_TIMEOUT, stream.read_exact(&mut q)).await,
                        Ok(Ok(_))
                    ) {
                        if let Some(resp) = build_synthetic_dns_response(&q, synthetic_ip) {
                            let rlen = (resp.len() as u16).to_be_bytes();
                            let _ = timeout(TCP_DNS_IO_TIMEOUT, stream.write_all(&rlen)).await;
                            let _ = timeout(TCP_DNS_IO_TIMEOUT, stream.write_all(&resp)).await;
                        }
                        let (orig_port, dst_ip_hash) = nat_c.lookup(peer, 6).unwrap_or((53, 0));
                        let _ = tx_c.try_send(SinkholeEvent {
                            timestamp: Utc::now(),
                            shadow_machine_id: None,
                            shadow_ip: peer.ip().to_string(),
                            kind: SinkholeEventKind::DnsQuery,
                            dst_port: orig_port,
                            dst_ip_hash,
                            handshake_completed: true,
                            bytes_count: qlen as u64,
                            rcode: Some(0),
                            source: SinkholeEventSource::TransparentSinkhole,
                        });
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Instant;

    use tokio::net::TcpStream;

    use super::*;

    #[test]
    fn builds_valid_synthetic_dns_answer_without_parsing_qname() {
        let mut q = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        q.extend_from_slice(&[0x01, b'a', 0x00, 0x00, 0x01, 0x00, 0x01]);
        let ip = Ipv4Addr::new(10, 70, 254, 129);
        let resp = build_synthetic_dns_response(&q, ip).expect("valid dns resp");
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(&resp[6..8], &[0x00, 0x01]);
        assert_eq!(&resp[resp.len() - 4..], &[10, 70, 254, 129]);

        // AAAA query (qtype=28) returns clean NOERROR with ANCOUNT=0 (no bogus A record)
        let mut q_aaaa = vec![
            0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        q_aaaa.extend_from_slice(&[0x01, b'a', 0x00, 0x00, 28, 0x00, 0x01]);
        let resp_aaaa = build_synthetic_dns_response(&q_aaaa, ip).expect("valid aaaa resp");
        assert_eq!(&resp_aaaa[6..8], &[0x00, 0x00]);
        assert_eq!(resp_aaaa.len(), q_aaaa.len());

        // Malformed reserved label length bits (0x40) rejected cleanly
        let mut bad = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        bad.extend_from_slice(&[0x41, b'a', 0x00, 0x00, 0x01, 0x00, 0x01]);
        assert!(build_synthetic_dns_response(&bad, ip).is_none());
        assert!(build_synthetic_dns_response(&[0u8; 4], ip).is_none());
    }

    #[tokio::test]
    async fn tcp_dns_slowloris_connection_times_out_and_releases_permit() {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let sem = Arc::new(Semaphore::new(4));
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let nat = ShadowNatLookup::new(PathBuf::from("/nonexistent"));

        let srv = tokio::spawn(run_tcp_dns_sinkhole(
            addr,
            Ipv4Addr::new(10, 70, 254, 129),
            sem.clone(),
            nat,
            tx,
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;

        let t0 = Instant::now();
        let mut slow = TcpStream::connect(addr).await.unwrap();
        // Send nothing (slowloris): server must close within ~3s and release semaphore permit
        let mut buf = [0u8; 8];
        let n = slow.read(&mut buf).await.unwrap();
        assert_eq!(
            n, 0,
            "slowloris TCP:53 peer must receive EOF after 3s timeout"
        );
        assert!(t0.elapsed() >= Duration::from_secs(2) && t0.elapsed() <= Duration::from_secs(5));

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(sem.available_permits(), 4);
        srv.abort();
    }
}
