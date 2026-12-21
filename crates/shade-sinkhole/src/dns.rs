use std::net::{Ipv4Addr, SocketAddr};

use chrono::Utc;
use shade_common::{SinkholeEvent, SinkholeEventKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc::Sender;

/// Build a minimal valid DNS A-record response pointing any query to a synthetic
/// RFC-5737 / quarantine sinkhole IP (`synthetic_ip`).
///
/// HARD PRIVACY INVARIANT: Never logs, stores, or parses QNAME text strings.
/// Only skips the QNAME wire length to locate the QTYPE/QCLASS boundary and returns
/// an A-record answer pointing to the sinkhole address.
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

    // Walk QNAME wire labels strictly by length byte without decoding characters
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
        pos = pos.checked_add(1 + len)?;
        if pos > query.len() {
            return None;
        }
    }
    // Question section includes QTYPE (2B) + QCLASS (2B)
    let q_end = pos.checked_add(4)?;
    if q_end > query.len() {
        return None;
    }

    let mut resp = Vec::with_capacity(q_end + 16);
    resp.extend_from_slice(tx_id);
    resp.push(0x81 | rd_flag); // QR=1, AA=0, RD copied
    resp.push(0x80); // RA=1, RCODE=0 (NOERROR)
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    resp.extend_from_slice(&query[12..q_end]); // Echo original question wire bytes

    // Answer RR: pointer 0xC00C -> QNAME, TYPE=A (1), CLASS=IN (1), TTL=5s, RDLEN=4, IP
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&5u32.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&synthetic_ip.octets());
    Some(resp)
}

pub async fn run_udp_dns_sinkhole(
    bind_addr: SocketAddr,
    synthetic_ip: Ipv4Addr,
    tx: Sender<SinkholeEvent>,
) -> anyhow::Result<()> {
    let sock = UdpSocket::bind(bind_addr).await?;
    tracing::info!(addr = %bind_addr, synthetic_ip = %synthetic_ip, "DNS UDP sinkhole listening");
    let mut buf = [0u8; 1500];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let query = &buf[..n];
        if let Some(resp) = build_synthetic_dns_response(query, synthetic_ip) {
            let _ = sock.send_to(&resp, peer).await;
        }
        let ev = SinkholeEvent {
            timestamp: Utc::now(),
            shadow_machine_id: None,
            shadow_ip: peer.ip().to_string(),
            kind: SinkholeEventKind::DnsQuery,
            dst_port: bind_addr.port(),
            dst_ip_hash: 0,
            handshake_completed: true,
            bytes_count: n as u64,
            rcode: Some(0),
        };
        let _ = tx.try_send(ev);
    }
}

pub async fn run_tcp_dns_sinkhole(
    bind_addr: SocketAddr,
    synthetic_ip: Ipv4Addr,
    tx: Sender<SinkholeEvent>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    tracing::info!(addr = %bind_addr, "DNS TCP sinkhole listening");
    loop {
        let (mut stream, peer) = listener.accept().await?;
        let tx_c = tx.clone();
        tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            if stream.read_exact(&mut len_buf).await.is_ok() {
                let qlen = u16::from_be_bytes(len_buf) as usize;
                if (12..=2048).contains(&qlen) {
                    let mut q = vec![0u8; qlen];
                    if stream.read_exact(&mut q).await.is_ok() {
                        if let Some(resp) = build_synthetic_dns_response(&q, synthetic_ip) {
                            let rlen = (resp.len() as u16).to_be_bytes();
                            let _ = stream.write_all(&rlen).await;
                            let _ = stream.write_all(&resp).await;
                        }
                        let _ = tx_c.try_send(SinkholeEvent {
                            timestamp: Utc::now(),
                            shadow_machine_id: None,
                            shadow_ip: peer.ip().to_string(),
                            kind: SinkholeEventKind::DnsQuery,
                            dst_port: bind_addr.port(),
                            dst_ip_hash: 0,
                            handshake_completed: true,
                            bytes_count: qlen as u64,
                            rcode: Some(0),
                        });
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_synthetic_dns_answer_without_parsing_qname() {
        // Minimal DNS query for a 1-label name "a" (0x01 'a' 0x00, QTYPE=A, QCLASS=IN)
        let mut q = vec![
            0x12, 0x34, // txid
            0x01, 0x00, // RD=1
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        q.extend_from_slice(&[0x01, b'a', 0x00, 0x00, 0x01, 0x00, 0x01]);
        let ip = Ipv4Addr::new(10, 70, 254, 129);
        let resp = build_synthetic_dns_response(&q, ip).expect("valid dns resp");
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(&resp[6..8], &[0x00, 0x01]); // ANCOUNT = 1
        assert_eq!(&resp[resp.len() - 4..], &[10, 70, 254, 129]);
    }
}
