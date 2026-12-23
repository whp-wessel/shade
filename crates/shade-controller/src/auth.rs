use std::net::SocketAddr;

use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use shade_common::{Result, ShadeError};

/// Constant-time bearer-token authentication configuration for `shade-controller`.
///
/// Separates operator/UI/CLI control endpoints (`api_key`) from worker telemetry/sinkhole
/// ingest endpoints (`ingest_key`). When `ingest_key` is unset, falls back to `api_key`.
/// An `ingest_key` never exists without an `api_key`, so auth is on for every endpoint or for none.
#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    api_key: Option<String>,
    ingest_key: Option<String>,
}

impl AuthConfig {
    pub fn new(api_key: Option<String>, ingest_key: Option<String>) -> Result<Self> {
        let clean = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
        let (api_key, ingest_key) = (clean(api_key), clean(ingest_key));
        if api_key.is_none() && ingest_key.is_some() {
            return Err(ShadeError::InvalidInput(
                "SHADE_INGEST_KEY is set without SHADE_API_KEY; the operator API would be open"
                    .into(),
            ));
        }
        Ok(Self {
            api_key,
            ingest_key,
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.api_key.is_some()
    }

    /// Refuse to serve the operator API to other hosts without a token.
    pub fn check_listen_addr(&self, addr: SocketAddr) -> Result<()> {
        if self.is_enabled() || addr.ip().is_loopback() {
            return Ok(());
        }
        Err(ShadeError::InvalidInput(format!(
            "refusing to listen on {addr} without SHADE_API_KEY; set it or bind to loopback"
        )))
    }

    pub fn effective_ingest_key(&self) -> Option<&str> {
        self.ingest_key.as_deref().or(self.api_key.as_deref())
    }
}

/// Constant-time byte comparison to prevent timing side-channels on bearer tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_token(req: &Request) -> Option<String> {
    if let Some(auth) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(bearer) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
    {
        return Some(bearer.trim().to_string());
    }
    if let Some(tok) = req
        .headers()
        .get("x-shade-token")
        .and_then(|v| v.to_str().ok())
    {
        return Some(tok.trim().to_string());
    }
    // Support `?token=<key>` STRICTLY for browser EventSource SSE connections (`/api/v1/stream`)
    // where custom Authorization headers are unsupported. Never accept query tokens on API/mutation
    // endpoints to prevent leakage into proxy access logs or browser history.
    if req.uri().path() == "/api/v1/stream"
        && let Some(query) = req.uri().query()
    {
        for pair in query.split('&') {
            if let Some(val) = pair.strip_prefix("token=") {
                return Some(percent_decode(val));
            }
        }
    }
    None
}

/// Minimal RFC 3986 percent-decoder for SSE `?token=` query values (handles base64 `+`, `/`, `=`).
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub async fn require_operator_auth(
    State(auth): State<AuthConfig>,
    req: Request,
    next: Next,
) -> Response {
    let Some(expected) = auth.api_key.as_deref() else {
        return next.run(req).await;
    };
    match extract_token(&req) {
        Some(tok) if constant_time_eq(tok.as_bytes(), expected.as_bytes()) => next.run(req).await,
        _ => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"shade-operator\"")],
            "Unauthorized: valid SHADE_API_KEY Bearer token required",
        )
            .into_response(),
    }
}

pub async fn require_ingest_auth(
    State(auth): State<AuthConfig>,
    req: Request,
    next: Next,
) -> Response {
    let Some(expected) = auth.effective_ingest_key() else {
        return next.run(req).await;
    };
    match extract_token(&req) {
        Some(tok) if constant_time_eq(tok.as_bytes(), expected.as_bytes()) => next.run(req).await,
        _ => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"shade-ingest\"")],
            "Unauthorized: valid SHADE_INGEST_KEY Bearer token required",
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_checks_exact_bytes() {
        assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn ingest_key_falls_back_to_api_key_when_unset() {
        let a = AuthConfig::new(Some("op-key".into()), None).unwrap();
        assert_eq!(a.effective_ingest_key(), Some("op-key"));

        let b = AuthConfig::new(Some("op-key".into()), Some("ing-key".into())).unwrap();
        assert_eq!(b.effective_ingest_key(), Some("ing-key"));
    }

    #[test]
    fn ingest_key_without_api_key_is_rejected() {
        assert!(AuthConfig::new(None, Some("ing-key".into())).is_err());
        assert!(AuthConfig::new(Some("  ".into()), Some("ing-key".into())).is_err());
    }

    #[test]
    fn only_loopback_may_be_served_without_a_token() {
        let open = AuthConfig::new(None, None).unwrap();
        assert!(
            open.check_listen_addr("127.0.0.1:8080".parse().unwrap())
                .is_ok()
        );
        assert!(
            open.check_listen_addr("[::1]:8080".parse().unwrap())
                .is_ok()
        );
        assert!(
            open.check_listen_addr("0.0.0.0:8080".parse().unwrap())
                .is_err()
        );
        assert!(
            open.check_listen_addr("10.0.0.5:8080".parse().unwrap())
                .is_err()
        );

        let keyed = AuthConfig::new(Some("op-key".into()), None).unwrap();
        assert!(
            keyed
                .check_listen_addr("0.0.0.0:8080".parse().unwrap())
                .is_ok()
        );
    }

    #[test]
    fn percent_decode_handles_base64_special_characters() {
        assert_eq!(percent_decode("abc%2Bdef%2Fghi%3D"), "abc+def/ghi=");
        assert_eq!(percent_decode("plain-token_123"), "plain-token_123");
        assert_eq!(percent_decode("bad%ZZseq%2"), "bad%ZZseq%2");
    }
}
