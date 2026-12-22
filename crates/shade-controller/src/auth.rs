use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// Constant-time bearer-token authentication configuration for `shade-controller`.
///
/// Separates operator/UI/CLI control endpoints (`api_key`) from worker telemetry/sinkhole
/// ingest endpoints (`ingest_key`). When `ingest_key` is unset, falls back to `api_key`.
#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    pub api_key: Option<String>,
    pub ingest_key: Option<String>,
}

impl AuthConfig {
    pub fn new(api_key: Option<String>, ingest_key: Option<String>) -> Self {
        let clean = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
        Self {
            api_key: clean(api_key),
            ingest_key: clean(ingest_key),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.api_key.is_some() || self.ingest_key.is_some()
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
                return Some(val.to_string());
            }
        }
    }
    None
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
        let a = AuthConfig::new(Some("op-key".into()), None);
        assert_eq!(a.effective_ingest_key(), Some("op-key"));

        let b = AuthConfig::new(Some("op-key".into()), Some("ing-key".into()));
        assert_eq!(b.effective_ingest_key(), Some("ing-key"));
    }
}
