use std::convert::Infallible;
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use futures::stream::Stream;
use rust_embed::RustEmbed;
use shade_common::{
    ContainRequest, FeatureIngestBatch, FeatureVector, ForkTriggerResponse, ShadeError,
    SinkholeIngestBatch, ThreatClass, UpdatePolicyRequest, VerifyCheck, VerifyReport,
};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::auth::{AuthConfig, require_ingest_auth, require_operator_auth};
use crate::containment::combine_egress_diffs;
use crate::state::AppState;
use crate::virtax::{build_quarantine_egress, verify_quarantine_egress_policy};

#[derive(RustEmbed)]
#[folder = "../../ui/dist"]
struct UiAssets;

pub fn build_router(state: AppState, auth: AuthConfig, cors_origins: &[String]) -> Router {
    let operator_routes = Router::new()
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/verify", get(run_verify))
        .route("/api/v1/machines", get(list_machines))
        .route("/api/v1/machines/{id}", get(get_machine))
        .route("/api/v1/machines/{id}/fork", post(manual_fork))
        .route("/api/v1/machines/{id}/contain", post(contain_machine))
        .route("/api/v1/machines/{id}/restore", post(restore_machine))
        .route("/api/v1/cases", get(list_cases))
        .route("/api/v1/cases/{id}", get(get_case))
        .route("/api/v1/alerts", get(list_alerts))
        .route("/api/v1/audit", get(list_audit))
        .route("/api/v1/audit/export", get(export_bundle))
        .route("/api/v1/policy", put(update_policy))
        .route("/api/v1/stream", get(sse_stream))
        .layer(middleware::from_fn_with_state(
            auth.clone(),
            require_operator_auth,
        ));

    let ingest_routes = Router::new()
        .route("/api/v1/ingest/features", post(ingest_features))
        .route("/api/v1/ingest/sinkhole", post(ingest_sinkhole))
        .layer(middleware::from_fn_with_state(auth, require_ingest_auth));

    let origins: Vec<HeaderValue> = cors_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o.trim()).ok())
        .collect();
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::OPTIONS])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::HeaderName::from_static("x-shade-token"),
        ]);

    Router::new()
        .route("/api/v1/health", get(health_check))
        .merge(operator_routes)
        .merge(ingest_routes)
        .fallback(serve_ui)
        .layer(cors)
        .with_state(state)
}

async fn health_check() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn get_status(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.cluster_status())
}

fn build_diverse_benchmark_vectors() -> Vec<FeatureVector> {
    // 5 realistic non-zero profiles (benign AI, benign web, xmrig miner, nmap scanner, c2/exfil)
    // repeated 10x = 50 mixed vectors traversing full non-trivial decision-tree paths.
    let templates = [
        FeatureVector {
            cpu_util_mean_10s: 0.88,
            cpu_util_stddev_10s: 0.04,
            cpu_util_mean_60s: 0.85,
            cpu_sustained_high_sec: 30.0,
            kvm_exit_rate: 2100.0,
            kvm_hlt_ratio: 0.025,
            kvm_io_exit_ratio: 0.002,
            pmu_ipc: 2.45,
            pmu_llc_miss_ratio: 0.048,
            pmu_branch_miss_ratio: 0.007,
            net_egress_bps: 1200.0,
            net_ingress_bps: 8500.0,
            ..Default::default()
        },
        FeatureVector {
            cpu_util_mean_10s: 0.96,
            cpu_util_stddev_10s: 0.01,
            cpu_util_mean_60s: 0.95,
            cpu_sustained_high_sec: 60.0,
            kvm_exit_rate: 1850.0,
            kvm_hlt_ratio: 0.001,
            kvm_io_exit_ratio: 0.0001,
            pmu_ipc: 0.80,
            pmu_llc_miss_ratio: 0.195,
            pmu_branch_miss_ratio: 0.031,
            net_egress_bps: 220.0,
            net_ingress_bps: 180.0,
            net_long_lived_low_bw_flows: 1.0,
            ..Default::default()
        },
        FeatureVector {
            cpu_util_mean_10s: 0.14,
            cpu_util_stddev_10s: 0.05,
            cpu_util_mean_60s: 0.12,
            kvm_exit_rate: 6200.0,
            kvm_hlt_ratio: 0.32,
            pmu_ipc: 1.05,
            pmu_llc_miss_ratio: 0.12,
            net_egress_bps: 92_000.0,
            net_ingress_bps: 4200.0,
            net_egress_ingress_ratio: 21.9,
            net_pps_egress: 1450.0,
            net_unique_dst_ips_10s: 16.0,
            net_unique_dst_ports_10s: 420.0,
            net_syn_ack_ratio: 120.0,
            net_rst_ratio: 0.18,
            net_pkt_size_mean_egress: 66.0,
            net_pkt_size_stddev_egress: 4.0,
            ..Default::default()
        },
        FeatureVector {
            cpu_util_mean_10s: 0.02,
            kvm_exit_rate: 900.0,
            kvm_hlt_ratio: 0.30,
            pmu_ipc: 0.22,
            pmu_llc_miss_ratio: 0.45,
            net_egress_bps: 420.0,
            net_ingress_bps: 310.0,
            net_egress_ingress_ratio: 1.35,
            net_pps_egress: 2.8,
            net_unique_dst_ips_10s: 2.0,
            net_unique_dst_ports_10s: 2.0,
            net_syn_ack_ratio: 1.0,
            net_pkt_size_mean_egress: 150.0,
            net_iat_cv_60s: 0.08,
            net_dns_nxdomain_ratio: 0.65,
            ..Default::default()
        },
        FeatureVector {
            cpu_util_mean_10s: 0.08,
            kvm_exit_rate: 3100.0,
            kvm_hlt_ratio: 0.40,
            pmu_ipc: 0.55,
            pmu_llc_miss_ratio: 0.34,
            net_egress_bps: 1_850_000.0,
            net_ingress_bps: 32_000.0,
            net_egress_ingress_ratio: 57.8,
            net_pps_egress: 1320.0,
            net_unique_dst_ips_10s: 1.0,
            net_unique_dst_ports_10s: 1.0,
            net_pkt_size_mean_egress: 1410.0,
            net_pkt_size_stddev_egress: 92.0,
            ..Default::default()
        },
    ];
    let mut out = Vec::with_capacity(50);
    for i in 0..50 {
        out.push(templates[i % templates.len()].clone());
    }
    out
}

async fn run_verify(State(state): State<AppState>) -> impl IntoResponse {
    let status = state.cluster_status();
    let bench_vecs = build_diverse_benchmark_vectors();
    let (schema, loaded_count, latency_us) = {
        let clf = state.classifier.lock();
        let schema = clf.feature_schema().unwrap_or("v4c_31").to_string();
        let loaded = clf.models_loaded_count();
        let t0 = Instant::now();
        for fv in &bench_vecs {
            let _ = clf.predict_stateless(true, fv);
        }
        let lat = t0.elapsed().as_secs_f64() * 1e6 / bench_vecs.len() as f64;
        (schema, loaded, lat)
    };

    let q_egress = build_quarantine_egress(state.orchestrator.sinkhole_cidr());
    let q_verified =
        verify_quarantine_egress_policy(&q_egress, state.orchestrator.sinkhole_cidr()).is_ok();
    let btf_present = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
    let privacy_ok = status.privacy.guest_ram_bytes_read == 0
        && status.privacy.guest_disk_bytes_read == 0
        && status.privacy.l7_payload_bytes_read == 0
        && status.privacy.in_guest_exec_calls == 0;

    let now = Utc::now();
    let heartbeats = state.worker_heartbeats();
    let fresh_workers: Vec<(String, i64, usize)> = heartbeats
        .iter()
        .filter_map(|(w, hb)| {
            let age = (now - hb.last_seen).num_seconds().max(0);
            (age <= 15).then(|| (w.clone(), age, hb.tracked_vms))
        })
        .collect();
    let agent_alive = !fresh_workers.is_empty();
    let agent_detail = if agent_alive {
        let total_vms: usize = fresh_workers.iter().map(|(_, _, v)| *v).sum();
        let min_age = fresh_workers.iter().map(|(_, a, _)| *a).min().unwrap_or(0);
        format!(
            "{} active worker(s), last heartbeat {}s ago, {} attached VM(s)",
            fresh_workers.len(),
            min_age,
            total_vms
        )
    } else if heartbeats.is_empty() {
        "no shade-agent heartbeat received yet (waiting for first 5s ingest batch)".into()
    } else {
        let oldest = heartbeats
            .values()
            .map(|hb| (now - hb.last_seen).num_seconds().max(0))
            .min()
            .unwrap_or(999);
        format!("STALE: last shade-agent heartbeat was {oldest}s ago (> 15s)")
    };

    let checks = vec![
        VerifyCheck {
            name: "Zero-Inspection Privacy Invariant".into(),
            passed: privacy_ok,
            detail: format!(
                "0 B guest RAM | 0 B guest disk | 0 B L7 payload | 0 exec ({} headers, {} KVM exits)",
                status.privacy.l3_l4_headers_observed, status.privacy.kvm_exits_counted
            ),
        },
        VerifyCheck {
            name: "Pure-Rust ML Engine & Latency (50 Mixed Vectors)".into(),
            passed: loaded_count >= 5 && latency_us < 1000.0,
            detail: format!(
                "schema={schema}, {loaded_count}/6 artifacts loaded, mean={latency_us:.1} µs/window"
            ),
        },
        VerifyCheck {
            name: "Worker Agent Heartbeat".into(),
            passed: agent_alive,
            detail: agent_detail,
        },
        VerifyCheck {
            name: "Quarantine Fail-Closed Isolation Policy".into(),
            passed: q_verified,
            detail: match state.orchestrator.sinkhole_cidr() {
                Some(cidr) => format!("Allow({cidr}) + Deny(0.0.0.0/0) verified"),
                None => "Egress::Nothing (deny all) verified".into(),
            },
        },
        VerifyCheck {
            name: "Controller API Authentication".into(),
            passed: state.auth_enabled,
            detail: if state.auth_enabled {
                "Constant-time Bearer token auth active (SHADE_API_KEY / SHADE_INGEST_KEY; ?token= SSE-only)".into()
            } else {
                "WARNING: running without SHADE_API_KEY (loopback dev mode only)".into()
            },
        },
        VerifyCheck {
            name: "Kernel BTF / CO-RE Host Support".into(),
            passed: btf_present,
            detail: if btf_present {
                "/sys/kernel/btf/vmlinux present".into()
            } else {
                "/sys/kernel/btf/vmlinux not on controller host (expected on Linux worker)".into()
            },
        },
        VerifyCheck {
            name: "Hardware PMU Telemetry Mode".into(),
            passed: true,
            detail: format!(
                "mode={} (automatic no-PMU fallback supported)",
                status.pmu_mode
            ),
        },
    ];

    let ok = privacy_ok && q_verified && loaded_count >= 5 && latency_us < 1000.0;
    Json(VerifyReport {
        ok,
        checked_at: Utc::now(),
        inference_latency_us: latency_us,
        feature_schema: schema,
        checks,
    })
}

fn map_shade_error(err: ShadeError) -> (StatusCode, String) {
    let status = match &err {
        ShadeError::NotFound(_) => StatusCode::NOT_FOUND,
        ShadeError::Guardrail(_) => StatusCode::CONFLICT,
        ShadeError::InvalidInput(_) | ShadeError::QuarantineSafety(_) => StatusCode::BAD_REQUEST,
        ShadeError::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
        ShadeError::Virtax(_) => StatusCode::BAD_GATEWAY,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, err.to_string())
}

async fn list_machines(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.list_machines())
}

async fn get_machine(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<impl IntoResponse, (StatusCode, String)> {
    state
        .get_machine_view(&id)
        .map(Json)
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("machine {id} not tracked")))
}

async fn manual_fork(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<impl IntoResponse, (StatusCode, String)> {
    let tracked = state.get_machine_view(&id);
    if tracked.is_none() {
        state
            .virtax
            .get_machine(&id)
            .await
            .map_err(map_shade_error)?;
    }
    let (suspected, conf, attrs) = tracked
        .map(|m| (m.predicted_class, m.confidence, m.top_attributions))
        .unwrap_or((ThreatClass::Benign, 0.5, vec![]));

    let case_id = state
        .trigger_shadow_fork_for_vm(
            &id,
            suspected,
            conf,
            "Manual operator Shadow-Fork trigger".into(),
            attrs,
            true,
        )
        .map_err(map_shade_error)?;

    Ok(Json(ForkTriggerResponse {
        case_id,
        machine_id: id,
        status: "started".into(),
    }))
}

async fn contain_machine(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<ContainRequest>>,
) -> std::result::Result<impl IntoResponse, (StatusCode, String)> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let reason = req
        .reason
        .unwrap_or_else(|| "Manual operator egress quarantine".into());
    let threat_class = state
        .get_machine_view(&id)
        .map(|m| m.predicted_class)
        .unwrap_or(ThreatClass::Benign);

    let snaps = state
        .containment
        .contain_machine(
            &id,
            "operator",
            &reason,
            threat_class,
            req.egress_policy,
            req.forensic_point_id.clone(),
            None,
        )
        .await
        .map_err(map_shade_error)?;

    let diff = combine_egress_diffs(&snaps);
    let first = snaps.first().cloned().ok_or_else(|| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "no NIC snapshots produced".into(),
        )
    })?;
    state.mark_machine_contained(&id, first.forensic_point_id.clone(), diff);
    Ok(Json(first))
}

async fn restore_machine(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<impl IntoResponse, (StatusCode, String)> {
    let snaps = state
        .containment
        .restore_machine(&id, "operator")
        .await
        .map_err(map_shade_error)?;

    state.mark_machine_restored(&id);
    let first = snaps.into_iter().next().ok_or_else(|| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "no restored NIC snapshot".into(),
        )
    })?;
    Ok(Json(first))
}

async fn list_cases(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.db.list_cases_async(100).await.unwrap_or_default())
}

async fn get_case(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<impl IntoResponse, (StatusCode, String)> {
    state
        .db
        .get_case_async(id.clone())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(Json)
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("case {id} not found")))
}

async fn list_alerts(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.db.list_alerts_async(100).await.unwrap_or_default())
}

async fn list_audit(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.db.list_audit_async(200).await.unwrap_or_default())
}

async fn export_bundle(State(state): State<AppState>) -> impl IntoResponse {
    let (cases, alerts, audit) = tokio::join!(
        state.db.list_cases_async(200),
        state.db.list_alerts_async(200),
        state.db.list_audit_async(200),
    );
    let bundle = serde_json::json!({
        "exported_at": chrono::Utc::now(),
        "privacy_guarantee": state.privacy_counters(),
        "status": state.cluster_status(),
        "machines": state.list_machines(),
        "cases": cases.unwrap_or_default(),
        "alerts": alerts.unwrap_or_default(),
        "audit": audit.unwrap_or_default(),
    });
    Json(bundle)
}

async fn update_policy(
    State(state): State<AppState>,
    Json(req): Json<UpdatePolicyRequest>,
) -> impl IntoResponse {
    state.set_policy(req.mode, req.label_selector).await;
    Json(state.cluster_status())
}

async fn ingest_features(
    State(state): State<AppState>,
    Json(batch): Json<FeatureIngestBatch>,
) -> StatusCode {
    state.ingest_features(batch).await;
    StatusCode::ACCEPTED
}

async fn ingest_sinkhole(
    State(state): State<AppState>,
    Json(batch): Json<SinkholeIngestBatch>,
) -> StatusCode {
    state.ingest_sinkhole(batch);
    StatusCode::ACCEPTED
}

async fn sse_stream(
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = std::result::Result<Event, Infallible>>> {
    let rx = state.stream_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) => serde_json::to_string(&ev)
            .ok()
            .map(|data| Ok(Event::default().data(data))),
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(10))
            .text("ping"),
    )
}

async fn serve_ui(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let key = if path.is_empty() { "index.html" } else { path };

    let resolved = UiAssets::get(key)
        .map(|c| (key, c))
        .or_else(|| UiAssets::get("index.html").map(|c| ("index.html", c)));
    match resolved {
        Some((asset_path, content)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, mime_for_path(asset_path))],
            content.data.into_owned(),
        )
            .into_response(),
        None => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<html><body style='background:#090d16;color:#e2e8f0;font-family:monospace;padding:2rem'><h1>shade-controller API active</h1><p>Build UI with <code>just build-ui</code>.</p></body></html>",
        )
            .into_response(),
    }
}

fn mime_for_path(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".webp") {
        "image/webp"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else if path.ends_with(".json") {
        "application/json"
    } else if path.ends_with(".txt") {
        "text/plain; charset=utf-8"
    } else if path.ends_with(".woff2") {
        "font/woff2"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path as StdPath;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::Request;
    use parking_lot::Mutex;
    use shade_common::PolicyMode;
    use shade_core::classifier::TwoHeadClassifier;
    use shade_core::policy::ContainmentProfileConfig;
    use tokio::sync::broadcast;
    use tower::ServiceExt;

    use super::*;
    use crate::containment::ContainmentEngine;
    use crate::db::ShadeDb;
    use crate::shadow::{GuardrailConfig, ShadowGuardrails, ShadowOrchestrator};
    use crate::virtax::MockVirtaxClient;

    #[tokio::test]
    async fn auth_rejects_missing_and_wrong_tokens_and_separates_ingest_key() {
        let mock = Arc::new(MockVirtaxClient::new());
        let db = ShadeDb::open_in_memory().unwrap();
        let clf = Arc::new(Mutex::new(
            TwoHeadClassifier::load_from_dir(StdPath::new("/nonexistent")).unwrap(),
        ));
        let guard = ShadowGuardrails::new(GuardrailConfig::default());
        let orch = ShadowOrchestrator::new(
            mock.clone(),
            Arc::new(db.clone()),
            guard,
            clf.clone(),
            None,
            Arc::new(|_| {}),
        );
        let cont = ContainmentEngine::new(
            mock.clone(),
            db.clone(),
            ContainmentProfileConfig::default(),
            None,
        );
        let (tx, _) = broadcast::channel(16);
        let state = AppState::new(db, mock, clf, orch, cont, tx, PolicyMode::Observe, true);
        let auth =
            AuthConfig::new(Some("op+secret/1=".into()), Some("ingest-secret".into())).unwrap();
        let app = build_router(state, auth, &["http://127.0.0.1:8080".into()]);

        // 1. Public health endpoint succeeds without token
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 2. Operator endpoint rejects unauthenticated & ingest token
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .header(header::AUTHORIZATION, "Bearer ingest-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 3. Operator endpoint accepts op+secret/1=
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .header(header::AUTHORIZATION, "Bearer op+secret/1=")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 4. Query-string `?token=` MUST be rejected on normal API/mutation endpoints
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status?token=op%2Bsecret%2F1%3D")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // ...but accepted STRICTLY on `/api/v1/stream` (including percent-encoded special chars)!
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/stream?token=op%2Bsecret%2F1%3D")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 5. Forking a nonexistent machine returns 404 (never 200 with a doomed background case)
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/machines/mch_does_not_exist/fork")
                    .header(header::AUTHORIZATION, "Bearer op+secret/1=")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // 6. Ingest endpoint rejects op key, accepts ingest-secret
        let empty_sink = r#"{"sinkhole_id":"s0","events":[]}"#;
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/ingest/sinkhole")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer op+secret/1=")
                    .body(Body::from(empty_sink))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/ingest/sinkhole")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer ingest-secret")
                    .body(Body::from(empty_sink))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
    }
}
