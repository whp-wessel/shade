use std::convert::Infallible;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{StatusCode, Uri, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures::stream::Stream;
use rust_embed::RustEmbed;
use shade_common::{
    ContainRequest, FeatureIngestBatch, ForkTriggerResponse, SinkholeIngestBatch, ThreatClass,
    UpdatePolicyRequest,
};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tower_http::cors::CorsLayer;

use crate::state::AppState;

#[derive(RustEmbed)]
#[folder = "../../ui/dist"]
struct UiAssets;

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/status", get(get_status))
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
        .route("/api/v1/ingest/features", post(ingest_features))
        .route("/api/v1/ingest/sinkhole", post(ingest_sinkhole))
        .route("/api/v1/stream", get(sse_stream))
        .fallback(serve_ui)
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn get_status(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.cluster_status())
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
    let (suspected, conf, attrs) = state
        .get_machine_view(&id)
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
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;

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
    let snap = state
        .containment
        .contain_machine(
            &id,
            "operator",
            &reason,
            req.egress_policy,
            req.forensic_point_id.clone(),
            None,
        )
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;

    state.mark_machine_contained(&id, snap.forensic_point_id.clone());
    Ok(Json(snap))
}

async fn restore_machine(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<impl IntoResponse, (StatusCode, String)> {
    let snap = state
        .containment
        .restore_machine(&id, "operator")
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    state.mark_machine_restored(&id);
    Ok(Json(snap))
}

async fn list_cases(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.db.list_cases(100).unwrap_or_default())
}

async fn get_case(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<impl IntoResponse, (StatusCode, String)> {
    state
        .db
        .get_case(&id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map(Json)
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("case {id} not found")))
}

async fn list_alerts(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.db.list_alerts(100).unwrap_or_default())
}

async fn list_audit(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.db.list_audit(200).unwrap_or_default())
}

async fn export_bundle(State(state): State<AppState>) -> impl IntoResponse {
    let bundle = serde_json::json!({
        "exported_at": chrono::Utc::now(),
        "privacy_guarantee": state.privacy_counters(),
        "status": state.cluster_status(),
        "machines": state.list_machines(),
        "cases": state.db.list_cases(200).unwrap_or_default(),
        "alerts": state.db.list_alerts(200).unwrap_or_default(),
        "audit": state.db.list_audit(200).unwrap_or_default(),
    });
    Json(bundle)
}

async fn update_policy(
    State(state): State<AppState>,
    Json(req): Json<UpdatePolicyRequest>,
) -> impl IntoResponse {
    state.set_policy(req.mode, req.label_selector);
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

    let asset = UiAssets::get(key).or_else(|| UiAssets::get("index.html"));
    match asset {
        Some(content) => {
            let mime = mime_for_path(if UiAssets::get(key).is_some() {
                key
            } else {
                "index.html"
            });
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, mime)],
                content.data.into_owned(),
            )
                .into_response()
        }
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
    } else if path.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}
