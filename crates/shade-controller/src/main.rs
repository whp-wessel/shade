use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use shade_common::{PolicyMode, StreamEvent};
use shade_controller::api::build_router;
use shade_controller::classifier::TwoHeadClassifier;
use shade_controller::containment::ContainmentEngine;
use shade_controller::db::ShadeDb;
use shade_controller::shadow::{GuardrailConfig, ShadowGuardrails, ShadowOrchestrator};
use shade_controller::state::AppState;
use shade_controller::virtax::{LiveVirtaxClient, MockVirtaxClient, VirtaxClient};
use tokio::sync::broadcast;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "shade-controller",
    about = "Zero-Inspection Abuse Classifier & Shadow-Fork Quarantine Controller for Virtax"
)]
struct Args {
    /// HTTP/SSE & Operator UI listen address
    #[arg(long, env = "SHADE_LISTEN", default_value = "0.0.0.0:8080")]
    listen: String,

    /// Embedded SQLite (WAL) database path
    #[arg(long, env = "SHADE_DB", default_value = "/var/lib/shade/shade.db")]
    db_path: PathBuf,

    /// Directory containing model_net.json, model_host_pmu.json, model_host_nopmu.json, fusion_config.json
    #[arg(long, env = "SHADE_MODELS_DIR", default_value = "models")]
    models_dir: PathBuf,

    /// Initial global policy mode (observe | shadow_verify | auto_contain)
    #[arg(long, env = "SHADE_POLICY", default_value = "shadow_verify")]
    policy: PolicyMode,

    /// Optional allowed sinkhole CIDR for shadow clones (e.g. 10.70.254.1/32); None = Egress::Nothing
    #[arg(long, env = "SHADE_SINKHOLE_CIDR")]
    sinkhole_cidr: Option<String>,

    /// Max simultaneous shadow clones per worker
    #[arg(long, env = "SHADE_MAX_SHADOWS", default_value_t = 2)]
    max_shadows: usize,

    /// Shadow clone observation duration in seconds (15-45s)
    #[arg(long, env = "SHADE_OBSERVE_SEC", default_value_t = 25)]
    observe_sec: u64,

    /// Hard TTL watchdog limit in seconds
    #[arg(long, env = "SHADE_HARD_TTL_SEC", default_value_t = 45)]
    hard_ttl_sec: u64,

    /// Per-VM fork cooldown in seconds
    #[arg(long, env = "SHADE_FORK_COOLDOWN_SEC", default_value_t = 300)]
    fork_cooldown_sec: u64,

    /// Optional webhook URL for confirmed containment/restore notifications
    #[arg(long, env = "SHADE_WEBHOOK_URL")]
    webhook_url: Option<String>,

    /// Use in-memory MockVirtaxClient (for local UI development without a live Virtax cluster)
    #[arg(long, default_value_t = false)]
    mock_virtax: bool,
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
    let db = ShadeDb::open(&args.db_path)?;

    let virtax: Arc<dyn VirtaxClient> = if args.mock_virtax {
        tracing::warn!("starting shade-controller with MockVirtaxClient (--mock-virtax)");
        Arc::new(MockVirtaxClient::new())
    } else {
        Arc::new(LiveVirtaxClient::from_env().await?)
    };

    // Startup Orphan Sweeper: destroy any leftover shade.role=shadow VMs from previous crash/SIGKILL
    ShadowGuardrails::sweep_orphans(virtax.as_ref(), &db).await;

    // Spawn independent 45s Hard TTL Watchdog
    let _watchdog =
        ShadowGuardrails::spawn_ttl_watchdog(virtax.clone(), db.clone(), args.hard_ttl_sec);

    let classifier = TwoHeadClassifier::load_from_dir(&args.models_dir)?;
    let (stream_tx, _) = broadcast::channel::<StreamEvent>(1024);

    let guardrails = ShadowGuardrails::new(GuardrailConfig {
        max_concurrent_shadows_per_worker: args.max_shadows,
        shadow_hard_ttl_sec: args.hard_ttl_sec,
        per_vm_fork_cooldown_sec: args.fork_cooldown_sec,
        observe_duration_sec: args.observe_sec,
        ..Default::default()
    });

    let tx_for_cases = stream_tx.clone();
    let orchestrator = ShadowOrchestrator::new(
        virtax.clone(),
        db.clone(),
        guardrails,
        args.sinkhole_cidr.clone(),
        Arc::new(move |case| {
            let _ = tx_for_cases.send(StreamEvent::CaseUpdated(Box::new(case)));
        }),
    );

    if let Err(err) = orchestrator.ensure_quarantine_network().await {
        tracing::warn!(error = %err, "could not pre-create shade-quarantine network on startup");
    }

    let containment = ContainmentEngine::new(virtax.clone(), db.clone(), args.webhook_url.clone());

    let state = AppState::new(
        db,
        virtax,
        classifier,
        orchestrator,
        containment,
        stream_tx,
        args.policy,
    );

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    tracing::info!(
        listen = %args.listen,
        policy = %args.policy.as_str(),
        models = %args.models_dir.display(),
        "shade-controller listening (Privacy Guarantee: 0B guest RAM, 0B guest disk, 0B L7 payload)"
    );
    axum::serve(listener, app).await?;
    Ok(())
}
