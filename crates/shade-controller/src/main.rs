use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use parking_lot::Mutex;
use shade_common::{PolicyMode, StreamEvent};
use shade_controller::api::build_router;
use shade_controller::auth::AuthConfig;
use shade_controller::classifier::TwoHeadClassifier;
use shade_controller::containment::ContainmentEngine;
use shade_controller::db::ShadeDb;
use shade_controller::shadow::{GuardrailConfig, ShadowGuardrails, ShadowOrchestrator};
use shade_controller::state::AppState;
use shade_controller::virtax::{LiveVirtaxClient, MockVirtaxClient, VirtaxClient};
use shade_core::policy::ContainmentProfileConfig;
use tokio::sync::broadcast;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "shade-controller",
    about = "Zero-Inspection Abuse Classifier & Shadow-Fork Quarantine Controller for Virtax"
)]
struct Args {
    /// HTTP/SSE & Operator UI listen address (defaults to loopback 127.0.0.1 for security)
    #[arg(long, env = "SHADE_LISTEN", default_value = "127.0.0.1:8080")]
    listen: String,

    /// Embedded SQLite (WAL) database path
    #[arg(long, env = "SHADE_DB", default_value = "/var/lib/shade/shade.db")]
    db_path: PathBuf,

    /// Directory containing model JSON / .json.gz artifacts and fusion_config.json
    #[arg(long, env = "SHADE_MODELS_DIR", default_value = "models")]
    models_dir: PathBuf,

    /// Initial global policy mode (observe | shadow_verify | auto_contain)
    #[arg(long, env = "SHADE_POLICY", default_value = "shadow_verify")]
    policy: PolicyMode,

    /// Optional allowed sinkhole CIDR for shadow clones (e.g. 10.64.0.1/32); None = Egress::Nothing
    #[arg(long, env = "SHADE_SINKHOLE_CIDR")]
    sinkhole_cidr: Option<String>,

    /// Bearer token protecting operator/UI/CLI endpoints (required unless listening on loopback)
    #[arg(long, env = "SHADE_API_KEY")]
    api_key: Option<String>,

    /// Dedicated Bearer token protecting worker agent/sinkhole ingest endpoints (defaults to SHADE_API_KEY)
    #[arg(long, env = "SHADE_INGEST_KEY")]
    ingest_key: Option<String>,

    /// Comma-separated allowed CORS origins (never permissive)
    #[arg(
        long,
        env = "SHADE_CORS_ORIGINS",
        default_value = "http://127.0.0.1:8080,http://localhost:8080,http://127.0.0.1:8480,http://localhost:8480,http://localhost:5173"
    )]
    cors_origins: String,

    /// Optional comma-separated safe internal CIDRs preserved under surgical AllowlistOnly containment
    #[arg(long, env = "SHADE_SAFE_ALLOWLIST_CIDRS", default_value = "")]
    safe_allowlist_cidrs: String,

    /// Allow HTTPS (TCP/443) to safe allowlist CIDRs when containing cryptominers
    #[arg(long, env = "SHADE_MINER_ALLOW_SAFE_HTTPS", default_value_t = true)]
    miner_allow_safe_https: bool,

    /// Max simultaneous shadow clones per worker
    #[arg(long, env = "SHADE_MAX_SHADOWS", default_value_t = 2)]
    max_shadows: usize,

    /// Shadow clone observation duration in seconds (15-45s; early-exit confirms fast abuse in 4-12s)
    #[arg(long, env = "SHADE_OBSERVE_SEC", default_value_t = 25)]
    observe_sec: u64,

    /// Hard TTL watchdog limit in seconds
    #[arg(long, env = "SHADE_HARD_TTL_SEC", default_value_t = 45)]
    hard_ttl_sec: u64,

    /// Per-VM fork cooldown in seconds
    #[arg(long, env = "SHADE_FORK_COOLDOWN_SEC", default_value_t = 300)]
    fork_cooldown_sec: u64,

    /// Prune vanished non-contained VMs after this many seconds unseen
    #[arg(long, env = "SHADE_VM_TTL_SEC", default_value_t = 60)]
    vm_ttl_sec: i64,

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
    let auth = AuthConfig::new(args.api_key.clone(), args.ingest_key.clone())?;
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    auth.check_listen_addr(listener.local_addr()?)?;
    if !auth.is_enabled() {
        tracing::warn!(
            listen = %args.listen,
            "SHADE_API_KEY is unset; running without bearer auth on loopback (local dev only)"
        );
    }

    let db = ShadeDb::open(&args.db_path)?;

    let virtax: Arc<dyn VirtaxClient> = if args.mock_virtax {
        tracing::warn!("starting shade-controller with MockVirtaxClient (--mock-virtax)");
        Arc::new(MockVirtaxClient::new())
    } else {
        Arc::new(LiveVirtaxClient::from_env().await?)
    };

    // Startup Orphan Sweeper: destroy any leftover shade.role=shadow VMs from previous crash/SIGKILL
    let case_store: Arc<dyn shade_core::traits::CaseStore> = Arc::new(db.clone());
    ShadowGuardrails::sweep_orphans(virtax.as_ref(), case_store.as_ref()).await;

    // Spawn independent 45s Hard TTL Watchdog
    let _watchdog =
        ShadowGuardrails::spawn_ttl_watchdog(virtax.clone(), case_store.clone(), args.hard_ttl_sec);

    let classifier = Arc::new(Mutex::new(TwoHeadClassifier::load_from_dir(
        &args.models_dir,
    )?));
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
        case_store,
        guardrails,
        classifier.clone(),
        args.sinkhole_cidr.clone(),
        Arc::new(move |case| {
            let _ = tx_for_cases.send(StreamEvent::CaseUpdated(Box::new(case)));
        }),
    );

    if let Err(err) = orchestrator.ensure_quarantine_network().await {
        tracing::warn!(error = %err, "could not pre-create shade-quarantine network on startup");
    }

    let allowlist: Vec<String> = args
        .safe_allowlist_cidrs
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let profile_cfg = ContainmentProfileConfig {
        safe_allowlist_cidrs: allowlist,
        miner_allow_safe_https: args.miner_allow_safe_https,
    };
    let containment = ContainmentEngine::new(
        virtax.clone(),
        db.clone(),
        profile_cfg,
        args.webhook_url.clone(),
    )
    .with_stream_tx(stream_tx.clone());

    let state = AppState::new(
        db,
        virtax,
        classifier,
        orchestrator,
        containment,
        stream_tx,
        args.policy,
        auth.is_enabled(),
    );
    let _reaper = state.spawn_dead_vm_reaper(args.vm_ttl_sec.max(15));

    let cors_origins: Vec<String> = args
        .cors_origins
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let app = build_router(state, auth, &cors_origins);
    tracing::info!(
        listen = %args.listen,
        policy = %args.policy.as_str(),
        models = %args.models_dir.display(),
        sinkhole_cidr = ?args.sinkhole_cidr,
        "shade-controller listening (Privacy Guarantee: 0B guest RAM, 0B guest disk, 0B L7 payload)"
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    tracing::info!("shade-controller shut down cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("received SIGINT, draining shade-controller"),
        _ = terminate => tracing::info!("received SIGTERM, draining shade-controller"),
    }
}
