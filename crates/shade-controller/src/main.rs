use clap::Parser;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "shade-controller",
    about = "Shade zero-inspection abuse controller"
)]
struct Args {
    #[arg(long, env = "SHADE_LISTEN", default_value = "0.0.0.0:8080")]
    listen: String,

    #[arg(long, env = "SHADE_DB", default_value = "/var/lib/shade/shade.db")]
    db_path: String,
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
    let _db = shade_controller::db::ShadeDb::open(&args.db_path)?;
    tracing::info!(listen = %args.listen, db = %args.db_path, "shade-controller Phase 1 initialized");
    Ok(())
}
