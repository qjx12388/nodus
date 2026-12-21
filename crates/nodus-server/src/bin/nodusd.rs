use clap::Parser;
use nodus_server::build_router;
use nodus_server::state::{AppState, ServerConfig};

#[derive(Debug, Parser)]
#[command(name = "nodusd", version, about = "Nodus self-hosted E2EE sync, RBAC, SSO, audit & live-share server")]
struct Cli {
    #[arg(long, env = "NODUS_BIND", default_value = "0.0.0.0:8787")]
    bind: String,

    #[arg(long, env = "DATABASE_URL", default_value = "sqlite://nodus-server.db")]
    database_url: String,

    #[arg(long, env = "NODUS_JWT_SECRET", default_value = "change-this-jwt-secret-in-production-32b")]
    jwt_secret: String,

    #[arg(long, env = "NODUS_PUBLIC_URL", default_value = "http://127.0.0.1:8787")]
    public_url: String,

    #[arg(long, env = "NODUS_AI_UPSTREAM_URL")]
    ai_upstream_url: Option<String>,

    #[arg(long, env = "NODUS_AI_UPSTREAM_KEY")]
    ai_upstream_key: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "nodusd=info,nodus_server=info,tower_http=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let cfg = ServerConfig {
        database_url: cli.database_url,
        bind_addr: cli.bind.clone(),
        jwt_secret: cli.jwt_secret.into_bytes(),
        public_base_url: cli.public_url,
        ai_upstream_url: cli.ai_upstream_url,
        ai_upstream_key: cli.ai_upstream_key,
        ..ServerConfig::default()
    };

    let state = AppState::new(cfg).await?;
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&cli.bind).await?;
    tracing::info!("nodusd listening on http://{}", cli.bind);
    axum::serve(listener, app).await?;
    Ok(())
}
