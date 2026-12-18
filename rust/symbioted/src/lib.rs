mod arcade;
mod background;
mod boot;
mod bridge;
mod defense;
mod host;
mod http;
mod overview;
mod proxy;
mod scanners;
mod shield;
mod state;

pub use http::console_router;
pub use proxy::spawn_proxy;
pub use state::AppState;

use std::net::SocketAddr;

use anyhow::Context;
use symbiote_core::load_config;
use symbiote_mcp::serve_stdio;
use tokio::net::TcpListener;
use tracing::info;

pub async fn run_from_env() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("symbioted=info,symbiote=info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let command = std::env::args().nth(1);
    if command.as_deref() == Some("node") {
        return host::run_node().await;
    }
    let config = load_config()?;
    let state = AppState::from_config(config).await?;
    match command.as_deref() {
        Some("mcp") => serve_stdio(state.store.clone(), (*state.config).clone())
            .await
            .context("mcp server stopped"),
        Some("run") | None => run_daemon(state).await,
        Some(other) => anyhow::bail!("unknown command {other}. Use `run`, `mcp` or `node`."),
    }
}

async fn run_daemon(state: AppState) -> anyhow::Result<()> {
    let host_for = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| state.config.host.clone());
    let join = |host: String, port: u16| if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let console_addr: SocketAddr = join(host_for("CONSOLE_HOST"), state.config.console_port)
        .parse()
        .context("console address (CONSOLE_HOST)")?;
    let proxy_addr: SocketAddr = join(host_for("PROXY_HOST"), state.config.proxy_port)
        .parse()
        .context("proxy address (PROXY_HOST)")?;
    let display_host = if state.config.host == "0.0.0.0" || state.config.host == "::" {
        "127.0.0.1"
    } else {
        state.config.host.as_str()
    };
    boot::play(
        &format!("http://{display_host}:{}", state.config.console_port),
        &format!("http://{display_host}:{}", state.config.proxy_port),
    );

    background::spawn(state.clone());
    host::spawn(state.clone());
    arcade::spawn(state.clone());
    state.intel.spawn_updater();
    state.shield.spawn(std::path::PathBuf::from(&state.config.data_dir), state.http.clone(), state.store.clone());

    let console_state = state.clone();
    let console = tokio::spawn(async move {
        let listener = TcpListener::bind(console_addr).await?;
        info!("console listening on {console_addr}");
        axum::serve(listener, console_router(console_state)).await?;
        Ok::<(), anyhow::Error>(())
    });
    let proxy_state = state.clone();
    let proxy = tokio::spawn(async move {
        let listener = TcpListener::bind(proxy_addr).await?;
        info!("proxy listening on {proxy_addr}");
        axum::serve(
            listener,
            proxy::proxy_router(proxy_state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
        Ok::<(), anyhow::Error>(())
    });

    tokio::signal::ctrl_c().await.ok();
    console.abort();
    proxy.abort();
    Ok(())
}
