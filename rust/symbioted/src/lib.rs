mod access;
mod accesskey;
pub mod ai_engine;
pub mod api;
mod arcade;
pub mod audit;
pub mod auth;
mod background;
mod behavior;
mod boot;
mod bridge;
mod cli;
pub mod bus;
mod connparse;
mod core_alias;
mod datasources;
mod destinations;
mod detections;
mod defense;
pub mod ext;
mod features;
pub mod guard;
mod host;
mod http;
pub mod jobs;
mod overview;
mod proxy;
pub mod redact;
mod reqlog;
mod reports;
mod integrations;
mod mfa;
pub mod notify;
mod playbooks;
mod scanners;
pub mod sse;
mod shield;
mod soc;
mod source_conn;
mod sso;
mod source_detect;
mod state;
mod threats;
pub mod web;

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
    let command = std::env::args().nth(1);
    if cli::is_cli_command(command.as_deref()) {
        let args: Vec<String> = std::env::args().skip(2).collect();
        if let Err(err) = cli::dispatch(command.as_deref().unwrap_or("help"), &args).await {
            std::process::exit(cli::report(&err));
        }
        return Ok(());
    }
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
    if command.as_deref() == Some("key") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        return accesskey::run_cli(&args).await;
    }
    let config = load_config()?;
    let state = AppState::from_config(config).await?;
    match command.as_deref() {
        Some("mcp") => serve_stdio(state.store.clone(), (*state.config).clone())
            .await
            .context("mcp server stopped"),
        Some("run") | Some("up") | None => run_daemon(state).await,
        Some(other) => anyhow::bail!("unknown command {other}. Run `symbiote help`."),
    }
}

async fn run_daemon(state: AppState) -> anyhow::Result<()> {
    let join = |host: &str, port: u16| if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let console_addr: SocketAddr = join(&state.config.console_host, state.config.console_port)
        .parse()
        .context("console address (CONSOLE_HOST)")?;
    let proxy_addr: SocketAddr = join(&state.config.proxy_host, state.config.proxy_port)
        .parse()
        .context("proxy address (PROXY_HOST)")?;
    let display = |host: &str| if host == "0.0.0.0" || host == "::" { "127.0.0.1".to_string() } else if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    boot::play(
        &format!("http://{}:{}", display(&state.config.console_host), state.config.console_port),
        &format!("http://{}:{}", display(&state.config.proxy_host), state.config.proxy_port),
    );
    let console_listener = TcpListener::bind(console_addr).await.with_context(|| format!("console port {console_addr}"))?;
    let proxy_listener = TcpListener::bind(proxy_addr).await.with_context(|| format!("proxy port {proxy_addr}"))?;

    background::spawn(state.clone());
    host::spawn(state.clone());
    arcade::spawn(state.clone());
    jobs::spawn_core_jobs(&state);
    soc::spawn(&state);
    datasources::spawn(&state);
    reqlog::spawn(&state);
    integrations::spawn(&state);
    detections::spawn(&state);
    playbooks::spawn(&state);
    reports::spawn(&state);
    state.intel.spawn_updater();
    state.shield.spawn(std::path::PathBuf::from(&state.config.data_dir), state.http.clone(), state.store.clone());

    let console_state = state.clone();
    let console_stop = state.shutdown.clone();
    let console = tokio::spawn(async move {
        info!("console listening on {console_addr}");
        axum::serve(
            console_listener,
            console_router(console_state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { console_stop.wait().await })
        .await?;
        Ok::<(), anyhow::Error>(())
    });
    let proxy_state = state.clone();
    let proxy_stop = state.shutdown.clone();
    let proxy = tokio::spawn(async move {
        info!("proxy listening on {proxy_addr}");
        axum::serve(
            proxy_listener,
            proxy::proxy_router(proxy_state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { proxy_stop.wait().await })
        .await?;
        Ok::<(), anyhow::Error>(())
    });

    shutdown_signal().await;
    info!("shutting down");
    state.shutdown.trigger();
    let drained = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let _ = console.await;
        let _ = proxy.await;
    })
    .await;
    if drained.is_err() {
        tracing::warn!("open connections did not close within 10s");
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(term) => term,
            Err(_) => {
                tokio::signal::ctrl_c().await.ok();
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await.ok();
}
