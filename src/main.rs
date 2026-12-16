//! `wist-light-ctrl` 进程入口。

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use wist_light_ctrl::api::{AppState, router};
use wist_light_ctrl::config::Config;
use wist_light_ctrl::service::Service;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let config_path = std::env::args().nth(1);
    let config = Config::load(config_path.as_deref().map(Path::new))?;
    let listen_addr = config.server.listen_addr.clone();
    let service = Arc::new(Service::new(config.vantage.id.clone(), &config.probe));
    let state = AppState::new(
        service,
        config.vantage.id.clone(),
        env!("CARGO_PKG_VERSION"),
    );

    let listener = tokio::net::TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("bind {listen_addr}"))?;
    log::info!(
        "wist-light-ctrl starting: listen={listen_addr} vantage={} version={}",
        state.vantage_id,
        state.version
    );

    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .context("server exited")?;
    Ok(())
}
