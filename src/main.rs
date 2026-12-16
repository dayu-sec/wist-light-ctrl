//! `wist-light-ctrl` 进程入口。

use std::path::Path;

use anyhow::Context;
use wist_light_ctrl::api::{AppState, router};
use wist_light_ctrl::config::Config;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let config_path = std::env::args().nth(1);
    let config = Config::load(config_path.as_deref().map(Path::new))?;
    let listen_addr = config.server.listen_addr.clone();
    let state = AppState {
        vantage_id: config.vantage.id.clone(),
        version: env!("CARGO_PKG_VERSION"),
    };

    let listener = tokio::net::TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("bind {listen_addr}"))?;
    log::info!(
        "wist-light-ctrl starting: listen={listen_addr} vantage={} version={}",
        state.vantage_id,
        state.version
    );

    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .context("server exited")?;
    Ok(())
}
