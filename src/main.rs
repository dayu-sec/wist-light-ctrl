//! `wist-light-ctrl` 进程入口。
//!
//! 配置了 `[identity]` 时以严格 mTLS 服务（同一监听同时接受 center 服务证书与
//! 按租户 CA 验链的 agent 证书）；未配置时降级为明文但所有业务 API 因无已验证身份而拒绝。

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use axum::extract::ConnectInfo;
use hyper_util::rt::TokioIo;
use tokio_rustls::TlsAcceptor;
use wist_light_ctrl::api::{AppState, health_router, router};
use wist_light_ctrl::config::Config;
use wist_light_ctrl::identity::ClientIdentity;
use wist_light_ctrl::service::Service;
use wist_light_ctrl::store::{MemoryStore, TaskStore};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let config_path = std::env::args().nth(1);
    let config = Config::load(config_path.as_deref().map(Path::new))?;
    let listen_addr = config.server.listen_addr.clone();

    let store = build_store(&config).await?;
    log::info!("task store: {}", store.kind());
    let service = Arc::new(Service::new(config.vantage.id.clone(), &config, store));
    let centers = config
        .identity
        .as_ref()
        .map(|identity| identity.center_registry())
        .unwrap_or_default();
    let state = AppState::new(
        service,
        config.vantage.id.clone(),
        env!("CARGO_PKG_VERSION"),
        centers,
    );

    let listener = tokio::net::TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("bind {listen_addr}"))?;
    if let Some(health_addr) = config.server.health_listen_addr.clone() {
        let health_listener = tokio::net::TcpListener::bind(&health_addr)
            .await
            .with_context(|| format!("bind health listener {health_addr}"))?;
        let health_app = health_router(state.clone());
        log::info!("health endpoints on {health_addr}");
        tokio::spawn(async move {
            if let Err(err) = axum::serve(health_listener, health_app).await {
                log::error!("health listener exited: {err}");
            }
        });
    }
    let app = router(state);
    log::info!(
        "wist-light-ctrl starting: listen={listen_addr} vantage={} version={} mtls={}",
        config.vantage.id,
        env!("CARGO_PKG_VERSION"),
        config.identity.is_some(),
    );

    match &config.identity {
        Some(identity) => {
            let tls_config = wist_light_ctrl::tls::build_server_config(identity)
                .context("build mTLS server config")?;
            serve_tls(listener, app, tls_config, &listen_addr).await
        }
        None => {
            log::warn!(
                "identity not configured: serving plain HTTP; all API calls will be rejected \
                 because no verified client identity is present"
            );
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .context("server exited")
        }
    }
}

async fn build_store(config: &Config) -> anyhow::Result<Arc<dyn TaskStore>> {
    match config.storage.database_url.as_deref() {
        Some(url) if !url.trim().is_empty() => build_pg_store(url.trim()).await,
        _ => {
            log::warn!(
                "no [storage] database_url: in-memory task store (tasks are lost on restart)"
            );
            Ok(Arc::new(MemoryStore::new()))
        }
    }
}

#[cfg(feature = "pg")]
async fn build_pg_store(url: &str) -> anyhow::Result<Arc<dyn TaskStore>> {
    let store = wist_light_ctrl::store::PgStore::connect(url, 10).await?;
    store.migrate().await?;
    Ok(Arc::new(store))
}

#[cfg(not(feature = "pg"))]
async fn build_pg_store(_url: &str) -> anyhow::Result<Arc<dyn TaskStore>> {
    anyhow::bail!("this build has no `pg` feature: rebuild with --features pg or drop database_url")
}

async fn serve_tls(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    tls_config: rustls::ServerConfig,
    listen_addr: &str,
) -> anyhow::Result<()> {
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));
    log::info!("serving mTLS on {listen_addr}");
    let mut shutdown = std::pin::pin!(tokio::signal::ctrl_c());
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                log::info!("shutting down");
                return Ok(());
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        log::warn!("accept failed: {err}");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let tls_stream = match acceptor.accept(stream).await {
                        Ok(stream) => stream,
                        Err(err) => {
                            log::warn!("mTLS handshake failed from {peer_addr}: {err}");
                            return;
                        }
                    };
                    let identity = match wist_light_ctrl::tls::peer_identity(tls_stream.get_ref().1) {
                        Ok(identity) => identity,
                        Err(err) => {
                            log::warn!(
                                "verified client certificate from {peer_addr} has no usable identity: {err}"
                            );
                            return;
                        }
                    };
                    let io = TokioIo::new(tls_stream);
                    let service = hyper::service::service_fn(
                        move |mut request: hyper::Request<hyper::body::Incoming>| {
                            let app = app.clone();
                            let identity = identity.clone();
                            async move {
                                request.extensions_mut().insert(ConnectInfo(peer_addr));
                                match identity {
                                    ClientIdentity::Agent(agent) => {
                                        request.extensions_mut().insert(agent);
                                    }
                                    ClientIdentity::Center(center) => {
                                        request.extensions_mut().insert(center);
                                    }
                                }
                                tower::ServiceExt::oneshot(app, request).await
                            }
                        },
                    );
                    if let Err(err) = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await
                    {
                        log::warn!("http connection error from {peer_addr}: {err}");
                    }
                });
            }
        }
    }
}
