//! HTTP 路由：当前只提供匿名存活/健康端点，业务 API 按设计文档逐步加入。

use axum::{Json, Router, routing::get};
use serde_json::{Value, json};

#[derive(Debug, Clone)]
pub struct AppState {
    pub vantage_id: String,
    pub version: &'static str,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/livez", get(livez))
        .route("/healthz", get(healthz))
        .with_state(state)
}

async fn livez() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn healthz(axum::extract::State(state): axum::extract::State<AppState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": state.version,
        "vantage_id": state.vantage_id,
    }))
}
