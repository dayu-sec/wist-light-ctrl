//! HTTP API：
//! - 匿名：`GET /livez`
//! - 运维/状态：`GET /healthz`
//! - center：`POST /api/v1/center/probe-tasks`、`POST /api/v1/center/probe-tasks/{probe_id}/revoke`
//! - agent：`POST /api/v1/agent/probe-tasks:claim`
//!
//! 身份头说明（骨架阶段）：当前按 P0 的「可信 TLS/Ingress 注入身份头」口径读取：
//! - center：`x-light-tenant` + `x-light-scopes: probe:write`
//! - agent：`x-light-agent-tenant` / `x-light-agent-env` / `x-light-agent-id`
//!
//! 后续按设计文档替换/mTLS 验链：
//! - center：服务证书 + 租户范围；
//! - agent：既有 agent CA 链 + URI SAN，核对登记对象 == 认领人。

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde_json::{Value, json};

use crate::model::{ClaimRequest, ProbeResult, RegisterTaskRequest, RegisterTaskResponse};
use crate::service::{Service, ServiceError};

#[derive(Clone)]
pub struct AppState {
    pub service: Arc<Service>,
    pub vantage_id: String,
    pub version: &'static str,
}

impl AppState {
    pub fn new(service: Arc<Service>, vantage_id: String, version: &'static str) -> Self {
        Self {
            service,
            vantage_id,
            version,
        }
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/livez", get(livez))
        .route("/healthz", get(healthz))
        .route("/api/v1/center/probe-tasks", post(register_task))
        .route(
            "/api/v1/center/probe-tasks/{probe_id}/revoke",
            post(revoke_task),
        )
        .route("/api/v1/agent/probe-tasks:claim", post(claim_task))
        .with_state(state)
}

async fn livez() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn healthz(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": state.version,
        "vantage_id": state.vantage_id,
    }))
}

struct CenterContext {
    tenant_id: String,
}

struct AgentContext {
    tenant_id: String,
    env_id: String,
    agent_id: String,
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn center_context(headers: &HeaderMap) -> Result<CenterContext, ApiError> {
    let tenant_id = header_value(headers, "x-light-tenant")
        .ok_or_else(|| ApiError::unauthorized("missing x-light-tenant"))?;
    let scopes = header_value(headers, "x-light-scopes").unwrap_or_default();
    let granted = scopes
        .split([',', ' '])
        .map(str::trim)
        .any(|scope| scope == "probe:write" || scope == "probe:*");
    if !granted {
        return Err(ApiError::forbidden("missing scope probe:write"));
    }
    Ok(CenterContext { tenant_id })
}

fn agent_context(headers: &HeaderMap) -> Result<AgentContext, ApiError> {
    let tenant_id = header_value(headers, "x-light-agent-tenant")
        .ok_or_else(|| ApiError::unauthorized("missing x-light-agent-tenant"))?;
    let env_id = header_value(headers, "x-light-agent-env")
        .ok_or_else(|| ApiError::unauthorized("missing x-light-agent-env"))?;
    let agent_id = header_value(headers, "x-light-agent-id")
        .ok_or_else(|| ApiError::unauthorized("missing x-light-agent-id"))?;
    Ok(AgentContext {
        tenant_id,
        env_id,
        agent_id,
    })
}

async fn register_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RegisterTaskRequest>,
) -> Result<(StatusCode, Json<RegisterTaskResponse>), ApiError> {
    let center = center_context(&headers)?;
    let response = state
        .service
        .register(&center.tenant_id, request, Utc::now())
        .map_err(ApiError::from_service)?;
    Ok((StatusCode::CREATED, Json(response)))
}

async fn revoke_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(probe_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let center = center_context(&headers)?;
    state
        .service
        .revoke(&center.tenant_id, &probe_id, Utc::now())
        .map_err(ApiError::from_service)?;
    Ok(Json(json!({ "revoked": true })))
}

async fn claim_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(request): Json<ClaimRequest>,
) -> Result<Json<ProbeResult>, ApiError> {
    let agent = agent_context(&headers)?;
    let observed_ip = peer.ip();
    let result = state
        .service
        .claim(
            &agent.tenant_id,
            &agent.env_id,
            &agent.agent_id,
            &request.probe_id,
            &request.token,
            observed_ip,
            Utc::now(),
        )
        .await
        .map_err(ApiError::from_service)?;
    Ok(Json(result))
}

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "unauthorized",
            message: message.into(),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "forbidden",
            message: message.into(),
        }
    }

    fn from_service(error: ServiceError) -> Self {
        let status = match &error {
            ServiceError::InvalidInput(_) => StatusCode::BAD_REQUEST,
            ServiceError::NotFound => StatusCode::NOT_FOUND,
            ServiceError::Forbidden => StatusCode::FORBIDDEN,
            ServiceError::Expired | ServiceError::Revoked | ServiceError::InProgress => {
                StatusCode::CONFLICT
            }
        };
        Self {
            status,
            code: error.code(),
            message: error.message(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(json!({
            "error": {
                "code": self.code,
                "message": self.message,
            }
        }));
        (self.status, body).into_response()
    }
}
