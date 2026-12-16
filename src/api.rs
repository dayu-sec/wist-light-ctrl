//! HTTP API：
//! - 匿名：`GET /livez`
//! - 运维/状态：`GET /healthz`
//! - center：`POST /api/v1/center/probe-tasks`、`POST /api/v1/center/probe-tasks/{probe_id}/revoke`
//! - agent：`POST /api/v1/agent/probe-tasks:claim`
//!
//! 身份来自 TLS 层注入的请求扩展（`CenterIdentity` / `AgentIdentity`，由 mTLS 验链后
//! 从客户端证书 URI SAN 解析写入）。**不读任何请求头里的自述身份**。
//! center 的租户范围与 scope 由部署侧登记表（`[identity.centers]`）决定。

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde_json::{Value, json};

use crate::identity::{AgentIdentity, CenterIdentity, CenterRegistry};
use crate::model::{ClaimRequest, ProbeResult, RegisterTaskRequest, RegisterTaskResponse};
use crate::service::{Service, ServiceError};

#[derive(Clone)]
pub struct AppState {
    pub service: Arc<Service>,
    pub vantage_id: String,
    pub version: &'static str,
    pub centers: Arc<CenterRegistry>,
}

impl AppState {
    pub fn new(
        service: Arc<Service>,
        vantage_id: String,
        version: &'static str,
        centers: CenterRegistry,
    ) -> Self {
        Self {
            service,
            vantage_id,
            version,
            centers: Arc::new(centers),
        }
    }
}

/// 仅探活路由（明文独立监听用；不暴露任何业务 API）。
pub fn health_router(state: AppState) -> Router {
    Router::new()
        .route("/livez", get(livez))
        .route("/healthz", get(healthz))
        .with_state(state)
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

fn center_context(
    identity: Option<Extension<CenterIdentity>>,
    centers: &CenterRegistry,
    required_scope: &str,
) -> Result<CenterContext, ApiError> {
    let Some(Extension(identity)) = identity else {
        return Err(ApiError::unauthorized(
            "center service client certificate required",
        ));
    };
    let Some(grant) = centers.get(&identity.service) else {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "service_not_registered",
            format!("center service {} is not registered", identity.service),
        ));
    };
    if !grant.has_scope(required_scope) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "service_scope_denied",
            format!("missing scope {required_scope}"),
        ));
    }
    Ok(CenterContext {
        tenant_id: grant.tenant_id.clone(),
    })
}

fn agent_context(identity: Option<Extension<AgentIdentity>>) -> Result<AgentContext, ApiError> {
    let Some(Extension(identity)) = identity else {
        return Err(ApiError::unauthorized("agent client certificate required"));
    };
    Ok(AgentContext {
        tenant_id: identity.tenant_id.clone(),
        env_id: identity.env_id.clone(),
        agent_id: identity.agent_id.clone(),
    })
}

async fn register_task(
    State(state): State<AppState>,
    identity: Option<Extension<CenterIdentity>>,
    Json(request): Json<RegisterTaskRequest>,
) -> Result<(StatusCode, Json<RegisterTaskResponse>), ApiError> {
    let center = center_context(identity, &state.centers, "probe:write")?;
    let response = state
        .service
        .register(&center.tenant_id, request, Utc::now())
        .await
        .map_err(ApiError::from_service)?;
    Ok((StatusCode::CREATED, Json(response)))
}

async fn revoke_task(
    State(state): State<AppState>,
    identity: Option<Extension<CenterIdentity>>,
    Path(probe_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let center = center_context(identity, &state.centers, "probe:write")?;
    state
        .service
        .revoke(&center.tenant_id, &probe_id, Utc::now())
        .await
        .map_err(ApiError::from_service)?;
    Ok(Json(json!({ "revoked": true })))
}

async fn claim_task(
    State(state): State<AppState>,
    identity: Option<Extension<AgentIdentity>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(request): Json<ClaimRequest>,
) -> Result<Json<ProbeResult>, ApiError> {
    let agent = agent_context(identity)?;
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
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
    }

    fn from_service(error: ServiceError) -> Self {
        let status = match &error {
            ServiceError::InvalidInput(_) => StatusCode::BAD_REQUEST,
            ServiceError::NotFound => StatusCode::NOT_FOUND,
            ServiceError::Forbidden => StatusCode::FORBIDDEN,
            ServiceError::Expired | ServiceError::Revoked | ServiceError::InProgress => {
                StatusCode::CONFLICT
            }
            ServiceError::RateLimited | ServiceError::QuotaExceeded => {
                StatusCode::TOO_MANY_REQUESTS
            }
            ServiceError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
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
