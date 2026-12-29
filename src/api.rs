//! HTTP API：
//! - 匿名：`GET /livez`
//! - 内部只读（明文内部监听，不对外发布）：`GET /healthz`、`GET /api/v1/admin/probe-records`
//! - agent：`POST /api/v1/agent/probe-tasks:claim`
//!
//! 测试许可由灯塔出站向中心拉取（`[center]`），本服务不再接受 center 直连登记。
//! 身份来自 TLS 层注入的请求扩展（`AgentIdentity`，由 mTLS 验链后从客户端证书 URI SAN 解析写入）。
//! **不读任何请求头里的自述身份**。

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Query, State};
use axum::http::{
    HeaderMap, HeaderValue, StatusCode,
    header::{AUTHORIZATION, CACHE_CONTROL},
};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::identity::AgentIdentity;
use crate::model::{ClaimRequest, ProbeResult, VantageKind};
use crate::service::{Service, ServiceError};
use crate::store::TaskRecord;

#[derive(Clone)]
pub struct AppState {
    pub service: Arc<Service>,
    pub vantage_id: String,
    pub vantage_kind: VantageKind,
    pub version: &'static str,
    /// 运维只读 API 的管理令牌；`None` = 只读 API 关闭（fail-closed）。
    pub admin_token: Option<String>,
}

impl AppState {
    pub fn new(
        service: Arc<Service>,
        vantage_id: String,
        vantage_kind: VantageKind,
        version: &'static str,
        admin_token: Option<String>,
    ) -> Self {
        Self {
            service,
            vantage_id,
            vantage_kind,
            version,
            admin_token,
        }
    }
}

/// 内部明文监听路由：探活 + 只读运维 API（compose 不对外发布该端口，只供网关管理面代理）。
pub fn health_router(state: AppState) -> Router {
    Router::new()
        .route("/livez", get(livez))
        .route("/healthz", get(healthz))
        .route("/api/v1/admin/probe-records", get(list_probe_records))
        .route("/api/v1/admin/external-scan", get(list_external_scan))
        .with_state(state)
}

/// 认领请求体上限：发现端口列表最多处理 256 个（约 1.6KB JSON），其余字段是定长 id/token；
/// 8KB 给足余量，同时挡住把超大数组塞进请求体的内存 / 解析放大。
const CLAIM_MAX_BODY_BYTES: usize = 8 * 1024;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/livez", get(livez))
        .route("/healthz", get(healthz))
        .route("/api/v1/agent/probe-tasks:claim", post(claim_task))
        .layer(DefaultBodyLimit::max(CLAIM_MAX_BODY_BYTES))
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
        "vantage_kind": state.vantage_kind.as_str(),
    }))
}

#[derive(Debug, Deserialize)]
struct ProbeRecordsQuery {
    #[serde(default)]
    limit: Option<usize>,
}

/// 只读探测记录：供网关管理面代理给 gateway-web「灯塔探测」页展示（不包含取件号 / token 摘要）。
///
/// 需要 `Authorization: Bearer <server.admin_token>`（gateway-stack 里就是网关的 `admin_token`）；
/// 未配置管理员令牌时接口关闭（fail-closed）。
async fn list_probe_records(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ProbeRecordsQuery>,
) -> Result<Response, ApiError> {
    require_admin_bearer(&state, &headers)?;
    let limit = query.limit.unwrap_or(50);
    let records = state
        .service
        .recent_records(limit, Utc::now())
        .await
        .map_err(ApiError::from_service)?;
    let mut response = Json(json!({
        "vantage_id": state.vantage_id,
        "vantage_kind": state.vantage_kind.as_str(),
        "records": records.iter().map(record_view).collect::<Vec<_>>(),
    }))
    .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// 外部地址扫描缓存摘要（`GET /api/v1/admin/external-scan`；需 admin bearer；不含 token）。
async fn list_external_scan(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_admin_bearer(&state, &headers)?;
    let summary = state.service.external_scan_summary(Utc::now());
    let mut response = Json(json!({
        "vantage_id": state.vantage_id,
        "vantage_kind": state.vantage_kind.as_str(),
        "config": summary.config,
        "registry": summary.registry,
        "cache": summary.cache,
    }))
    .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

fn require_admin_bearer(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let Some(expected) = state
        .admin_token
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "admin_api_not_configured",
            "admin API is not configured",
        ));
    };
    let Some(token) = bearer_token(headers) else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing_admin_bearer_token",
            "missing admin bearer token",
        ));
    };
    if !constant_time_eq(token.as_bytes(), expected.as_bytes()) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_admin_bearer_token",
            "invalid admin bearer token",
        ));
    }
    Ok(())
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in left.iter().zip(right) {
        diff |= x ^ y;
    }
    diff == 0
}

fn record_view(record: &TaskRecord) -> Value {
    // 端口由本次暴露面调查发现（认领时提交）；已完成的任务把实测目标回填到 targets，
    // 页面才能看到“测了哪些端口”。
    let targets: Vec<crate::model::ProbeTarget> = record
        .result
        .as_ref()
        .map(|result| {
            result
                .targets
                .iter()
                .map(|target| crate::model::ProbeTarget {
                    proto: target.proto,
                    family: target.family,
                    port: target.port,
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "probe_id": &record.probe_id,
        "tenant_id": &record.tenant_id,
        "env_id": &record.env_id,
        "agent_id": &record.agent_id,
        "mode": record.mode.as_str(),
        "targets": targets,
        "status": record.status.as_str(),
        "created_at": record.created_at,
        "expires_at": record.expires_at,
        "revoked_at": record.revoked_at,
        "result": &record.result,
    })
}

fn agent_context(identity: Option<Extension<AgentIdentity>>) -> Result<AgentIdentity, ApiError> {
    let Some(Extension(identity)) = identity else {
        return Err(ApiError::unauthorized("agent client certificate required"));
    };
    Ok(identity.clone())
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
        .claim_with_identity(
            &agent,
            &request.probe_id,
            &request.token,
            &request.ports,
            request.binding,
            request.probe_marker,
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
