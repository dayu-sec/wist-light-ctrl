use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use chrono::{Duration as ChronoDuration, Utc};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use wist_light_ctrl::api::{AppState, health_router, router};
use wist_light_ctrl::config::Config;
use wist_light_ctrl::identity::AgentIdentity;
use wist_light_ctrl::model::{ExternalTargetPolicy, ProbeMode, PulledTask, VantageKind};
use wist_light_ctrl::service::Service;
use wist_light_ctrl::store::MemoryStore;

fn config() -> Config {
    Config::parse(
        r#"
[server]
listen_addr = "127.0.0.1:19500"
admin_token = "test-admin-token"

[vantage]
id = "vantage-test-1"
kind = "internet"
"#,
    )
    .expect("config")
}

fn state_with_service() -> (AppState, Arc<Service>) {
    let cfg = config();
    let service = Arc::new(Service::new(&cfg, Arc::new(MemoryStore::new())));
    let state = AppState::new(
        service.clone(),
        "vantage-test-1".into(),
        VantageKind::Internet,
        "0.1.0",
        cfg.server.admin_token.clone(),
    );
    (state, service)
}

fn state() -> AppState {
    state_with_service().0
}

fn pulled_task(probe_id: &str, token: &str) -> PulledTask {
    let now = Utc::now();
    PulledTask {
        probe_id: probe_id.into(),
        lighthouse_id: "vantage-test-1".into(),
        vantage_id: "vantage-test-1".into(),
        kind: VantageKind::Internet,
        tenant_id: "tenant-a".into(),
        env_id: "env-dev".into(),
        agent_id: "agent-1".into(),
        gateway_id: String::new(),
        mode: ProbeMode::ExistingListener,
        max_targets: None,
        targets: vec![],
        probe_token: token.into(),
        created_at: Some(now),
        expires_at: now + ChronoDuration::seconds(60),
        external_addresses: Vec::new(),
        external_target_policy: None,
    }
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

fn claim_request(agent: &str, body: Value, peer: SocketAddr) -> Request<Body> {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/agent/probe-tasks:claim")
        .header("content-type", "application/json")
        .extension(ConnectInfo(peer))
        .body(Body::from(body.to_string()))
        .unwrap();
    request
        .extensions_mut()
        .insert(AgentIdentity::new("tenant-a", "env-dev", agent));
    request
}

#[tokio::test]
async fn livez_is_anonymous_and_minimal() {
    let response = router(state())
        .oneshot(
            Request::builder()
                .uri("/livez")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], br#"{"status":"ok"}"#);
}

#[tokio::test]
async fn internal_probe_records_lists_recent_tasks_without_tokens() {
    let (state, service) = state_with_service();
    let now = Utc::now();
    service
        .ingest_center_task(pulled_task("prb_rec", "plt_secret"), now)
        .await
        .expect("ingest");
    let response = health_router(state)
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/probe-records?limit=10")
                .header("authorization", "Bearer test-admin-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let value = body_json(response).await;
    assert_eq!(value["vantage_id"], "vantage-test-1");
    let records = value["records"].as_array().expect("records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["probe_id"], "prb_rec");
    assert_eq!(records[0]["status"], "pending");
    assert_eq!(records[0]["mode"], "existing_listener");
    assert_eq!(records[0]["agent_id"], "agent-1");
    // pending 阶段还没有目标端口（端口由认领时的发现结果产生）。
    assert!(records[0]["targets"].as_array().unwrap().is_empty());
    let text = value.to_string();
    assert!(
        !text.contains("plt_secret"),
        "取件号不得出现在记录里：{text}"
    );
    assert!(
        !text.contains("token_hash"),
        "token 摘要不得出现在记录里：{text}"
    );
}

#[tokio::test]
async fn probe_records_require_admin_bearer_and_fail_closed() {
    let (state, service) = state_with_service();
    let now = Utc::now();
    service
        .ingest_center_task(pulled_task("prb_auth", "plt_secret"), now)
        .await
        .expect("ingest");
    let request = |auth: Option<&str>| {
        let builder = Request::builder().uri("/api/v1/admin/probe-records");
        let builder = match auth {
            Some(value) => builder.header("authorization", value),
            None => builder,
        };
        builder.body(Body::empty()).unwrap()
    };

    let response = health_router(state.clone())
        .oneshot(request(None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let value = body_json(response).await;
    assert_eq!(value["error"]["code"], "missing_admin_bearer_token");

    let response = health_router(state.clone())
        .oneshot(request(Some("Bearer wrong-token")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let value = body_json(response).await;
    assert_eq!(value["error"]["code"], "invalid_admin_bearer_token");

    // 未配置 admin_token：接口关闭（不能因为配置遗漏而裸露探测记录）。
    let (mut disabled, _) = state_with_service();
    disabled.admin_token = None;
    let response = health_router(disabled)
        .oneshot(request(Some("Bearer test-admin-token")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let value = body_json(response).await;
    assert_eq!(value["error"]["code"], "admin_api_not_configured");
}

#[tokio::test]
async fn healthz_reports_vantage_version_and_kind() {
    let response = router(state())
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value = body_json(response).await;
    assert_eq!(value["status"], "ok");
    assert_eq!(value["vantage_id"], "vantage-test-1");
    assert_eq!(value["vantage_kind"], "internet");
    assert_eq!(value["version"], "0.1.0");
}

#[tokio::test]
async fn pulled_task_is_claimed_with_tcp_probe() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let open_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    let closed_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let (state, service) = state_with_service();
    let app = router(state);
    let now = Utc::now();
    service
        .ingest_center_task(
            PulledTask {
                probe_id: "prb_1".into(),
                lighthouse_id: "vantage-test-1".into(),
                vantage_id: "vantage-test-1".into(),
                kind: VantageKind::Internet,
                tenant_id: "tenant-a".into(),
                env_id: "env-dev".into(),
                agent_id: "agent-1".into(),
                gateway_id: String::new(),
                mode: ProbeMode::ExistingListener,
                max_targets: None,
                targets: vec![],
                probe_token: "plt_shared".into(),
                created_at: Some(now),
                expires_at: now + ChronoDuration::seconds(60),
                external_addresses: Vec::new(),
                external_target_policy: None,
            },
            now,
        )
        .await
        .expect("ingest");

    let peer: SocketAddr = "127.0.0.1:45678".parse().unwrap();
    let response = app
        .clone()
        .oneshot(claim_request(
            "agent-1",
            json!({
                "probe_id": "prb_1",
                "token": "plt_shared",
                "ports": [open_port, closed_port]
            }),
            peer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let result = body_json(response).await;
    assert_eq!(result["probe_id"], "prb_1");
    assert_eq!(result["vantage_id"], "vantage-test-1");
    assert_eq!(result["vantage_kind"], "internet");
    assert_eq!(result["observed_source_ip"], "127.0.0.1");
    assert_eq!(result["targets"][0]["outcome"], "reachable");
    assert_eq!(result["targets"][1]["outcome"], "refused");
}

#[tokio::test]
async fn center_registration_endpoint_is_gone() {
    let app = router(state());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/center/probe-tasks")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "env_id": "env-dev",
                        "agent_id": "agent-1",
                        "mode": "existing_listener",
                        "targets": [{"proto": "tcp", "family": "v4", "port": 443}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn claim_rejects_wrong_agent_and_wrong_token() {
    let (state, service) = state_with_service();
    let app = router(state);
    let now = Utc::now();
    service
        .ingest_center_task(pulled_task("prb_a", "plt_a"), now)
        .await
        .expect("ingest");
    let peer: SocketAddr = "127.0.0.1:45678".parse().unwrap();

    let response = app
        .clone()
        .oneshot(claim_request(
            "agent-other",
            json!({"probe_id": "prb_a", "token": "plt_a", "ports": [443]}),
            peer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = app
        .clone()
        .oneshot(claim_request(
            "agent-1",
            json!({"probe_id": "prb_a", "token": "plt_wrong", "ports": [443]}),
            peer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = app
        .oneshot(claim_request(
            "agent-1",
            json!({"probe_id": "prb_missing", "token": "plt_a", "ports": [443]}),
            peer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn claim_rejects_oversized_ports_body() {
    let app = router(state());
    let peer: SocketAddr = "127.0.0.1:45678".parse().unwrap();
    // 大于 8KB 的端口数组：在进入 handler 前就被 body limit 拒掉（认证身份在此前已注入）。
    let ports: Vec<u16> = vec![443; 4096];
    let response = app
        .oneshot(claim_request(
            "agent-1",
            json!({"probe_id": "prb_big", "token": "plt_big", "ports": ports}),
            peer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn external_scan_endpoint_reports_registry_and_cache_without_tokens() {
    let (state, service) = state_with_service();
    let now = Utc::now();
    let mut task = pulled_task("prb_ext", "plt_ext");
    task.external_addresses = vec![
        serde_json::from_value(json!({
            "ip": "203.0.113.10",
            "family": "v4",
            "kind": "eip",
            "sharing": "dedicated",
            "port_hints": [443]
        }))
        .expect("external address"),
    ];
    task.external_target_policy = Some(ExternalTargetPolicy::default());
    service.ingest_center_task(task, now).await.expect("ingest");

    let app = health_router(state);
    let request = Request::builder()
        .uri("/api/v1/admin/external-scan")
        .header("authorization", "Bearer test-admin-token")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["vantage_id"], "vantage-test-1");
    assert_eq!(body["config"]["profile"], "common");
    assert_eq!(body["registry"].as_array().unwrap().len(), 1);
    assert_eq!(body["registry"][0]["ip"], "203.0.113.10");
    assert_eq!(body["registry"][0]["sharing"], "dedicated");
    assert!(body["cache"].as_array().unwrap().is_empty());
    assert!(
        !body.to_string().contains("token"),
        "summary must not expose tokens: {body}"
    );

    let unauthorized = Request::builder()
        .uri("/api/v1/admin/external-scan")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(unauthorized).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn agent_claim_requires_verified_identity() {
    let app = router(state());
    let peer: SocketAddr = "127.0.0.1:45678".parse().unwrap();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/agent/probe-tasks:claim")
        .header("content-type", "application/json")
        .header("x-light-agent-tenant", "tenant-a")
        .header("x-light-agent-env", "env-dev")
        .header("x-light-agent-id", "agent-1")
        .extension(ConnectInfo(peer))
        .body(Body::from(
            json!({"probe_id": "prb_x", "token": "plt_x", "ports": [443]}).to_string(),
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
