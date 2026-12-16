use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use wist_light_ctrl::api::{AppState, router};
use wist_light_ctrl::config::ProbeConfig;
use wist_light_ctrl::service::Service;

fn state() -> AppState {
    let service = Arc::new(Service::new(
        "vantage-test-1".into(),
        &ProbeConfig::default(),
    ));
    AppState::new(service, "vantage-test-1".into(), "0.1.0")
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

fn center_request(method: Method, uri: &str, body: Option<Value>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-light-tenant", "tenant-a")
        .header("x-light-scopes", "probe:write")
        .header("content-type", "application/json");
    if body.is_none() {
        builder = builder.header("content-length", "0");
    }
    builder
        .body(body.map(|v| Body::from(v.to_string())).unwrap_or_default())
        .unwrap()
}

fn claim_request(agent: &str, body: Value, peer: SocketAddr) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri("/api/v1/agent/probe-tasks:claim")
        .header("content-type", "application/json")
        .header("x-light-agent-tenant", "tenant-a")
        .header("x-light-agent-env", "env-dev")
        .header("x-light-agent-id", agent)
        .extension(ConnectInfo(peer))
        .body(Body::from(body.to_string()))
        .unwrap()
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
async fn healthz_reports_vantage_and_version() {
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
    assert_eq!(value["version"], "0.1.0");
}

#[tokio::test]
async fn center_registers_and_agent_claims_with_tcp_probe() {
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

    let app = router(state());
    let register_body = json!({
        "env_id": "env-dev",
        "agent_id": "agent-1",
        "mode": "existing_listener",
        "targets": [
            {"proto": "tcp", "family": "v4", "port": open_port},
            {"proto": "tcp", "family": "v4", "port": closed_port}
        ],
        "ttl_seconds": 60
    });
    let response = app
        .clone()
        .oneshot(center_request(
            Method::POST,
            "/api/v1/center/probe-tasks",
            Some(register_body),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let registered = body_json(response).await;
    let probe_id = registered["probe_id"].as_str().unwrap().to_string();
    let token = registered["token"].as_str().unwrap().to_string();

    let peer: SocketAddr = "127.0.0.1:45678".parse().unwrap();
    let response = app
        .clone()
        .oneshot(claim_request(
            "agent-1",
            json!({"probe_id": probe_id, "token": token}),
            peer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let result = body_json(response).await;
    assert_eq!(result["probe_id"], probe_id);
    assert_eq!(result["vantage_id"], "vantage-test-1");
    assert_eq!(result["observed_source_ip"], "127.0.0.1");
    assert_eq!(result["targets"][0]["outcome"], "reachable");
    assert_eq!(result["targets"][1]["outcome"], "refused");
}

#[tokio::test]
async fn center_auth_requires_tenant_and_scope() {
    let app = router(state());
    let body = json!({
        "env_id": "env-dev",
        "agent_id": "agent-1",
        "mode": "existing_listener",
        "targets": [{"proto": "tcp", "family": "v4", "port": 443}]
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/center/probe-tasks")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/center/probe-tasks")
                .header("x-light-tenant", "tenant-a")
                .header("x-light-scopes", "probe:read")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn claim_rejects_wrong_agent_and_revoke_blocks_claim() {
    let app = router(state());
    let register_body = json!({
        "env_id": "env-dev",
        "agent_id": "agent-1",
        "mode": "existing_listener",
        "targets": [{"proto": "tcp", "family": "v4", "port": 443}]
    });
    let response = app
        .clone()
        .oneshot(center_request(
            Method::POST,
            "/api/v1/center/probe-tasks",
            Some(register_body),
        ))
        .await
        .unwrap();
    let registered = body_json(response).await;
    let probe_id = registered["probe_id"].as_str().unwrap().to_string();
    let token = registered["token"].as_str().unwrap().to_string();
    let peer: SocketAddr = "127.0.0.1:45678".parse().unwrap();

    let response = app
        .clone()
        .oneshot(claim_request(
            "agent-other",
            json!({"probe_id": probe_id, "token": token}),
            peer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = app
        .clone()
        .oneshot(center_request(
            Method::POST,
            &format!("/api/v1/center/probe-tasks/{probe_id}/revoke"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = app
        .oneshot(claim_request(
            "agent-1",
            json!({"probe_id": probe_id, "token": token}),
            peer,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
}
