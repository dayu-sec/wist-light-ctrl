use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;
use wist_light_ctrl::api::{AppState, router};

fn state() -> AppState {
    AppState {
        vantage_id: "vantage-test-1".into(),
        version: "0.1.0",
    }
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
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["status"], "ok");
    assert_eq!(value["vantage_id"], "vantage-test-1");
    assert_eq!(value["version"], "0.1.0");
}
