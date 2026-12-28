use axum::{
    Router,
    body::Body,
    http::{HeaderMap, StatusCode, header},
    response::Response,
    routing::get,
};
use mekiki::security::net::{ConditionalText, NetError, SafeHttpClient};

async fn spawn_mock(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn streaming_body_cap_rejects_oversized_chunked_response() {
    async fn huge_chunked() -> Body {
        let bytes = vec![7u8; 4 * 1024 * 1024 + 1];
        Body::from_stream(Body::from(bytes).into_data_stream())
    }

    let base = spawn_mock(Router::new().route("/huge", get(huge_chunked))).await;
    let client = SafeHttpClient::new(Some(&base)).unwrap();
    let err = client
        .get_text(&format!("{base}/huge"), None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, NetError::Decode(ref message) if message.contains("4 MiB")),
        "{err:?}"
    );
}

#[tokio::test]
async fn http_error_statuses_are_deterministic() {
    async fn not_found() -> StatusCode {
        StatusCode::NOT_FOUND
    }
    async fn forbidden() -> StatusCode {
        StatusCode::FORBIDDEN
    }
    async fn too_many() -> StatusCode {
        StatusCode::TOO_MANY_REQUESTS
    }

    let base = spawn_mock(
        Router::new()
            .route("/404", get(not_found))
            .route("/403", get(forbidden))
            .route("/429", get(too_many)),
    )
    .await;
    let client = SafeHttpClient::new(Some(&base)).unwrap();
    for (path, status) in [("/404", 404), ("/403", 403), ("/429", 429)] {
        let err = client
            .get_text(&format!("{base}{path}"), None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, NetError::Request(ref message) if message.contains(&format!("HTTP {status}"))),
            "{path}: {err:?}"
        );
    }
}

#[tokio::test]
async fn conditional_etag_returns_not_modified_on_304() {
    async fn conditional(headers: HeaderMap) -> Response {
        if headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            == Some("\"test-etag\"")
        {
            return Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(header::ETAG, "\"test-etag\"")
                .body(Body::empty())
                .unwrap();
        }
        Response::builder()
            .status(StatusCode::OK)
            .header(header::ETAG, "\"test-etag\"")
            .body(Body::from("cached body"))
            .unwrap()
    }

    let base = spawn_mock(Router::new().route("/resource", get(conditional))).await;
    let client = SafeHttpClient::new(Some(&base)).unwrap();
    let url = format!("{base}/resource");
    let first = client.get_text_conditional(&url, None, None).await.unwrap();
    let ConditionalText::Modified { body, etag } = first else {
        panic!("expected first response to be modified");
    };
    assert_eq!(body, "cached body");
    assert_eq!(etag.as_deref(), Some("\"test-etag\""));

    let second = client
        .get_text_conditional(&url, None, Some("\"test-etag\""))
        .await
        .unwrap();
    assert_eq!(second, ConditionalText::NotModified);
}

#[tokio::test]
async fn rustxng_probes_fallback_and_keeps_engine_caches_separate() {
    use mekiki::{
        cache::Cache,
        clients::{rustcrawl, rustxng},
        config::{Policy, PrivacyProfile, RuntimeConfig},
    };
    async fn search_results(uri: axum::http::Uri) -> &'static str {
        if uri
            .query()
            .unwrap_or_default()
            .contains("engines=arxiv,openalex")
        {
            r#"{"results":[{"title":"paper","url":"https://arxiv.org/abs/1234","engines":["arxiv","openalex"]}]}"#
        } else {
            r#"[{"title":"repo","url":"https://github.com/a/b","engine":"github"}]"#
        }
    }
    let search = spawn_mock(
        Router::new()
            .route("/readyz", get(|| async { StatusCode::NOT_FOUND }))
            .route("/healthz", get(|| async { "ok" }))
            .route("/search", get(search_results)),
    )
    .await;
    let crawl = spawn_mock(Router::new().route("/healthz", get(|| async { "ok" }))).await;
    let mut config = RuntimeConfig {
        privacy: PrivacyProfile::SelfHosted,
        policy: Policy::default().unwrap(),
        search_url: Some(search),
        crawl_url: Some(crawl),
        ca_bundle: None,
        cache_path: ":memory:".into(),
        allow_unauth_github: true,
    };
    assert_eq!(rustxng::check_ready(&config).await, Some(true));
    assert_eq!(rustcrawl::check_ready(&config).await, Some(true));
    let cache = Cache::open_in_memory().unwrap();
    for mode in [PrivacyProfile::SelfHosted, PrivacyProfile::Offline] {
        config.privacy = mode;
        for (engines, expect) in [("arxiv,openalex", "arxiv,openalex"), ("github", "github")] {
            let hits =
                rustxng::search_with_engines(&config, &cache, "parser", None, Some(engines), 5)
                    .await
                    .unwrap();
            assert_eq!(hits[0].engine, expect);
        }
    }
    assert_eq!(rustxng::check_ready(&config).await, None);
}
