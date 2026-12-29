//! Embedded web UI served alongside the localhost ontology API.
//!
//! Assets come from `web/dist` via `rust-embed`. When the SPA has not been built yet,
//! [`build.rs`] writes a minimal placeholder so Rust compiles cleanly.
//!
//! `/ui/bootstrap` may disclose the Bearer token only when the server is bound to
//! loopback without `--allow-non-loopback`. Host and `Sec-Fetch-Site` checks block
//! DNS-rebinding and cross-site fetches.

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rust_embed::Embed;
use serde::Serialize;

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'";
const NOSNIFF: &str = "nosniff";
const DENY: &str = "DENY";

#[derive(Embed)]
#[folder = "web/dist"]
struct UiAssets;

#[derive(Clone)]
pub struct UiState {
    pub token: String,
    pub bind: String,
    pub default_case: Option<String>,
    /// When false, bootstrap omits the Bearer token (non-loopback / allow-non-loopback).
    pub allow_bootstrap_token: bool,
}

#[derive(Serialize)]
struct Bootstrap {
    token: Option<String>,
    bind: String,
    default_case: Option<String>,
    version: String,
}

/// Routes for the embedded SPA: bootstrap JSON, hashed assets, and `index.html` fallback.
pub fn ui_router(state: UiState) -> Router {
    Router::new()
        .route("/ui/bootstrap", get(bootstrap))
        .route("/", get(index))
        .route("/{*path}", get(spa_or_asset))
        .with_state(state)
}

async fn bootstrap(headers: HeaderMap, State(state): State<UiState>) -> Response {
    if let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        && !is_loopback_host(host)
    {
        return bootstrap_forbidden();
    }
    if let Some(site) = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
        && site != "same-origin"
        && site != "none"
    {
        return bootstrap_forbidden();
    }
    let body = Bootstrap {
        token: if state.allow_bootstrap_token {
            Some(state.token.clone())
        } else {
            None
        },
        bind: state.bind.clone(),
        default_case: state.default_case.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, NOSNIFF),
        ],
        Json(body),
    )
        .into_response()
}

fn bootstrap_forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, NOSNIFF),
        ],
        Json(serde_json::json!({ "error": "forbidden" })),
    )
        .into_response()
}

/// Returns true when `Host` names a loopback interface (after stripping an optional port).
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let host = host.trim();
    if host.is_empty() {
        return false;
    }
    if host.starts_with('[') {
        let Some(end) = host.find(']') else {
            return false;
        };
        let inner = &host[1..end];
        return inner.eq_ignore_ascii_case("::1");
    }
    let hostname = match host.rsplit_once(':') {
        Some((name, port)) if port.chars().all(|c| c.is_ascii_digit()) => name,
        _ => host,
    };
    hostname.eq_ignore_ascii_case("127.0.0.1") || hostname.eq_ignore_ascii_case("localhost")
}

async fn index() -> Response {
    serve_index()
}

async fn spa_or_asset(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.is_empty() || path == "index.html" {
        return serve_index();
    }
    if path.starts_with("v1/")
        || path == "health"
        || path == "openapi.json"
        || path.starts_with("ui/")
    {
        return not_found();
    }
    if path == "favicon.ico"
        && let Some(file) = UiAssets::get("favicon.svg")
    {
        return embedded_file("favicon.svg", file.data.as_ref(), false);
    }
    if let Some(file) = UiAssets::get(path) {
        return embedded_file(path, file.data.as_ref(), hashed_asset(path));
    }
    // Missing hashed chunks and other asset URLs must 404. Falling back to
    // index.html would make a failed studio import look like a successful HTML load.
    if is_asset_path(path) {
        return not_found();
    }
    // Client-side routes fall back to the SPA shell.
    if !path.contains('.') {
        return serve_index();
    }
    not_found()
}

fn serve_index() -> Response {
    match UiAssets::get("index.html") {
        Some(file) => embedded_file("index.html", file.data.as_ref(), false),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "Bastion UI assets missing; run `cd web && npm run build`",
        )
            .into_response(),
    }
}

fn embedded_file(path: &str, bytes: &[u8], immutable: bool) -> Response {
    let mime = mime_for_path(path);
    let cache = if immutable {
        "public, max-age=31536000, immutable"
    } else if path == "index.html" {
        "no-cache"
    } else {
        "public, max-age=3600"
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CACHE_CONTROL, cache)
        .header(header::X_CONTENT_TYPE_OPTIONS, NOSNIFF)
        .header(header::X_FRAME_OPTIONS, DENY)
        .header(header::CONTENT_SECURITY_POLICY, CSP)
        .body(Body::from(bytes.to_vec()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn hashed_asset(path: &str) -> bool {
    path.starts_with("assets/")
}

fn is_asset_path(path: &str) -> bool {
    path.starts_with("assets/")
        || path.starts_with("assets\\")
        || path
            .rsplit_once('.')
            .is_some_and(|(_, ext)| is_static_asset_ext(ext))
}

fn is_static_asset_ext(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "js" | "mjs"
            | "css"
            | "map"
            | "svg"
            | "png"
            | "jpg"
            | "jpeg"
            | "webp"
            | "ico"
            | "woff"
            | "woff2"
            | "ttf"
            | "json"
            | "wasm"
    )
}

fn mime_for_path(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".woff2") {
        "font/woff2"
    } else if lower.ends_with(".woff") {
        "font/woff"
    } else if lower.ends_with(".json") || lower.ends_with(".map") {
        "application/json"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else if lower.ends_with(".wasm") {
        "application/wasm"
    } else if lower.ends_with(".ttf") {
        "font/ttf"
    } else {
        "application/octet-stream"
    }
}

fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "not found",
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mime_types_cover_spa_assets() {
        assert!(mime_for_path("index.html").starts_with("text/html"));
        assert!(mime_for_path("assets/index-abc.js").contains("javascript"));
        assert!(mime_for_path("assets/index-abc.css").starts_with("text/css"));
        assert_eq!(mime_for_path("icon.svg"), "image/svg+xml");
    }

    #[test]
    fn hashed_assets_are_under_assets_prefix() {
        assert!(hashed_asset("assets/index-deadbeef.js"));
        assert!(!hashed_asset("index.html"));
    }

    #[test]
    fn unknown_asset_paths_are_not_spa_routes() {
        assert!(is_asset_path("assets/missing-chunk.js"));
        assert!(is_asset_path("assets/missing"));
        assert!(is_asset_path("favicon.ico"));
        assert!(!is_asset_path("workspace"));
        assert!(!is_asset_path("graph"));
    }

    #[test]
    fn mime_types_cover_split_chunks() {
        assert!(mime_for_path("assets/graph-canvas-abc.js").contains("javascript"));
        assert!(mime_for_path("assets/react-vendor-abc.js").contains("javascript"));
        assert_eq!(mime_for_path("assets/chunk.wasm"), "application/wasm");
    }

    async fn spawn_ui_router() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let router = ui_router(UiState {
            token: "secret-token".into(),
            bind: addr.to_string(),
            default_case: None,
            allow_bootstrap_token: true,
        });
        tokio::spawn(async move {
            axum::serve(listener, router).await.expect("serve");
        });
        format!("http://{addr}")
    }

    fn header_str(response: &reqwest::Response, name: reqwest::header::HeaderName) -> String {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string()
    }

    #[tokio::test]
    async fn split_chunks_are_served_with_mime_cache_and_asset_404s() {
        let base = spawn_ui_router().await;
        let client = reqwest::Client::new();

        let index = client.get(format!("{base}/")).send().await.expect("index");
        assert_eq!(index.status(), reqwest::StatusCode::OK);
        assert!(header_str(&index, reqwest::header::CONTENT_TYPE).starts_with("text/html"));
        assert_eq!(
            header_str(&index, reqwest::header::CACHE_CONTROL),
            "no-cache"
        );

        let hashed_assets: Vec<String> = UiAssets::iter()
            .filter(|asset| {
                asset.starts_with("assets/") && (asset.ends_with(".js") || asset.ends_with(".css"))
            })
            .map(|asset| asset.into_owned())
            .collect();
        for path in hashed_assets {
            let response = client
                .get(format!("{base}/{path}"))
                .send()
                .await
                .expect("hashed asset");
            assert_eq!(response.status(), reqwest::StatusCode::OK, "path={path}");
            let content_type = header_str(&response, reqwest::header::CONTENT_TYPE);
            if path.ends_with(".js") {
                assert!(
                    content_type.contains("javascript"),
                    "path={path} content-type={content_type}"
                );
            } else {
                assert!(
                    content_type.starts_with("text/css"),
                    "path={path} content-type={content_type}"
                );
            }
            assert_eq!(
                header_str(&response, reqwest::header::CACHE_CONTROL),
                "public, max-age=31536000, immutable",
                "path={path}"
            );
        }

        let missing_js = client
            .get(format!("{base}/assets/missing-chunk-deadbeef.js"))
            .send()
            .await
            .expect("missing js");
        assert_eq!(missing_js.status(), reqwest::StatusCode::NOT_FOUND);
        let missing_js_body = missing_js.text().await.expect("missing js body");
        assert!(
            !missing_js_body.to_ascii_lowercase().contains("<html"),
            "unknown hashed chunks must 404 instead of returning index.html"
        );

        let missing_asset = client
            .get(format!("{base}/assets/does-not-exist"))
            .send()
            .await
            .expect("missing asset");
        assert_eq!(missing_asset.status(), reqwest::StatusCode::NOT_FOUND);

        let spa = client
            .get(format!("{base}/workspace"))
            .send()
            .await
            .expect("spa");
        assert_eq!(spa.status(), reqwest::StatusCode::OK);
        assert!(header_str(&spa, reqwest::header::CONTENT_TYPE).starts_with("text/html"));
    }

    #[test]
    fn loopback_hosts_are_accepted() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.0.0.1:8787"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST:8743"));
        assert!(is_loopback_host("[::1]"));
        assert!(is_loopback_host("[::1]:8787"));
    }

    #[test]
    fn non_loopback_hosts_are_rejected() {
        assert!(!is_loopback_host("attacker.example"));
        assert!(!is_loopback_host("attacker.example:8787"));
        assert!(!is_loopback_host("0.0.0.0"));
        assert!(!is_loopback_host("192.168.1.10:8787"));
        assert!(!is_loopback_host("[2001:db8::1]:8787"));
    }
}
