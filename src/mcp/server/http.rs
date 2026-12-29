//! Streamable HTTP transport with the same auth and DNS-rebinding checks as `bastion serve`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use color_eyre::eyre::{Result, WrapErr};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use crate::ui::is_loopback_host;

use super::handler::BastionMcp;
use super::{McpServeOptions, refuse_empty_http_bind, require_mcp_loopback};

#[derive(Clone)]
struct HttpGuard {
    token: Arc<String>,
    allow_non_loopback: bool,
}

pub async fn serve_http(
    handler: BastionMcp,
    bind: SocketAddr,
    options: McpServeOptions,
) -> Result<()> {
    refuse_empty_http_bind(bind)?;
    require_mcp_loopback(bind, options.allow_non_loopback)?;
    let listener = TcpListener::bind(bind)
        .await
        .wrap_err_with(|| format!("could not bind {bind}"))?;
    let bound = listener
        .local_addr()
        .wrap_err("could not read bound MCP address")?;
    eprintln!("Bastion MCP listening on http://{bound}/mcp");
    if options.ephemeral_token {
        eprintln!("Authorization: Bearer {}", options.token);
        eprintln!("(ephemeral token for this process; set [api].token to pin it)");
    }
    let router = router(handler, options.token, options.allow_non_loopback);
    axum::serve(listener, router)
        .await
        .wrap_err("MCP HTTP server failed")?;
    Ok(())
}

pub fn router(handler: BastionMcp, token: String, allow_non_loopback: bool) -> Router {
    let service = StreamableHttpService::new(
        move || Ok(handler.clone()),
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default().with_json_response(true),
    );
    let guard = HttpGuard {
        token: Arc::new(token),
        allow_non_loopback,
    };
    Router::new()
        .route_service("/mcp", service)
        .layer(middleware::from_fn_with_state(guard, authorize_request))
}

async fn authorize_request(
    State(guard): State<HttpGuard>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if let Err(status) = check_request(request.headers(), &guard) {
        return status.into_response();
    }
    next.run(request).await
}

fn check_request(headers: &HeaderMap, guard: &HttpGuard) -> Result<(), StatusCode> {
    if !guard.allow_non_loopback {
        if let Some(host) = headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            && !is_loopback_host(host)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if let Some(origin) = headers
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok())
            && !origin_is_loopback(origin)
        {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let provided = bearer_token(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !tokens_match(&guard.token, provided) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

fn origin_is_loopback(origin: &str) -> bool {
    let trimmed = origin.trim();
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    is_loopback_host(without_scheme)
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    {
        return value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "));
    }
    headers
        .get("x-bastion-token")
        .and_then(|value| value.to_str().ok())
}

fn tokens_match(expected: &str, provided: &str) -> bool {
    let left = Sha256::digest(expected.as_bytes());
    let right = Sha256::digest(provided.as_bytes());
    left.iter()
        .zip(right.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// Bind helper used by tests that need the listening address.
pub async fn bind_http(
    handler: BastionMcp,
    token: String,
    allow_non_loopback: bool,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .wrap_err("could not bind ephemeral MCP port")?;
    let addr = listener
        .local_addr()
        .wrap_err("could not read ephemeral MCP address")?;
    let router = router(handler, token, allow_non_loopback);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok((addr, handle))
}
