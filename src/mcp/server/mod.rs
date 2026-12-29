//! MCP server: stdio by default, optional Streamable HTTP.
//!
//! Tools call the domain/query layer directly. They never go through the HTTP API.

mod handler;
mod http;
mod tools;
mod validate;

use std::net::SocketAddr;
use std::sync::Arc;

use color_eyre::eyre::{Result, WrapErr, bail};
use rmcp::ServiceExt;
use rmcp::transport::stdio;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::api::require_loopback;
use crate::config::{ApiConfig, McpConfig};
use crate::model::Marking;
use crate::storage::Store;

pub use handler::BastionMcp;
pub use http::bind_http;
pub use validate::{DEFAULT_MCP_MAX_MARKING, parse_mcp_ceiling};

/// Runtime options for `bastion mcp serve`.
#[derive(Clone, Debug)]
pub struct McpServeOptions {
    pub http_bind: Option<SocketAddr>,
    pub token: String,
    pub ephemeral_token: bool,
    pub allow_non_loopback: bool,
    pub max_marking: Marking,
}

impl McpServeOptions {
    pub fn from_config(
        api: &ApiConfig,
        mcp: &McpConfig,
        http_bind: Option<&str>,
        token_override: Option<&str>,
    ) -> Result<Self> {
        let max_marking = parse_mcp_ceiling(&mcp.max_marking)?;
        let http_bind = match http_bind.map(str::trim).filter(|value| !value.is_empty()) {
            Some(raw) => Some(
                raw.parse::<SocketAddr>()
                    .wrap_err_with(|| format!("invalid MCP HTTP bind address {raw:?}"))?,
            ),
            None => None,
        };
        let configured = token_override
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(api.token.trim());
        let (token, ephemeral_token) = if configured.is_empty() {
            (Uuid::new_v4().simple().to_string(), true)
        } else {
            (configured.to_string(), false)
        };
        Ok(Self {
            http_bind,
            token,
            ephemeral_token,
            allow_non_loopback: false,
            max_marking,
        })
    }
}

/// Serves MCP on stdio, or Streamable HTTP when `http_bind` is set.
pub async fn serve(store: Store, options: McpServeOptions) -> Result<()> {
    let handler = BastionMcp::new(Arc::new(Mutex::new(store)), options.max_marking);
    match options.http_bind {
        Some(bind) => http::serve_http(handler, bind, options).await,
        None => serve_stdio(handler).await,
    }
}

async fn serve_stdio(handler: BastionMcp) -> Result<()> {
    let service = handler
        .serve(stdio())
        .await
        .wrap_err("MCP stdio server failed to start")?;
    service
        .waiting()
        .await
        .wrap_err("MCP stdio server stopped")?;
    Ok(())
}

/// Binds HTTP after applying the same loopback rule as `bastion serve`.
pub fn require_mcp_loopback(bind: SocketAddr, allow_non_loopback: bool) -> Result<()> {
    if !allow_non_loopback {
        require_loopback(bind).map_err(|error| {
            color_eyre::eyre::eyre!("{}", error.to_string().replace("API bind", "MCP HTTP bind"))
        })?;
    } else if !bind.ip().is_loopback() {
        tracing::warn!(
            bind = %bind,
            "MCP HTTP bind is not loopback; investigation data will be reachable beyond this host"
        );
    }
    Ok(())
}

pub fn refuse_empty_http_bind(bind: SocketAddr) -> Result<()> {
    if bind.port() == 0 {
        // Port 0 is allowed for tests; production CLI still parses a real address.
        return Ok(());
    }
    if bind.ip().is_unspecified() {
        bail!("MCP HTTP bind {bind} is unspecified");
    }
    Ok(())
}
