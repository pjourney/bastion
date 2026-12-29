//! Connect to a configured MCP server with rmcp, list tools, and call a passive tool.
//!
//! Stdio servers are a persistent rmcp session spawned with an explicit argv. They never
//! go through a shell. One-shot programs still use [`crate::exec`].

use std::process::Stdio;

use color_eyre::eyre::{Result, WrapErr, bail, eyre};
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::transport::{ConfigureCommandExt, StreamableHttpClientTransport, TokioChildProcess};
use rmcp::{ClientLifecycleMode, ClientServiceExt};
use serde_json::{Map, Value};
use tokio::process::Command;
use tokio::time::timeout;

use super::classify::classify_tool;
use super::types::{ConfiguredMcpServer, DiscoveredTool, McpHealth, McpTransport};
use super::validate::{find_configured_server, parse_configured_servers};
use crate::config::McpConfig;

/// Summary of one configured server without connecting.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ConfiguredServerSummary {
    pub name: String,
    pub transport: String,
    pub timeout_seconds: u64,
    pub max_response_bytes: usize,
    pub classified_tools: usize,
}

/// Lists configured servers from operator config. Does not connect.
pub fn list_configured_servers(config: &McpConfig) -> Result<Vec<ConfiguredServerSummary>> {
    Ok(parse_configured_servers(config)?
        .into_iter()
        .map(|server| ConfiguredServerSummary {
            name: server.name.as_str().to_string(),
            transport: match server.transport {
                McpTransport::Stdio { .. } => "stdio".into(),
                McpTransport::Http { .. } => "http".into(),
            },
            timeout_seconds: server.timeout.as_secs(),
            max_response_bytes: server.max_response_bytes,
            classified_tools: server.tools.len(),
        })
        .collect())
}

/// Connects, lists tools, and classifies each one. Health errors omit secrets.
pub async fn discover_server(config: &McpConfig, name: &str) -> Result<DiscoveredServer> {
    let server = find_configured_server(config, name)?;
    match timeout(server.timeout, discover_server_inner(&server)).await {
        Ok(Ok(discovered)) => Ok(discovered),
        Ok(Err(error)) => Ok(DiscoveredServer {
            name: server.name.as_str().to_string(),
            health: McpHealth {
                ok: false,
                detail: sanitize_error(&error.to_string()),
            },
            tools: Vec::new(),
        }),
        Err(_) => Ok(DiscoveredServer {
            name: server.name.as_str().to_string(),
            health: McpHealth {
                ok: false,
                detail: "mcp discovery timed out".into(),
            },
            tools: Vec::new(),
        }),
    }
}

/// Result of a discovery pass.
#[derive(Clone, Debug, serde::Serialize)]
pub struct DiscoveredServer {
    pub name: String,
    pub health: McpHealth,
    pub tools: Vec<DiscoveredTool>,
}

async fn discover_server_inner(server: &ConfiguredMcpServer) -> Result<DiscoveredServer> {
    let client = connect(server).await?;
    let listed = client
        .list_tools(None)
        .await
        .wrap_err("mcp tools/list failed")?;
    let _ = client.cancel().await;
    let tools = listed
        .tools
        .into_iter()
        .map(|tool| {
            let name = tool.name.to_string();
            DiscoveredTool {
                description: tool
                    .description
                    .map(|value| value.to_string())
                    .unwrap_or_default(),
                disposition: classify_tool(server, &name),
                name,
            }
        })
        .collect();
    Ok(DiscoveredServer {
        name: server.name.as_str().to_string(),
        health: McpHealth {
            ok: true,
            detail: "connected".into(),
        },
        tools,
    })
}

/// Calls a tool and returns the bounded JSON payload. Classification happens first.
pub async fn call_passive_tool(
    server: &ConfiguredMcpServer,
    tool_name: &str,
    arguments: Map<String, Value>,
) -> Result<BoundedToolResult> {
    match timeout(
        server.timeout,
        call_passive_tool_inner(server, tool_name, arguments),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => bail!("mcp call timed out"),
    }
}

async fn call_passive_tool_inner(
    server: &ConfiguredMcpServer,
    tool_name: &str,
    arguments: Map<String, Value>,
) -> Result<BoundedToolResult> {
    let client = connect(server).await?;
    let mut params = CallToolRequestParams::new(tool_name.to_string());
    if !arguments.is_empty() {
        params = params.with_arguments(arguments);
    }
    let result = client
        .call_tool(params)
        .await
        .wrap_err("mcp tools/call failed")?;
    let _ = client.cancel().await;
    bound_result(result, server.max_response_bytes)
}

/// Serialized tool result after the size cap.
#[derive(Clone, Debug)]
pub struct BoundedToolResult {
    pub raw_json: String,
    pub text: String,
    pub structured: Option<Value>,
    pub is_error: bool,
}

fn bound_result(result: CallToolResult, max_bytes: usize) -> Result<BoundedToolResult> {
    let text = result
        .content
        .iter()
        .filter_map(|block| block.as_text().map(|text| text.text.clone()))
        .collect::<Vec<_>>()
        .join("\n");
    let structured = result.structured_content.clone();
    let payload = serde_json::json!({
        "content": text,
        "structured_content": structured,
        "is_error": result.is_error.unwrap_or(false),
    });
    let raw_json = serde_json::to_string(&payload).wrap_err("could not serialize mcp result")?;
    if raw_json.len() > max_bytes {
        bail!(
            "mcp response exceeded max_response_bytes ({} > {max_bytes})",
            raw_json.len()
        );
    }
    Ok(BoundedToolResult {
        raw_json,
        text,
        structured,
        is_error: result.is_error.unwrap_or(false),
    })
}

async fn connect(
    server: &ConfiguredMcpServer,
) -> Result<rmcp::service::RunningService<rmcp::RoleClient, ()>> {
    match &server.transport {
        McpTransport::Stdio {
            command,
            args,
            env_allowlist,
        } => {
            let process = TokioChildProcess::builder(Command::new(command).configure(|cmd| {
                cmd.args(args);
                cmd.env_clear();
                for name in env_allowlist {
                    if let Ok(value) = std::env::var(name) {
                        cmd.env(name, value);
                    }
                }
            }))
            .stderr(Stdio::null())
            .spawn()
            .map(|(transport, _stderr)| transport)
            .wrap_err_with(|| format!("could not spawn mcp server {}", server.name.as_str()))?;
            serve_client(process).await
        }
        McpTransport::Http { url } => {
            let mut config = StreamableHttpClientTransportConfig::with_uri(url.clone());
            if let Some(token) = resolve_bearer(server)? {
                config = config.auth_header(token);
            }
            let transport = StreamableHttpClientTransport::from_config(config);
            serve_client(transport).await
        }
    }
}

async fn serve_client<T, E, A>(
    transport: T,
) -> Result<rmcp::service::RunningService<rmcp::RoleClient, ()>>
where
    T: rmcp::transport::IntoTransport<rmcp::RoleClient, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    ().serve_with_lifecycle(transport, ClientLifecycleMode::Initialize)
        .await
        .map_err(|error| eyre!("mcp connect failed: {error}"))
}

fn resolve_bearer(server: &ConfiguredMcpServer) -> Result<Option<String>> {
    let Some(name) = server.bearer_token_env.as_deref() else {
        return Ok(None);
    };
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Ok(Some(value)),
        Ok(_) | Err(_) => bail!(
            "mcp server {} bearer token env {name} is not set",
            server.name.as_str()
        ),
    }
}

fn sanitize_error(message: &str) -> String {
    crate::sanitize::sanitize_line(message).into_owned()
}

/// Parses CLI/API JSON arguments into an MCP argument object.
pub fn parse_arguments(raw: &str) -> Result<Map<String, Value>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Map::new());
    }
    let value: Value = serde_json::from_str(trimmed).wrap_err("mcp args must be a JSON object")?;
    match value {
        Value::Object(map) => Ok(map),
        _ => bail!("mcp args must be a JSON object"),
    }
}

/// SHA-256 hex of canonical JSON.
pub fn hash_json(value: &Value) -> String {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    hex::encode(Sha256::digest(bytes))
}

/// SHA-256 hex of a UTF-8 string.
pub fn hash_text(value: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(value.as_bytes()))
}
