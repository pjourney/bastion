//! Strict validation of `[[mcp.servers]]` at config load.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;

use color_eyre::eyre::{Result, bail};
use url::Url;

use super::types::{
    ConfiguredMcpServer, McpTransport, ResultMapping, ServerName, ToolActivityClass,
    ToolMappingConfig, ToolName,
};
use crate::config::{McpConfig, McpServerConfig, McpToolConfig};
use crate::model::TargetKind;

const SHELL_PROGRAMS: [&str; 10] = [
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "csh",
    "ksh",
    "cmd",
    "cmd.exe",
    "powershell",
];

/// Rejects illegal MCP server configuration. Called from [`crate::config::Config::parse`].
pub fn validate_mcp_config(config: &McpConfig) -> Result<()> {
    let mut names = BTreeSet::new();
    for server in &config.servers {
        let parsed = parse_server(server)?;
        if !names.insert(parsed.name.as_str().to_string()) {
            bail!("duplicate mcp server name {:?}", parsed.name.as_str());
        }
    }
    Ok(())
}

/// Parses every configured server into typed values.
pub fn parse_configured_servers(config: &McpConfig) -> Result<Vec<ConfiguredMcpServer>> {
    validate_mcp_config(config)?;
    config.servers.iter().map(parse_server).collect()
}

/// Looks up one configured server by name.
pub fn find_configured_server(config: &McpConfig, name: &str) -> Result<ConfiguredMcpServer> {
    parse_configured_servers(config)?
        .into_iter()
        .find(|server| server.name.as_str() == name)
        .ok_or_else(|| color_eyre::eyre::eyre!("unknown mcp server {name:?}"))
}

fn parse_server(server: &McpServerConfig) -> Result<ConfiguredMcpServer> {
    let name = ServerName::parse(&server.name).map_err(|error| color_eyre::eyre::eyre!(error))?;
    if server.timeout_seconds == 0 {
        bail!(
            "mcp server {} timeout_seconds must be greater than 0",
            name.as_str()
        );
    }
    if server.max_response_bytes == 0 {
        bail!(
            "mcp server {} max_response_bytes must be greater than 0",
            name.as_str()
        );
    }
    if !server.bearer_token_env.trim().is_empty() && !is_env_name(server.bearer_token_env.trim()) {
        bail!(
            "mcp server {} bearer_token_env must be an environment variable name",
            name.as_str()
        );
    }
    let transport = parse_transport(server, name.as_str())?;
    let mut tools = Vec::new();
    for (tool_name, tool) in &server.tools {
        tools.push(parse_tool(name.as_str(), tool_name, tool)?);
    }
    Ok(ConfiguredMcpServer {
        name,
        transport,
        timeout: crate::config::duration_from_secs(server.timeout_seconds),
        max_response_bytes: server.max_response_bytes,
        bearer_token_env: empty_to_none(&server.bearer_token_env),
        tools,
    })
}

fn parse_transport(server: &McpServerConfig, name: &str) -> Result<McpTransport> {
    match server.transport.trim().to_ascii_lowercase().as_str() {
        "stdio" => parse_stdio(server, name),
        "http" => parse_http(server, name),
        other => bail!("mcp server {name} has unknown transport {other:?}; use stdio or http"),
    }
}

fn parse_stdio(server: &McpServerConfig, name: &str) -> Result<McpTransport> {
    if !server.url.trim().is_empty() {
        bail!("mcp server {name} is stdio and must not set url");
    }
    let command = server.command.trim();
    if command.is_empty() {
        bail!("mcp server {name} stdio transport needs command");
    }
    if command.contains(char::is_whitespace) {
        bail!("mcp server {name} command must be a single executable, not a shell string");
    }
    if is_shell_program(command) {
        bail!("mcp server {name} refuses shell program {command:?}; pass the server argv directly");
    }
    if server.args.iter().any(|arg| arg == "-c" || arg == "/c") && is_shell_program(command) {
        bail!("mcp server {name} refuses shell -c");
    }
    for env_name in &server.env {
        if !is_env_name(env_name.trim()) {
            bail!("mcp server {name} env allowlist entry {env_name:?} is not a variable name");
        }
    }
    Ok(McpTransport::Stdio {
        command: command.to_string(),
        args: server.args.clone(),
        env_allowlist: server
            .env
            .iter()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .collect(),
    })
}

fn parse_http(server: &McpServerConfig, name: &str) -> Result<McpTransport> {
    if !server.command.trim().is_empty() || !server.args.is_empty() {
        bail!("mcp server {name} is http and must not set command or args");
    }
    let url = server.url.trim();
    if url.is_empty() {
        bail!("mcp server {name} http transport needs url");
    }
    validate_http_url(url)
        .map_err(|error| color_eyre::eyre::eyre!("mcp server {name}: {error}"))?;
    Ok(McpTransport::Http {
        url: url.to_string(),
    })
}

/// HTTPS is required unless the host is loopback.
pub fn validate_http_url(url: &str) -> Result<(), String> {
    let parsed = Url::parse(url).map_err(|error| format!("invalid url: {error}"))?;
    if parsed.username() != "" || parsed.password().is_some() {
        return Err("url must not embed credentials; use bearer_token_env".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "url is missing a host".to_string())?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_host(host) => Ok(()),
        "http" => Err("remote MCP urls must use https; http is allowed only for loopback".into()),
        other => Err(format!("unsupported url scheme {other:?}")),
    }
}

fn parse_tool(
    server: &str,
    tool_name: &str,
    tool: &McpToolConfig,
) -> Result<(ToolName, ToolActivityClass, ToolMappingConfig)> {
    let name = ToolName::parse(tool_name).map_err(|error| color_eyre::eyre::eyre!(error))?;
    let activity = parse_activity(&tool.activity);
    let mut accepts = Vec::new();
    for kind in &tool.accepts {
        let parsed = TargetKind::parse(kind).ok_or_else(|| {
            color_eyre::eyre::eyre!(
                "mcp server {server} tool {} has unknown accepts kind {kind:?}",
                name.as_str()
            )
        })?;
        accepts.push(parsed);
    }
    let mapping = if tool.entity_kind.trim().is_empty() && tool.entity_field.trim().is_empty() {
        None
    } else if tool.entity_kind.trim().is_empty() || tool.entity_field.trim().is_empty() {
        bail!(
            "mcp server {server} tool {} mapping needs both entity_kind and entity_field",
            name.as_str()
        );
    } else {
        Some(ResultMapping {
            entity_kind: tool.entity_kind.trim().to_string(),
            entity_field: tool.entity_field.trim().to_string(),
        })
    };
    Ok((
        name,
        activity,
        ToolMappingConfig {
            accepts,
            target_argument: empty_to_none(&tool.target_argument),
            mapping,
        },
    ))
}

fn parse_activity(value: &str) -> ToolActivityClass {
    match value.trim().to_ascii_lowercase().as_str() {
        "passive" => ToolActivityClass::Passive,
        "active" => ToolActivityClass::Active,
        _ => ToolActivityClass::Unclassified,
    }
}

fn is_shell_program(command: &str) -> bool {
    let base = Path::new(command)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(command)
        .to_ascii_lowercase();
    SHELL_PROGRAMS.contains(&base.as_str()) || base == "pwsh" || base == "powershell.exe"
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>()
        .map(|addr| addr.is_loopback())
        .unwrap_or(false)
}

fn is_env_name(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {
            chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        }
        _ => false,
    }
}

fn empty_to_none(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::McpConfig;

    #[test]
    fn rejects_non_https_remote_url() {
        let error = validate_http_url("http://example.com/mcp").expect_err("remote http");
        assert!(error.contains("https"), "{error}");
    }

    #[test]
    fn allows_loopback_http() {
        validate_http_url("http://127.0.0.1:9/mcp").expect("loopback");
        validate_http_url("http://localhost:9/mcp").expect("localhost");
    }

    #[test]
    fn rejects_shell_stdio_command() {
        let mut config = McpConfig::default();
        config.servers.push(crate::config::McpServerConfig {
            name: "bad".into(),
            transport: "stdio".into(),
            command: "bash".into(),
            args: vec!["-c".into(), "evil".into()],
            ..crate::config::McpServerConfig::default()
        });
        let error = validate_mcp_config(&config).expect_err("shell");
        assert!(error.to_string().contains("shell"), "{error}");
    }
}
