//! Connectors studio view: configured servers, health, and classified tools.

use serde::{Deserialize, Serialize};

use super::session::{discover_server, list_configured_servers};
use super::types::{DiscoveredTool, McpHealth, ToolDisposition};
use crate::config::Config;

/// Studio payload for the Connectors view.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpConnectorsStudioView {
    pub safety: McpStudioSafety,
    pub servers: Vec<McpStudioServerRow>,
    /// Config parse error, when `[[mcp.servers]]` failed validation.
    pub error: Option<String>,
}

/// Locked safety posture shown in the studio.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpStudioSafety {
    pub passive_only: bool,
    pub unclassified_refused: bool,
    pub active_refused: bool,
    pub no_shell: bool,
    pub secrets_env_only: bool,
    pub proposals_pending: bool,
    pub never_auto_merge: bool,
}

/// One configured server plus discovery results.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpStudioServerRow {
    pub name: String,
    pub transport: String,
    pub health: McpHealth,
    pub tools: Vec<McpStudioToolRow>,
}

/// One discovered tool with passive / refused status.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpStudioToolRow {
    pub name: String,
    pub description: String,
    pub status: String,
    pub refused: bool,
    pub refusal_reason: Option<String>,
}

fn locked_safety() -> McpStudioSafety {
    McpStudioSafety {
        passive_only: true,
        unclassified_refused: true,
        active_refused: true,
        no_shell: true,
        secrets_env_only: true,
        proposals_pending: true,
        never_auto_merge: true,
    }
}

/// Builds the Connectors studio. Discovery talks to configured servers only.
pub async fn connectors_studio_view(config: &Config) -> McpConnectorsStudioView {
    let listed = match list_configured_servers(&config.mcp) {
        Ok(listed) => listed,
        Err(error) => {
            return McpConnectorsStudioView {
                safety: locked_safety(),
                servers: Vec::new(),
                error: Some(error.to_string()),
            };
        }
    };
    let mut servers = Vec::new();
    for summary in listed {
        let discovered = discover_server(&config.mcp, &summary.name)
            .await
            .unwrap_or_else(|error| super::session::DiscoveredServer {
                name: summary.name.clone(),
                health: McpHealth {
                    ok: false,
                    detail: error.to_string(),
                },
                tools: Vec::new(),
            });
        servers.push(McpStudioServerRow {
            name: summary.name,
            transport: summary.transport,
            health: discovered.health,
            tools: discovered.tools.iter().map(tool_row).collect(),
        });
    }
    McpConnectorsStudioView {
        safety: locked_safety(),
        servers,
        error: None,
    }
}

fn tool_row(tool: &DiscoveredTool) -> McpStudioToolRow {
    match &tool.disposition {
        ToolDisposition::Passive(_) => McpStudioToolRow {
            name: tool.name.clone(),
            description: tool.description.clone(),
            status: "passive".into(),
            refused: false,
            refusal_reason: None,
        },
        ToolDisposition::Refused(refused) => McpStudioToolRow {
            name: tool.name.clone(),
            description: tool.description.clone(),
            status: "refused".into(),
            refused: true,
            refusal_reason: Some(refused.message()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, McpServerConfig};

    #[tokio::test]
    async fn studio_surfaces_mcp_config_parse_error() {
        let mut config = Config::default();
        config.mcp.servers.push(McpServerConfig {
            name: "bad".into(),
            transport: "stdio".into(),
            command: "bash".into(),
            args: vec!["-c".into(), "evil".into()],
            ..McpServerConfig::default()
        });
        let view = connectors_studio_view(&config).await;
        let error = view.error.expect("config error");
        assert!(error.contains("shell"), "{error}");
        assert!(view.servers.is_empty());
    }
}
