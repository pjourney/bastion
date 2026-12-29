//! Typed MCP client values. A [`PassiveTool`] can only be built from a passive classification.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::model::{TargetKind, Timestamp};

/// Validated server name from operator config.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ServerName(String);

impl ServerName {
    pub fn parse(value: &str) -> Result<Self, String> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err("mcp server name is empty".into());
        }
        if !trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        {
            return Err(format!(
                "mcp server name {trimmed:?} must be alphanumeric, '-' or '_'"
            ));
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated remote tool name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ToolName(String);

impl ToolName {
    pub fn parse(value: &str) -> Result<Self, String> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err("mcp tool name is empty".into());
        }
        Ok(Self(trimmed.to_string()))
    }

    /// Display name for a remote tool Bastion could not parse. Always succeeds.
    pub fn from_rejected(value: &str) -> Self {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            Self("(empty)".into())
        } else {
            Self(trimmed.to_string())
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How Bastion reaches a configured server. Commands come only from operator config.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum McpTransport {
    Stdio {
        command: String,
        args: Vec<String>,
        env_allowlist: Vec<String>,
    },
    Http {
        url: String,
    },
}

/// Optional mapping from structured tool output onto an entity proposal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultMapping {
    pub entity_kind: String,
    pub entity_field: String,
}

/// A tool the operator classified `passive`. Construction is private to classification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassiveTool {
    server: ServerName,
    name: ToolName,
    accepts: Vec<TargetKind>,
    target_argument: Option<String>,
    mapping: Option<ResultMapping>,
}

impl PassiveTool {
    pub(crate) fn from_passive_classification(
        server: ServerName,
        name: ToolName,
        accepts: Vec<TargetKind>,
        target_argument: Option<String>,
        mapping: Option<ResultMapping>,
    ) -> Self {
        Self {
            server,
            name,
            accepts,
            target_argument,
            mapping,
        }
    }

    pub fn server(&self) -> &ServerName {
        &self.server
    }

    pub fn name(&self) -> &ToolName {
        &self.name
    }

    pub fn accepts(&self) -> &[TargetKind] {
        &self.accepts
    }

    pub fn target_argument(&self) -> Option<&str> {
        self.target_argument.as_deref()
    }

    pub fn mapping(&self) -> Option<&ResultMapping> {
        self.mapping.as_ref()
    }
}

/// Why a discovered tool cannot run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    Unclassified,
    Active,
}

/// A discovered tool that Bastion will not call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusedTool {
    server: ServerName,
    name: ToolName,
    reason: RefusalReason,
}

impl RefusedTool {
    pub(crate) fn new(server: ServerName, name: ToolName, reason: RefusalReason) -> Self {
        Self {
            server,
            name,
            reason,
        }
    }

    pub fn server(&self) -> &ServerName {
        &self.server
    }

    pub fn name(&self) -> &ToolName {
        &self.name
    }

    pub fn reason(&self) -> &RefusalReason {
        &self.reason
    }

    pub fn message(&self) -> String {
        match self.reason {
            RefusalReason::Unclassified => format!(
                "mcp tool {}/{} is unclassified and refused; set [mcp.servers.tools.{}] activity = \"passive\" to allow it",
                self.server.as_str(),
                self.name.as_str(),
                self.name.as_str()
            ),
            RefusalReason::Active => format!(
                "mcp tool {}/{} is marked active and refused",
                self.server.as_str(),
                self.name.as_str()
            ),
        }
    }
}

/// Classification of one discovered tool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ToolDisposition {
    Passive(PassiveTool),
    Refused(RefusedTool),
}

impl ToolDisposition {
    pub fn is_passive(&self) -> bool {
        matches!(self, Self::Passive(_))
    }

    pub fn tool_name(&self) -> &str {
        match self {
            Self::Passive(tool) => tool.name().as_str(),
            Self::Refused(tool) => tool.name().as_str(),
        }
    }
}

/// Operator-configured server after validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfiguredMcpServer {
    pub name: ServerName,
    pub transport: McpTransport,
    pub timeout: Duration,
    pub max_response_bytes: usize,
    pub bearer_token_env: Option<String>,
    pub tools: Vec<(ToolName, ToolActivityClass, ToolMappingConfig)>,
}

/// Strict activity class from config. Anything other than passive is not runnable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolActivityClass {
    Passive,
    Active,
    Unclassified,
}

/// Mapping fields copied from config onto a classified tool.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolMappingConfig {
    pub accepts: Vec<TargetKind>,
    pub target_argument: Option<String>,
    pub mapping: Option<ResultMapping>,
}

/// One tool as reported by the remote server, plus Bastion's classification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredTool {
    pub name: String,
    pub description: String,
    pub disposition: ToolDisposition,
}

/// Reachability of a configured server. Error text never includes secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpHealth {
    pub ok: bool,
    pub detail: String,
}

/// Provenance record of one MCP call. Hashes only; no secrets and no raw args.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpCallRecord {
    pub server: String,
    pub tool: String,
    pub args_hash: String,
    pub response_hash: String,
    pub called_at: Timestamp,
}
