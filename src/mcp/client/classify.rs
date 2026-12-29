//! Classify discovered tools. Only an explicit `passive` config entry can run.

use super::types::{
    ConfiguredMcpServer, PassiveTool, RefusalReason, RefusedTool, ToolActivityClass,
    ToolDisposition, ToolName,
};

/// Builds a disposition for a discovered tool name.
pub fn classify_tool(server: &ConfiguredMcpServer, tool_name: &str) -> ToolDisposition {
    let name = match ToolName::parse(tool_name) {
        Ok(name) => name,
        Err(_) => {
            return ToolDisposition::Refused(RefusedTool::new(
                server.name.clone(),
                ToolName::from_rejected(tool_name),
                RefusalReason::Unclassified,
            ));
        }
    };
    match server
        .tools
        .iter()
        .find(|(configured, _, _)| configured.as_str() == name.as_str())
    {
        Some((_, ToolActivityClass::Passive, mapping)) => {
            ToolDisposition::Passive(PassiveTool::from_passive_classification(
                server.name.clone(),
                name,
                mapping.accepts.clone(),
                mapping.target_argument.clone(),
                mapping.mapping.clone(),
            ))
        }
        Some((_, ToolActivityClass::Active, _)) => ToolDisposition::Refused(RefusedTool::new(
            server.name.clone(),
            name,
            RefusalReason::Active,
        )),
        Some((_, ToolActivityClass::Unclassified, _)) | None => ToolDisposition::Refused(
            RefusedTool::new(server.name.clone(), name, RefusalReason::Unclassified),
        ),
    }
}

/// Returns a passive tool or a refusal error. Unclassified and active tools never run.
pub fn refuse_unclassified_or_active(
    server: &ConfiguredMcpServer,
    tool_name: &str,
) -> Result<PassiveTool, String> {
    match classify_tool(server, tool_name) {
        ToolDisposition::Passive(tool) => Ok(tool),
        ToolDisposition::Refused(tool) => Err(tool.message()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::client::types::ServerName;
    use crate::mcp::client::types::ToolName;
    use crate::mcp::client::types::{ToolActivityClass, ToolMappingConfig};
    use std::time::Duration;

    fn server_name(value: &str) -> ServerName {
        ServerName::parse(value).expect("server name")
    }

    fn server_with(activity: ToolActivityClass) -> ConfiguredMcpServer {
        ConfiguredMcpServer {
            name: server_name("lookup"),
            transport: crate::mcp::client::types::McpTransport::Stdio {
                command: "mcp-fake".into(),
                args: Vec::new(),
                env_allowlist: Vec::new(),
            },
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
            bearer_token_env: None,
            tools: vec![(
                ToolName::parse("scan").expect("tool"),
                activity,
                ToolMappingConfig::default(),
            )],
        }
    }

    #[test]
    fn only_explicit_passive_classification_runs() {
        let passive = classify_tool(&server_with(ToolActivityClass::Passive), "scan");
        assert!(passive.is_passive());
        let active = refuse_unclassified_or_active(&server_with(ToolActivityClass::Active), "scan")
            .expect_err("active");
        assert!(active.contains("active"), "{active}");
        let missing =
            refuse_unclassified_or_active(&server_with(ToolActivityClass::Passive), "other")
                .expect_err("unclassified");
        assert!(missing.contains("unclassified"), "{missing}");
    }

    #[test]
    fn blank_discovered_name_is_refused_without_panicking() {
        let refused = refuse_unclassified_or_active(&server_with(ToolActivityClass::Passive), "  ")
            .expect_err("blank");
        assert!(refused.contains("unclassified"), "{refused}");
        assert!(refused.contains("(empty)"), "{refused}");
    }
}
