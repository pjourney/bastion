//! Outbound MCP client: connect to operator-configured servers, refuse tools that
//! are not explicitly classified passive, fence untrusted results, and land them
//! as pending EXT proposals.

mod call;
mod classify;
mod fence;
mod session;
mod studio;
mod types;
mod validate;

pub use call::{McpCallOutcome, McpCallRequest, apply_external_entity, execute_mcp_call};
pub use classify::{classify_tool, refuse_unclassified_or_active};
pub use fence::{fence_untrusted, neutralize_fence_markers};
pub use session::{
    BoundedToolResult, ConfiguredServerSummary, DEFAULT_MCP_RESULT_BYTES, DiscoveredServer,
    discover_server, list_configured_servers, parse_arguments, parse_tool_result_json,
};
pub use studio::{McpConnectorsStudioView, connectors_studio_view};
pub use types::{
    ConfiguredMcpServer, DiscoveredTool, McpCallRecord, McpHealth, McpTransport, PassiveTool,
    RefusedTool, ToolDisposition,
};
pub use validate::validate_mcp_config;

/// Synthetic agent-run origin stored with MCP proposals.
pub const MCP_AGENT_NAME: &str = "mcp";
