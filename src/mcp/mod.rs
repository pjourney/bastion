//! Model Context Protocol integration.
//!
//! [`server`] is `bastion mcp serve`. [`client`] connects Bastion out to
//! operator-configured MCP servers. The two modules do not share a call path.

pub mod client;
pub mod server;
