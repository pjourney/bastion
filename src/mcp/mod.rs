//! Model Context Protocol integration.
//!
//! The server (`bastion mcp serve`) lives in [`server`]. A client that connects
//! Bastion to other MCP servers is a separate module so the two can land independently.

pub mod server;
