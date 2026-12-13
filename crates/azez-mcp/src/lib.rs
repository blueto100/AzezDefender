//! Native Model Context Protocol (MCP) stdio server for AzezDefender (`azz mcp`).
//!
//! Strict transport discipline:
//! - NEVER writes banners, logs, or debug text to `stdout`.
//! - Every byte on `stdout` is strictly newline-delimited MCP JSON-RPC 2.0.
//! - Diagnostics are written exclusively to `%LOCALAPPDATA%\AzezDefender\logs\mcp.log`.

#[cfg(windows)]
pub mod fleet_state;
pub mod install;
pub mod protocol;
pub mod tools;
#[cfg(windows)]
pub mod worktree;

pub use install::{install_mcp_configs, run_mcp_loopback_check, McpInstallTarget};
pub use protocol::run_stdio_server;
