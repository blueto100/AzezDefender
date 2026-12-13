//! Standalone cross-platform MCP stdio binary (`azez-mcp`).
//!
//! On Windows, executes the full native Win32 AppContainer / Job Object / Git worktree engine.
//! On non-Windows hosts (e.g. Linux CI / Glama introspection containers), serves full MCP
//! JSON-RPC 2.0 `initialize`, `ping`, `tools/list`, `resources/list`, and `prompts/list`
//! introspection with zero stdout pollution.

fn main() -> anyhow::Result<()> {
    azez_mcp::run_stdio_server()
}
