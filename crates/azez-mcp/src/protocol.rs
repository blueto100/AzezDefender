//! Strict newline-delimited MCP JSON-RPC 2.0 `stdio` transport loop.
//!
//! Guarantees ZERO `stdout` pollution: only serialized JSON-RPC 2.0 responses are written
//! to `stdout`. All diagnostics go strictly to `%LOCALAPPDATA%\AzezDefender\logs\mcp.log`.

#[cfg(windows)]
use crate::fleet_state::FleetOrchestrator;
use crate::tools::all_tool_definitions;
#[cfg(windows)]
use crate::tools::handle_tool_call;
use anyhow::Result;
use chrono::Utc;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
#[cfg(windows)]
use std::sync::{Arc, Mutex};
#[cfg(windows)]
use std::time::Duration;

#[cfg(not(windows))]
pub struct FleetOrchestrator;

#[cfg(not(windows))]
impl Default for FleetOrchestrator {
    fn default() -> Self {
        Self
    }
}

#[cfg(not(windows))]
impl FleetOrchestrator {
    pub fn new() -> Self {
        Self
    }
}

fn mcp_log_path() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("AzezDefender")
        .join("logs")
        .join("mcp.log")
}

fn log_mcp(msg: &str) {
    let p = mcp_log_path();
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&p)
    {
        let _ = writeln!(f, "[{}] {msg}", Utc::now().to_rfc3339());
    }
}

/// Processes a single JSON-RPC 2.0 request object and returns `Some(response)` for requests
/// (or `None` for notifications that expect no reply).
pub fn dispatch_jsonrpc_message(orch: &mut FleetOrchestrator, req: &Value) -> Option<Value> {
    #[cfg(not(windows))]
    let _ = orch;

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2024-11-05");
            Some(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "result": {
                    "protocolVersion": client_ver,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "azez-defender",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }))
        }
        "notifications/initialized" | "notifications/cancelled" => None,
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "result": {
                "tools": all_tool_definitions()
            }
        })),
        "resources/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "result": {
                "resources": []
            }
        })),
        "prompts/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "result": {
                "prompts": []
            }
        })),
        "tools/call" => {
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let tool_args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            log_mcp(&format!("tools/call name={tool_name}"));

            #[cfg(windows)]
            {
                match handle_tool_call(orch, tool_name, &tool_args) {
                    Ok(text) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id.unwrap_or(Value::Null),
                        "result": {
                            "content": [
                                { "type": "text", "text": text }
                            ],
                            "isError": false
                        }
                    })),
                    Err(err) => {
                        log_mcp(&format!("tools/call error name={tool_name}: {err:#}"));
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": id.unwrap_or(Value::Null),
                            "result": {
                                "content": [
                                    { "type": "text", "text": format!("Error: {err:#}") }
                                ],
                                "isError": true
                            }
                        }))
                    }
                }
            }

            #[cfg(not(windows))]
            {
                let _ = tool_args;
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": "AzezDefender executes native Win32 NT Kernel AppContainer sandboxes and requires a Windows 10/11 host."
                            }
                        ],
                        "isError": true
                    }
                }))
            }
        }
        other => id.map(|req_id| {
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {other}")
                }
            })
        }),
    }
}

/// Runs the blocking MCP `stdio` server until `stdin` closes (EOF).
pub fn run_stdio_server() -> Result<()> {
    log_mcp("Starting AzezDefender MCP stdio server");

    #[cfg(windows)]
    let orch = {
        let orch = Arc::new(Mutex::new(FleetOrchestrator::new()));
        let bg_orch = Arc::clone(&orch);
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(2));
            if let Ok(mut guard) = bg_orch.lock() {
                guard.poll_gui_commands();
                guard.sync_external_sessions();
            }
        });
        orch
    };

    #[cfg(not(windows))]
    let mut orch = FleetOrchestrator::new();

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                log_mcp(&format!("stdin read error: {e}"));
                break;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                log_mcp(&format!("JSON parse error: {e}"));
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                let _ = writeln!(out, "{}", serde_json::to_string(&err_resp)?);
                let _ = out.flush();
                continue;
            }
        };

        #[cfg(windows)]
        let response = if let Ok(mut guard) = orch.lock() {
            dispatch_jsonrpc_message(&mut guard, &parsed)
        } else {
            Some(json!({
                "jsonrpc": "2.0",
                "id": parsed.get("id").cloned().unwrap_or(Value::Null),
                "error": { "code": -32603, "message": "Orchestrator lock poisoned" }
            }))
        };

        #[cfg(not(windows))]
        let response = dispatch_jsonrpc_message(&mut orch, &parsed);

        if let Some(resp) = response {
            writeln!(out, "{}", serde_json::to_string(&resp)?)?;
            out.flush()?;
        }
    }

    log_mcp("MCP stdio server shutting down cleanly");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonrpc_initialize_ping_and_tools_list_roundtrip() {
        let mut orch = FleetOrchestrator::new();

        let init = dispatch_jsonrpc_message(
            &mut orch,
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
        )
        .unwrap();
        assert_eq!(init["jsonrpc"], "2.0");
        assert_eq!(init["id"], 1);
        assert_eq!(init["result"]["serverInfo"]["name"], "azez-defender");

        // Notification returns None
        let notif = dispatch_jsonrpc_message(
            &mut orch,
            &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        );
        assert!(notif.is_none());

        let ping =
            dispatch_jsonrpc_message(&mut orch, &json!({"jsonrpc":"2.0","id":2,"method":"ping"}))
                .unwrap();
        assert_eq!(ping["id"], 2);

        let list = dispatch_jsonrpc_message(
            &mut orch,
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
        )
        .unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 13);

        let res = dispatch_jsonrpc_message(
            &mut orch,
            &json!({"jsonrpc":"2.0","id":4,"method":"resources/list"}),
        )
        .unwrap();
        assert_eq!(res["result"]["resources"].as_array().unwrap().len(), 0);

        let prompts = dispatch_jsonrpc_message(
            &mut orch,
            &json!({"jsonrpc":"2.0","id":5,"method":"prompts/list"}),
        )
        .unwrap();
        assert_eq!(prompts["result"]["prompts"].as_array().unwrap().len(), 0);
    }
}
