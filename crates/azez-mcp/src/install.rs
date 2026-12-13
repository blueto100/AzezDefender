//! 1-command MCP registration (`azz mcp install`) and live loopback verification (`azz mcp check`).

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpInstallTarget {
    All,
    Agy,
    Claude,
    Cursor,
}

impl McpInstallTarget {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "all" => Ok(Self::All),
            "agy" | "antigravity" => Ok(Self::Agy),
            "claude" | "claude-code" => Ok(Self::Claude),
            "cursor" => Ok(Self::Cursor),
            other => bail!("Unknown MCP target '{other}'. Expected: all | agy | claude | cursor"),
        }
    }
}

/// Merges `"azez-defender"` into workspace and global MCP JSON config files without clobbering existing servers.
pub fn install_mcp_configs(
    workspace_root: &Path,
    azz_exe: &Path,
    target: McpInstallTarget,
) -> Result<Vec<PathBuf>> {
    let home = dirs::home_dir();
    let roaming = dirs::config_dir();
    install_mcp_configs_with_roots(
        workspace_root,
        home.as_deref(),
        roaming.as_deref(),
        azz_exe,
        target,
    )
}

pub fn install_mcp_configs_with_roots(
    workspace_root: &Path,
    home_dir: Option<&Path>,
    roaming_dir: Option<&Path>,
    azz_exe: &Path,
    target: McpInstallTarget,
) -> Result<Vec<PathBuf>> {
    let canonical_exe = std::fs::canonicalize(azz_exe).unwrap_or_else(|_| azz_exe.to_path_buf());
    // Strip Windows extended-length `\\?\` prefix for universal JSON compatibility.
    let exe_str = canonical_exe
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string();

    let mut targets = Vec::new();
    match target {
        McpInstallTarget::All => {
            if let Some(home) = home_dir {
                targets.push(home.join(".gemini").join("config").join("mcp_config.json"));
            }
            targets.push(workspace_root.join(".agents").join("mcp_config.json"));
            targets.push(workspace_root.join(".mcp.json"));
            targets.push(workspace_root.join(".cursor").join("mcp.json"));
            // Auto-detect global Windsurf & Claude Desktop installs if their config directories exist
            if let Some(home) = home_dir {
                let ws_dir = home.join(".codeium").join("windsurf");
                if ws_dir.exists() {
                    targets.push(ws_dir.join("mcp_config.json"));
                }
            }
            if let Some(roaming) = roaming_dir {
                let claude_dir = roaming.join("Claude");
                if claude_dir.exists() {
                    targets.push(claude_dir.join("claude_desktop_config.json"));
                }
            }
        }
        McpInstallTarget::Agy => {
            if let Some(home) = home_dir {
                targets.push(home.join(".gemini").join("config").join("mcp_config.json"));
            }
            targets.push(workspace_root.join(".agents").join("mcp_config.json"));
        }
        McpInstallTarget::Claude => {
            targets.push(workspace_root.join(".mcp.json"));
            if let Some(roaming) = roaming_dir {
                let claude_dir = roaming.join("Claude");
                if claude_dir.exists() {
                    targets.push(claude_dir.join("claude_desktop_config.json"));
                }
            }
        }
        McpInstallTarget::Cursor => {
            targets.push(workspace_root.join(".cursor").join("mcp.json"));
        }
    }

    let entry = json!({
        "command": exe_str,
        "args": ["mcp"]
    });

    let mut written = Vec::new();
    for path in targets {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut root: Value = if path.exists() {
            let raw = std::fs::read_to_string(&path).unwrap_or_default();
            serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
        } else {
            json!({})
        };
        if !root.is_object() {
            root = json!({});
        }
        let servers = root
            .as_object_mut()
            .expect("object")
            .entry("mcpServers")
            .or_insert_with(|| json!({}));
        if !servers.is_object() {
            *servers = json!({});
        }
        servers
            .as_object_mut()
            .expect("mcpServers object")
            .insert("azez-defender".to_string(), entry.clone());

        let formatted = serde_json::to_string_pretty(&root)?;
        std::fs::write(&path, format!("{formatted}\n"))
            .with_context(|| format!("Failed to write {}", path.display()))?;
        written.push(path);
    }

    Ok(written)
}

/// Spawns `azz.exe mcp` and verifies strict JSON-RPC 2.0 framing across
/// `initialize` -> `notifications/initialized` -> `tools/list` -> `tools/call(get_fleet_status)`.
pub fn run_mcp_loopback_check(azz_exe: &Path) -> Result<usize> {
    let mut child = Command::new(azz_exe)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("Failed to spawn {} mcp", azz_exe.display()))?;

    let mut stdin = child.stdin.take().context("Missing child stdin")?;
    let stdout = child.stdout.take().context("Missing child stdout")?;
    let mut reader = BufReader::new(stdout);

    let send = |w: &mut std::process::ChildStdin, val: Value| -> Result<()> {
        let line = serde_json::to_string(&val)?;
        writeln!(w, "{line}")?;
        w.flush()?;
        Ok(())
    };
    let recv = |r: &mut BufReader<std::process::ChildStdout>| -> Result<Value> {
        let mut line = String::new();
        let n = r.read_line(&mut line)?;
        if n == 0 {
            bail!("MCP server closed stdout unexpectedly");
        }
        let parsed: Value = serde_json::from_str(line.trim()).with_context(|| {
            format!(
                "STDOUT POLLUTION DETECTED — invalid JSON-RPC line on stdout: {:?}",
                line.trim()
            )
        })?;
        Ok(parsed)
    };

    // 1. initialize
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "azez-mcp-check", "version": "0.1.2" }
            }
        }),
    )?;
    let init_resp = recv(&mut reader)?;
    if init_resp.get("error").is_some() || init_resp.pointer("/result/serverInfo/name").is_none() {
        bail!("Unexpected initialize response: {init_resp}");
    }

    // 2. notifications/initialized (no response expected)
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    )?;

    // 3. tools/list
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
    )?;
    let list_resp = recv(&mut reader)?;
    let tools = list_resp
        .pointer("/result/tools")
        .and_then(|v| v.as_array())
        .context("tools/list missing result.tools array")?;
    let tool_count = tools.len();
    if tool_count < 10 {
        bail!("Expected 10 MCP tools, got {tool_count}");
    }

    // 4. tools/call -> get_fleet_status
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "get_fleet_status",
                "arguments": {}
            }
        }),
    )?;
    let status_resp = recv(&mut reader)?;
    if status_resp.get("error").is_some()
        || status_resp
            .pointer("/result/isError")
            .and_then(Value::as_bool)
            == Some(true)
    {
        bail!("get_fleet_status failed: {status_resp}");
    }

    // Close stdin cleanly -> server exits
    drop(stdin);
    let _ = child.wait();
    Ok(tool_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_mcp_configs_merges_without_clobbering_existing_servers() {
        let tmp = std::env::temp_dir().join(format!("azez_mcp_inst_{}", uuid::Uuid::new_v4()));
        let agents_dir = tmp.join(".agents");
        std::fs::create_dir_all(&agents_dir).unwrap();
        let cfg_path = agents_dir.join("mcp_config.json");
        std::fs::write(
            &cfg_path,
            r#"{"mcpServers":{"existing-tool":{"command":"node","args":["server.js"]}}}"#,
        )
        .unwrap();

        let fake_home = tmp.join("home");
        let global_agy_dir = fake_home.join(".gemini").join("config");
        std::fs::create_dir_all(&global_agy_dir).unwrap();
        let global_cfg = global_agy_dir.join("mcp_config.json");
        std::fs::write(
            &global_cfg,
            r#"{"mcpServers":{"blender":{"command":"uvx","args":["mcp-for-blender"]}}}"#,
        )
        .unwrap();

        let fake_exe = tmp.join("azz.exe");
        std::fs::write(&fake_exe, b"stub").unwrap();

        let written = install_mcp_configs_with_roots(
            &tmp,
            Some(&fake_home),
            None,
            &fake_exe,
            McpInstallTarget::Agy,
        )
        .unwrap();
        assert_eq!(written.len(), 2);
        let parsed: Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert!(parsed
            .pointer("/mcpServers/existing-tool/command")
            .is_some());
        assert_eq!(
            parsed
                .pointer("/mcpServers/azez-defender/args/0")
                .and_then(Value::as_str),
            Some("mcp")
        );
        let parsed_global: Value =
            serde_json::from_str(&std::fs::read_to_string(&global_cfg).unwrap()).unwrap();
        assert!(parsed_global
            .pointer("/mcpServers/blender/command")
            .is_some());
        assert_eq!(
            parsed_global
                .pointer("/mcpServers/azez-defender/args/0")
                .and_then(Value::as_str),
            Some("mcp")
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
