//! Strictly-typed MCP tool definitions (`tools/list`) and dispatch (`tools/call`) for all 13 tools.

#[cfg(windows)]
use crate::fleet_state::{parse_net_mode, FleetOrchestrator};
#[cfg(windows)]
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
#[cfg(windows)]
use std::path::PathBuf;

/// Returns the complete MCP `tools/list` schema array for all 13 AzezDefender tools.
pub fn all_tool_definitions() -> Value {
    json!([
        {
            "name": "configure_fleet",
            "description": "Configure a multi-account AI worker fleet (e.g., 20 slots evenly mapped 5-per-account across 4 @account vaults), persist .azez/fleet_config.toml, and update .gitignore.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "total_slots": { "type": "integer", "minimum": 1, "maximum": 64, "default": 20 },
                    "accounts": { "type": "array", "items": { "type": "string" }, "description": "Named @account vaults (e.g. [\"acct1\", \"acct2\", \"acct3\", \"acct4\"])" },
                    "command_template": { "type": "array", "items": { "type": "string" }, "description": "Executable + args template; include {prompt} placeholder or omit to deliver prompt over stdin" },
                    "workspace_root": { "type": "string", "default": "." },
                    "use_worktrees": { "type": "boolean", "default": true },
                    "auto_split_resources": { "type": "boolean", "default": true },
                    "reserve_host_cpu_pct": { "type": "integer", "minimum": 0, "maximum": 90, "default": 30 },
                    "reserve_host_ram_mb": { "type": "integer", "minimum": 512, "default": 8192 }
                },
                "required": ["accounts", "command_template"]
            }
        },
        {
            "name": "dispatch_task",
            "description": "Dispatch a coding/agent task to a fleet slot (1..total_slots) inside an isolated Win32 AppContainer + @account VFS vault + dedicated Git worktree, streaming output to .azez/fleet_logs/agent-<slot>.log.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slot": { "type": "integer", "minimum": 1 },
                    "prompt": { "type": "string" },
                    "command_override": { "type": "array", "items": { "type": "string" } },
                    "worker_preset": { "type": "string", "description": "Optional built-in runtime preset: ollama:<model>, python, pytest, cargo, claude, codex, agy, or custom" },
                    "proxy": { "type": "string", "description": "Optional SOCKS5/HTTP egress proxy URL" },
                    "net_mode": { "type": "string", "enum": ["none", "ai", "full"], "default": "ai" },
                    "shadow_cow": { "type": "boolean", "default": false }
                },
                "required": ["slot", "prompt"]
            }
        },
        {
            "name": "send_followup",
            "description": "Send a follow-up message directly into the piped stdin of a currently running interactive worker in the given slot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slot": { "type": "integer", "minimum": 1 },
                    "message": { "type": "string" }
                },
                "required": ["slot", "message"]
            }
        },
        {
            "name": "get_fleet_status",
            "description": "Return real-time status for all configured fleet slots (account, PID, worktree branch, state, live Job Object CPU %, RAM MB, disk writes, proxy) and host resource pool summary.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "read_agent_output",
            "description": "Read the last N lines from a fleet worker's live output log (.azez/fleet_logs/agent-<slot>.log).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slot": { "type": "integer", "minimum": 1 },
                    "tail_lines": { "type": "integer", "minimum": 1, "maximum": 2000, "default": 80 }
                },
                "required": ["slot"]
            }
        },
        {
            "name": "get_agent_diff",
            "description": "Inspect git status --short and git diff --stat (plus full patch if full_patch=true) inside ./worktrees/agent-<slot>, or Shadow CoW diff when shadow mode is active.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slot": { "type": "integer", "minimum": 1 },
                    "full_patch": { "type": "boolean", "default": false }
                },
                "required": ["slot"]
            }
        },
        {
            "name": "stop_agent",
            "description": "Terminate a fleet slot's entire Windows Job Object process tree, roll back temporary NTFS DACLs via journal.json, and optionally delete temporary logs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slot": { "type": "integer", "minimum": 1 },
                    "burn_temp": { "type": "boolean", "default": false }
                },
                "required": ["slot"]
            }
        },
        {
            "name": "launch_sandbox",
            "description": "Launch any arbitrary CLI tool, script, or desktop app inside an AzezDefender AppContainer sandbox with optional @instance persistent vault, single-file/folder lock, Shadow CoW, burn-on-exit, proxy, and CPU/RAM quotas.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                    "instance": { "type": "string" },
                    "allowed_dir": { "type": "string" },
                    "allowed_file": { "type": "string" },
                    "shared_dir": { "type": "string" },
                    "shadow_cow": { "type": "boolean", "default": false },
                    "burn_on_exit": { "type": "boolean", "default": false },
                    "net_mode": { "type": "string", "enum": ["none", "ai", "full"], "default": "ai" },
                    "proxy": { "type": "string" },
                    "max_ram_mb": { "type": "integer", "minimum": 128 },
                    "cpu_cap_pct": { "type": "integer", "minimum": 5, "maximum": 100 }
                },
                "required": ["command"]
            }
        },
        {
            "name": "list_instances_and_sessions",
            "description": "List all saved persistent @instance vaults (disk usage MB, saved limits) and all currently active sandbox sessions with live RAM, GPU VRAM, and honeypot status.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "dispatch_swarm",
            "description": "Fan out 1 to 20 parallel subtasks across idle Git worktree slots in a single call, enforcing Windows AppContainer isolation, single-worktree NTFS DACLs, and automatic CPU/RAM splitting via FleetResourceManager.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tasks": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "slot": { "type": "integer", "minimum": 1 },
                                "prompt": { "type": "string" },
                                "worker_preset": { "type": "string", "description": "ollama:<model>, python, pytest, cargo, claude, codex, agy, or custom" },
                                "proxy": { "type": "string" }
                            },
                            "required": ["prompt"]
                        },
                        "minItems": 1
                    },
                    "max_parallel": { "type": "integer", "minimum": 1, "maximum": 64, "default": 8 },
                    "auto_split_resources": { "type": "boolean", "default": true },
                    "shadow_cow": { "type": "boolean", "default": false },
                    "net_mode": { "type": "string", "enum": ["none", "ai", "full"], "default": "ai" }
                },
                "required": ["tasks"]
            }
        },
        {
            "name": "collect_swarm_results",
            "description": "Poll specified (or all active) swarm slots in one call, returning state (running | exited(0) | failed | tripwire_frozen), tail output, git diff --stat, and live RAM usage.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slots": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
                    "include_diff_stat": { "type": "boolean", "default": true },
                    "tail_lines": { "type": "integer", "minimum": 1, "maximum": 2000, "default": 50 }
                }
            }
        },
        {
            "name": "merge_or_discard_slot",
            "description": "Cleanly apply a verified worker slot's patch onto main, reset a hallucinated worker's worktree back to HEAD, or burn the worktree and branch completely.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slot": { "type": "integer", "minimum": 1 },
                    "action": { "type": "string", "enum": ["apply_patch_to_main", "reset_worktree", "burn"] }
                },
                "required": ["slot", "action"]
            }
        },
        {
            "name": "control_sandbox",
            "description": "Control an active fleet slot, ad-hoc sandbox session, or saved @instance: freeze, resume, kill, accept_shadow, rollback_shadow, or wipe_memory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Slot number (e.g. '1'), session_id, or @instance name (for wipe_memory)" },
                    "action": {
                        "type": "string",
                        "enum": ["freeze", "resume", "kill", "accept_shadow", "rollback_shadow", "wipe_memory"]
                    }
                },
                "required": ["target", "action"]
            }
        },
        {
            "name": "inspect_instance",
            "description": "Inspect any open GUI/CLI AzezDefender instance (including Freebuff/Electron windows opened in azez-ui) or saved @instance vault: returns live rendered UI text (via background Electron CDP or Win32 HWND), log tail, workspace entries, and saved vault files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Session ID, @instance name (e.g. '@Lamp_Banzino', '@Agent_1'), window label, or slot number" },
                    "include_ui_text": { "type": "boolean", "default": true },
                    "tail_lines": { "type": "integer", "minimum": 1, "maximum": 500, "default": 80 }
                },
                "required": ["target"]
            }
        },
        {
            "name": "talk_to_instance",
            "description": "Send a prompt or message directly into ANY open AzezDefender instance natively — supports Electron/Chromium desktop apps (like Freebuff.exe via zero-focus-steal background CDP DOM injection), native Win32 GUI windows, and interactive CLI agents.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Session ID, @instance name (e.g. '@Agent_1'), label, or slot number" },
                    "message": { "type": "string", "description": "Prompt or text message to deliver into the instance" },
                    "submit": { "type": "boolean", "default": true, "description": "Press Enter / submit after inserting the prompt" }
                },
                "required": ["target", "message"]
            }
        },
        {
            "name": "broadcast_to_instances",
            "description": "Deliver a coordinated prompt to multiple (or ALL currently open) AzezDefender GUI/CLI instances in one call.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "targets": { "type": "array", "items": { "type": "string" }, "description": "Optional list of target session IDs or @instance names; omit or pass empty array to broadcast to ALL currently running instances" },
                    "message": { "type": "string" },
                    "submit": { "type": "boolean", "default": true }
                },
                "required": ["message"]
            }
        }
    ])
}

#[cfg(windows)]
fn str_array(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// Dispatches an MCP `tools/call` invocation and returns a formatted text/JSON payload string.
#[cfg(windows)]
pub fn handle_tool_call(orch: &mut FleetOrchestrator, name: &str, args: &Value) -> Result<String> {
    match name {
        "configure_fleet" => {
            let total_slots = args
                .get("total_slots")
                .and_then(Value::as_u64)
                .unwrap_or(20) as usize;
            let accounts = str_array(args, "accounts");
            let command_template = str_array(args, "command_template");
            let workspace_root = args
                .get("workspace_root")
                .and_then(Value::as_str)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let use_worktrees = args
                .get("use_worktrees")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let auto_split = args
                .get("auto_split_resources")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let reserve_cpu = args
                .get("reserve_host_cpu_pct")
                .and_then(Value::as_u64)
                .unwrap_or(30) as u32;
            let reserve_ram = args
                .get("reserve_host_ram_mb")
                .and_then(Value::as_u64)
                .unwrap_or(8192);
            let res = orch.configure_fleet(
                total_slots,
                accounts,
                command_template,
                workspace_root,
                use_worktrees,
                auto_split,
                reserve_cpu,
                reserve_ram,
            )?;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        "dispatch_task" => {
            let slot =
                args.get("slot")
                    .and_then(Value::as_u64)
                    .context("Missing required integer parameter 'slot'")? as usize;
            let prompt = args
                .get("prompt")
                .and_then(Value::as_str)
                .context("Missing required string parameter 'prompt'")?;
            let cmd_override = args.get("command_override").and_then(|v| {
                v.as_array().map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect::<Vec<String>>()
                })
            });
            let worker_preset = args.get("worker_preset").and_then(Value::as_str);
            let proxy = args.get("proxy").and_then(Value::as_str).map(String::from);
            let net_mode = parse_net_mode(args.get("net_mode").and_then(Value::as_str));
            let shadow_cow = args
                .get("shadow_cow")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let res = orch.dispatch_task(
                slot,
                prompt,
                cmd_override,
                worker_preset,
                proxy,
                net_mode,
                shadow_cow,
            )?;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        "send_followup" => {
            let slot =
                args.get("slot")
                    .and_then(Value::as_u64)
                    .context("Missing required integer parameter 'slot'")? as usize;
            let message = args
                .get("message")
                .and_then(Value::as_str)
                .context("Missing required string parameter 'message'")?;
            let res = orch.send_followup(slot, message)?;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        "get_fleet_status" => {
            let res = orch.get_fleet_status();
            Ok(serde_json::to_string_pretty(&res)?)
        }
        "read_agent_output" => {
            let slot =
                args.get("slot")
                    .and_then(Value::as_u64)
                    .context("Missing required integer parameter 'slot'")? as usize;
            let tail = args.get("tail_lines").and_then(Value::as_u64).unwrap_or(80) as usize;
            orch.read_agent_output(slot, tail)
        }
        "get_agent_diff" => {
            let slot =
                args.get("slot")
                    .and_then(Value::as_u64)
                    .context("Missing required integer parameter 'slot'")? as usize;
            let full_patch = args
                .get("full_patch")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            orch.get_agent_diff(slot, full_patch)
        }
        "stop_agent" => {
            let slot =
                args.get("slot")
                    .and_then(Value::as_u64)
                    .context("Missing required integer parameter 'slot'")? as usize;
            let burn_temp = args
                .get("burn_temp")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            orch.stop_agent(slot, burn_temp)
        }
        "launch_sandbox" => {
            let command = str_array(args, "command");
            let instance = args
                .get("instance")
                .and_then(Value::as_str)
                .map(String::from);
            let allowed_dir = args
                .get("allowed_dir")
                .and_then(Value::as_str)
                .map(PathBuf::from);
            let allowed_file = args
                .get("allowed_file")
                .and_then(Value::as_str)
                .map(PathBuf::from);
            let shared_dir = args
                .get("shared_dir")
                .and_then(Value::as_str)
                .map(PathBuf::from);
            let shadow_cow = args
                .get("shadow_cow")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let burn_on_exit = args
                .get("burn_on_exit")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let net_mode = parse_net_mode(args.get("net_mode").and_then(Value::as_str));
            let proxy = args.get("proxy").and_then(Value::as_str).map(String::from);
            let max_ram_mb = args.get("max_ram_mb").and_then(Value::as_u64);
            let cpu_cap_pct = args
                .get("cpu_cap_pct")
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            let res = orch.launch_sandbox(
                command,
                instance,
                allowed_dir,
                allowed_file,
                shared_dir,
                shadow_cow,
                burn_on_exit,
                net_mode,
                proxy,
                max_ram_mb,
                cpu_cap_pct,
            )?;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        "list_instances_and_sessions" => {
            let res = orch.list_instances_and_sessions();
            Ok(serde_json::to_string_pretty(&res)?)
        }
        "dispatch_swarm" => {
            let tasks = args
                .get("tasks")
                .and_then(Value::as_array)
                .context("Missing required array parameter 'tasks'")?;
            let max_parallel = args
                .get("max_parallel")
                .and_then(Value::as_u64)
                .unwrap_or(8) as usize;
            let auto_split = args
                .get("auto_split_resources")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let shadow_cow = args
                .get("shadow_cow")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let net_mode = parse_net_mode(args.get("net_mode").and_then(Value::as_str));
            let res = orch.dispatch_swarm(tasks, max_parallel, auto_split, shadow_cow, net_mode)?;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        "collect_swarm_results" => {
            let slots_filter = args.get("slots").and_then(|v| {
                v.as_array().map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_u64().map(|n| n as usize))
                        .collect::<Vec<usize>>()
                })
            });
            let include_diff = args
                .get("include_diff_stat")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let tail_lines = args.get("tail_lines").and_then(Value::as_u64).unwrap_or(50) as usize;
            let res = orch.collect_swarm_results(slots_filter, include_diff, tail_lines);
            Ok(serde_json::to_string_pretty(&res)?)
        }
        "merge_or_discard_slot" => {
            let slot =
                args.get("slot")
                    .and_then(Value::as_u64)
                    .context("Missing required integer parameter 'slot'")? as usize;
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .context("Missing required string parameter 'action'")?;
            orch.merge_or_discard_slot(slot, action)
        }
        "control_sandbox" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .context("Missing required string parameter 'target'")?;
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .context("Missing required string parameter 'action'")?;
            orch.control_sandbox(target, action)
        }
        "inspect_instance" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .context("Missing required string parameter 'target'")?;
            let include_ui_text = args
                .get("include_ui_text")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let tail_lines = args.get("tail_lines").and_then(Value::as_u64).unwrap_or(80) as usize;
            let res = orch.inspect_instance(target, include_ui_text, tail_lines)?;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        "talk_to_instance" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .context("Missing required string parameter 'target'")?;
            let message = args
                .get("message")
                .and_then(Value::as_str)
                .context("Missing required string parameter 'message'")?;
            let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(true);
            let res = orch.talk_to_instance(target, message, submit)?;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        "broadcast_to_instances" => {
            let targets = str_array(args, "targets");
            let message = args
                .get("message")
                .and_then(Value::as_str)
                .context("Missing required string parameter 'message'")?;
            let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(true);
            let res = orch.broadcast_to_instances(targets, message, submit)?;
            Ok(serde_json::to_string_pretty(&res)?)
        }
        unknown => bail!("Unknown MCP tool '{unknown}'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_all_thirteen_tools_with_valid_input_schemas() {
        let defs = all_tool_definitions();
        let arr = defs.as_array().expect("tools array");
        assert_eq!(arr.len(), 16);
        let names: Vec<&str> = arr
            .iter()
            .map(|t| t["name"].as_str().expect("tool name"))
            .collect();
        for expected in [
            "configure_fleet",
            "dispatch_task",
            "send_followup",
            "get_fleet_status",
            "read_agent_output",
            "get_agent_diff",
            "stop_agent",
            "dispatch_swarm",
            "collect_swarm_results",
            "merge_or_discard_slot",
            "launch_sandbox",
            "list_instances_and_sessions",
            "control_sandbox",
            "inspect_instance",
            "talk_to_instance",
            "broadcast_to_instances",
        ] {
            assert!(names.contains(&expected), "missing tool {expected}");
        }
        for t in arr {
            assert_eq!(t["inputSchema"]["type"].as_str(), Some("object"));
            assert!(t["description"].as_str().is_some_and(|d| !d.is_empty()));
        }
    }
}
