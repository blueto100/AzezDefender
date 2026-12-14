//! Live Multi-Account Fleet & Ad-Hoc Sandbox Orchestrator for `azz mcp`.
//!
//! Manages:
//! - Structured `1..=total_slots` (default 20) coding/agent fleet slots mapped evenly across
//!   named persistent `@account` vaults (`%LOCALAPPDATA%\AzezDefender\instances\<acct>\vfs\`).
//! - Automatic Git worktree provisioning (`./worktrees/agent-<slot>`) paired with strict
//!   AppContainer NTFS DACLs.
//! - Live `FleetResourceManager` CPU/RAM auto-splitting across active Job Objects.
//! - Real-time `%LOCALAPPDATA%\AzezDefender\active_sessions\` synchronization so `azez-ui.exe`
//!   can monitor, freeze, resume, or kill any MCP-launched slot or sandbox.

use crate::worktree::{
    ensure_gitignore_entries, ensure_worktree, get_worktree_diff, merge_or_discard_worktree,
};
use anyhow::{bail, Context, Result};
use azez_core::{
    ensure_named_instance, inspect_named_instance, list_active_sessions, list_named_instances,
    load_groups, named_instance_dir, normalize_instance_name, read_gui_instance_text,
    remove_active_session, send_session_command, send_session_inbox, send_text_to_gui_instance,
    take_session_command, wait_gui_response, wipe_named_instance, write_active_session,
    write_gui_request, ActiveExternalSession, BorderColor, FleetResourceManager, GuiRelayRequest,
    NamedInstanceConfig, SandboxConfig, SandboxSession, TargetScope, ToolchainKind,
};
use azez_firewall::NetworkMode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Persisted fleet configuration stored at `<workspace_root>/.azez/fleet_config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetConfig {
    pub total_slots: usize,
    pub accounts: Vec<String>,
    pub command_template: Vec<String>,
    pub workspace_root: PathBuf,
    pub use_worktrees: bool,
    pub auto_split_resources: bool,
    pub reserve_host_cpu_pct: u32,
    pub reserve_host_ram_mb: u64,
}

impl Default for FleetConfig {
    fn default() -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self {
            total_slots: 20,
            accounts: vec![
                "acct1".to_string(),
                "acct2".to_string(),
                "acct3".to_string(),
                "acct4".to_string(),
            ],
            command_template: vec![
                "cmd.exe".to_string(),
                "/C".to_string(),
                "{prompt}".to_string(),
            ],
            workspace_root: cwd,
            use_worktrees: true,
            auto_split_resources: true,
            reserve_host_cpu_pct: 30,
            reserve_host_ram_mb: 8192,
        }
    }
}

impl FleetConfig {
    pub fn config_path(workspace_root: &Path) -> PathBuf {
        workspace_root.join(".azez").join("fleet_config.toml")
    }

    pub fn load_or_default(workspace_root: &Path) -> Self {
        let p = Self::config_path(workspace_root);
        if let Ok(raw) = std::fs::read_to_string(&p) {
            if let Ok(cfg) = toml::from_str::<FleetConfig>(&raw) {
                return cfg;
            }
        }
        Self {
            workspace_root: workspace_root.to_path_buf(),
            ..Default::default()
        }
    }

    pub fn save(&self) -> Result<PathBuf> {
        let p = Self::config_path(&self.workspace_root);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(self)?;
        std::fs::write(&p, body)?;
        Ok(p)
    }

    /// Evenly maps `slot` (`1..=total_slots`) to a normalized `@account` name.
    /// E.g., 20 slots across 4 accounts -> 1..=5 => acct1, 6..=10 => acct2, etc.
    pub fn account_for_slot(&self, slot: usize) -> String {
        if self.accounts.is_empty() || self.total_slots == 0 {
            return format!("slot{slot}");
        }
        let clamped = slot
            .saturating_sub(1)
            .min(self.total_slots.saturating_sub(1));
        let idx = (clamped * self.accounts.len()) / self.total_slots;
        normalize_instance_name(&self.accounts[idx.min(self.accounts.len() - 1)])
    }

    pub fn log_path_for_slot(&self, slot: usize) -> PathBuf {
        self.workspace_root
            .join(".azez")
            .join("fleet_logs")
            .join(format!("agent-{slot}.log"))
    }
}

pub struct ActiveSlot {
    pub slot: usize,
    pub account: String,
    pub branch: Option<String>,
    pub worktree_path: PathBuf,
    pub log_path: PathBuf,
    pub proxy: Option<String>,
    pub cpu_cap_pct: u32,
    pub ram_cap_mb: u64,
    pub frozen: bool,
    pub session: SandboxSession,
    pub prev_cpu_100ns: i64,
}

pub struct AdhocSession {
    pub id: String,
    pub label: String,
    pub instance_name: Option<String>,
    pub proxy: Option<String>,
    pub log_path: PathBuf,
    pub cpu_cap_pct: u32,
    pub ram_cap_mb: u64,
    pub frozen: bool,
    pub session: SandboxSession,
    pub prev_cpu_100ns: i64,
}

pub struct FleetOrchestrator {
    pub config: FleetConfig,
    pub resource_mgr: FleetResourceManager,
    pub slots: BTreeMap<usize, ActiveSlot>,
    pub adhoc: BTreeMap<String, AdhocSession>,
}

impl FleetOrchestrator {
    pub fn new() -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let config = FleetConfig::load_or_default(&cwd);
        let mut resource_mgr = FleetResourceManager::detect();
        resource_mgr.reserve_cpu_pct = config.reserve_host_cpu_pct;
        resource_mgr.reserve_ram_mb = config.reserve_host_ram_mb;
        resource_mgr.auto_split_enabled = config.auto_split_resources;
        Self {
            config,
            resource_mgr,
            slots: BTreeMap::new(),
            adhoc: BTreeMap::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn configure_fleet(
        &mut self,
        total_slots: usize,
        accounts: Vec<String>,
        command_template: Vec<String>,
        workspace_root: PathBuf,
        use_worktrees: bool,
        auto_split_resources: bool,
        reserve_host_cpu_pct: u32,
        reserve_host_ram_mb: u64,
    ) -> Result<Value> {
        if total_slots == 0 || total_slots > 64 {
            bail!("total_slots must be between 1 and 64");
        }
        if command_template.is_empty() {
            bail!("command_template must contain at least the executable name");
        }
        let norm_accounts: Vec<String> = if accounts.is_empty() {
            vec!["default".to_string()]
        } else {
            accounts
                .iter()
                .map(|a| normalize_instance_name(a))
                .collect()
        };

        let abs_root = if workspace_root.is_absolute() {
            workspace_root
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(workspace_root)
        };
        std::fs::create_dir_all(&abs_root)?;
        std::fs::create_dir_all(abs_root.join(".azez").join("fleet_logs"))?;
        let _ = ensure_gitignore_entries(&abs_root);

        self.config = FleetConfig {
            total_slots,
            accounts: norm_accounts.clone(),
            command_template,
            workspace_root: abs_root.clone(),
            use_worktrees,
            auto_split_resources,
            reserve_host_cpu_pct: reserve_host_cpu_pct.min(90),
            reserve_host_ram_mb,
        };
        self.resource_mgr.reserve_cpu_pct = self.config.reserve_host_cpu_pct;
        self.resource_mgr.reserve_ram_mb = self.config.reserve_host_ram_mb;
        self.resource_mgr.auto_split_enabled = self.config.auto_split_resources;

        let saved_path = self.config.save()?;

        // Ensure persistent @account vaults exist
        let (per_cpu, per_ram, _) = self.resource_mgr.compute_split(total_slots);
        for acct in &norm_accounts {
            let _ = ensure_named_instance(NamedInstanceConfig {
                name: acct.clone(),
                command: self.config.command_template[0].clone(),
                args: self.config.command_template[1..].to_vec(),
                workspace_path: abs_root.clone(),
                max_ram_mb: per_ram,
                cpu_rate_percent: per_cpu,
                network_mode: NetworkMode::Allowlist,
                border_color: BorderColor::Cyan,
            });
        }

        let mapping: Vec<Value> = (1..=total_slots)
            .map(|s| {
                json!({
                    "slot": s,
                    "account": format!("@{}", self.config.account_for_slot(s)),
                    "branch": format!("agent-{s}")
                })
            })
            .collect();

        Ok(json!({
            "config_path": saved_path.display().to_string(),
            "workspace_root": abs_root.display().to_string(),
            "total_slots": total_slots,
            "accounts": norm_accounts,
            "use_worktrees": use_worktrees,
            "auto_split_resources": auto_split_resources,
            "reserve_host_cpu_pct": self.config.reserve_host_cpu_pct,
            "reserve_host_ram_mb": self.config.reserve_host_ram_mb,
            "slot_mapping": mapping
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_task(
        &mut self,
        slot: usize,
        prompt: &str,
        command_override: Option<Vec<String>>,
        worker_preset: Option<&str>,
        proxy: Option<String>,
        net_mode: NetworkMode,
        shadow_cow: bool,
    ) -> Result<Value> {
        if slot == 0 || slot > self.config.total_slots {
            bail!(
                "Invalid slot {slot}. Configured range is 1..={}",
                self.config.total_slots
            );
        }

        // Reject cleanly if slot is currently running
        if let Some(existing) = self.slots.get(&slot) {
            if existing.session.is_alive() {
                bail!(
                    "Slot {slot} is currently running (PID {}). Use send_followup or stop_agent first.",
                    existing.session.root_pid
                );
            }
            remove_active_session(&existing.session.session_id);
        }
        self.slots.remove(&slot);

        let account = self.config.account_for_slot(slot);
        let (work_dir, branch, git_common_dir) = if self.config.use_worktrees {
            let wt = ensure_worktree(&self.config.workspace_root, slot)?;
            (wt.worktree_path, Some(wt.branch), wt.git_common_dir)
        } else {
            (self.config.workspace_root.clone(), None, None)
        };

        let log_path = self.config.log_path_for_slot(slot);
        let (preset_cmd, allow_ollama_loopback) = if let Some(preset) = worker_preset {
            resolve_worker_preset(preset)
        } else {
            (None, false)
        };
        let raw_cmd = command_override
            .or(preset_cmd)
            .unwrap_or_else(|| self.config.command_template.clone());
        if raw_cmd.is_empty() {
            bail!("Empty command template for slot {slot}");
        }

        // Substitute `{prompt}` in arguments if present; otherwise pass prompt via stdin after launch
        let mut prompt_in_args = false;
        let command = raw_cmd[0].clone();
        let args: Vec<String> = raw_cmd[1..]
            .iter()
            .map(|a| {
                if a.contains("{prompt}") {
                    prompt_in_args = true;
                    a.replace("{prompt}", prompt)
                } else {
                    a.clone()
                }
            })
            .collect();

        // Compute dynamic CPU/RAM caps across active + 1
        let active_count = self.count_running_sessions() + 1;
        let (cpu_cap, ram_cap, _) = if self.config.auto_split_resources {
            self.resource_mgr.compute_split(active_count)
        } else {
            (80, 2048, 50)
        };

        // Per-slot persistent vault nested under `@account` so concurrent slots sharing an account
        // never collide on NTFS DACL propagation or Honeypot filesystem watchers.
        let vault_dir = named_instance_dir(&account)
            .join("slots")
            .join(format!("slot-{slot}"))
            .join("vfs");
        std::fs::create_dir_all(&vault_dir)?;

        let mut extra_env = BTreeMap::new();
        extra_env.insert("AZEZ_FLEET_SLOT".to_string(), slot.to_string());
        extra_env.insert("AZEZ_ACCOUNT".to_string(), account.clone());
        if allow_ollama_loopback {
            extra_env.insert(
                "OLLAMA_HOST".to_string(),
                "http://127.0.0.1:11434".to_string(),
            );
        }
        if let Some(ref p) = proxy {
            if !p.trim().is_empty() {
                extra_env.insert("HTTP_PROXY".to_string(), p.clone());
                extra_env.insert("HTTPS_PROXY".to_string(), p.clone());
                extra_env.insert("ALL_PROXY".to_string(), p.clone());
            }
        }

        let mut rw_extra_dirs = Vec::new();
        if let Some(git_dir) = git_common_dir {
            rw_extra_dirs.push(git_dir);
        }

        let cmd_lower = command.to_lowercase();
        let preset_lower = worker_preset.unwrap_or("").to_lowercase();
        let mut toolchains = Vec::new();
        if cmd_lower.contains("python")
            || cmd_lower.contains("pytest")
            || preset_lower.starts_with("python")
            || preset_lower.starts_with("pytest")
        {
            toolchains.push(ToolchainKind::Python);
        }
        if cmd_lower.contains("node")
            || cmd_lower.contains("npm")
            || cmd_lower.contains("npx")
            || cmd_lower.contains("claude")
            || cmd_lower.contains("codex")
            || cmd_lower.contains("agy")
            || matches!(preset_lower.as_str(), "claude" | "codex" | "agy")
        {
            toolchains.push(ToolchainKind::Node);
        }
        if cmd_lower.contains("cargo") || cmd_lower.contains("rustc") || preset_lower == "cargo" {
            toolchains.push(ToolchainKind::Rust);
        }
        if cmd_lower == "git" || cmd_lower.ends_with("\\git.exe") {
            toolchains.push(ToolchainKind::Git);
        }

        let cfg = SandboxConfig {
            target: TargetScope::Directory(work_dir.clone()),
            command,
            args,
            shadow_mode: shadow_cow,
            network_mode: net_mode,
            max_ram_mb: Some(ram_cap),
            cpu_rate_percent: Some(cpu_cap),
            toolchains,
            honeypot_enabled: true,
            honeypot_auto_kill: false,
            extra_env,
            profile_name: Some(format!("mcp-slot-{slot}-@{account}")),
            persistent_profile_name: Some(format!("AzezDefender.Fleet.Slot{slot}.{account}")),
            persistent_vfs_root: Some(vault_dir),
            use_appcontainer: true,
            uipi_restrict: true,
            allow_localhost_loopback: allow_ollama_loopback,
            capture_output_log: Some(log_path.clone()),
            rw_extra_dirs,
            ..Default::default()
        };

        let session = SandboxSession::launch(cfg)
            .with_context(|| format!("Failed to spawn sandboxed worker for slot {slot}"))?;
        let pid = session.root_pid;

        // If `{prompt}` was not placed in CLI args, deliver prompt directly into piped stdin
        if !prompt_in_args && !prompt.is_empty() {
            let _ = session.send_stdin(&format!("{prompt}\n"));
        }

        let active = ActiveSlot {
            slot,
            account: account.clone(),
            branch: branch.clone(),
            worktree_path: work_dir.clone(),
            log_path: log_path.clone(),
            proxy,
            cpu_cap_pct: cpu_cap,
            ram_cap_mb: ram_cap,
            frozen: false,
            session,
            prev_cpu_100ns: 0,
        };
        self.slots.insert(slot, active);
        self.rebalance_if_enabled();
        self.sync_external_sessions();

        Ok(json!({
            "slot": slot,
            "account": format!("@{account}"),
            "pid": pid,
            "branch": branch,
            "worktree_path": work_dir.display().to_string(),
            "log_path": log_path.display().to_string(),
            "cpu_cap_pct": cpu_cap,
            "ram_cap_mb": ram_cap
        }))
    }

    pub fn send_followup(&mut self, slot: usize, message: &str) -> Result<Value> {
        let Some(active) = self.slots.get(&slot) else {
            bail!("Slot {slot} has no dispatched worker. Call dispatch_task first.");
        };
        if !active.session.is_alive() {
            let code = active.session.try_wait().unwrap_or(0);
            bail!(
                "Worker in slot {slot} has already exited (code {code}). Dispatch a new task with dispatch_task."
            );
        }
        active
            .session
            .send_stdin(&format!("{message}\n"))
            .context("Failed to write follow-up message to worker stdin pipe")?;
        Ok(json!({
            "slot": slot,
            "pid": active.session.root_pid,
            "status": "delivered",
            "bytes_written": message.len() + 1
        }))
    }

    pub fn get_fleet_status(&mut self) -> Value {
        self.poll_gui_commands();
        self.sync_external_sessions();

        let mut slot_rows = Vec::with_capacity(self.config.total_slots);
        for s in 1..=self.config.total_slots {
            if let Some(active) = self.slots.get_mut(&s) {
                let tel = active.session.telemetry();
                let state = if !tel.running {
                    format!("exited({})", tel.exit_code.unwrap_or(0))
                } else if active.frozen {
                    "frozen".to_string()
                } else {
                    "running".to_string()
                };
                let total_cpu = tel.job.total_user_time_100ns + tel.job.total_kernel_time_100ns;
                let delta_cpu = (total_cpu - active.prev_cpu_100ns).max(0);
                active.prev_cpu_100ns = total_cpu;
                let cpu_pct = (delta_cpu as f64 / 100_000.0).min(100.0);
                let ram_mb = tel.job.total_ram_bytes as f64 / (1024.0 * 1024.0);
                slot_rows.push(json!({
                    "slot": s,
                    "account": format!("@{}", active.account),
                    "pid": tel.root_pid,
                    "worktree_branch": active.branch,
                    "worktree_path": active.worktree_path.display().to_string(),
                    "state": state,
                    "cpu_pct": (cpu_pct * 10.0).round() / 10.0,
                    "cpu_cap_pct": active.cpu_cap_pct,
                    "ram_mb": (ram_mb * 10.0).round() / 10.0,
                    "ram_cap_mb": active.ram_cap_mb,
                    "disk_write_bytes": tel.job.io_write_bytes,
                    "egress_proxy": active.proxy.as_deref().unwrap_or("Direct"),
                    "honeypot_triggered": tel.honeypot_triggered
                }));
            } else {
                slot_rows.push(json!({
                    "slot": s,
                    "account": format!("@{}", self.config.account_for_slot(s)),
                    "pid": null,
                    "worktree_branch": if self.config.use_worktrees { Some(format!("agent-{s}")) } else { None },
                    "state": "idle",
                    "cpu_pct": 0.0,
                    "ram_mb": 0.0,
                    "disk_write_bytes": 0,
                    "egress_proxy": "Direct"
                }));
            }
        }

        let (pool_cpu, pool_ram, pool_gpu) = self.resource_mgr.available_pool();
        json!({
            "workspace_root": self.config.workspace_root.display().to_string(),
            "total_slots": self.config.total_slots,
            "running_slots": self.slots.values().filter(|s| s.session.is_alive()).count(),
            "host_resources": {
                "logical_cores": self.resource_mgr.host.logical_cores,
                "total_ram_mb": self.resource_mgr.host.total_ram_mb,
                "gpu_name": self.resource_mgr.host.gpu_name,
                "reserve_cpu_pct": self.resource_mgr.reserve_cpu_pct,
                "reserve_ram_mb": self.resource_mgr.reserve_ram_mb,
                "available_pool_cpu_pct": pool_cpu,
                "available_pool_ram_mb": pool_ram,
                "available_pool_gpu_pct": pool_gpu,
                "auto_split_enabled": self.resource_mgr.auto_split_enabled
            },
            "slots": slot_rows
        })
    }

    pub fn read_agent_output(&self, slot: usize, tail_lines: usize) -> Result<String> {
        let log_path = self
            .slots
            .get(&slot)
            .map(|s| s.log_path.clone())
            .unwrap_or_else(|| self.config.log_path_for_slot(slot));
        if !log_path.exists() {
            return Ok(format!(
                "(no output log yet for slot {slot} at {})",
                log_path.display()
            ));
        }
        let raw = std::fs::read_to_string(&log_path)
            .with_context(|| format!("Failed to read {}", log_path.display()))?;
        let lines: Vec<&str> = raw.lines().collect();
        let start = lines.len().saturating_sub(tail_lines.max(1));
        Ok(lines[start..].join("\n"))
    }

    pub fn get_agent_diff(&self, slot: usize, full_patch: bool) -> Result<String> {
        if let Some(active) = self.slots.get(&slot) {
            if let Ok(Some(cow_diff)) = active.session.cow_diff() {
                return Ok(format!(
                    "=== Shadow CoW Diff (slot {slot}) ===\nCreated: {:?}\nModified: {:?}\nDeleted: {:?}\n",
                    cow_diff.created, cow_diff.modified, cow_diff.deleted
                ));
            }
            return get_worktree_diff(&active.worktree_path, full_patch);
        }
        let wt = self
            .config
            .workspace_root
            .join("worktrees")
            .join(format!("agent-{slot}"));
        get_worktree_diff(&wt, full_patch)
    }

    pub fn dispatch_swarm(
        &mut self,
        tasks: &[Value],
        max_parallel: usize,
        auto_split_resources: bool,
        shadow_cow: bool,
        net_mode: NetworkMode,
    ) -> Result<Value> {
        if tasks.is_empty() {
            bail!("tasks array cannot be empty");
        }
        self.config.auto_split_resources = auto_split_resources;
        self.resource_mgr.auto_split_enabled = auto_split_resources;

        let cap = max_parallel.clamp(1, self.config.total_slots);
        let mut dispatched = Vec::new();
        let mut errors = Vec::new();

        for task in tasks.iter().take(cap) {
            let prompt = task
                .get("prompt")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let preset = task.get("worker_preset").and_then(Value::as_str);
            let proxy = task.get("proxy").and_then(Value::as_str).map(String::from);

            let slot = if let Some(explicit) = task.get("slot").and_then(Value::as_u64) {
                explicit as usize
            } else {
                match self.find_next_idle_slot() {
                    Some(s) => s,
                    None => {
                        errors.push(
                            json!({ "prompt": prompt, "error": "No idle fleet slots available" }),
                        );
                        continue;
                    }
                }
            };

            match self.dispatch_task(slot, &prompt, None, preset, proxy, net_mode, shadow_cow) {
                Ok(res) => dispatched.push(res),
                Err(e) => errors.push(json!({ "slot": slot, "error": format!("{e:#}") })),
            }
        }

        let active_now = self.count_running_sessions().max(1);
        let (per_cpu, per_ram, _) = self.resource_mgr.compute_split(active_now);
        Ok(json!({
            "dispatched_count": dispatched.len(),
            "dispatched_slots": dispatched,
            "errors": errors,
            "cpu_cap_per_worker_pct": per_cpu,
            "ram_cap_per_worker_mb": per_ram
        }))
    }

    pub fn collect_swarm_results(
        &mut self,
        slots_filter: Option<Vec<usize>>,
        include_diff_stat: bool,
        tail_lines: usize,
    ) -> Value {
        self.poll_gui_commands();
        let target_slots: Vec<usize> =
            slots_filter.unwrap_or_else(|| self.slots.keys().copied().collect());

        let mut results = Vec::new();
        for s in target_slots {
            if let Some(active) = self.slots.get(&s) {
                let tel = active.session.telemetry();
                let state = if tel.honeypot_triggered {
                    "tripwire_frozen".to_string()
                } else if !tel.running {
                    let code = tel.exit_code.unwrap_or(0);
                    if code == 0 {
                        "exited(0)".to_string()
                    } else {
                        format!("failed({code})")
                    }
                } else if active.frozen {
                    "frozen".to_string()
                } else {
                    "running".to_string()
                };
                let tail = self.read_agent_output(s, tail_lines).unwrap_or_default();
                let diff_stat = if include_diff_stat {
                    self.get_agent_diff(s, false).ok()
                } else {
                    None
                };
                results.push(json!({
                    "slot": s,
                    "account": format!("@{}", active.account),
                    "branch": active.branch,
                    "pid": tel.root_pid,
                    "state": state,
                    "ram_mb": ((tel.job.total_ram_bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
                    "tail_output": tail,
                    "diff_stat": diff_stat
                }));
            }
        }

        json!({
            "collected_count": results.len(),
            "results": results
        })
    }

    pub fn merge_or_discard_slot(&mut self, slot: usize, action: &str) -> Result<String> {
        if self.slots.contains_key(&slot) {
            let _ = self.stop_agent(slot, action.eq_ignore_ascii_case("burn"));
        }
        merge_or_discard_worktree(&self.config.workspace_root, slot, action)
    }

    fn find_next_idle_slot(&self) -> Option<usize> {
        for s in 1..=self.config.total_slots {
            match self.slots.get(&s) {
                None => return Some(s),
                Some(active) if !active.session.is_alive() => return Some(s),
                _ => {}
            }
        }
        None
    }

    pub fn stop_agent(&mut self, slot: usize, burn_temp: bool) -> Result<String> {
        let Some(active) = self.slots.remove(&slot) else {
            return Ok(format!("Slot {slot} is already idle."));
        };
        let sid = active.session.session_id.clone();
        let pid = active.session.root_pid;
        let log_path = active.log_path.clone();
        let _ = active.session.kill();
        drop(active);
        remove_active_session(&sid);
        if burn_temp {
            let _ = std::fs::remove_file(&log_path);
        }
        self.rebalance_if_enabled();
        self.sync_external_sessions();
        Ok(format!(
            "Stopped slot {slot} (PID {pid}), terminated Job Object tree, and rolled back temporary DACLs."
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn launch_sandbox(
        &mut self,
        command_vec: Vec<String>,
        instance: Option<String>,
        allowed_dir: Option<PathBuf>,
        allowed_file: Option<PathBuf>,
        shared_dir: Option<PathBuf>,
        shadow_cow: bool,
        burn_on_exit: bool,
        net_mode: NetworkMode,
        proxy: Option<String>,
        max_ram_mb: Option<u64>,
        cpu_cap_pct: Option<u32>,
    ) -> Result<Value> {
        if command_vec.is_empty() {
            bail!("command array cannot be empty");
        }
        let command = command_vec[0].clone();
        let args = command_vec[1..].to_vec();

        let target = if let Some(f) = allowed_file {
            TargetScope::SingleFile(f)
        } else if let Some(d) = allowed_dir {
            TargetScope::Directory(d)
        } else {
            TargetScope::Directory(self.config.workspace_root.clone())
        };

        let (persistent_profile_name, persistent_vfs_root, norm_instance) =
            if let Some(ref raw_inst) = instance {
                if !burn_on_exit && !raw_inst.trim().is_empty() {
                    let norm = normalize_instance_name(raw_inst);
                    let vfs_dir = named_instance_dir(&norm).join("vfs");
                    std::fs::create_dir_all(&vfs_dir)?;
                    (
                        Some(format!("AzezDefender.Instance.{norm}")),
                        Some(vfs_dir),
                        Some(norm),
                    )
                } else {
                    (None, None, None)
                }
            } else {
                (None, None, None)
            };

        let mut extra_env = BTreeMap::new();
        if let Some(ref p) = proxy {
            if !p.trim().is_empty() {
                extra_env.insert("HTTP_PROXY".to_string(), p.clone());
                extra_env.insert("HTTPS_PROXY".to_string(), p.clone());
                extra_env.insert("ALL_PROXY".to_string(), p.clone());
            }
        }
        let mut rw_extra_dirs = Vec::new();
        if let Some(sd) = shared_dir {
            rw_extra_dirs.push(sd);
        }

        let log_dir = dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("AzezDefender")
            .join("logs");
        let _ = std::fs::create_dir_all(&log_dir);
        let temp_id = uuid::Uuid::new_v4().to_string();
        let log_path = log_dir.join(format!("sandbox-{}.log", &temp_id[..8]));

        let ram = max_ram_mb.unwrap_or(2048);
        let cpu = cpu_cap_pct.unwrap_or(80);
        let cfg = SandboxConfig {
            target,
            command: command.clone(),
            args,
            shadow_mode: shadow_cow,
            network_mode: net_mode,
            max_ram_mb: Some(ram),
            cpu_rate_percent: Some(cpu),
            toolchains: vec![
                ToolchainKind::Git,
                ToolchainKind::Python,
                ToolchainKind::Node,
            ],
            honeypot_enabled: true,
            extra_env,
            persistent_profile_name,
            persistent_vfs_root,
            capture_output_log: Some(log_path.clone()),
            rw_extra_dirs,
            ..Default::default()
        };

        let session = SandboxSession::launch(cfg)?;
        let sid = session.session_id.clone();
        let pid = session.root_pid;
        let label = norm_instance
            .as_ref()
            .map(|n| format!("@{n} ({command})"))
            .unwrap_or_else(|| command.clone());

        self.adhoc.insert(
            sid.clone(),
            AdhocSession {
                id: sid.clone(),
                label: label.clone(),
                instance_name: norm_instance.clone(),
                proxy,
                log_path: log_path.clone(),
                cpu_cap_pct: cpu,
                ram_cap_mb: ram,
                frozen: false,
                session,
                prev_cpu_100ns: 0,
            },
        );
        self.sync_external_sessions();

        Ok(json!({
            "session_id": sid,
            "pid": pid,
            "label": label,
            "instance": norm_instance.map(|n| format!("@{n}")),
            "shadow_cow": shadow_cow,
            "burn_on_exit": burn_on_exit,
            "log_path": log_path.display().to_string()
        }))
    }

    pub fn list_instances_and_sessions(&mut self) -> Value {
        self.poll_gui_commands();
        self.sync_external_sessions();

        let saved: Vec<Value> = list_named_instances()
            .into_iter()
            .map(|i| {
                json!({
                    "instance": format!("@{}", i.name),
                    "disk_mb": ((i.disk_bytes as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0,
                    "file_count": i.file_count,
                    "max_ram_mb": i.config.max_ram_mb,
                    "cpu_rate_percent": i.config.cpu_rate_percent,
                    "workspace_path": i.config.workspace_path.display().to_string()
                })
            })
            .collect();

        let mut active = Vec::new();
        let mut seen_ids = std::collections::HashSet::new();
        for s in self.slots.values() {
            let tel = s.session.telemetry();
            seen_ids.insert(tel.session_id.clone());
            active.push(json!({
                "session_id": tel.session_id,
                "kind": "fleet_slot",
                "slot": s.slot,
                "account": format!("@{}", s.account),
                "pid": tel.root_pid,
                "running": tel.running,
                "frozen": s.frozen,
                "ram_mb": ((tel.job.total_ram_bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
                "honeypot_triggered": tel.honeypot_triggered,
                "supports_stdin": true,
                "cdp_port": s.session.cdp_port
            }));
        }
        for a in self.adhoc.values() {
            let tel = a.session.telemetry();
            seen_ids.insert(tel.session_id.clone());
            active.push(json!({
                "session_id": tel.session_id,
                "kind": "sandbox",
                "label": a.label,
                "instance": a.instance_name.as_ref().map(|n| format!("@{n}")),
                "pid": tel.root_pid,
                "running": tel.running,
                "frozen": a.frozen,
                "ram_mb": ((tel.job.total_ram_bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
                "honeypot_triggered": tel.honeypot_triggered,
                "supports_stdin": true,
                "cdp_port": a.session.cdp_port
            }));
        }
        // Include ALL live GUI-launched and external CLI instances (e.g. Freebuff windows opened in azez-ui)
        for ext in list_active_sessions() {
            if seen_ids.contains(&ext.session_id) {
                continue;
            }
            active.push(json!({
                "session_id": ext.session_id,
                "kind": ext.source,
                "label": ext.label,
                "instance": ext.account,
                "pid": ext.pid,
                "running": ext.state == "running",
                "state": ext.state,
                "ram_mb": ext.ram_mb,
                "command": ext.command,
                "workspace_path": ext.workspace_path,
                "window_title": ext.window_title,
                "hwnd": ext.hwnd,
                "cdp_port": ext.cdp_port,
                "supports_stdin": ext.supports_stdin,
                "supports_gui_control": ext.cdp_port.is_some() || ext.hwnd.is_some()
            }));
        }

        let groups: Vec<Value> = load_groups()
            .into_iter()
            .map(|g| {
                json!({
                    "name": g.name,
                    "auto_balance": g.auto_balance,
                    "member_count": g.members.len(),
                    "members": g.members.iter().map(|m| format!("@{}", m.instance_name)).collect::<Vec<_>>()
                })
            })
            .collect();

        json!({
            "saved_instances": saved,
            "saved_groups": groups,
            "active_sessions": active,
            "host_gpu": {
                "name": self.resource_mgr.host.gpu_name,
                "total_vram_mb": self.resource_mgr.host.total_vram_mb,
                "used_vram_mb": self.resource_mgr.host.used_vram_mb
            }
        })
    }

    fn find_external_session(&self, target: &str) -> Option<ActiveExternalSession> {
        let needle = target.trim().trim_start_matches('@').to_lowercase();
        list_active_sessions().into_iter().find(|s| {
            s.session_id.eq_ignore_ascii_case(target.trim())
                || s.label.trim_start_matches('@').to_lowercase() == needle
                || s.label.to_lowercase().contains(&needle)
                || s.account
                    .as_deref()
                    .map(|a| a.trim_start_matches('@').to_lowercase() == needle)
                    .unwrap_or(false)
        })
    }

    /// Inspects any open GUI/CLI instance or saved `@instance` vault (live UI text, logs, workspace & vault files).
    pub fn inspect_instance(
        &mut self,
        target: &str,
        include_ui_text: bool,
        tail_lines: usize,
    ) -> Result<Value> {
        self.poll_gui_commands();
        self.sync_external_sessions();

        let mut report = serde_json::Map::new();
        report.insert("target".to_string(), json!(target));

        if let Some(ext) = self.find_external_session(target) {
            report.insert("live_session".to_string(), serde_json::to_value(&ext)?);
            if include_ui_text && (ext.cdp_port.is_some() || ext.hwnd.is_some()) {
                // Prefer interactive-desktop relay via `azez-ui.exe` so UIA works even from headless MCP hosts.
                let relayed = if ext.source == "gui" && ext.cdp_port.is_none() {
                    let req = GuiRelayRequest {
                        action: "inspect".to_string(),
                        message: None,
                        submit: false,
                    };
                    if write_gui_request(&ext.session_id, &req).is_ok() {
                        wait_gui_response(&ext.session_id, 7000)
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some(resp) = relayed {
                    if let Some(snap) = resp.snapshot {
                        report.insert("gui_snapshot".to_string(), serde_json::to_value(snap)?);
                    } else if !resp.ok {
                        report.insert("gui_snapshot_error".to_string(), json!(resp.detail));
                    }
                } else {
                    match read_gui_instance_text(ext.hwnd, ext.cdp_port) {
                        Ok(snap) => {
                            report.insert("gui_snapshot".to_string(), serde_json::to_value(snap)?);
                        }
                        Err(e) => {
                            report.insert("gui_snapshot_error".to_string(), json!(e.to_string()));
                        }
                    }
                }
            }
            if let Some(ref lp) = ext.log_path {
                if let Ok(raw) = std::fs::read_to_string(lp) {
                    let lines: Vec<&str> = raw.lines().collect();
                    let start = lines.len().saturating_sub(tail_lines.max(1));
                    report.insert("log_tail".to_string(), json!(lines[start..].join("\n")));
                }
            }
            if let Some(ref ws) = ext.workspace_path {
                let mut ws_files = Vec::new();
                if let Ok(rd) = std::fs::read_dir(ws) {
                    for entry in rd.flatten().take(60) {
                        ws_files.push(entry.file_name().to_string_lossy().to_string());
                    }
                }
                report.insert("workspace_entries".to_string(), json!(ws_files));
            }
        }

        let norm = normalize_instance_name(target);
        if let Ok((summary, files)) = inspect_named_instance(&norm) {
            let file_list: Vec<Value> = files
                .into_iter()
                .take(80)
                .map(|(p, sz)| json!({ "path": p.display().to_string(), "bytes": sz }))
                .collect();
            report.insert(
                "saved_vault".to_string(),
                json!({
                    "instance": format!("@{}", summary.name),
                    "command": summary.config.command,
                    "workspace_path": summary.config.workspace_path.display().to_string(),
                    "disk_mb": ((summary.disk_bytes as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0,
                    "files": file_list
                }),
            );
        }

        if report.len() == 1 {
            bail!("No open session or saved @instance found matching '{target}'.");
        }
        Ok(Value::Object(report))
    }

    /// Sends a prompt/message directly into ANY open instance (MCP slot, GUI CLI stdin, Electron CDP, or Win32 HWND).
    pub fn talk_to_instance(&mut self, target: &str, message: &str, submit: bool) -> Result<Value> {
        let slot_num = target
            .trim()
            .strip_prefix("slot-")
            .or_else(|| target.trim().strip_prefix("agent-"))
            .unwrap_or(target.trim())
            .parse::<usize>()
            .ok();

        if let Some(slot) = slot_num {
            if self.slots.contains_key(&slot) {
                return self.send_followup(slot, message);
            }
        }

        if let Some(ext) = self.find_external_session(target) {
            if ext.cdp_port.is_some() || ext.hwnd.is_some() {
                // Relay through `azez-ui.exe` on the interactive desktop when CDP isn't active.
                if ext.source == "gui" && ext.cdp_port.is_none() {
                    let req = GuiRelayRequest {
                        action: "talk".to_string(),
                        message: Some(message.to_string()),
                        submit,
                    };
                    if write_gui_request(&ext.session_id, &req).is_ok() {
                        if let Some(resp) = wait_gui_response(&ext.session_id, 7000) {
                            if resp.ok {
                                return Ok(json!({
                                    "delivered": true,
                                    "target": target,
                                    "session_id": ext.session_id,
                                    "label": ext.label,
                                    "detail": resp.detail
                                }));
                            }
                            bail!("{}", resp.detail);
                        }
                    }
                }
                let detail = send_text_to_gui_instance(ext.hwnd, ext.cdp_port, message, submit)?;
                return Ok(json!({
                    "delivered": true,
                    "target": target,
                    "session_id": ext.session_id,
                    "label": ext.label,
                    "detail": detail
                }));
            }
            if ext.supports_stdin {
                send_session_inbox(&ext.session_id, message)?;
                return Ok(json!({
                    "delivered": true,
                    "target": target,
                    "session_id": ext.session_id,
                    "label": ext.label,
                    "detail": format!("Queued {} chars into live stdin inbox for {}", message.len(), ext.label)
                }));
            }
            bail!(
                "Open session '{}' (PID {}) has no visible GUI window, CDP port, or stdin pipe.",
                ext.label,
                ext.pid
            );
        }

        bail!(
            "No running instance found matching '{target}'. Launch it in azez-ui or via launch_sandbox first."
        )
    }

    /// Sends a message to multiple (or ALL currently open) instances in one orchestration call.
    pub fn broadcast_to_instances(
        &mut self,
        targets: Vec<String>,
        message: &str,
        submit: bool,
    ) -> Result<Value> {
        let resolved: Vec<String> = if targets.is_empty() {
            list_active_sessions()
                .into_iter()
                .filter(|s| s.state == "running")
                .map(|s| s.session_id)
                .collect()
        } else {
            targets
        };
        if resolved.is_empty() {
            bail!("No running AzezDefender instances found to broadcast to.");
        }
        let mut results = Vec::new();
        for t in resolved {
            match self.talk_to_instance(&t, message, submit) {
                Ok(v) => results.push(v),
                Err(e) => results.push(json!({
                    "delivered": false,
                    "target": t,
                    "error": e.to_string()
                })),
            }
        }
        Ok(json!({
            "broadcast_count": results.len(),
            "results": results
        }))
    }

    pub fn control_sandbox(&mut self, target: &str, action: &str) -> Result<String> {
        let act = action.trim().to_lowercase();
        if act == "wipe_memory" {
            let name = normalize_instance_name(target);
            wipe_named_instance(&name)?;
            return Ok(format!("Wiped all saved memory & state for @{name}."));
        }

        // Resolve target as slot number ("1", "slot-1", "agent-1") or session_id
        let slot_num = target
            .trim()
            .strip_prefix("slot-")
            .or_else(|| target.trim().strip_prefix("agent-"))
            .unwrap_or(target.trim())
            .parse::<usize>()
            .ok();

        if let Some(slot) = slot_num {
            if self.slots.contains_key(&slot) {
                return match act.as_str() {
                    "freeze" => {
                        let s = self.slots.get_mut(&slot).unwrap();
                        let n = s.session.freeze()?;
                        s.frozen = true;
                        self.sync_external_sessions();
                        Ok(format!("Frozen slot {slot} ({n} process(es) suspended)."))
                    }
                    "resume" => {
                        let s = self.slots.get_mut(&slot).unwrap();
                        let n = s.session.resume()?;
                        s.frozen = false;
                        self.sync_external_sessions();
                        Ok(format!("Resumed slot {slot} ({n} process(es))."))
                    }
                    "kill" => self.stop_agent(slot, false),
                    "accept_shadow" => {
                        let s = self.slots.get_mut(&slot).unwrap();
                        let merged = s.session.accept_cow()?.unwrap_or_default();
                        Ok(format!(
                            "Accepted Shadow CoW changes for slot {slot} ({} copied, {} deleted).",
                            merged.files_copied, merged.files_deleted
                        ))
                    }
                    "rollback_shadow" => {
                        let s = self.slots.get_mut(&slot).unwrap();
                        s.session.discard_cow()?;
                        Ok(format!("Rolled back Shadow CoW changes for slot {slot}."))
                    }
                    _ => bail!("Unknown action '{action}'"),
                };
            }
        }

        if self.adhoc.contains_key(target) {
            return match act.as_str() {
                "freeze" => {
                    let s = self.adhoc.get_mut(target).unwrap();
                    let n = s.session.freeze()?;
                    s.frozen = true;
                    self.sync_external_sessions();
                    Ok(format!(
                        "Frozen sandbox {target} ({n} process(es) suspended)."
                    ))
                }
                "resume" => {
                    let s = self.adhoc.get_mut(target).unwrap();
                    let n = s.session.resume()?;
                    s.frozen = false;
                    self.sync_external_sessions();
                    Ok(format!("Resumed sandbox {target} ({n} process(es))."))
                }
                "kill" => {
                    if let Some(s) = self.adhoc.remove(target) {
                        let _ = s.session.kill();
                        remove_active_session(&s.id);
                    }
                    self.sync_external_sessions();
                    Ok(format!("Killed sandbox {target} and rolled back ACLs."))
                }
                "accept_shadow" => {
                    let s = self.adhoc.get_mut(target).unwrap();
                    let merged = s.session.accept_cow()?.unwrap_or_default();
                    Ok(format!(
                        "Accepted Shadow CoW changes for {target} ({} copied, {} deleted).",
                        merged.files_copied, merged.files_deleted
                    ))
                }
                "rollback_shadow" => {
                    let s = self.adhoc.get_mut(target).unwrap();
                    s.session.discard_cow()?;
                    Ok(format!("Rolled back Shadow CoW changes for {target}."))
                }
                _ => bail!("Unknown action '{action}'"),
            };
        }

        if let Some(ext) = self.find_external_session(target) {
            if matches!(act.as_str(), "freeze" | "resume" | "kill") {
                send_session_command(&ext.session_id, &act)?;
                return Ok(format!(
                    "Queued '{act}' command for external GUI/CLI session '{}' (PID {}).",
                    ext.label, ext.pid
                ));
            }
        }

        bail!("No active slot or sandbox found matching target '{target}'")
    }

    fn count_running_sessions(&self) -> usize {
        self.slots.values().filter(|s| s.session.is_alive()).count()
            + self.adhoc.values().filter(|a| a.session.is_alive()).count()
    }

    fn rebalance_if_enabled(&mut self) {
        if !self.config.auto_split_resources {
            return;
        }
        let running = self.count_running_sessions();
        if running == 0 {
            return;
        }
        let (per_cpu, per_ram, _) = self.resource_mgr.compute_split(running);
        for slot in self.slots.values_mut() {
            if slot.session.is_alive() {
                let _ = slot.session.update_limits(Some(per_ram), Some(per_cpu));
                slot.cpu_cap_pct = per_cpu;
                slot.ram_cap_mb = per_ram;
            }
        }
    }

    /// Consumes any Freeze / Resume / Kill command sent from `azez-ui.exe` for our live sessions.
    pub fn poll_gui_commands(&mut self) {
        let slot_ids: Vec<(usize, String)> = self
            .slots
            .iter()
            .map(|(k, v)| (*k, v.session.session_id.clone()))
            .collect();
        for (slot, sid) in slot_ids {
            if let Some(cmd) = take_session_command(&sid) {
                let _ = self.control_sandbox(&slot.to_string(), &cmd);
            }
        }

        let adhoc_ids: Vec<String> = self.adhoc.keys().cloned().collect();
        for sid in adhoc_ids {
            if let Some(cmd) = take_session_command(&sid) {
                let _ = self.control_sandbox(&sid, &cmd);
            }
        }
    }

    /// Writes live session snapshots into `%LOCALAPPDATA%\AzezDefender\active_sessions\` for `azez-ui.exe`.
    pub fn sync_external_sessions(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        for active in self.slots.values() {
            let tel = active.session.telemetry();
            let state = if !tel.running {
                format!("exited({})", tel.exit_code.unwrap_or(0))
            } else if active.frozen {
                "frozen".to_string()
            } else {
                "running".to_string()
            };
            let rec = ActiveExternalSession {
                session_id: tel.session_id,
                label: format!("Slot {} (@{})", active.slot, active.account),
                source: "mcp-fleet".to_string(),
                slot: Some(active.slot),
                account: Some(active.account.clone()),
                pid: tel.root_pid,
                branch: active.branch.clone(),
                worktree_path: Some(active.worktree_path.display().to_string()),
                log_path: Some(active.log_path.display().to_string()),
                state,
                cpu_pct: 0.0,
                cpu_cap_pct: active.cpu_cap_pct,
                ram_mb: tel.job.total_ram_bytes as f64 / (1024.0 * 1024.0),
                ram_cap_mb: active.ram_cap_mb,
                egress: active.proxy.clone().unwrap_or_else(|| "Direct".to_string()),
                updated_epoch_secs: now,
                command: Some(active.session.config.command.clone()),
                workspace_path: Some(active.worktree_path.display().to_string()),
                hwnd: None,
                window_title: None,
                cdp_port: active.session.cdp_port,
                all_pids: tel.job.active_pids.clone(),
                supports_stdin: true,
            };
            let _ = write_active_session(&rec);
        }

        for a in self.adhoc.values() {
            let tel = a.session.telemetry();
            let state = if !tel.running {
                format!("exited({})", tel.exit_code.unwrap_or(0))
            } else if a.frozen {
                "frozen".to_string()
            } else {
                "running".to_string()
            };
            let rec = ActiveExternalSession {
                session_id: tel.session_id,
                label: a.label.clone(),
                source: "mcp-sandbox".to_string(),
                slot: None,
                account: a.instance_name.clone(),
                pid: tel.root_pid,
                branch: None,
                worktree_path: None,
                log_path: Some(a.log_path.display().to_string()),
                state,
                cpu_pct: 0.0,
                cpu_cap_pct: a.cpu_cap_pct,
                ram_mb: tel.job.total_ram_bytes as f64 / (1024.0 * 1024.0),
                ram_cap_mb: a.ram_cap_mb,
                egress: a.proxy.clone().unwrap_or_else(|| "Direct".to_string()),
                updated_epoch_secs: now,
                command: Some(a.session.config.command.clone()),
                workspace_path: Some(a.session.config.target.path().display().to_string()),
                hwnd: None,
                window_title: None,
                cdp_port: a.session.cdp_port,
                all_pids: tel.job.active_pids.clone(),
                supports_stdin: true,
            };
            let _ = write_active_session(&rec);
        }
    }
}

impl Default for FleetOrchestrator {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for FleetOrchestrator {
    fn drop(&mut self) {
        for (_, active) in std::mem::take(&mut self.slots) {
            remove_active_session(&active.session.session_id);
            let _ = active.session.kill();
        }
        for (_, adhoc) in std::mem::take(&mut self.adhoc) {
            remove_active_session(&adhoc.id);
            let _ = adhoc.session.kill();
        }
    }
}

pub fn parse_net_mode(s: Option<&str>) -> NetworkMode {
    match s.unwrap_or("ai").trim().to_lowercase().as_str() {
        "none" | "airgap" | "airgapped" => NetworkMode::None,
        "full" | "all" => NetworkMode::FullMonitored,
        _ => NetworkMode::Allowlist,
    }
}

/// Resolves built-in worker runtime presets (`ollama:<model>`, `python`, `pytest`, `cargo`,
/// `claude`, `codex`, `agy`, `custom`) into `(command_template, allow_localhost_loopback)`.
pub fn resolve_worker_preset(preset: &str) -> (Option<Vec<String>>, bool) {
    let trimmed = preset.trim();
    if let Some(model) = trimmed.strip_prefix("ollama:") {
        let m = model.trim();
        if !m.is_empty() {
            return (
                Some(vec![
                    "ollama".to_string(),
                    "run".to_string(),
                    m.to_string(),
                    "{prompt}".to_string(),
                ]),
                true,
            );
        }
    }
    match trimmed.to_lowercase().as_str() {
        "python" => (
            Some(vec!["python".into(), "-c".into(), "{prompt}".into()]),
            false,
        ),
        "pytest" => (Some(vec!["pytest".into(), "{prompt}".into()]), false),
        "cargo" => (Some(vec!["cargo".into(), "{prompt}".into()]), false),
        "claude" => (
            Some(vec!["claude".into(), "-p".into(), "{prompt}".into()]),
            false,
        ),
        "codex" => (Some(vec!["codex".into(), "{prompt}".into()]), false),
        "agy" => (Some(vec!["agy".into(), "{prompt}".into()]), false),
        _ => (None, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_twenty_slots_evenly_across_four_accounts() {
        let cfg = FleetConfig {
            total_slots: 20,
            accounts: vec![
                "@acct1".into(),
                "@acct2".into(),
                "@acct3".into(),
                "@acct4".into(),
            ],
            ..Default::default()
        };
        assert_eq!(cfg.account_for_slot(1), "acct1");
        assert_eq!(cfg.account_for_slot(5), "acct1");
        assert_eq!(cfg.account_for_slot(6), "acct2");
        assert_eq!(cfg.account_for_slot(10), "acct2");
        assert_eq!(cfg.account_for_slot(11), "acct3");
        assert_eq!(cfg.account_for_slot(15), "acct3");
        assert_eq!(cfg.account_for_slot(16), "acct4");
        assert_eq!(cfg.account_for_slot(20), "acct4");
    }

    #[test]
    fn resolves_ollama_and_toolchain_worker_presets() {
        let (cmd, loopback) = resolve_worker_preset("ollama:qwen2.5-coder:7b");
        assert!(loopback);
        assert_eq!(
            cmd.unwrap(),
            vec!["ollama", "run", "qwen2.5-coder:7b", "{prompt}"]
        );

        let (py_cmd, py_loop) = resolve_worker_preset("python");
        assert!(!py_loop);
        assert_eq!(py_cmd.unwrap(), vec!["python", "-c", "{prompt}"]);

        let (cl_cmd, cl_loop) = resolve_worker_preset("claude");
        assert!(!cl_loop);
        assert_eq!(cl_cmd.unwrap(), vec!["claude", "-p", "{prompt}"]);
    }

    #[test]
    fn collect_swarm_results_returns_clean_empty_payload_when_idle() {
        let mut orch = FleetOrchestrator::new();
        let res = orch.collect_swarm_results(None, true, 50);
        assert_eq!(res["collected_count"], 0);
        assert!(res["results"].as_array().unwrap().is_empty());
    }
}
