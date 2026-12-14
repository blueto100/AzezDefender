//! Multi-Instance Fleet Resource Manager & Host Hardware Telemetry (`azez fleet`).
//!
//! - Detects host logical CPU cores, physical RAM (`GlobalMemoryStatusEx`), and GPU adapter
//!   VRAM budget/usage via documented Win32 DXGI (`CreateDXGIFactory1` -> `IDXGIAdapter3::QueryVideoMemoryInfo`).
//! - Computes remaining sandbox pool after subtracting the user's Main PC Reserve.
//! - Dynamically rebalances CPU and RAM caps across all active `SandboxJob` objects in real time
//!   via `SetInformationJobObject`.
//! - Persists lightweight fleet telemetry (`%LOCALAPPDATA%\AzezDefender\fleet_state.json`) so
//!   `azz fleet top` and `azz fleet split` work from any terminal.

use crate::error::Result;
use crate::job::SandboxJob;
use crate::persona::{compute_auto_split, total_system_ram_mb};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use windows::core::Interface;
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter3, IDXGIFactory1, DXGI_MEMORY_SEGMENT_GROUP_LOCAL,
    DXGI_QUERY_VIDEO_MEMORY_INFO,
};

/// Detected hardware capabilities of the host Windows PC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostHardwareInfo {
    pub logical_cores: usize,
    pub total_ram_mb: u64,
    pub gpu_name: String,
    pub total_vram_mb: u64,
    pub used_vram_mb: u64,
}

/// Live snapshot of a single active instance stored in `fleet_state.json` for `azz fleet top`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetInstanceSnapshot {
    pub name: String,
    pub pid: u32,
    pub mode: String,
    pub cpu_pct: f64,
    pub cpu_cap_pct: u32,
    pub ram_mb: f64,
    pub ram_cap_mb: u64,
    pub gpu_cap_pct: u32,
    pub egress: String,
    pub shared_dir: Option<String>,
}

/// Persisted fleet state & reserve settings (`%LOCALAPPDATA%\AzezDefender\fleet_state.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetStateFile {
    pub reserve_cpu_pct: u32,
    pub reserve_ram_mb: u64,
    pub reserve_gpu_pct: u32,
    pub auto_split_enabled: bool,
    pub instances: Vec<FleetInstanceSnapshot>,
}

impl Default for FleetStateFile {
    fn default() -> Self {
        let total_ram = total_system_ram_mb();
        Self {
            reserve_cpu_pct: 30,
            reserve_ram_mb: (total_ram / 3).clamp(2048, total_ram.saturating_sub(1024)),
            reserve_gpu_pct: 30,
            auto_split_enabled: true,
            instances: Vec::new(),
        }
    }
}

/// Dynamic resource pool manager for multi-instance fleets.
#[derive(Debug, Clone)]
pub struct FleetResourceManager {
    pub host: HostHardwareInfo,
    pub reserve_cpu_pct: u32,
    pub reserve_ram_mb: u64,
    pub reserve_gpu_pct: u32,
    pub auto_split_enabled: bool,
}

impl FleetResourceManager {
    pub fn detect() -> Self {
        let host = detect_host_hardware();
        let default_reserve_ram =
            (host.total_ram_mb / 3).clamp(2048, host.total_ram_mb.saturating_sub(1024));
        Self {
            host,
            reserve_cpu_pct: 30,
            reserve_ram_mb: default_reserve_ram,
            reserve_gpu_pct: 30,
            auto_split_enabled: true,
        }
    }

    /// Returns the remaining `(pool_cpu_pct, pool_ram_mb, pool_gpu_pct)` available for sandboxes.
    pub fn available_pool(&self) -> (u32, u64, u32) {
        let pool_cpu = 100u32.saturating_sub(self.reserve_cpu_pct.min(90));
        let pool_ram = self
            .host
            .total_ram_mb
            .saturating_sub(self.reserve_ram_mb.min(self.host.total_ram_mb));
        let pool_gpu = 100u32.saturating_sub(self.reserve_gpu_pct.min(100));
        (pool_cpu, pool_ram, pool_gpu)
    }

    /// Computes per-instance `(cpu_pct, ram_mb, gpu_pct)` evenly across `active_count` instances.
    pub fn compute_split(&self, active_count: usize) -> (u32, u64, u32) {
        compute_auto_split(
            self.reserve_cpu_pct,
            self.reserve_ram_mb,
            self.reserve_gpu_pct,
            self.host.total_ram_mb,
            active_count,
        )
    }

    /// Dynamically applies the evenly split CPU and RAM caps to every active `SandboxJob`
    /// via `SetInformationJobObject`. Returns the applied `(per_cpu, per_ram, per_gpu)`.
    pub fn rebalance_jobs(&self, jobs: &[&SandboxJob]) -> Result<(u32, u64, u32)> {
        let (per_cpu, per_ram, per_gpu) = self.compute_split(jobs.len());
        for job in jobs {
            job.update_limits(Some(per_ram), Some(per_cpu))?;
        }
        Ok((per_cpu, per_ram, per_gpu))
    }
}

/// Detects logical CPU cores, total physical RAM, and primary DXGI GPU VRAM budget/usage.
pub fn detect_host_hardware() -> HostHardwareInfo {
    let logical_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let total_ram_mb = total_system_ram_mb();
    let (gpu_name, total_vram_mb, used_vram_mb) = query_dxgi_gpu_vram();
    HostHardwareInfo {
        logical_cores,
        total_ram_mb,
        gpu_name,
        total_vram_mb,
        used_vram_mb,
    }
}

/// Queries primary GPU name, dedicated VRAM/budget (MB), and current VRAM usage (MB) via DXGI `IDXGIAdapter3`.
pub fn query_dxgi_gpu_vram() -> (String, u64, u64) {
    // SAFETY: Standard documented Win32 DXGI 1.4 read-only queries (`CreateDXGIFactory1`,
    // `EnumAdapters1`, `IDXGIAdapter3::QueryVideoMemoryInfo`). All COM interfaces are released on drop.
    unsafe {
        let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory1>() else {
            return ("Integrated / Unknown GPU".to_string(), 0, 0);
        };
        let Ok(adapter) = factory.EnumAdapters1(0) else {
            return ("Integrated / Unknown GPU".to_string(), 0, 0);
        };
        let desc = adapter.GetDesc1().ok();
        let name = desc
            .as_ref()
            .map(|d| {
                let end = d
                    .Description
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(d.Description.len());
                String::from_utf16_lossy(&d.Description[..end])
                    .trim()
                    .to_string()
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Windows GPU".to_string());

        let fallback_vram_mb = desc
            .as_ref()
            .map(|d| (d.DedicatedVideoMemory as u64) / (1024 * 1024))
            .unwrap_or(0);

        if let Ok(adapter3) = adapter.cast::<IDXGIAdapter3>() {
            let mut info = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
            if adapter3
                .QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &mut info)
                .is_ok()
            {
                let budget_mb = (info.Budget / (1024 * 1024)).max(fallback_vram_mb);
                let used_mb = info.CurrentUsage / (1024 * 1024);
                return (name, budget_mb, used_mb);
            }
        }
        (name, fallback_vram_mb, 0)
    }
}

/// Path to `%LOCALAPPDATA%\AzezDefender\fleet_state.json`.
pub fn fleet_state_path() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("AzezDefender")
        .join("fleet_state.json")
}

/// Loads persisted fleet state (or defaults if absent).
pub fn load_fleet_state() -> FleetStateFile {
    let p = fleet_state_path();
    std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Atomically persists fleet state to `%LOCALAPPDATA%\AzezDefender\fleet_state.json`.
pub fn save_fleet_state(state: &FleetStateFile) -> Result<()> {
    let p = fleet_state_path();
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = p.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| crate::error::AzezError::Config(e.to_string()))?;
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, &p)?;
    Ok(())
}

/// Live external session metadata written to `%LOCALAPPDATA%\AzezDefender\active_sessions\<id>.json`
/// by `azz mcp` (or CLI sessions) so `azez-ui.exe` can display and control all live MCP-orchestrated
/// workers and sandboxes in real time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveExternalSession {
    pub session_id: String,
    pub label: String,
    pub source: String,
    pub slot: Option<usize>,
    pub account: Option<String>,
    pub pid: u32,
    pub branch: Option<String>,
    pub worktree_path: Option<String>,
    pub log_path: Option<String>,
    pub state: String,
    pub cpu_pct: f64,
    pub cpu_cap_pct: u32,
    pub ram_mb: f64,
    pub ram_cap_mb: u64,
    pub egress: String,
    pub updated_epoch_secs: u64,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub workspace_path: Option<String>,
    #[serde(default)]
    pub hwnd: Option<isize>,
    #[serde(default)]
    pub window_title: Option<String>,
    #[serde(default)]
    pub cdp_port: Option<u16>,
    #[serde(default)]
    pub all_pids: Vec<u32>,
    #[serde(default)]
    pub supports_stdin: bool,
}

/// Directory storing live external session JSON files (`%LOCALAPPDATA%\AzezDefender\active_sessions`).
pub fn active_sessions_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("AzezDefender")
        .join("active_sessions")
}

/// Atomically writes a live external session snapshot for GUI discovery.
pub fn write_active_session(session: &ActiveExternalSession) -> Result<()> {
    let dir = active_sessions_dir();
    std::fs::create_dir_all(&dir)?;
    let safe_id: String = session
        .session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let dest = dir.join(format!("{safe_id}.json"));
    let tmp = dir.join(format!("{safe_id}.json.tmp"));
    let json = serde_json::to_string_pretty(session)
        .map_err(|e| crate::error::AzezError::Config(e.to_string()))?;
    std::fs::write(&tmp, json)?;
    let _ = std::fs::rename(&tmp, &dest);
    Ok(())
}

/// Removes an active external session snapshot and any pending control file.
pub fn remove_active_session(session_id: &str) {
    let dir = active_sessions_dir();
    let safe_id: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let _ = std::fs::remove_file(dir.join(format!("{safe_id}.json")));
    let _ = std::fs::remove_file(dir.join(format!("{safe_id}.cmd")));
    let _ = std::fs::remove_file(dir.join(format!("{safe_id}.inbox")));
    let _ = std::fs::remove_file(dir.join(format!("{safe_id}.gui_req.json")));
    let _ = std::fs::remove_file(dir.join(format!("{safe_id}.gui_resp.json")));
}

/// Interactive desktop relay request written by headless `azz mcp` and executed by `azez-ui.exe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiRelayRequest {
    pub action: String, // "inspect" | "talk"
    pub message: Option<String>,
    pub submit: bool,
}

/// Interactive desktop relay response written back by `azez-ui.exe` for `azz mcp`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiRelayResponse {
    pub ok: bool,
    pub detail: String,
    pub snapshot: Option<crate::gui_bridge::GuiSnapshot>,
}

fn sanitize_session_file_id(session_id: &str) -> String {
    session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn write_gui_request(session_id: &str, req: &GuiRelayRequest) -> Result<()> {
    let dir = active_sessions_dir();
    std::fs::create_dir_all(&dir)?;
    let safe_id = sanitize_session_file_id(session_id);
    let _ = std::fs::remove_file(dir.join(format!("{safe_id}.gui_resp.json")));
    let json = serde_json::to_string_pretty(req)
        .map_err(|e| crate::error::AzezError::Config(e.to_string()))?;
    std::fs::write(dir.join(format!("{safe_id}.gui_req.json")), json)?;
    Ok(())
}

pub fn take_gui_request(session_id: &str) -> Option<GuiRelayRequest> {
    let dir = active_sessions_dir();
    let safe_id = sanitize_session_file_id(session_id);
    let p = dir.join(format!("{safe_id}.gui_req.json"));
    let raw = std::fs::read_to_string(&p).ok()?;
    let _ = std::fs::remove_file(&p);
    serde_json::from_str(&raw).ok()
}

pub fn write_gui_response(session_id: &str, resp: &GuiRelayResponse) -> Result<()> {
    let dir = active_sessions_dir();
    std::fs::create_dir_all(&dir)?;
    let safe_id = sanitize_session_file_id(session_id);
    let dest = dir.join(format!("{safe_id}.gui_resp.json"));
    let tmp = dir.join(format!("{safe_id}.gui_resp.json.tmp"));
    let json = serde_json::to_string_pretty(resp)
        .map_err(|e| crate::error::AzezError::Config(e.to_string()))?;
    std::fs::write(&tmp, json)?;
    let _ = std::fs::rename(&tmp, &dest);
    Ok(())
}

pub fn wait_gui_response(session_id: &str, timeout_ms: u64) -> Option<GuiRelayResponse> {
    let dir = active_sessions_dir();
    let safe_id = sanitize_session_file_id(session_id);
    let p = dir.join(format!("{safe_id}.gui_resp.json"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    while std::time::Instant::now() < deadline {
        if let Ok(raw) = std::fs::read_to_string(&p) {
            if let Ok(resp) = serde_json::from_str::<GuiRelayResponse>(&raw) {
                let _ = std::fs::remove_file(&p);
                return Some(resp);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    None
}

/// Appends a prompt/message line to an external session's stdin inbox queue.
pub fn send_session_inbox(session_id: &str, text: &str) -> Result<()> {
    use std::io::Write;
    let dir = active_sessions_dir();
    std::fs::create_dir_all(&dir)?;
    let safe_id: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(format!("{safe_id}.inbox")))?;
    writeln!(f, "{text}")?;
    Ok(())
}

/// Atomically drains any pending stdin inbox text for `session_id`.
pub fn take_session_inbox(session_id: &str) -> Option<String> {
    let dir = active_sessions_dir();
    let safe_id: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let p = dir.join(format!("{safe_id}.inbox"));
    let raw = std::fs::read_to_string(&p).ok()?;
    let _ = std::fs::remove_file(&p);
    if raw.is_empty() {
        None
    } else {
        Some(raw)
    }
}

/// Lists all fresh live external sessions (filtering out stale records older than 60s).
pub fn list_active_sessions() -> Vec<ActiveExternalSession> {
    let dir = active_sessions_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&p) {
            if let Ok(rec) = serde_json::from_str::<ActiveExternalSession>(&raw) {
                if now.saturating_sub(rec.updated_epoch_secs) <= 60 {
                    out.push(rec);
                } else {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
    }
    out.sort_by(|a, b| a.slot.cmp(&b.slot).then_with(|| a.label.cmp(&b.label)));
    out
}

/// Writes a control command (`"freeze"`, `"resume"`, or `"kill"`) from `azez-ui` to an external MCP session.
pub fn send_session_command(session_id: &str, cmd: &str) -> Result<()> {
    let dir = active_sessions_dir();
    std::fs::create_dir_all(&dir)?;
    let safe_id: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    std::fs::write(dir.join(format!("{safe_id}.cmd")), cmd.trim())?;
    Ok(())
}

/// Polls and atomically consumes a pending GUI control command for `session_id`, if any.
pub fn take_session_command(session_id: &str) -> Option<String> {
    let dir = active_sessions_dir();
    let safe_id: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cmd_path = dir.join(format!("{safe_id}.cmd"));
    let raw = std::fs::read_to_string(&cmd_path).ok()?;
    let _ = std::fs::remove_file(&cmd_path);
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fleet_auto_splitter_rebalances_live_job_objects_without_overflow() {
        let mut mgr = FleetResourceManager::detect();
        mgr.host.total_ram_mb = 16_384;
        mgr.reserve_cpu_pct = 30;
        mgr.reserve_ram_mb = 4096;
        mgr.reserve_gpu_pct = 20;

        let job1 = SandboxJob::create(Some(2048), Some(50), false).unwrap();
        let job2 = SandboxJob::create(Some(2048), Some(50), false).unwrap();
        let job3 = SandboxJob::create(Some(2048), Some(50), false).unwrap();

        // Split across 2 live Job Objects -> 35% CPU, 6144 MB RAM, 40% GPU
        let (c2, r2, g2) = mgr.rebalance_jobs(&[&job1, &job2]).unwrap();
        assert_eq!((c2, r2, g2), (35, 6144, 40));

        // Scale up to 3 live Job Objects -> 23% CPU, 4096 MB RAM, 26% GPU
        let (c3, r3, g3) = mgr.rebalance_jobs(&[&job1, &job2, &job3]).unwrap();
        assert_eq!((c3, r3, g3), (23, 4096, 26));

        // Scale down to 1 live Job Object -> 70% CPU, 12288 MB RAM, 80% GPU
        let (c1, r1, g1) = mgr.rebalance_jobs(&[&job1]).unwrap();
        assert_eq!((c1, r1, g1), (70, 12288, 80));

        // Edge case: 0 active instances must never panic or divide by zero
        let (c0, r0, g0) = mgr.compute_split(0);
        assert_eq!((c0, r0, g0), (70, 12288, 80));
    }
}
