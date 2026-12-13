//! Untrusted Binary & Malware Detonation Mode (`azez detonate` / GUI "Threat Box").
//!
//! Maximum Win32 kernel lockdown for analyzing sketchy downloads, untrusted `.exe`/`.msi`/scripts,
//! and CTF binaries safely:
//! - Air-gapped network (`INTERNET_CLIENT` stripped) + optional FakeNet Sinkhole TCP telemetry
//! - Strict Process Mitigations: `IMAGE_LOAD_NO_REMOTE`, `IMAGE_LOAD_NO_LOW_LABEL`, `FONT_DISABLE`,
//!   optional `PROHIBIT_DYNAMIC_CODE` and `WIN32K_SYSTEM_CALL_DISABLE`
//! - Disposable detonation silo with instant **Kill & Burn** secure wipe
//! - Automatic **Behavioral Detonation Report** (Process Tree, Files Dropped, Honeypots, Blocked IPs)

use crate::audit::AuditEventKind;
use crate::config::{SandboxConfig, TargetScope};
use crate::dwm_border::BorderColor;
use crate::error::{AzezError, Result};
use crate::job::query_process_image_name;
use crate::sandbox::SandboxSession;
use azez_firewall::NetworkMode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use walkdir::WalkDir;

/// Configuration for a Zero-Trust Malware Detonation session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetonateConfig {
    pub binary_path: PathBuf,
    pub args: Vec<String>,
    /// Automatically wipe the disposable detonation silo when done.
    pub burn_on_exit: bool,
    /// Log attempted outbound IPs/ports in FakeNet Sinkhole mode (still air-gapped at kernel level).
    pub fakenet_sinkhole: bool,
    /// Enable `PROHIBIT_DYNAMIC_CODE_ALWAYS_ON`.
    pub prohibit_dynamic_code: bool,
    /// Enable `WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON` (ideal for CLI/headless samples).
    pub disallow_win32k: bool,
    /// Hard RAM cap in MB (default 1024 MB).
    pub max_ram_mb: u64,
    /// Hard CPU rate cap percentage (default 50%).
    pub cpu_rate_percent: u32,
}

impl Default for DetonateConfig {
    fn default() -> Self {
        Self {
            binary_path: PathBuf::new(),
            args: Vec::new(),
            burn_on_exit: true,
            fakenet_sinkhole: true,
            prohibit_dynamic_code: false,
            disallow_win32k: false,
            max_ram_mb: 1024,
            cpu_rate_percent: 50,
        }
    }
}

/// Information about a file dropped by the detonated sample inside the disposable silo.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DroppedFileInfo {
    pub relative_path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Structured forensic summary generated after a Threat Box detonation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetonationReport {
    pub session_id: String,
    pub timestamp: DateTime<Utc>,
    pub sample_name: String,
    pub sample_sha256: String,
    pub sample_size_bytes: u64,
    pub appcontainer_sid: String,
    pub exit_code: Option<u32>,
    pub duration_secs: f64,
    pub process_tree: Vec<(u32, String)>,
    pub dropped_files: Vec<DroppedFileInfo>,
    pub honeypot_alerts: Vec<String>,
    pub blocked_outbound_endpoints: Vec<String>,
    pub burned: bool,
}

impl DetonationReport {
    /// Renders a clean forensic Markdown report suitable for incident response or GitHub notes.
    pub fn to_markdown(&self) -> String {
        let mut md = format!(
            "# AzezDefender Behavioral Detonation Report\n\n\
             - **Session ID:** `{}`\n\
             - **Timestamp (UTC):** `{}`\n\
             - **Sample:** `{}` ({} bytes)\n\
             - **SHA-256:** `{}`\n\
             - **AppContainer SID:** `{}`\n\
             - **Duration:** `{:.2}s` | **Exit Code:** `{}`\n\
             - **Silo Burned:** `{}`\n\n",
            self.session_id,
            self.timestamp.to_rfc3339(),
            self.sample_name,
            self.sample_size_bytes,
            self.sample_sha256,
            self.appcontainer_sid,
            self.duration_secs,
            self.exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "killed/frozen".to_string()),
            if self.burned {
                "YES (securely wiped)"
            } else {
                "NO (preserved)"
            }
        );

        md.push_str("## 1. Process Tree Observed\n");
        if self.process_tree.is_empty() {
            md.push_str("- _(No child processes observed)_\n");
        } else {
            for (pid, img) in &self.process_tree {
                md.push_str(&format!("- `PID {pid}` — `{img}`\n"));
            }
        }

        md.push_str("\n## 2. Files Dropped in Disposable Silo\n");
        if self.dropped_files.is_empty() {
            md.push_str("- _(No files dropped)_\n");
        } else {
            md.push_str("| File | Size (bytes) | SHA-256 |\n|---|---:|---|\n");
            for f in &self.dropped_files {
                md.push_str(&format!(
                    "| `{}` | {} | `{}` |\n",
                    f.relative_path.display(),
                    f.size_bytes,
                    f.sha256
                ));
            }
        }

        md.push_str("\n## 3. Honeypot Tripwires Triggered\n");
        if self.honeypot_alerts.is_empty() {
            md.push_str("- _(None — no decoy credential files accessed)_\n");
        } else {
            for a in &self.honeypot_alerts {
                md.push_str(&format!("- **ALERT:** {a}\n"));
            }
        }

        md.push_str("\n## 4. Blocked / Sinkholed Outbound Network Attempts\n");
        if self.blocked_outbound_endpoints.is_empty() {
            md.push_str("- _(None observed — Air-Gapped kernel shield active)_\n");
        } else {
            for ep in &self.blocked_outbound_endpoints {
                md.push_str(&format!("- `{ep}`\n"));
            }
        }

        md
    }
}

/// Active Zero-Trust Malware Detonation session wrapping `SandboxSession` + disposable silo.
pub struct DetonationSession {
    pub session: SandboxSession,
    pub silo_dir: PathBuf,
    pub sample_name: String,
    pub sample_sha256: String,
    pub sample_size_bytes: u64,
    pub burn_on_exit: bool,
    observed_pids: BTreeMap<u32, String>,
    observed_endpoints: BTreeSet<String>,
    burned: bool,
}

impl DetonationSession {
    /// Copies the untrusted binary into a disposable detonation silo under
    /// `%LOCALAPPDATA%\AzezDefender\detonation\<id>\` and launches it under maximum kernel lockdown.
    pub fn launch(cfg: DetonateConfig) -> Result<Self> {
        if !cfg.binary_path.exists() {
            return Err(AzezError::Config(format!(
                "Detonation target not found: {}",
                cfg.binary_path.display()
            )));
        }

        let det_id = Uuid::new_v4().to_string();
        let silo_dir = dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("AzezDefender")
            .join("detonation")
            .join(&det_id[..12]);
        std::fs::create_dir_all(&silo_dir)?;

        let sample_name = cfg
            .binary_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sample.exe")
            .to_string();
        let staged_sample = silo_dir.join(&sample_name);
        std::fs::copy(&cfg.binary_path, &staged_sample)?;

        let sample_bytes = std::fs::read(&staged_sample)?;
        let sample_size_bytes = sample_bytes.len() as u64;
        let sample_sha256 = sha256_bytes(&sample_bytes);

        let sandbox_cfg = SandboxConfig {
            target: TargetScope::Directory(silo_dir.clone()),
            command: staged_sample.to_string_lossy().to_string(),
            args: cfg.args,
            shadow_mode: false,
            network_mode: NetworkMode::None, // Maximum lockdown: Air-Gapped kernel shield
            allowlist_domains: Vec::new(),
            toolchains: Vec::new(),
            max_ram_mb: Some(cfg.max_ram_mb),
            cpu_rate_percent: Some(cfg.cpu_rate_percent),
            prohibit_dynamic_code: cfg.prohibit_dynamic_code,
            block_child_processes: false, // Allow observing spawned cmd/powershell in threat report
            honeypot_enabled: true,
            honeypot_auto_kill: false, // Freeze on honeypot so analyst can inspect
            extra_env: Default::default(),
            profile_name: Some("detonate:threat-box".to_string()),
            persistent_profile_name: None,
            persistent_vfs_root: None,
            readonly_mounts: Vec::new(),
            border_color: Some(BorderColor::Crimson),
            detonation_hardening: true,
            disallow_win32k: cfg.disallow_win32k,
            bno_isolation_prefix: Some(format!("AzezDet_{}", &det_id[..8])),
            allow_webcam: false,
            allow_microphone: false,
            allow_location: false,
            use_appcontainer: true,
            uipi_restrict: true,
            working_dir_override: None,
            allow_localhost_loopback: false,
            capture_output_log: None,
            rw_extra_dirs: Vec::new(),
        };

        let session = SandboxSession::launch(sandbox_cfg)?;
        let mut observed_pids = BTreeMap::new();
        observed_pids.insert(
            session.root_pid,
            query_process_image_name(session.root_pid).unwrap_or_else(|| sample_name.clone()),
        );

        Ok(Self {
            session,
            silo_dir,
            sample_name,
            sample_sha256,
            sample_size_bytes,
            burn_on_exit: cfg.burn_on_exit,
            observed_pids,
            observed_endpoints: BTreeSet::new(),
            burned: false,
        })
    }

    /// Samples live PIDs, image names, DWM Crimson borders, and attempted TCP endpoints.
    pub fn poll_behavior(&mut self) {
        let tel = self.session.telemetry();
        for pid in &tel.job.active_pids {
            self.observed_pids.entry(*pid).or_insert_with(|| {
                query_process_image_name(*pid).unwrap_or_else(|| format!("PID {pid}"))
            });
        }
        for c in &tel.tcp_connections {
            if c.remote_port > 0 {
                self.observed_endpoints
                    .insert(format!("{}:{} ({})", c.remote_addr, c.remote_port, c.state));
            }
        }
        let _ = self.session.apply_dwm_borders();
    }

    /// Collects all files dropped inside the disposable detonation silo (excluding the original sample and `.azez`).
    pub fn scan_dropped_files(&self) -> Vec<DroppedFileInfo> {
        let mut dropped = Vec::new();
        if !self.silo_dir.exists() {
            return dropped;
        }
        for entry in WalkDir::new(&self.silo_dir)
            .into_iter()
            .filter_entry(|e| {
                !e.path()
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.eq_ignore_ascii_case(".azez"))
                    .unwrap_or(false)
            })
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(rel) = entry.path().strip_prefix(&self.silo_dir) else {
                continue;
            };
            if rel
                .to_string_lossy()
                .eq_ignore_ascii_case(&self.sample_name)
            {
                continue;
            }
            if let Ok(bytes) = std::fs::read(entry.path()) {
                dropped.push(DroppedFileInfo {
                    relative_path: rel.to_path_buf(),
                    size_bytes: bytes.len() as u64,
                    sha256: sha256_bytes(&bytes),
                });
            }
        }
        dropped
    }

    /// Builds the complete Behavioral Detonation Report.
    pub fn build_report(&self) -> DetonationReport {
        let tel = self.session.telemetry();
        let honeypot_alerts: Vec<String> = self
            .session
            .audit
            .snapshot()
            .into_iter()
            .filter(|e| e.kind == AuditEventKind::HoneypotAlert)
            .map(|e| e.detail)
            .collect();

        DetonationReport {
            session_id: self.session.session_id.clone(),
            timestamp: Utc::now(),
            sample_name: self.sample_name.clone(),
            sample_sha256: self.sample_sha256.clone(),
            sample_size_bytes: self.sample_size_bytes,
            appcontainer_sid: self.session.appcontainer_sid().to_string(),
            exit_code: tel.exit_code,
            duration_secs: tel.uptime_secs,
            process_tree: self
                .observed_pids
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect(),
            dropped_files: self.scan_dropped_files(),
            honeypot_alerts,
            blocked_outbound_endpoints: self.observed_endpoints.iter().cloned().collect(),
            burned: self.burned,
        }
    }

    /// Terminates the Job Object immediately and securely wipes the disposable detonation silo.
    pub fn kill_and_burn(&mut self) -> Result<DetonationReport> {
        self.poll_behavior();
        let _ = self.session.kill();
        // Capture report BEFORE wiping dropped files so the analyst sees everything dropped!
        let mut report = self.build_report();
        secure_wipe_dir(&self.silo_dir);
        self.burned = true;
        report.burned = true;
        Ok(report)
    }
}

impl Drop for DetonationSession {
    fn drop(&mut self) {
        if self.burn_on_exit && !self.burned {
            let _ = self.session.kill();
            secure_wipe_dir(&self.silo_dir);
            self.burned = true;
        }
    }
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Best-effort secure wipe: overwrites regular files with zeros before removing the silo directory.
fn secure_wipe_dir(dir: &Path) {
    if !dir.exists() {
        return;
    }
    for entry in WalkDir::new(dir).into_iter().flatten() {
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                let zeros = vec![0u8; (meta.len() as usize).min(64 * 1024)];
                let _ = std::fs::write(entry.path(), &zeros);
            }
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_behavioral_detonation_markdown_report() {
        let rep = DetonationReport {
            session_id: "det-001".to_string(),
            timestamp: Utc::now(),
            sample_name: "sketchy.exe".to_string(),
            sample_sha256: "deadbeef".to_string(),
            sample_size_bytes: 1024,
            appcontainer_sid: "S-1-15-2-999".to_string(),
            exit_code: Some(0),
            duration_secs: 1.5,
            process_tree: vec![
                (1234, "sketchy.exe".to_string()),
                (5678, "powershell.exe".to_string()),
            ],
            dropped_files: vec![DroppedFileInfo {
                relative_path: PathBuf::from("payload.dll"),
                size_bytes: 256,
                sha256: "cafebabe".to_string(),
            }],
            honeypot_alerts: vec!["Touched .aws/credentials".to_string()],
            blocked_outbound_endpoints: vec!["198.51.100.7:4444 (SYN_SENT)".to_string()],
            burned: true,
        };
        let md = rep.to_markdown();
        assert!(md.contains("Behavioral Detonation Report"));
        assert!(md.contains("powershell.exe"));
        assert!(md.contains("payload.dll"));
        assert!(md.contains("198.51.100.7:4444"));
        assert!(md.contains("YES (securely wiped)"));
    }
}
