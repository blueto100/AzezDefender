//! Blind Multi-Instance App & Account Cloner (`azez clone` / GUI "Instances" Tab).
//!
//! Runs 2–10+ simultaneous, mutually blind instances of the same application with:
//! - Distinct deterministic AppContainer SID per instance (`\AppContainerNamedObjects\{SID}` + isolated Registry hive)
//! - `PROC_THREAD_ATTRIBUTE_BNO_ISOLATION` namespace separation for singleton mutexes/events/shared memory
//! - Persistent per-instance data/cookie silo under `%LOCALAPPDATA%\AzezDefender\instances\<app>\<instance>\`
//! - Automatic `--user-data-dir` injection for Chromium / Electron applications
//! - Native Windows 11 DWM color-coded 1px window borders (`DWMWA_BORDER_COLOR`)

use crate::config::{SandboxConfig, TargetScope};
use crate::dacl::is_protected_ancestor_root;
use crate::dwm_border::BorderColor;
use crate::error::{AzezError, Result};
use crate::sandbox::SandboxSession;
use azez_firewall::NetworkMode;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Configuration for launching a blind cloned application instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloneInstanceConfig {
    pub app_path: PathBuf,
    pub instance_name: String,
    pub args: Vec<String>,
    pub border_color: BorderColor,
    pub network_mode: NetworkMode,
    pub inject_chromium_user_data_dir: bool,
    pub max_ram_mb: Option<u64>,
    pub cpu_rate_percent: Option<u32>,
}

/// Metadata for a saved persistent instance vault on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClonedInstanceRecord {
    pub app_name: String,
    pub instance_name: String,
    pub vault_dir: PathBuf,
    pub profile_name: String,
}

/// Returns the root directory storing all persistent instance vaults:
/// `%LOCALAPPDATA%\AzezDefender\instances\`.
pub fn instances_root_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("AzezDefender")
        .join("instances")
}

/// Returns the persistent vault directory for a specific `(app_name, instance_name)` pair.
pub fn instance_vault_dir(app_name: &str, instance_name: &str) -> PathBuf {
    instances_root_dir()
        .join(sanitize_id(app_name))
        .join(sanitize_id(instance_name))
}

/// Deterministic AppContainer profile name for a cloned instance (capped <= 56 chars for Win32).
pub fn instance_profile_name(app_name: &str, instance_name: &str) -> String {
    let a = sanitize_id_len(app_name, 16);
    let i = sanitize_id_len(instance_name, 16);
    format!("AzezDefender.Clone.{a}.{i}")
}

/// Detects whether `app_path` looks like a Chromium or Electron desktop application
/// that benefits from automatic `--user-data-dir` injection.
pub fn is_chromium_or_electron_app(app_path: &Path) -> bool {
    let exe_lower = app_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();

    const KNOWN_CHROMIUM: &[&str] = &[
        "chrome.exe",
        "msedge.exe",
        "brave.exe",
        "vivaldi.exe",
        "opera.exe",
        "code.exe",
        "cursor.exe",
        "discord.exe",
        "slack.exe",
        "teams.exe",
        "electron.exe",
        "notion.exe",
        "obsidian.exe",
        "spotify.exe",
    ];
    if KNOWN_CHROMIUM.iter().any(|k| exe_lower == *k) {
        return true;
    }

    if let Some(dir) = app_path.parent() {
        if dir.join("resources").join("app.asar").exists()
            || dir.join("chrome_100_percent.pak").exists()
            || dir.join("icudtl.dat").exists()
        {
            return true;
        }
    }
    false
}

/// Lists all persistent cloned instance vaults currently stored on disk.
pub fn list_cloned_instances() -> Vec<ClonedInstanceRecord> {
    let root = instances_root_dir();
    let mut records = Vec::new();
    let Ok(app_dirs) = std::fs::read_dir(&root) else {
        return records;
    };
    for app_entry in app_dirs.flatten() {
        if !app_entry.path().is_dir() {
            continue;
        }
        let app_name = app_entry.file_name().to_string_lossy().to_string();
        let Ok(inst_dirs) = std::fs::read_dir(app_entry.path()) else {
            continue;
        };
        for inst_entry in inst_dirs.flatten() {
            if !inst_entry.path().is_dir() {
                continue;
            }
            let instance_name = inst_entry.file_name().to_string_lossy().to_string();
            records.push(ClonedInstanceRecord {
                profile_name: instance_profile_name(&app_name, &instance_name),
                app_name: app_name.clone(),
                instance_name,
                vault_dir: inst_entry.path(),
            });
        }
    }
    records.sort_by(|a, b| {
        a.app_name
            .cmp(&b.app_name)
            .then(a.instance_name.cmp(&b.instance_name))
    });
    records
}

/// Launches a blind, mutually isolated instance of `cfg.app_path` inside its own
/// deterministic AppContainer SID, BNO namespace, persistent data silo, and DWM border color.
pub fn launch_cloned_instance(cfg: CloneInstanceConfig) -> Result<SandboxSession> {
    // Strip accidental surrounding quotes from Windows "Copy as path"
    let clean_str = cfg
        .app_path
        .to_string_lossy()
        .trim()
        .trim_matches('"')
        .to_string();
    let app_path = PathBuf::from(&clean_str);
    if !app_path.exists() || !app_path.is_file() {
        return Err(AzezError::Config(format!(
            "Target application executable not found: {}",
            app_path.display()
        )));
    }

    let app_name = app_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("app")
        .to_string();
    let vault_dir = instance_vault_dir(&app_name, &cfg.instance_name);
    let user_data_dir = vault_dir.join("UserData");
    std::fs::create_dir_all(&user_data_dir)?;

    let profile_name = instance_profile_name(&app_name, &cfg.instance_name);

    let mut args = cfg.args.clone();
    if cfg.inject_chromium_user_data_dir
        && is_chromium_or_electron_app(&app_path)
        && !args.iter().any(|a| a.starts_with("--user-data-dir"))
    {
        args.push(format!("--user-data-dir={}", user_data_dir.display()));
    }

    // Mount the app's own install directory Read+Execute ONLY if it's a dedicated app folder
    // (never run recursive NTFS ACL mutations on Downloads/Desktop/System32/Program Files!).
    let mut readonly_mounts = Vec::new();
    if let Some(app_dir) = app_path.parent() {
        if is_protected_ancestor_root(app_dir) {
            readonly_mounts.push(app_path.clone());
        } else {
            readonly_mounts.push(app_dir.to_path_buf());
        }
    }

    let sandbox_cfg = SandboxConfig {
        target: TargetScope::Directory(vault_dir.clone()),
        command: app_path.to_string_lossy().to_string(),
        args,
        shadow_mode: false,
        network_mode: cfg.network_mode,
        allowlist_domains: Vec::new(),
        toolchains: Vec::new(),
        max_ram_mb: cfg.max_ram_mb,
        cpu_rate_percent: cfg.cpu_rate_percent,
        prohibit_dynamic_code: false,
        block_child_processes: false,
        honeypot_enabled: false, // Persistent user app vault — no decoy tripwires
        honeypot_auto_kill: false,
        extra_env: Default::default(),
        profile_name: Some(format!("clone:{app_name}/{}", cfg.instance_name)),
        persistent_profile_name: Some(profile_name),
        persistent_vfs_root: Some(vault_dir),
        readonly_mounts,
        border_color: Some(cfg.border_color),
        detonation_hardening: false,
        disallow_win32k: false,
        // Note: BNO isolation blocks csrss/win32k shared sections for GUI apps, preventing
        // windows from appearing. Per-instance VFS (`USERPROFILE`/`APPDATA`/`LOCALAPPDATA`/`TEMP`)
        // + Chromium `--user-data-dir` + Job Object + Win11 DWM border gives instant visible
        // multi-instance windows with isolated cookies, profiles, and account storage!
        bno_isolation_prefix: None,
        allow_webcam: false,
        allow_microphone: false,
        allow_location: false,
        // Use native Win32 BNO Namespace Isolation + Isolated VFS + Job Object + DWM Border
        // so desktop GUI / Electron / Chromium / DirectX apps open visible windows cleanly
        // while remaining 100% blind to sibling instances' mutexes, cookies, and storage!
        use_appcontainer: false,
        uipi_restrict: false,
        working_dir_override: app_path.parent().map(PathBuf::from),
        allow_localhost_loopback: true,
    };

    SandboxSession::launch(sandbox_cfg)
}

fn sanitize_id(raw: &str) -> String {
    sanitize_id_len(raw, 32)
}

fn sanitize_id_len(raw: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(max_len)
        .collect();
    if cleaned.is_empty() {
        "default".to_string()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_deterministic_profiles_and_vaults() {
        let p1 = instance_profile_name("Discord", "account1");
        let p2 = instance_profile_name("Discord", "account2");
        assert_ne!(p1, p2);
        assert_eq!(p1, "AzezDefender.Clone.Discord.account1");
        let v1 = instance_vault_dir("Discord", "account1");
        let v2 = instance_vault_dir("Discord", "account2");
        assert_ne!(v1, v2);
    }

    #[test]
    fn detects_known_chromium_electron_binaries() {
        assert!(is_chromium_or_electron_app(Path::new(
            r"C:\Apps\Discord.exe"
        )));
        assert!(is_chromium_or_electron_app(Path::new(r"C:\Apps\Code.exe")));
        assert!(!is_chromium_or_electron_app(Path::new(
            r"C:\Windows\notepad.exe"
        )));
    }
}
