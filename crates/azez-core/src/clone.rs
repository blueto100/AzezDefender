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
use crate::persona::{CloneIsolationMode, DevicePersona, GeoRegion};
use crate::sandbox::SandboxSession;
use azez_firewall::NetworkMode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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
    #[serde(default)]
    pub isolation_mode: CloneIsolationMode,
    #[serde(default)]
    pub persona: Option<DevicePersona>,
    /// Optional shared workspace folder that multiple mutually blind instances can read/write
    /// without being aware of each other's profiles, cookies, or process namespaces.
    #[serde(default)]
    pub shared_folder: Option<PathBuf>,
    /// Enforce strict egress kill-switch (block all direct outbound traffic except the proxy IP:Port).
    #[serde(default)]
    pub strict_egress: bool,
    /// When `true`, enforce a hard Win32 AppContainer + NTFS DACL jail so this instance can ONLY
    /// see and access `shared_folder` (and its own isolated VFS vault) — every other folder on
    /// the PC returns `ERROR_ACCESS_DENIED`.
    #[serde(default)]
    pub restrict_to_single_folder: bool,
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
    // Expose real Downloads / Desktop / Documents / Pictures inside `%USERPROFILE%` whenever
    // the instance is NOT restricted to a single folder so file pickers find Downloads cleanly.
    crate::vfs::sync_user_folder_links(&vault_dir, !cfg.restrict_to_single_folder);

    let profile_name = instance_profile_name(&app_name, &cfg.instance_name);

    let mut args = cfg.args.clone();
    let is_chromium = is_chromium_or_electron_app(&app_path);
    if cfg.inject_chromium_user_data_dir
        && is_chromium
        && !args.iter().any(|a| a.starts_with("--user-data-dir"))
    {
        args.push(format!("--user-data-dir={}", user_data_dir.display()));
        if !args.iter().any(|a| a == "--no-first-run") {
            args.push("--no-first-run".to_string());
        }
        if !args.iter().any(|a| a == "--no-default-browser-check") {
            args.push("--no-default-browser-check".to_string());
        }
    }

    // Apply per-instance Device Persona (unique virtual hostname, username, LAA MAC,
    // machine GUID, world region timezone/locale, GPU budget, and optional proxy exit IP).
    let mut extra_env: BTreeMap<String, String> = BTreeMap::new();
    let persona = cfg.persona.clone().unwrap_or_else(|| {
        DevicePersona::from_seed(
            &format!("{app_name}:{}", cfg.instance_name),
            GeoRegion::AutoRandom,
            None,
            100,
        )
    });
    persona.apply_to_env_and_args(is_chromium, &mut extra_env, &mut args);
    if cfg.strict_egress {
        extra_env.insert("AZEZ_STRICT_EGRESS".to_string(), "1".to_string());
    }

    // Optional mutually-blind Shared Folder (both instances can R/W this folder without
    // seeing each other's VFS profiles, cookies, or process namespaces).
    let mut shared_work_dir: Option<PathBuf> = None;
    if let Some(ref shared) = cfg.shared_folder {
        let trimmed = shared
            .to_string_lossy()
            .trim()
            .trim_matches('"')
            .to_string();
        if !trimmed.is_empty() {
            let sp = PathBuf::from(&trimmed);
            let _ = std::fs::create_dir_all(&sp);
            extra_env.insert("AZEZ_SHARED_DIR".to_string(), sp.display().to_string());
            shared_work_dir = Some(sp);
        }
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

    // Un-packaged Electron / Chromium GUI apps (`Freebuff.exe`, `Discord.exe`, `Code.exe`, `msedge.exe`, etc.)
    // fail `user32.dll` / GPU / Mojo initialization inside a bare AppContainer (`0xC0000142`), so we
    // automatically use GUI Isolation (isolated VFS + `--user-data-dir` + Job Object CPU/RAM caps +
    // Device Persona + separate Taskbar AppUserModelID + `| Title |` framing) for Chromium/Electron apps,
    // while CLI / non-Electron targets get full AppContainer + NTFS DACL single-folder confinement.
    let full_sandbox = !is_chromium
        && (cfg.restrict_to_single_folder || cfg.isolation_mode == CloneIsolationMode::FullSandbox);

    if cfg.restrict_to_single_folder && shared_work_dir.is_none() {
        return Err(AzezError::Config(
            "Restrict instance access to one folder is enabled — pick a specific folder first."
                .to_string(),
        ));
    }

    let sandbox_cfg = SandboxConfig {
        target: TargetScope::Directory(
            shared_work_dir.clone().unwrap_or_else(|| vault_dir.clone()),
        ),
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
        extra_env,
        profile_name: Some(format!("clone:{app_name}/{}", cfg.instance_name)),
        persistent_profile_name: Some(profile_name),
        persistent_vfs_root: Some(vault_dir),
        readonly_mounts,
        border_color: Some(cfg.border_color),
        detonation_hardening: false,
        disallow_win32k: false,
        bno_isolation_prefix: None,
        allow_webcam: false,
        allow_microphone: false,
        allow_location: false,
        use_appcontainer: full_sandbox,
        uipi_restrict: full_sandbox,
        working_dir_override: shared_work_dir.or_else(|| app_path.parent().map(PathBuf::from)),
        allow_localhost_loopback: !full_sandbox,
        capture_output_log: None,
        rw_extra_dirs: Vec::new(),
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
