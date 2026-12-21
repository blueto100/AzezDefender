//! Named Persistent Instances & Stateful Agent Memory (`@<name>` syntax).
//!
//! Stores per-instance persistent isolated silos under:
//! `%LOCALAPPDATA%\AzezDefender\instances\<name>\`
//!   ├── config.toml      (saved RAM/CPU quotas, workspace, command, border color)
//!   ├── memory\          (stateful agent memory vault exposed via `AZEZ_MEMORY_DIR`)
//!   └── vfs\             (isolated persistent USERPROFILE / APPDATA / LOCALAPPDATA / TEMP)

use crate::dwm_border::BorderColor;
use crate::error::{AzezError, Result};
use azez_firewall::NetworkMode;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Persisted configuration saved in `%LOCALAPPDATA%\AzezDefender\instances\<name>\config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamedInstanceConfig {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub workspace_path: PathBuf,
    pub max_ram_mb: u64,
    pub cpu_rate_percent: u32,
    #[serde(default)]
    pub network_mode: NetworkMode,
    #[serde(default = "default_border")]
    pub border_color: BorderColor,
}

fn default_border() -> BorderColor {
    BorderColor::Cyan
}

/// Summary of a saved named instance on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamedInstanceSummary {
    pub name: String,
    pub root_dir: PathBuf,
    pub vfs_dir: PathBuf,
    pub memory_dir: PathBuf,
    pub disk_bytes: u64,
    pub file_count: usize,
    pub config: NamedInstanceConfig,
}

/// Returns `%LOCALAPPDATA%\AzezDefender\instances\`.
pub fn named_instances_root() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("AzezDefender")
        .join("instances")
}

/// Sanitizes `@researcher` or `quant-bot` into a safe directory name.
pub fn normalize_instance_name(raw: &str) -> String {
    let stripped = raw.trim().trim_start_matches('@');
    let clean: String = stripped
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    if clean.is_empty() {
        "default".to_string()
    } else {
        clean
    }
}

/// Returns the root directory for `@<name>`.
pub fn named_instance_dir(name: &str) -> PathBuf {
    named_instances_root().join(normalize_instance_name(name))
}

/// Ensures `%LOCALAPPDATA%\AzezDefender\instances\<name>\` exists with `vfs\`, `memory\`,
/// and `config.toml`, returning its summary.
pub fn ensure_named_instance(cfg: NamedInstanceConfig) -> Result<NamedInstanceSummary> {
    let clean_name = normalize_instance_name(&cfg.name);
    let root_dir = named_instance_dir(&clean_name);
    let vfs_dir = root_dir.join("vfs");
    let memory_dir = root_dir.join("memory");

    std::fs::create_dir_all(vfs_dir.join("AppData").join("Roaming"))?;
    std::fs::create_dir_all(vfs_dir.join("AppData").join("Local"))?;
    std::fs::create_dir_all(vfs_dir.join("Temp"))?;
    std::fs::create_dir_all(&memory_dir)?;

    let mut saved_cfg = cfg;
    saved_cfg.name = clean_name.clone();

    let cfg_path = root_dir.join("config.toml");
    let toml_str = toml::to_string_pretty(&saved_cfg)
        .map_err(|e| AzezError::Config(format!("Failed to serialize instance config: {e}")))?;
    std::fs::write(&cfg_path, toml_str)?;

    let (disk_bytes, file_count) = dir_usage(&root_dir);
    Ok(NamedInstanceSummary {
        name: clean_name,
        root_dir,
        vfs_dir,
        memory_dir,
        disk_bytes,
        file_count,
        config: saved_cfg,
    })
}

/// Lists all saved `@<name>` persistent instances on disk with their disk footprint & config.
pub fn list_named_instances() -> Vec<NamedInstanceSummary> {
    let root = named_instances_root();
    let Ok(entries) = std::fs::read_dir(&root) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let cfg_path = dir.join("config.toml");
        if !cfg_path.exists() {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&cfg_path) {
            if let Ok(cfg) = toml::from_str::<NamedInstanceConfig>(&raw) {
                let (disk_bytes, file_count) = dir_usage(&dir);
                out.push(NamedInstanceSummary {
                    name: cfg.name.clone(),
                    vfs_dir: dir.join("vfs"),
                    memory_dir: dir.join("memory"),
                    root_dir: dir,
                    disk_bytes,
                    file_count,
                    config: cfg,
                });
            }
        }
    }
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

/// Inspects `@<name>`, returning its summary and all files stored inside its persistent silo.
pub fn inspect_named_instance(name: &str) -> Result<(NamedInstanceSummary, Vec<(PathBuf, u64)>)> {
    let clean = normalize_instance_name(name);
    let dir = named_instance_dir(&clean);
    let cfg_path = dir.join("config.toml");
    if !cfg_path.exists() {
        return Err(AzezError::Config(format!(
            "Named instance '@{clean}' not found under {}",
            dir.display()
        )));
    }
    let raw = std::fs::read_to_string(&cfg_path)?;
    let cfg: NamedInstanceConfig = toml::from_str(&raw)
        .map_err(|e| AzezError::Config(format!("Invalid config.toml for '@{clean}': {e}")))?;

    let mut files = Vec::new();
    let mut disk_bytes = 0u64;
    for entry in WalkDir::new(&dir).into_iter().flatten() {
        if entry.file_type().is_file() {
            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            disk_bytes = disk_bytes.saturating_add(sz);
            if let Ok(rel) = entry.path().strip_prefix(&dir) {
                files.push((rel.to_path_buf(), sz));
            }
        }
    }

    let summary = NamedInstanceSummary {
        name: cfg.name.clone(),
        vfs_dir: dir.join("vfs"),
        memory_dir: dir.join("memory"),
        root_dir: dir,
        disk_bytes,
        file_count: files.len(),
        config: cfg,
    };
    Ok((summary, files))
}

/// Creates a timestamped snapshot backup of `@<name>`'s persistent memory & VFS under
/// `%LOCALAPPDATA%\AzezDefender\snapshots\<name>-<timestamp>\`.
pub fn snapshot_named_instance(name: &str) -> Result<PathBuf> {
    let clean = normalize_instance_name(name);
    let src = named_instance_dir(&clean);
    if !src.exists() {
        return Err(AzezError::Config(format!(
            "Named instance '@{clean}' does not exist"
        )));
    }
    let ts = Utc::now().format("%Y%m%d-%H%M%S");
    let dst = dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("AzezDefender")
        .join("snapshots")
        .join(format!("{clean}-{ts}"));
    std::fs::create_dir_all(&dst)?;

    for entry in WalkDir::new(&src).into_iter().flatten() {
        let Ok(rel) = entry.path().strip_prefix(&src) else {
            continue;
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            let _ = std::fs::create_dir_all(&target);
        } else if entry.file_type().is_file() {
            if let Some(p) = target.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            let _ = std::fs::copy(entry.path(), &target);
        }
    }
    Ok(dst)
}

/// Wipes all saved state & memory for `@<name>` cleanly back to zero.
pub fn wipe_named_instance(name: &str) -> Result<()> {
    let clean = normalize_instance_name(name);
    let dir = named_instance_dir(&clean);
    if dir.exists() {
        crate::vfs::unlink_user_folder_links(&dir);
        std::fs::remove_dir_all(&dir)?;
    }
    Ok(())
}

fn dir_usage(dir: &Path) -> (u64, usize) {
    let mut bytes = 0u64;
    let mut count = 0usize;
    for entry in WalkDir::new(dir).into_iter().flatten() {
        if entry.file_type().is_file() {
            bytes = bytes.saturating_add(entry.metadata().map(|m| m.len()).unwrap_or(0));
            count += 1;
        }
    }
    (bytes, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_at_instance_names() {
        assert_eq!(normalize_instance_name("@researcher"), "researcher");
        assert_eq!(normalize_instance_name("@quant-bot"), "quant-bot");
        assert_eq!(normalize_instance_name("  @Alt Account  "), "Alt_Account");
    }
}
