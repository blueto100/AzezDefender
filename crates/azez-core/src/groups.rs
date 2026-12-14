//! Persistent multi-instance launch groups (`%LOCALAPPDATA%\AzezDefender\groups.json`).
//!
//! Lets users save a set of cloned/sandboxed instances (e.g., 4 Freebuff profiles) along with
//! their exact screen positions, border colors, and isolation settings, then launch and
//! auto-balance the entire group with a single click.

use crate::dwm_border::BorderColor;
use crate::error::{AzezError, Result};
use crate::gui_bridge::WindowRect;
use crate::persona::{CloneIsolationMode, GeoRegion};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceGroupMember {
    pub instance_name: String,
    pub app_path: PathBuf,
    pub border_color: BorderColor,
    #[serde(default)]
    pub isolation_mode: CloneIsolationMode,
    #[serde(default)]
    pub region: GeoRegion,
    #[serde(default)]
    pub shared_dir: Option<PathBuf>,
    #[serde(default)]
    pub saved_rect: Option<WindowRect>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceGroup {
    pub name: String,
    #[serde(default = "default_true")]
    pub auto_balance: bool,
    pub members: Vec<InstanceGroupMember>,
}

fn default_true() -> bool {
    true
}

pub fn groups_file_path() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("AzezDefender")
        .join("groups.json")
}

pub fn load_groups() -> Vec<InstanceGroup> {
    let p = groups_file_path();
    let Ok(raw) = std::fs::read_to_string(&p) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_groups(groups: &[InstanceGroup]) -> Result<()> {
    let p = groups_file_path();
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json =
        serde_json::to_string_pretty(groups).map_err(|e| AzezError::Config(e.to_string()))?;
    std::fs::write(&p, json)?;
    Ok(())
}

pub fn upsert_group(group: InstanceGroup) -> Result<Vec<InstanceGroup>> {
    let mut groups = load_groups();
    if let Some(existing) = groups
        .iter_mut()
        .find(|g| g.name.eq_ignore_ascii_case(&group.name))
    {
        *existing = group;
    } else {
        groups.push(group);
    }
    save_groups(&groups)?;
    Ok(groups)
}

pub fn delete_group(name: &str) -> Result<Vec<InstanceGroup>> {
    let mut groups = load_groups();
    groups.retain(|g| !g.name.eq_ignore_ascii_case(name));
    save_groups(&groups)?;
    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_roundtrips_json_with_window_rects() {
        let g = InstanceGroup {
            name: "4x Freebuff".to_string(),
            auto_balance: true,
            members: vec![InstanceGroupMember {
                instance_name: "Agent_1".to_string(),
                app_path: PathBuf::from("Freebuff.exe"),
                border_color: BorderColor::Purple,
                isolation_mode: CloneIsolationMode::FullSandbox,
                region: GeoRegion::UsTexas,
                shared_dir: None,
                saved_rect: Some(WindowRect {
                    x: 100,
                    y: 50,
                    width: 900,
                    height: 600,
                }),
            }],
        };
        let s = serde_json::to_string(&g).unwrap();
        let back: InstanceGroup = serde_json::from_str(&s).unwrap();
        assert_eq!(back.name, "4x Freebuff");
        assert_eq!(back.members[0].border_color, BorderColor::Purple);
        assert_eq!(back.members[0].saved_rect.unwrap().x, 100);
    }
}
