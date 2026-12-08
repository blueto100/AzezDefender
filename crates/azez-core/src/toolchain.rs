//! Read-Only Toolchain auto-detection for Python, Node.js, Bun, Git, Rust/Cargo, and UV.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Supported developer runtimes that can be mounted Read & Execute ONLY inside the AppContainer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolchainKind {
    Python,
    Node,
    Bun,
    Git,
    Rust,
    Uv,
}

impl ToolchainKind {
    pub fn all() -> &'static [Self] {
        &[
            Self::Python,
            Self::Node,
            Self::Bun,
            Self::Git,
            Self::Rust,
            Self::Uv,
        ]
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Python => "Python",
            Self::Node => "Node.js",
            Self::Bun => "Bun",
            Self::Git => "Git",
            Self::Rust => "Rust / Cargo",
            Self::Uv => "UV",
        }
    }

    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "python" | "py" | "python3" => Some(Self::Python),
            "node" | "nodejs" | "npm" => Some(Self::Node),
            "bun" => Some(Self::Bun),
            "git" => Some(Self::Git),
            "rust" | "cargo" | "rustc" => Some(Self::Rust),
            "uv" => Some(Self::Uv),
            _ => None,
        }
    }
}

impl std::fmt::Display for ToolchainKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.label())
    }
}

/// Detected toolchain installation info.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedToolchain {
    pub kind: ToolchainKind,
    pub binary_path: Option<PathBuf>,
    pub mount_roots: Vec<PathBuf>,
}

/// Auto-detects the installation roots for a specific toolchain on Windows.
pub fn detect_toolchain(kind: ToolchainKind) -> DetectedToolchain {
    let exe_names: &[&str] = match kind {
        ToolchainKind::Python => &["python.exe", "python3.exe"],
        ToolchainKind::Node => &["node.exe"],
        ToolchainKind::Bun => &["bun.exe"],
        ToolchainKind::Git => &["git.exe"],
        ToolchainKind::Rust => &["cargo.exe", "rustc.exe"],
        ToolchainKind::Uv => &["uv.exe"],
    };

    let mut binary_path = None;
    let mut roots = BTreeSet::new();

    for exe in exe_names {
        if let Some(found) = where_exe(exe) {
            if binary_path.is_none() {
                binary_path = Some(found.clone());
            }
            if let Some(root) = derive_toolchain_root(kind, &found) {
                if root.exists() {
                    roots.insert(root);
                }
            }
        }
    }

    // Add well-known secondary roots (e.g., rustup toolchains dir for Rust, npm global prefix for Node).
    if kind == ToolchainKind::Rust {
        if let Some(home) = dirs::home_dir() {
            let rustup = home.join(".rustup");
            let cargo = home.join(".cargo");
            if rustup.exists() {
                roots.insert(rustup);
            }
            if cargo.exists() {
                roots.insert(cargo);
            }
        }
    } else if kind == ToolchainKind::Node {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let npm = PathBuf::from(appdata).join("npm");
            if npm.exists() {
                roots.insert(npm);
            }
        }
    }

    DetectedToolchain {
        kind,
        binary_path,
        mount_roots: roots.into_iter().collect(),
    }
}

/// Detects all requested toolchains and returns unique mount directories.
pub fn collect_toolchain_roots(kinds: &[ToolchainKind]) -> Vec<PathBuf> {
    let mut roots = BTreeSet::new();
    for &kind in kinds {
        let detected = detect_toolchain(kind);
        for root in detected.mount_roots {
            roots.insert(root);
        }
    }
    roots.into_iter().collect()
}

fn where_exe(exe: &str) -> Option<PathBuf> {
    let output = Command::new("where.exe").arg(exe).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        // Skip WindowsApps stub aliases for python.exe when real python exists
        .find(|l| !l.to_lowercase().contains("\\windowsapps\\"))
        .or_else(|| stdout.lines().next().map(str::trim))
        .map(PathBuf::from)
}

fn derive_toolchain_root(kind: ToolchainKind, exe_path: &Path) -> Option<PathBuf> {
    let parent = exe_path.parent()?;
    match kind {
        // Git typically lives in `C:\Program Files\Git\cmd\git.exe` -> mount `C:\Program Files\Git`
        ToolchainKind::Git => {
            let name = parent.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.eq_ignore_ascii_case("cmd") || name.eq_ignore_ascii_case("bin") {
                parent.parent().map(PathBuf::from)
            } else {
                Some(parent.to_path_buf())
            }
        }
        // Cargo/rustc live in `...\.cargo\bin\cargo.exe` -> mount `...\.cargo`
        ToolchainKind::Rust => {
            let name = parent.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.eq_ignore_ascii_case("bin") {
                parent.parent().map(PathBuf::from)
            } else {
                Some(parent.to_path_buf())
            }
        }
        _ => Some(parent.to_path_buf()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_toolchain_names() {
        assert_eq!(
            ToolchainKind::from_str_loose("py"),
            Some(ToolchainKind::Python)
        );
        assert_eq!(
            ToolchainKind::from_str_loose("NodeJS"),
            Some(ToolchainKind::Node)
        );
        assert_eq!(
            ToolchainKind::from_str_loose("cargo"),
            Some(ToolchainKind::Rust)
        );
        assert_eq!(ToolchainKind::from_str_loose("unknown"), None);
    }
}
