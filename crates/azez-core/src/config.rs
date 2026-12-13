//! Sandbox configuration, TOML profiles, and RAM/resource parsing.

use crate::dwm_border::BorderColor;
use crate::error::{AzezError, Result};
use crate::toolchain::ToolchainKind;
use azez_firewall::NetworkMode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Target filesystem scope granted to the sandboxed agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TargetScope {
    /// Surgical lock to a single file (ancestors get `FILE_TRAVERSE` only).
    SingleFile(PathBuf),
    /// Directory lock to a specific workspace folder.
    Directory(PathBuf),
}

impl TargetScope {
    pub fn path(&self) -> &Path {
        match self {
            Self::SingleFile(p) | Self::Directory(p) => p,
        }
    }

    pub fn is_single_file(&self) -> bool {
        matches!(self, Self::SingleFile(_))
    }
}

/// Full configuration for launching an isolated AI agent session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// Target file or directory scope.
    pub target: TargetScope,
    /// Executable or script to launch (e.g., `python`, `claude`, `cmd.exe`).
    pub command: String,
    /// Arguments passed to `command`.
    pub args: Vec<String>,
    /// Enable Copy-on-Write staging in `.azez/staging/<session_id>/`.
    pub shadow_mode: bool,
    /// Network isolation mode.
    pub network_mode: NetworkMode,
    /// Optional custom domain allowlist (defaults to `DEFAULT_AI_ALLOWLIST` if empty).
    pub allowlist_domains: Vec<String>,
    /// Toolchains mounted Read & Execute ONLY.
    pub toolchains: Vec<ToolchainKind>,
    /// Maximum RAM ceiling in megabytes enforced via Job Object.
    pub max_ram_mb: Option<u64>,
    /// Hard CPU rate cap (1-100%) enforced via Job Object.
    pub cpu_rate_percent: Option<u32>,
    /// Apply `PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON`.
    /// Should be `false` for JIT runtimes (Node.js/V8, Python with ctypes/JIT, Bun).
    pub prohibit_dynamic_code: bool,
    /// Apply `PROCESS_CREATION_MITIGATION_POLICY_CHILD_PROCESS_RESTRICTED`.
    pub block_child_processes: bool,
    /// Plant canary decoy credential files and monitor for access.
    pub honeypot_enabled: bool,
    /// Immediately terminate (true) or freeze/suspend (false) on honeypot tripwire.
    pub honeypot_auto_kill: bool,
    /// Extra environment variables explicitly injected into the ephemeral session.
    pub extra_env: BTreeMap<String, String>,
    /// Optional profile name for logging/display.
    pub profile_name: Option<String>,
    /// Persistent AppContainer profile name (used by Blind Multi-Instance Cloning).
    #[serde(default)]
    pub persistent_profile_name: Option<String>,
    /// Persistent VFS vault root (used by Blind Multi-Instance Cloning).
    #[serde(default)]
    pub persistent_vfs_root: Option<PathBuf>,
    /// Extra directories mounted Read & Execute ONLY (e.g., cloned app install dir).
    #[serde(default)]
    pub readonly_mounts: Vec<PathBuf>,
    /// Optional Windows 11 DWM border color for top-level windows owned by this sandbox.
    #[serde(default)]
    pub border_color: Option<BorderColor>,
    /// Apply maximum Malware Detonation mitigations (NO_REMOTE, NO_LOW_LABEL, FONT_DISABLE).
    #[serde(default)]
    pub detonation_hardening: bool,
    /// Block Win32k GUI syscalls (`WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON`) for CLI binaries.
    #[serde(default)]
    pub disallow_win32k: bool,
    /// Optional `PROC_THREAD_ATTRIBUTE_BNO_ISOLATION` prefix for isolated `\BaseNamedObjects\`.
    #[serde(default)]
    pub bno_isolation_prefix: Option<String>,
    /// Hardware Shield: grant `webcam` device capability SID (default `false` — stripped!).
    #[serde(default)]
    pub allow_webcam: bool,
    /// Hardware Shield: grant `microphone` device capability SID (default `false` — stripped!).
    #[serde(default)]
    pub allow_microphone: bool,
    /// Hardware Shield: grant `location` (GPS) device capability SID (default `false` — stripped!).
    #[serde(default)]
    pub allow_location: bool,
    /// Use Win32 AppContainer kernel isolation (default `true`).
    /// Set to `false` for Blind Multi-Instance Desktop GUI Cloning so native Win32
    /// `PROC_THREAD_ATTRIBUTE_BNO_ISOLATION` isolates mutex/object namespaces without
    /// breaking DirectX/GPU/Electron/Chromium GUI window creation.
    #[serde(default = "default_true_cfg")]
    pub use_appcontainer: bool,
    /// Apply Job Object UIPI / Clipboard restrictions (default `true`; `false` for desktop app clones).
    #[serde(default = "default_true_cfg")]
    pub uipi_restrict: bool,
    /// Optional explicit working directory override (e.g. cloned app's install folder for DLL loading).
    #[serde(default)]
    pub working_dir_override: Option<PathBuf>,
    /// Allow localhost loopback (`127.0.0.1`) connections (default `false` — blocked by AppContainer!).
    #[serde(default)]
    pub allow_localhost_loopback: bool,
    /// Optional log file path for piped child stdio capture (`stdout` + `stderr` streamed
    /// continuously, `stdin` kept open for interactive `send_stdin` follow-ups, `CREATE_NO_WINDOW`).
    #[serde(default)]
    pub capture_output_log: Option<PathBuf>,
    /// Optional additional directories granted Read/Write access (e.g., Git `.git` common dir for worktrees).
    #[serde(default)]
    pub rw_extra_dirs: Vec<PathBuf>,
}

fn default_true_cfg() -> bool {
    true
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            target: TargetScope::Directory(PathBuf::from(".")),
            command: "cmd.exe".to_string(),
            args: Vec::new(),
            shadow_mode: false,
            network_mode: NetworkMode::None,
            allowlist_domains: Vec::new(),
            toolchains: Vec::new(),
            max_ram_mb: Some(2048),
            cpu_rate_percent: Some(80),
            prohibit_dynamic_code: false,
            block_child_processes: false,
            honeypot_enabled: true,
            honeypot_auto_kill: false,
            extra_env: BTreeMap::new(),
            profile_name: None,
            persistent_profile_name: None,
            persistent_vfs_root: None,
            readonly_mounts: Vec::new(),
            border_color: None,
            detonation_hardening: false,
            disallow_win32k: false,
            bno_isolation_prefix: None,
            allow_webcam: false,
            allow_microphone: false,
            allow_location: false,
            use_appcontainer: true,
            uipi_restrict: true,
            working_dir_override: None,
            allow_localhost_loopback: false,
            capture_output_log: None,
            rw_extra_dirs: Vec::new(),
        }
    }
}

/// Reusable TOML profile template stored in `profiles/*.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxProfile {
    pub name: String,
    pub description: String,
    pub default_command: String,
    #[serde(default)]
    pub default_args: Vec<String>,
    #[serde(default)]
    pub shadow_mode: bool,
    #[serde(default)]
    pub network_mode: NetworkMode,
    #[serde(default)]
    pub allowlist_domains: Vec<String>,
    #[serde(default)]
    pub toolchains: Vec<ToolchainKind>,
    pub max_ram_mb: Option<u64>,
    pub cpu_rate_percent: Option<u32>,
    #[serde(default)]
    pub prohibit_dynamic_code: bool,
    #[serde(default)]
    pub block_child_processes: bool,
    #[serde(default = "default_true")]
    pub honeypot_enabled: bool,
    #[serde(default)]
    pub honeypot_auto_kill: bool,
}

fn default_true() -> bool {
    true
}

impl SandboxProfile {
    /// Converts this profile into a `SandboxConfig` for a specific target scope.
    pub fn into_config(
        self,
        target: TargetScope,
        override_command: Option<String>,
        override_args: Option<Vec<String>>,
    ) -> SandboxConfig {
        SandboxConfig {
            target,
            command: override_command.unwrap_or(self.default_command),
            args: override_args.unwrap_or(self.default_args),
            shadow_mode: self.shadow_mode,
            network_mode: self.network_mode,
            allowlist_domains: self.allowlist_domains,
            toolchains: self.toolchains,
            max_ram_mb: self.max_ram_mb,
            cpu_rate_percent: self.cpu_rate_percent,
            prohibit_dynamic_code: self.prohibit_dynamic_code,
            block_child_processes: self.block_child_processes,
            honeypot_enabled: self.honeypot_enabled,
            honeypot_auto_kill: self.honeypot_auto_kill,
            extra_env: BTreeMap::new(),
            profile_name: Some(self.name),
            persistent_profile_name: None,
            persistent_vfs_root: None,
            readonly_mounts: Vec::new(),
            border_color: None,
            detonation_hardening: false,
            disallow_win32k: false,
            bno_isolation_prefix: None,
            allow_webcam: false,
            allow_microphone: false,
            allow_location: false,
            use_appcontainer: true,
            uipi_restrict: true,
            working_dir_override: None,
            allow_localhost_loopback: false,
            capture_output_log: None,
            rw_extra_dirs: Vec::new(),
        }
    }

    /// Loads a profile from a `.toml` file on disk.
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            AzezError::Config(format!("Cannot read profile {}: {e}", path.display()))
        })?;
        toml::from_str(&raw)
            .map_err(|e| AzezError::Config(format!("Invalid TOML in {}: {e}", path.display())))
    }
}

/// Returns built-in SOTA profiles (embedded so CLI/GUI always work standalone even without `./profiles/`).
pub fn builtin_profiles() -> Vec<SandboxProfile> {
    vec![
        SandboxProfile {
            name: "claude-code".to_string(),
            description: "Anthropic Claude Code CLI with Shadow CoW rollback, AI API allowlist, Node/Git toolchains, 4GB RAM cap, and active honeypots.".to_string(),
            default_command: "claude".to_string(),
            default_args: Vec::new(),
            shadow_mode: true,
            network_mode: NetworkMode::Allowlist,
            allowlist_domains: vec![
                "api.anthropic.com".to_string(),
                "anthropic.com".to_string(),
                "github.com".to_string(),
                "registry.npmjs.org".to_string(),
            ],
            toolchains: vec![ToolchainKind::Node, ToolchainKind::Git, ToolchainKind::Python],
            max_ram_mb: Some(4096),
            cpu_rate_percent: Some(85),
            prohibit_dynamic_code: false,
            block_child_processes: false,
            honeypot_enabled: true,
            honeypot_auto_kill: false,
        },
        SandboxProfile {
            name: "codex".to_string(),
            description: "OpenAI Codex CLI in Shadow Copy-on-Write mode with OpenAI API allowlist, Node/Git/Python toolchains, and honeypot tripwires.".to_string(),
            default_command: "codex".to_string(),
            default_args: Vec::new(),
            shadow_mode: true,
            network_mode: NetworkMode::Allowlist,
            allowlist_domains: vec![
                "api.openai.com".to_string(),
                "openai.com".to_string(),
                "github.com".to_string(),
                "registry.npmjs.org".to_string(),
                "pypi.org".to_string(),
            ],
            toolchains: vec![ToolchainKind::Node, ToolchainKind::Git, ToolchainKind::Python],
            max_ram_mb: Some(4096),
            cpu_rate_percent: Some(85),
            prohibit_dynamic_code: false,
            block_child_processes: false,
            honeypot_enabled: true,
            honeypot_auto_kill: false,
        },
        SandboxProfile {
            name: "untrusted-python".to_string(),
            description: "Zero-network, strict air-gapped Python script execution with 1GB RAM cap, 50% CPU limit, child process blocking, and auto-kill honeypots.".to_string(),
            default_command: "python".to_string(),
            default_args: Vec::new(),
            shadow_mode: true,
            network_mode: NetworkMode::None,
            allowlist_domains: Vec::new(),
            toolchains: vec![ToolchainKind::Python, ToolchainKind::Uv],
            max_ram_mb: Some(1024),
            cpu_rate_percent: Some(50),
            prohibit_dynamic_code: false,
            block_child_processes: true,
            honeypot_enabled: true,
            honeypot_auto_kill: true,
        },
        SandboxProfile {
            name: "mcp-server".to_string(),
            description: "Local Model Context Protocol (MCP) server with monitored network, Node/Python toolchains, 2GB RAM ceiling, and credential vault isolation.".to_string(),
            default_command: "node".to_string(),
            default_args: Vec::new(),
            shadow_mode: false,
            network_mode: NetworkMode::FullMonitored,
            allowlist_domains: Vec::new(),
            toolchains: vec![ToolchainKind::Node, ToolchainKind::Python, ToolchainKind::Uv],
            max_ram_mb: Some(2048),
            cpu_rate_percent: Some(75),
            prohibit_dynamic_code: false,
            block_child_processes: false,
            honeypot_enabled: true,
            honeypot_auto_kill: false,
        },
    ]
}

/// Resolves a profile by file path, `./profiles/<name>.toml`, or built-in name.
pub fn resolve_profile(name_or_path: &str) -> Result<SandboxProfile> {
    let as_path = PathBuf::from(name_or_path);
    if as_path.exists() {
        return SandboxProfile::from_file(&as_path);
    }

    let local_profile = PathBuf::from("profiles").join(format!("{name_or_path}.toml"));
    if local_profile.exists() {
        return SandboxProfile::from_file(&local_profile);
    }

    builtin_profiles()
        .into_iter()
        .find(|p| p.name.eq_ignore_ascii_case(name_or_path))
        .ok_or_else(|| AzezError::Config(format!("Unknown profile '{name_or_path}'")))
}

/// Parses human-friendly RAM sizes like `4096M`, `2G`, `512MB`, or plain megabytes `2048`.
pub fn parse_ram_mb(input: &str) -> Result<u64> {
    let s = input.trim().to_uppercase();
    if let Some(num) = s.strip_suffix("GB").or_else(|| s.strip_suffix('G')) {
        let g: u64 = num
            .trim()
            .parse()
            .map_err(|_| AzezError::Config(format!("Invalid RAM size: '{input}'")))?;
        return Ok(g.saturating_mul(1024));
    }
    if let Some(num) = s.strip_suffix("MB").or_else(|| s.strip_suffix('M')) {
        let m: u64 = num
            .trim()
            .parse()
            .map_err(|_| AzezError::Config(format!("Invalid RAM size: '{input}'")))?;
        return Ok(m);
    }
    s.parse::<u64>()
        .map_err(|_| AzezError::Config(format!("Invalid RAM size: '{input}'")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ram_sizes() {
        assert_eq!(parse_ram_mb("4096M").unwrap(), 4096);
        assert_eq!(parse_ram_mb("2G").unwrap(), 2048);
        assert_eq!(parse_ram_mb("512MB").unwrap(), 512);
        assert_eq!(parse_ram_mb("1024").unwrap(), 1024);
        assert!(parse_ram_mb("abc").is_err());
    }

    #[test]
    fn resolves_builtin_profiles() {
        let p = resolve_profile("claude-code").unwrap();
        assert_eq!(p.name, "claude-code");
        assert!(p.shadow_mode);
        assert_eq!(p.network_mode, NetworkMode::Allowlist);
    }
}
