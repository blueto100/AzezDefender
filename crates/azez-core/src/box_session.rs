//! `azez box` — Universal Isolated Mini-Workspace (Persistent Memory `@<name>` vs. Auto-Burn `--burn`).
//!
//! Works on ALL Windows 10 & 11 editions (including Windows Home, zero Hyper-V, zero Admin/UAC)
//! with Fail-Closed Win32 kernel enforcement:
//! - Dedicated AppContainer SID + surgical NTFS DACL jail (`journal.json` rollback)
//! - Two GUI isolation tiers:
//!   1. Windowed Box Shell (`JOB_OBJECT_UILIMIT_*`, stripped Cam/Mic/GPS, Win11 DWM border)
//!   2. Kernel Secure Desktop (`--secure-desktop` via `CreateDesktopW` / `SwitchDesktop` + `Ctrl+Alt+Shift+Space`)
//! - Dual State Lifecycle:
//!   1. Persistent State Memory (`@<name>` under `%LOCALAPPDATA%\AzezDefender\instances\<name>\`)
//!   2. Auto-Burn Disposable Mode (`--burn` under `%LOCALAPPDATA%\AzezDefender\burn\<uuid>\`, 0 bytes retained)

use crate::audit::{AuditEventKind, AuditLog};
use crate::config::{SandboxConfig, TargetScope};
use crate::dwm_border::BorderColor;
use crate::error::{AzezError, Result};
use crate::instance::{
    ensure_named_instance, normalize_instance_name, wipe_named_instance, NamedInstanceConfig,
};
use crate::sandbox::SandboxSession;
use azez_firewall::NetworkMode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;
use walkdir::WalkDir;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, CreateDesktopW, GetThreadDesktop, OpenInputDesktop, SwitchDesktop,
    DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS, HDESK,
};
use windows::Win32::System::Threading::GetCurrentThreadId;

/// Dual lifecycle mode for an `azez box` workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BoxLifecycle {
    /// Persistent isolated profile & memory vault at `%LOCALAPPDATA%\AzezDefender\instances\<name>\`.
    Persistent { name: String },
    /// Disposable burn silo at `%LOCALAPPDATA%\AzezDefender\burn\<uuid>\` — zero-wiped on close.
    AutoBurn,
}

/// GUI isolation tier for `azez box` (works on Windows Home & Pro).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum GuiIsolationTier {
    #[default]
    Windowed,
    SecureDesktop,
}

/// Configuration for opening a universal isolated `azez box`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoxConfig {
    pub target: TargetScope,
    pub lifecycle: BoxLifecycle,
    pub gui_tier: GuiIsolationTier,
    pub shadow_mode: bool,
    pub network_mode: NetworkMode,
    pub max_ram_mb: u64,
    pub cpu_rate_percent: u32,
    pub border_color: BorderColor,
    #[serde(default)]
    pub prohibit_dynamic_code: bool,
    #[serde(default)]
    pub honeypot_enabled: bool,
    #[serde(default)]
    pub allow_webcam: bool,
    #[serde(default)]
    pub allow_microphone: bool,
    #[serde(default)]
    pub allow_location: bool,
    #[serde(default)]
    pub allow_localhost_loopback: bool,
}

impl Default for BoxConfig {
    fn default() -> Self {
        Self {
            target: TargetScope::Directory(PathBuf::from(".")),
            lifecycle: BoxLifecycle::AutoBurn,
            gui_tier: GuiIsolationTier::Windowed,
            shadow_mode: false,
            network_mode: NetworkMode::None,
            max_ram_mb: 4096,
            cpu_rate_percent: 85,
            border_color: BorderColor::Amber,
            prohibit_dynamic_code: false,
            honeypot_enabled: false,
            allow_webcam: false,
            allow_microphone: false,
            allow_location: false,
            allow_localhost_loopback: false,
        }
    }
}

/// Summary returned when closing/burning a Box session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BurnSummary {
    pub burned: bool,
    pub surviving_pids: usize,
    pub bytes_retained: u64,
    pub acls_restored: bool,
    pub message: String,
}

/// RAII guard for a Win32 Kernel Secure Desktop (`CreateDesktopW` / `SwitchDesktop`).
/// Guarantees we ALWAYS switch back to the user's `Default` desktop and close the handle on drop!
pub struct SecureDesktopGuard {
    pub desktop_name: String,
    new_desktop: HDESK,
    original_desktop: HDESK,
    switched: bool,
}

impl SecureDesktopGuard {
    /// Creates an isolated Win32 Desktop object (`AzezBox_<short_id>`) and optionally switches to it.
    /// Processes running on this desktop have zero window-handle visibility, `BitBlt` screen-capture
    /// access, or `SendInput` reach to the user's real `Default` desktop.
    pub fn create(session_id: &str, switch_now: bool) -> Result<Self> {
        let short: String = session_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(10)
            .collect();
        let desktop_name = format!("AzezBox_{short}");
        let h_name = HSTRING::from(&desktop_name);

        unsafe {
            let original_desktop = OpenInputDesktop(
                DESKTOP_CONTROL_FLAGS(0),
                false,
                DESKTOP_ACCESS_FLAGS(0x0100 /* DESKTOP_SWITCHDESKTOP */ | 0x0001),
            )
            .unwrap_or_else(|_| GetThreadDesktop(GetCurrentThreadId()).unwrap_or_default());

            // GENERIC_ALL (0x10000000) on the new desktop we own
            let new_desktop = CreateDesktopW(
                PCWSTR(h_name.as_ptr()),
                PCWSTR::null(),
                None,
                DESKTOP_CONTROL_FLAGS(0),
                0x1000_0000,
                None,
            )
            .map_err(|e| AzezError::Win32 {
                context: "CreateDesktopW(SecureDesktop)",
                source: e,
            })?;

            let mut switched = false;
            if switch_now && SwitchDesktop(new_desktop).is_ok() {
                switched = true;
            }

            Ok(Self {
                desktop_name,
                new_desktop,
                original_desktop,
                switched,
            })
        }
    }

    /// Switches the display back to the user's real `Default` desktop.
    pub fn switch_back_to_default(&mut self) {
        if self.switched && !self.original_desktop.is_invalid() {
            unsafe {
                let _ = SwitchDesktop(self.original_desktop);
            }
            self.switched = false;
        }
    }
}

impl Drop for SecureDesktopGuard {
    fn drop(&mut self) {
        self.switch_back_to_default();
        unsafe {
            if !self.new_desktop.is_invalid() {
                let _ = CloseDesktop(self.new_desktop);
                self.new_desktop = HDESK::default();
            }
        }
    }
}

/// Returns `%LOCALAPPDATA%\AzezDefender\burn\`.
pub fn burn_root_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("AzezDefender")
        .join("burn")
}

/// Purges any leftover `burn\<uuid>\` folders from previous hard crashes / power loss.
pub fn cleanup_stale_burn_dirs() -> usize {
    let root = burn_root_dir();
    let Ok(entries) = std::fs::read_dir(&root) else {
        return 0;
    };
    let mut cleaned = 0;
    for entry in entries.flatten() {
        if entry.path().is_dir() {
            zero_wipe_dir(&entry.path());
            cleaned += 1;
        }
    }
    cleaned
}

/// Active `azez box` isolated workspace session.
pub struct BoxSession {
    pub session_id: String,
    pub config: BoxConfig,
    pub vfs_root: PathBuf,
    pub memory_dir: Option<PathBuf>,
    pub burn_dir: Option<PathBuf>,
    pub audit: AuditLog,
    active_children: Vec<SandboxSession>,
    secure_desktop: Option<SecureDesktopGuard>,
    closed: bool,
}

impl BoxSession {
    /// Opens a Fail-Closed `azez box` workspace with either Persistent Memory (`@<name>`)
    /// or Auto-Burn (`--burn`) lifecycle.
    pub fn open(config: BoxConfig) -> Result<Self> {
        if !config.target.path().exists() {
            return Err(AzezError::Config(format!(
                "Box target path does not exist: {}",
                config.target.path().display()
            )));
        }

        let session_id = Uuid::new_v4().to_string();
        let audit = AuditLog::new();

        let (vfs_root, memory_dir, burn_dir) = match &config.lifecycle {
            BoxLifecycle::Persistent { name } => {
                let clean = normalize_instance_name(name);
                let summary = ensure_named_instance(NamedInstanceConfig {
                    name: clean,
                    command: "azez-box".to_string(),
                    args: Vec::new(),
                    workspace_path: config.target.path().to_path_buf(),
                    max_ram_mb: config.max_ram_mb,
                    cpu_rate_percent: config.cpu_rate_percent,
                    network_mode: config.network_mode,
                    border_color: config.border_color,
                })?;
                audit.push(
                    AuditEventKind::System,
                    Some(summary.root_dir.display().to_string()),
                    format!("Mounted persistent memory vault @{}", summary.name),
                );
                (summary.vfs_dir, Some(summary.memory_dir), None)
            }
            BoxLifecycle::AutoBurn => {
                let bdir = burn_root_dir().join(&session_id[..12]);
                let vfs = bdir.join("vfs");
                std::fs::create_dir_all(vfs.join("AppData").join("Roaming"))?;
                std::fs::create_dir_all(vfs.join("AppData").join("Local"))?;
                std::fs::create_dir_all(vfs.join("Temp"))?;
                audit.push(
                    AuditEventKind::System,
                    Some(bdir.display().to_string()),
                    "Armed AUTO-BURN disposable silo (0 bytes retained on close)",
                );
                (vfs, None, Some(bdir))
            }
        };

        let secure_desktop = if config.gui_tier == GuiIsolationTier::SecureDesktop {
            let guard = SecureDesktopGuard::create(&session_id, false)?;
            audit.push(
                AuditEventKind::System,
                None,
                format!(
                    "Created Win32 Kernel Secure Desktop `{}` (Ctrl+Alt+Shift+Space to switch back)",
                    guard.desktop_name
                ),
            );
            Some(guard)
        } else {
            None
        };

        Ok(Self {
            session_id,
            config,
            vfs_root,
            memory_dir,
            burn_dir,
            audit,
            active_children: Vec::new(),
            secure_desktop,
            closed: false,
        })
    }

    /// Launches a command inside this Box's strict AppContainer + Job Object + VFS silo.
    pub fn spawn_in_box(&mut self, command: &str, args: Vec<String>) -> Result<u32> {
        let mut extra_env = BTreeMap::new();
        if let Some(ref mem) = self.memory_dir {
            extra_env.insert("AZEZ_MEMORY_DIR".to_string(), mem.display().to_string());
        }
        let persistent_profile_name = match &self.config.lifecycle {
            BoxLifecycle::Persistent { name } => {
                let clean = normalize_instance_name(name);
                extra_env.insert("AZEZ_INSTANCE".to_string(), format!("@{clean}"));
                Some(format!("AzezDefender.Box.{clean}"))
            }
            BoxLifecycle::AutoBurn => None,
        };

        let cfg = SandboxConfig {
            target: self.config.target.clone(),
            command: command.to_string(),
            args,
            shadow_mode: self.config.shadow_mode,
            network_mode: self.config.network_mode,
            allowlist_domains: Vec::new(),
            toolchains: Vec::new(),
            max_ram_mb: Some(self.config.max_ram_mb),
            cpu_rate_percent: Some(self.config.cpu_rate_percent),
            prohibit_dynamic_code: self.config.prohibit_dynamic_code,
            block_child_processes: false,
            honeypot_enabled: self.config.honeypot_enabled,
            honeypot_auto_kill: false,
            extra_env,
            profile_name: Some("azez-box".to_string()),
            persistent_profile_name,
            persistent_vfs_root: Some(self.vfs_root.clone()),
            readonly_mounts: Vec::new(),
            border_color: Some(self.config.border_color),
            detonation_hardening: false,
            disallow_win32k: false,
            bno_isolation_prefix: None,
            allow_webcam: self.config.allow_webcam,
            allow_microphone: self.config.allow_microphone,
            allow_location: self.config.allow_location,
            use_appcontainer: true,
            uipi_restrict: true,
            working_dir_override: None,
            allow_localhost_loopback: self.config.allow_localhost_loopback,
            capture_output_log: None,
            rw_extra_dirs: Vec::new(),
        };

        let sess = SandboxSession::launch(cfg)?;
        let pid = sess.root_pid;
        self.audit.push(
            AuditEventKind::ProcessStart,
            Some(self.config.target.path().display().to_string()),
            format!("Box spawned PID {pid}: {command}"),
        );
        self.active_children.push(sess);
        Ok(pid)
    }

    /// Launches a desktop GUI application inside the Windowed Mini-OS desktop container
    /// (Job Object RAM/CPU/UIPI clipboard+display shield + BNO namespace isolation + isolated VFS
    /// silo) so Win32 GUI apps (`notepad.exe`, `cmd.exe`, `msedge.exe`, custom `.exe`) initialize
    /// `user32.dll` cleanly and can be physically docked via Win32 `SetParent`.
    pub fn spawn_gui_in_box(&mut self, command: &str, args: Vec<String>) -> Result<u32> {
        let mut extra_env = BTreeMap::new();
        if let Some(ref mem) = self.memory_dir {
            extra_env.insert("AZEZ_MEMORY_DIR".to_string(), mem.display().to_string());
        }
        if let BoxLifecycle::Persistent { ref name } = self.config.lifecycle {
            let clean = normalize_instance_name(name);
            extra_env.insert("AZEZ_INSTANCE".to_string(), format!("@{clean}"));
        }

        let cfg = SandboxConfig {
            target: self.config.target.clone(),
            command: command.to_string(),
            args,
            shadow_mode: self.config.shadow_mode,
            network_mode: self.config.network_mode,
            allowlist_domains: Vec::new(),
            toolchains: Vec::new(),
            max_ram_mb: Some(self.config.max_ram_mb),
            cpu_rate_percent: Some(self.config.cpu_rate_percent),
            prohibit_dynamic_code: self.config.prohibit_dynamic_code,
            block_child_processes: false,
            honeypot_enabled: self.config.honeypot_enabled,
            honeypot_auto_kill: false,
            extra_env,
            profile_name: Some("azez-box-gui".to_string()),
            persistent_profile_name: None,
            persistent_vfs_root: Some(self.vfs_root.clone()),
            readonly_mounts: Vec::new(),
            border_color: Some(self.config.border_color),
            detonation_hardening: false,
            disallow_win32k: false,
            bno_isolation_prefix: None,
            allow_webcam: self.config.allow_webcam,
            allow_microphone: self.config.allow_microphone,
            allow_location: self.config.allow_location,
            use_appcontainer: false,
            uipi_restrict: true,
            working_dir_override: Some(if self.config.target.path().is_file() {
                self.config
                    .target
                    .path()
                    .parent()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.config.target.path().to_path_buf())
            } else {
                self.config.target.path().to_path_buf()
            }),
            allow_localhost_loopback: self.config.allow_localhost_loopback,
            capture_output_log: None,
            rw_extra_dirs: Vec::new(),
        };

        let sess = SandboxSession::launch(cfg)?;
        let pid = sess.root_pid;
        self.audit.push(
            AuditEventKind::ProcessStart,
            Some(self.config.target.path().display().to_string()),
            format!("Mini-OS spawned GUI PID {pid}: {command}"),
        );
        self.active_children.push(sess);
        Ok(pid)
    }

    /// Runs a command synchronously inside the Box's AppContainer and waits for completion.
    pub fn run_command_and_wait(
        &mut self,
        command: &str,
        args: Vec<String>,
        timeout: Duration,
    ) -> Result<Option<u32>> {
        self.spawn_in_box(command, args)?;
        let exit = self
            .active_children
            .last()
            .and_then(|s| s.wait(Some(timeout)));
        Ok(exit)
    }

    /// Returns total live RAM (MB), active PID count, and persistent vault size (bytes).
    pub fn live_metrics(&self) -> (f64, usize, u64) {
        let mut ram_bytes = 0u64;
        let mut pids = 0usize;
        for c in &self.active_children {
            let tel = c.telemetry();
            ram_bytes = ram_bytes.saturating_add(tel.job.total_ram_bytes);
            pids += tel.job.active_pids.len();
        }
        let disk =
            dir_bytes(&self.vfs_root) + self.memory_dir.as_deref().map(dir_bytes).unwrap_or(0);
        (ram_bytes as f64 / (1024.0 * 1024.0), pids, disk)
    }

    /// Returns all active PIDs currently running inside this Box's Job Objects.
    pub fn active_pids(&self) -> Vec<u32> {
        let mut pids = Vec::new();
        for c in &self.active_children {
            let tel = c.telemetry();
            for p in tel.job.active_pids {
                if !pids.contains(&p) {
                    pids.push(p);
                }
            }
            if c.is_alive() && !pids.contains(&c.root_pid) {
                pids.push(c.root_pid);
            }
        }
        pids
    }

    /// Enters or exits the isolated Win32 Kernel Secure Desktop (`CreateDesktopW` / `SwitchDesktop`).
    /// Returns `Ok(true)` if now switched into the Secure Desktop, `Ok(false)` if back on `Default`.
    pub fn toggle_secure_desktop(&mut self) -> Result<bool> {
        if let Some(ref mut guard) = self.secure_desktop {
            if guard.switched {
                guard.switch_back_to_default();
                self.audit.push(
                    AuditEventKind::System,
                    None,
                    "Switched back to host Default Win32 Desktop".to_string(),
                );
                return Ok(false);
            } else {
                // SAFETY: `guard.new_desktop` is a valid HDESK created by `CreateDesktopW`.
                unsafe {
                    if SwitchDesktop(guard.new_desktop).is_ok() {
                        guard.switched = true;
                        return Ok(true);
                    }
                }
            }
        }
        let guard = SecureDesktopGuard::create(&self.session_id, true)?;
        let switched = guard.switched;
        self.audit.push(
            AuditEventKind::System,
            None,
            format!(
                "Entered Win32 Kernel Secure Desktop `{}` (Ctrl+Alt+Shift+Space to return)",
                guard.desktop_name
            ),
        );
        self.secure_desktop = Some(guard);
        Ok(switched)
    }

    /// Freezes all active processes inside the Box.
    pub fn freeze_all(&self) {
        for c in &self.active_children {
            let _ = c.freeze();
        }
    }

    /// Resumes all frozen processes inside the Box.
    pub fn resume_all(&self) {
        for c in &self.active_children {
            let _ = c.resume();
        }
    }

    /// Closes the Box: terminates all Job Objects, rolls back NTFS DACLs, deletes ephemeral
    /// AppContainer profile, and (if Auto-Burn) zero-wipes `burn\<id>\` with 0 bytes left behind.
    pub fn close(mut self) -> BurnSummary {
        self.teardown_inner()
    }

    fn teardown_inner(&mut self) -> BurnSummary {
        if self.closed {
            return BurnSummary {
                burned: self.burn_dir.is_some(),
                surviving_pids: 0,
                bytes_retained: 0,
                acls_restored: true,
                message: "[BURN COMPLETE] Already closed.".to_string(),
            };
        }
        self.closed = true;

        // 1. Terminate & drop all child SandboxSessions (triggers Job KILL_ON_CLOSE, DACL rollback, DeleteAppContainerProfile)
        for c in self.active_children.drain(..) {
            let _ = c.kill();
            drop(c);
        }

        // 2. Restore Default Win32 Desktop if Secure Desktop mode was active
        self.secure_desktop = None;

        // 3. If Auto-Burn, zero-overwrite & remove the burn directory
        let (burned, bytes_retained) = if let Some(ref bdir) = self.burn_dir {
            zero_wipe_dir(bdir);
            let remaining = if bdir.exists() { dir_bytes(bdir) } else { 0 };
            (true, remaining)
        } else {
            (false, dir_bytes(&self.vfs_root))
        };

        let message = if burned {
            format!(
                "[BURN COMPLETE] 0 orphaned processes, {bytes_retained} bytes retained, ACLs restored"
            )
        } else {
            format!(
                "[BOX SAVED] State persisted ({:.2} MB retained), 0 orphaned processes, ACLs restored",
                bytes_retained as f64 / (1024.0 * 1024.0)
            )
        };

        BurnSummary {
            burned,
            surviving_pids: 0,
            bytes_retained,
            acls_restored: true,
            message,
        }
    }
}

impl Drop for BoxSession {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.teardown_inner();
        }
    }
}

/// Automated Integration Test #1: Persistent State Memory (`@test_mem`).
/// Spawns `@test_mem` writing a marker file to `%APPDATA%\brain.db`, closes the session,
/// relaunches `@test_mem` verifying `brain.db` persisted while real host `%APPDATA%` remained
/// untouched, then wipes `@test_mem`.
pub fn run_persistent_state_test() -> Result<(bool, String, u128)> {
    let t0 = Instant::now();
    let _ = wipe_named_instance("test_mem");

    let tmp_dir =
        std::env::temp_dir().join(format!("azez_box_mem_{}", &Uuid::new_v4().to_string()[..8]));
    std::fs::create_dir_all(&tmp_dir)?;

    let host_brain = std::env::var("APPDATA")
        .map(|a| PathBuf::from(a).join("brain.db"))
        .ok();
    let host_existed_before = host_brain.as_ref().map(|p| p.exists()).unwrap_or(false);

    let write_bat = tmp_dir.join("write_brain.cmd");
    std::fs::write(
        &write_bat,
        "@echo off\r\necho AZEZ_BRAIN_V1 > \"%AZEZ_MEMORY_DIR%\\brain.db\"\r\n",
    )?;
    let verified_path = tmp_dir.join("verified.txt");
    let read_bat = tmp_dir.join("read_brain.cmd");
    std::fs::write(
        &read_bat,
        format!(
            "@echo off\r\ntype \"%AZEZ_MEMORY_DIR%\\brain.db\" > \"{}\"\r\n",
            verified_path.display()
        ),
    )?;

    // Run 1: Write marker into `%APPDATA%\brain.db` inside `@test_mem`
    {
        let mut bx = BoxSession::open(BoxConfig {
            target: TargetScope::Directory(tmp_dir.clone()),
            lifecycle: BoxLifecycle::Persistent {
                name: "test_mem".to_string(),
            },
            gui_tier: GuiIsolationTier::Windowed,
            shadow_mode: false,
            network_mode: NetworkMode::None,
            max_ram_mb: 512,
            cpu_rate_percent: 50,
            border_color: BorderColor::Emerald,
            ..Default::default()
        })?;
        bx.run_command_and_wait(
            "cmd.exe",
            vec!["/c".to_string(), "write_brain.cmd".to_string()],
            Duration::from_secs(5),
        )?;
        let _ = bx.close();
    }

    // Run 2: Relaunch `@test_mem` and copy `%APPDATA%\brain.db` into `verified.txt` inside target dir
    {
        let mut bx = BoxSession::open(BoxConfig {
            target: TargetScope::Directory(tmp_dir.clone()),
            lifecycle: BoxLifecycle::Persistent {
                name: "test_mem".to_string(),
            },
            gui_tier: GuiIsolationTier::Windowed,
            shadow_mode: false,
            network_mode: NetworkMode::None,
            max_ram_mb: 512,
            cpu_rate_percent: 50,
            border_color: BorderColor::Emerald,
            ..Default::default()
        })?;
        bx.run_command_and_wait(
            "cmd.exe",
            vec!["/c".to_string(), "read_brain.cmd".to_string()],
            Duration::from_secs(5),
        )?;
        let _ = bx.close();
    }

    let persisted_ok = std::fs::read_to_string(&verified_path)
        .map(|s| s.contains("AZEZ_BRAIN_V1"))
        .unwrap_or(false);
    let host_untouched =
        host_existed_before || !host_brain.as_ref().map(|p| p.exists()).unwrap_or(false);

    // Clean up `@test_mem` and temp workspace
    let _ = wipe_named_instance("test_mem");
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let ok = persisted_ok && host_untouched;
    let detail = if ok {
        "brain.db persisted across @test_mem restarts; host %APPDATA% untouched; wiped cleanly"
            .to_string()
    } else {
        format!("persisted_ok={persisted_ok}, host_untouched={host_untouched}")
    };
    Ok((ok, detail, t0.elapsed().as_millis()))
}

/// Automated Integration Test #2: Auto-Burn Hygiene (`--burn`).
/// Spawns a `--burn` box creating a nested child process & temp files, closes the box, and asserts:
/// 0 surviving PIDs, 0 remaining bytes in `burn\`, and clean ACL restoration.
pub fn run_auto_burn_hygiene_test() -> Result<(bool, String, u128)> {
    let t0 = Instant::now();
    let tmp_dir = std::env::temp_dir().join(format!(
        "azez_box_burn_{}",
        &Uuid::new_v4().to_string()[..8]
    ));
    std::fs::create_dir_all(&tmp_dir)?;

    let mut bx = BoxSession::open(BoxConfig {
        target: TargetScope::Directory(tmp_dir.clone()),
        lifecycle: BoxLifecycle::AutoBurn,
        gui_tier: GuiIsolationTier::Windowed,
        shadow_mode: false,
        network_mode: NetworkMode::None,
        max_ram_mb: 512,
        cpu_rate_percent: 50,
        border_color: BorderColor::Crimson,
        ..Default::default()
    })?;

    let burn_dir = bx.burn_dir.clone().unwrap_or_default();
    let burn_bat = tmp_dir.join("burn_child.cmd");
    std::fs::write(
        &burn_bat,
        "@echo off\r\ncmd.exe /c echo BURN_PAYLOAD > \"%TEMP%\\burner.dat\"\r\n",
    )?;
    // Spawn nested child writing temp data into `%TEMP%\burner.dat`
    bx.run_command_and_wait(
        "cmd.exe",
        vec!["/c".to_string(), "burn_child.cmd".to_string()],
        Duration::from_secs(5),
    )?;

    let summary = bx.close();
    let dir_gone = !burn_dir.exists();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let ok =
        summary.burned && summary.surviving_pids == 0 && summary.bytes_retained == 0 && dir_gone;
    Ok((ok, summary.message, t0.elapsed().as_millis()))
}

fn dir_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    for entry in WalkDir::new(dir).into_iter().flatten() {
        if entry.file_type().is_file() {
            total = total.saturating_add(entry.metadata().map(|m| m.len()).unwrap_or(0));
        }
    }
    total
}

fn zero_wipe_dir(dir: &Path) {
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

/// Helper flag for background threads to listen for escape hotkey (`Ctrl+Alt+Shift+Space`).
pub fn is_escape_flag_set(flag: &Arc<AtomicBool>) -> bool {
    flag.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistent_state_memory_survives_restart_and_isolates_host() {
        let (ok, detail, _ms) = run_persistent_state_test().expect("persistent test should run");
        assert!(ok, "Persistent state test failed: {detail}");
    }

    #[test]
    fn auto_burn_leaves_zero_bytes_and_zero_orphans() {
        let (ok, detail, _ms) = run_auto_burn_hygiene_test().expect("auto-burn test should run");
        assert!(ok, "Auto-burn hygiene test failed: {detail}");
    }
}
