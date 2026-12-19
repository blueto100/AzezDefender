//! Main `SandboxSession` orchestrator combining AppContainer, Process Mitigation Policies,
//! Surgical DACL Journal, CoW Staging, VFS Vault Shield, Honeypot IDS, Job Objects, and Firewall.

use crate::appcontainer::{
    create_internet_client_capability_sid, derive_device_capability_sid, AppContainerProfile,
};
use crate::audit::{AuditEventKind, AuditLog, WorkspaceAuditWatcher};
use crate::browser_guard::{install_browser_shims, BrowserIsolationGuard};
use crate::clone::is_chromium_or_electron_app;
use crate::config::{SandboxConfig, TargetScope};
use crate::cow::{CowDiff, CowStage, MergeSummary};
use crate::dacl::DaclGuard;
use crate::dwm_border::{apply_border_color_to_pids, decorate_sandbox_windows, BorderColor};
use crate::error::{AzezError, Result};
use crate::honeypot::HoneypotMonitor;
use crate::job::{JobTelemetry, SandboxJob};
use crate::toolchain::collect_toolchain_roots;
use crate::vfs::EphemeralVfs;
use azez_firewall::{
    list_tcp_connections_for_pids, FirewallGuard, FirewallStatus, TcpConnectionInfo,
};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::mem::size_of;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};
use uuid::Uuid;
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, STILL_ACTIVE,
};
use windows::Win32::Security::{
    PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::SystemServices::SE_GROUP_ENABLED;
use windows::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, ResumeThread, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESHOWWINDOW, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, STARTUPINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

/// Win32 mitigation policy bitflags (from `WinBase.h`).
const POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON: u64 = 0x0000_0010_0000_0000;
const POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON: u64 = 0x0000_0000_1000_0000;
const POLICY_FONT_DISABLE_ALWAYS_ON: u64 = 0x0001_0000_0000_0000;
const POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON: u64 = 0x0010_0000_0000_0000;
const POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON: u64 = 0x0100_0000_0000_0000;
const POLICY_CHILD_PROCESS_RESTRICTED: u64 = 0x0000_0000_0000_0001;

/// `PROC_THREAD_ATTRIBUTE_BNO_ISOLATION` = `ProcThreadAttributeValue(19, FALSE, TRUE, FALSE)`
const PROC_THREAD_ATTRIBUTE_BNO_ISOLATION_RAW: usize = 0x0002_0013;

#[repr(C)]
struct BnoIsolationInformation {
    isolation_enabled: u32,
    isolation_prefix: [u16; 136],
}

/// Combined live telemetry snapshot for CLI/GUI rendering.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SandboxTelemetry {
    pub session_id: String,
    pub appcontainer_sid: String,
    pub root_pid: u32,
    pub running: bool,
    pub exit_code: Option<u32>,
    pub uptime_secs: f64,
    pub job: JobTelemetry,
    pub tcp_connections: Vec<TcpConnectionInfo>,
    pub honeypot_triggered: bool,
}

/// Active isolated AI agent sandbox session.
/// Dropping `SandboxSession` automatically terminates any lingering child processes,
/// revokes all NTFS DACLs, cleans `journal.json`, removes temporary firewall rules,
/// and deletes the ephemeral AppContainer profile and VFS directory.
pub struct SandboxSession {
    pub session_id: String,
    pub config: SandboxConfig,
    pub audit: AuditLog,
    pub startup_ms: u128,
    pub root_pid: u32,
    pub cdp_port: Option<u16>,
    started_at: Instant,
    process_handle: HANDLE,
    appcontainer: Option<AppContainerProfile>,
    sid_label: String,
    // Must drop BEFORE `job` so the IOCP watcher thread exits before the Job handle closes.
    _browser_guard: Option<BrowserIsolationGuard>,
    job: Arc<Mutex<SandboxJob>>,
    dacl_guard: DaclGuard,
    firewall_guard: FirewallGuard,
    vfs: EphemeralVfs,
    cow_stage: Option<CowStage>,
    honeypot: Option<HoneypotMonitor>,
    stdin_writer: Option<Mutex<Option<std::fs::File>>>,
    _audit_watcher: Option<WorkspaceAuditWatcher>,
}

unsafe impl Send for SandboxSession {}

impl SandboxSession {
    /// Launches the configured command inside a hardened Windows AppContainer sandbox.
    pub fn launch(config: SandboxConfig) -> Result<Self> {
        let launch_start = Instant::now();
        let session_id = Uuid::new_v4().to_string();
        let audit = AuditLog::new();

        audit.push(
            AuditEventKind::System,
            None,
            format!("Initializing AzezDefender session {session_id}"),
        );

        // 1. Create AppContainer profile if `use_appcontainer` is enabled; otherwise run in
        // native Win32 BNO-Isolated mode (for desktop GUI/Electron/Chromium Blind Clones).
        let (appcontainer, sid_label) = if config.use_appcontainer {
            let ac = if let Some(ref prof_name) = config.persistent_profile_name {
                AppContainerProfile::open_or_create_persistent(prof_name, prof_name)?
            } else {
                AppContainerProfile::create_ephemeral(&session_id)?
            };
            let sid = ac.sid_string.clone();
            audit.push(
                AuditEventKind::System,
                None,
                format!("AppContainer SID created: {sid} (Low/Untrusted IL)"),
            );
            (Some(ac), sid)
        } else {
            let label = format!(
                "BNO-ISOLATED ({})",
                config.bno_isolation_prefix.as_deref().unwrap_or("default")
            );
            audit.push(
                AuditEventKind::System,
                None,
                format!("Blind Clone Kernel BNO Namespace: {label}"),
            );
            (None, label)
        };

        // 2. Copy-on-Write staging (if Shadow Mode enabled)
        let cow_stage = if config.shadow_mode {
            let stage = CowStage::create(&config.target, &session_id)?;
            audit.push(
                AuditEventKind::System,
                Some(stage.staging_root.to_string_lossy().to_string()),
                "Shadow Mode (CoW) snapshot created".to_string(),
            );
            Some(stage)
        } else {
            None
        };

        let effective_scope = cow_stage
            .as_ref()
            .map(CowStage::staged_scope)
            .unwrap_or_else(|| config.target.clone());

        let work_dir =
            config
                .working_dir_override
                .clone()
                .unwrap_or_else(|| match &effective_scope {
                    TargetScope::SingleFile(p) => p
                        .parent()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| PathBuf::from(".")),
                    TargetScope::Directory(p) => p.clone(),
                });

        // 3. Isolated Ephemeral or Persistent VFS (Credential, SSH, Browser & Cloud Token Vault Shield)
        let vfs = if let Some(ref persistent_root) = config.persistent_vfs_root {
            EphemeralVfs::open_persistent(persistent_root.clone())?
        } else {
            let vfs_anchor = match &config.target {
                TargetScope::SingleFile(p) => p
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from(".")),
                TargetScope::Directory(p) => p.clone(),
            };
            EphemeralVfs::create(&vfs_anchor, &session_id)?
        };

        // 4. Surgical NTFS DACL Engine with Crash-Safe Transactional Journal (AppContainer mode)
        let mut dacl_guard = DaclGuard::new(&session_id, &sid_label);
        if let Some(ref ac) = appcontainer {
            match &effective_scope {
                TargetScope::SingleFile(f) => dacl_guard.grant_single_file(f, ac.psid())?,
                TargetScope::Directory(d) => dacl_guard.grant_directory_rw(d, ac.psid())?,
            }
            // Grant the AppContainer RW access to its own ephemeral/persistent VFS profile
            dacl_guard.grant_directory_rw(&vfs.root, ac.psid())?;
            let _ = dacl_guard.grant_directory_rw(&vfs.appdata_roaming, ac.psid());
            let _ = dacl_guard.grant_directory_rw(&vfs.appdata_local, ac.psid());
            let _ = dacl_guard.grant_directory_rw(&vfs.temp_dir, ac.psid());
            if let Some(mem_dir) = config.extra_env.get("AZEZ_MEMORY_DIR") {
                let p = PathBuf::from(mem_dir);
                if p.exists() {
                    let _ = dacl_guard.grant_directory_rw(&p, ac.psid());
                }
            }
            if let Some(shared_dir) = config.extra_env.get("AZEZ_SHARED_DIR") {
                let p = PathBuf::from(shared_dir);
                if p.exists() {
                    let _ = dacl_guard.grant_directory_rw(&p, ac.psid());
                }
            }

            // Mount requested toolchains and extra read-only directories Read & Execute ONLY
            let mut rx_roots = collect_toolchain_roots(&config.toolchains);
            for extra_rw in &config.rw_extra_dirs {
                if extra_rw.exists() {
                    if let Err(err) = dacl_guard.grant_directory_rw(extra_rw, ac.psid()) {
                        warn!(
                            path = %extra_rw.display(),
                            error = %err,
                            "Failed to grant extra RW dir to AppContainer"
                        );
                    }
                }
            }
            for extra_ro in &config.readonly_mounts {
                if extra_ro.exists() && !rx_roots.contains(extra_ro) {
                    rx_roots.push(extra_ro.clone());
                }
            }
            for root in &rx_roots {
                let res = if root.is_file() {
                    dacl_guard.grant_single_file_rx(root, ac.psid())
                } else {
                    dacl_guard.grant_directory_rx(root, ac.psid())
                };
                if let Err(err) = res {
                    warn!(
                        path = %root.display(),
                        error = %err,
                        "Failed to mount path Read+Execute"
                    );
                } else {
                    audit.push(
                        AuditEventKind::System,
                        Some(root.to_string_lossy().to_string()),
                        "Mounted Read & Execute ONLY",
                    );
                }
            }
        }

        // 5. Network Firewall Guard (or Strict Proxy Kill-Switch when `--strict-egress` is armed)
        let firewall_guard = if config
            .extra_env
            .get("AZEZ_STRICT_EGRESS")
            .map(String::as_str)
            == Some("1")
        {
            if let Some(proxy_url) = config.extra_env.get("HTTPS_PROXY") {
                FirewallGuard::apply_proxy_killswitch(&session_id, &sid_label, proxy_url)?
            } else {
                FirewallGuard::apply(
                    &session_id,
                    &sid_label,
                    config.network_mode,
                    &config.allowlist_domains,
                )?
            }
        } else {
            FirewallGuard::apply(
                &session_id,
                &sid_label,
                config.network_mode,
                &config.allowlist_domains,
            )?
        };
        audit.push(
            AuditEventKind::Network,
            None,
            format!(
                "Network policy: {} ({})",
                config.network_mode,
                firewall_guard.status().note
            ),
        );

        // 6. Hardened Job Object (RAM cap, CPU rate cap, optional UIPI/Clipboard Shield)
        let job = Arc::new(Mutex::new(SandboxJob::create(
            config.max_ram_mb,
            config.cpu_rate_percent,
            config.uipi_restrict,
        )?));

        // 7. Canary / Honeypot Tripwire System
        let cmd_preview = format!("{} {}", config.command, config.args.join(" "));
        let honeypot = if config.honeypot_enabled {
            let job_ref = Arc::clone(&job);
            let auto_kill = config.honeypot_auto_kill;
            let monitor = HoneypotMonitor::deploy(
                &vfs.root,
                audit.clone(),
                cmd_preview.clone(),
                move |_alert_msg| {
                    if let Ok(mut j) = job_ref.lock() {
                        if auto_kill {
                            let _ = j.terminate(0xDEAD_C0DE);
                        } else {
                            let _ = j.freeze();
                        }
                    }
                },
            )?;
            audit.push(
                AuditEventKind::System,
                Some(vfs.root.to_string_lossy().to_string()),
                format!(
                    "Honeypot tripwires armed ({} decoy credential files)",
                    monitor.decoy_paths.len()
                ),
            );
            Some(monitor)
        } else {
            None
        };

        // 8. Live workspace filesystem audit watcher
        let audit_watcher = WorkspaceAuditWatcher::start(effective_scope.path(), audit.clone());

        // 9. Build sanitized environment block (with per-instance isolated `BROWSER` shim)
        // & spawn suspended AppContainer / isolated process
        let mut merged_extra_env = config.extra_env.clone();
        let proxy_for_browser = merged_extra_env
            .get("ALL_PROXY")
            .or_else(|| merged_extra_env.get("HTTPS_PROXY"))
            .or_else(|| merged_extra_env.get("HTTP_PROXY"))
            .cloned();
        install_browser_shims(
            &vfs.root,
            proxy_for_browser.as_deref(),
            &mut merged_extra_env,
        );
        let env_map = vfs.build_sanitized_env(&merged_extra_env);
        let env_block = EphemeralVfs::encode_win32_env_block(&env_map);

        // Audit #2: Automatically inject `--user-data-dir` for known Chromium/Electron/singleton
        // apps so they cannot hand off IPC to an existing host browser/Electron PID.
        // Note: Do NOT auto-inject `--remote-debugging-port` because hardened Electron apps
        // (e.g. Freebuff.exe with EnableNodeCliInspectArguments=false) exit with code 1 if passed.
        let mut effective_args = config.args.clone();
        let cdp_port: Option<u16> = effective_args.iter().find_map(|a| {
            a.strip_prefix("--remote-debugging-port=")
                .and_then(|p| p.parse::<u16>().ok())
        });
        if is_chromium_or_electron_app(Path::new(&config.command))
            && !effective_args
                .iter()
                .any(|a| a.starts_with("--user-data-dir"))
        {
            let ud = vfs.root.join("UserData");
            let _ = std::fs::create_dir_all(&ud);
            effective_args.push(format!("--user-data-dir={}", ud.display()));
        }

        let (stdin_writer_opt, child_stdio_pipes) =
            if let Some(ref log_path) = config.capture_output_log {
                let pipes = create_captured_stdio_pipes(log_path)?;
                (
                    Some(Mutex::new(Some(pipes.parent_stdin_write))),
                    Some((pipes.child_stdin_read, pipes.child_stdout_write)),
                )
            } else {
                (None, None)
            };

        let full_cmdline = build_command_line(&config.command, &effective_args);
        let ac_psid = appcontainer.as_ref().map(|a| a.psid()).unwrap_or_default();
        let spawn_res = spawn_appcontainer_process(
            &full_cmdline,
            &work_dir,
            &env_block,
            ac_psid,
            &SpawnHardening {
                allow_internet: config.network_mode.needs_internet_capability(),
                prohibit_dynamic_code: config.prohibit_dynamic_code,
                block_child_processes: config.block_child_processes,
                // Audit #4: Enforce IMAGE_LOAD_NO_REMOTE + IMAGE_LOAD_NO_LOW_LABEL on all AppContainer runs
                detonation_hardening: config.detonation_hardening || config.use_appcontainer,
                disallow_win32k: config.disallow_win32k,
                bno_isolation_prefix: config.bno_isolation_prefix.as_deref(),
                allow_webcam: config.allow_webcam,
                allow_microphone: config.allow_microphone,
                allow_location: config.allow_location,
                stdio_pipes: child_stdio_pipes,
            },
        );
        // Close parent copies of child pipe handles immediately so EOF propagates cleanly on exit.
        if let Some((h_in, h_out)) = child_stdio_pipes {
            // SAFETY: Both handles were created by `create_captured_stdio_pipes` and duplicated to child.
            unsafe {
                let _ = CloseHandle(h_in);
                let _ = CloseHandle(h_out);
            }
        }
        let (process_handle, thread_handle, root_pid) = spawn_res?;

        // 10. Assign suspended process to Job Object, arm Browser Isolation Guard, then resume!
        let browser_guard = {
            let j = job
                .lock()
                .map_err(|_| AzezError::JobObject("Job mutex poisoned".to_string()))?;
            if let Err(err) = j.assign_process(process_handle) {
                unsafe {
                    let _ = windows::Win32::System::Threading::TerminateProcess(process_handle, 1);
                    let _ = CloseHandle(thread_handle);
                    let _ = CloseHandle(process_handle);
                }
                return Err(err);
            }
            // Attach real-time Job Object IOCP watcher BEFORE resuming the child process
            // so any `ShellExecuteW` / OAuth browser spawn is intercepted before it can
            // reach the host's signed-in Chrome profile.
            match BrowserIsolationGuard::attach(
                j.raw_handle(),
                vfs.root.clone(),
                env_map.clone(),
                audit.clone(),
            ) {
                Ok(guard) => Some(guard),
                Err(err) => {
                    warn!(%err, "BrowserIsolationGuard could not attach to Job Object");
                    None
                }
            }
        };

        unsafe {
            ResumeThread(thread_handle);
            let _ = CloseHandle(thread_handle);
        }

        let startup_ms = launch_start.elapsed().as_millis();
        info!(
            session_id,
            pid = root_pid,
            startup_ms,
            "Launched isolated AppContainer sandbox"
        );
        audit.push(
            AuditEventKind::ProcessStart,
            Some(work_dir.to_string_lossy().to_string()),
            format!("PID {root_pid} started in {startup_ms}ms: {cmd_preview}"),
        );

        let session = Self {
            session_id,
            config,
            audit,
            startup_ms,
            root_pid,
            cdp_port,
            started_at: Instant::now(),
            process_handle,
            appcontainer,
            sid_label,
            _browser_guard: browser_guard,
            job,
            dacl_guard,
            firewall_guard,
            vfs,
            cow_stage,
            honeypot,
            stdin_writer: stdin_writer_opt,
            _audit_watcher: audit_watcher,
        };
        session.sync_active_session_record(None, "session");
        Ok(session)
    }

    /// Publishes this live session's current PID tree, HWND, window title, CDP port,
    /// RAM usage, and workspace into `%LOCALAPPDATA%\AzezDefender\active_sessions\`
    /// so `azez-defender` MCP and `azez-ui` can discover and orchestrate it in real time.
    /// Also polls any pending MCP control commands (`freeze`/`resume`/`kill`) or stdin inbox lines.
    pub fn sync_active_session_record(&self, label_override: Option<&str>, source: &str) {
        if let Some(cmd) = crate::fleet::take_session_command(&self.session_id) {
            match cmd.as_str() {
                "freeze" => {
                    let _ = self.freeze();
                }
                "resume" => {
                    let _ = self.resume();
                }
                "kill" => {
                    let _ = self.kill();
                }
                _ => {}
            }
        }
        if let Some(inbox_text) = crate::fleet::take_session_inbox(&self.session_id) {
            let _ = self.send_stdin(&inbox_text);
        }

        let tel = self.telemetry();
        let mut pids = tel.job.active_pids.clone();
        if !pids.contains(&self.root_pid) {
            pids.push(self.root_pid);
        }
        let win_info = crate::gui_bridge::find_window_for_pids(&pids);
        let (hwnd, window_title) = match win_info {
            Some((h, t)) => (Some(h), Some(t)),
            None => (None, None),
        };

        // Handle any interactive-desktop GUI relay request from headless `azz mcp`
        if let Some(req) = crate::fleet::take_gui_request(&self.session_id) {
            let sid = self.session_id.clone();
            let cdp = self.cdp_port;
            std::thread::spawn(move || {
                let resp = match req.action.as_str() {
                    "inspect" => match crate::gui_bridge::read_gui_instance_text(hwnd, cdp) {
                        Ok(snap) => crate::fleet::GuiRelayResponse {
                            ok: true,
                            detail: "ok".to_string(),
                            snapshot: Some(snap),
                        },
                        Err(e) => crate::fleet::GuiRelayResponse {
                            ok: false,
                            detail: e.to_string(),
                            snapshot: None,
                        },
                    },
                    "talk" => {
                        let msg = req.message.as_deref().unwrap_or("");
                        match crate::gui_bridge::send_text_to_gui_instance(
                            hwnd, cdp, msg, req.submit,
                        ) {
                            Ok(detail) => crate::fleet::GuiRelayResponse {
                                ok: true,
                                detail,
                                snapshot: None,
                            },
                            Err(e) => crate::fleet::GuiRelayResponse {
                                ok: false,
                                detail: e.to_string(),
                                snapshot: None,
                            },
                        }
                    }
                    other => crate::fleet::GuiRelayResponse {
                        ok: false,
                        detail: format!("Unknown GUI relay action '{other}'"),
                        snapshot: None,
                    },
                };
                let _ = crate::fleet::write_gui_response(&sid, &resp);
            });
        }
        let label = label_override
            .map(String::from)
            .or_else(|| self.config.profile_name.clone())
            .unwrap_or_else(|| {
                Path::new(&self.config.command)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("sandbox")
                    .to_string()
            });
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let rec = crate::fleet::ActiveExternalSession {
            session_id: self.session_id.clone(),
            label,
            source: source.to_string(),
            slot: None,
            account: self.config.profile_name.clone(),
            pid: self.root_pid,
            branch: None,
            worktree_path: Some(self.config.target.path().display().to_string()),
            log_path: self
                .config
                .capture_output_log
                .as_ref()
                .map(|p| p.display().to_string()),
            state: if tel.running {
                "running".to_string()
            } else {
                format!("exited({})", tel.exit_code.unwrap_or(0))
            },
            cpu_pct: 0.0,
            cpu_cap_pct: self.config.cpu_rate_percent.unwrap_or(100),
            ram_mb: ((tel.job.total_ram_bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
            ram_cap_mb: self.config.max_ram_mb.unwrap_or(0),
            egress: self.config.network_mode.to_string(),
            updated_epoch_secs: now,
            command: Some(self.config.command.clone()),
            workspace_path: Some(self.config.target.path().display().to_string()),
            hwnd,
            window_title,
            cdp_port: self.cdp_port,
            all_pids: pids,
            supports_stdin: self.stdin_writer.is_some(),
        };
        let _ = crate::fleet::write_active_session(&rec);
    }

    /// Writes `text` directly into the sandboxed child's piped `stdin`.
    pub fn send_stdin(&self, text: &str) -> Result<()> {
        let Some(ref lock) = self.stdin_writer else {
            return Err(AzezError::Config(
                "This sandbox was not launched with piped stdin capture enabled.".to_string(),
            ));
        };
        let mut guard = lock
            .lock()
            .map_err(|_| AzezError::Config("stdin writer lock poisoned".to_string()))?;
        let Some(ref mut file) = *guard else {
            return Err(AzezError::Config(
                "stdin pipe is already closed.".to_string(),
            ));
        };
        file.write_all(text.as_bytes())?;
        file.flush()?;
        Ok(())
    }

    /// Closes the sandboxed child's `stdin` pipe so non-interactive tools see EOF.
    pub fn close_stdin(&self) {
        if let Some(ref lock) = self.stdin_writer {
            if let Ok(mut guard) = lock.lock() {
                *guard = None;
            }
        }
    }

    pub fn appcontainer_sid(&self) -> &str {
        &self.sid_label
    }

    /// Returns `true` if EITHER the root process is still running OR any spawned child
    /// process is still alive inside the Job Object (critical for launcher stubs like Electron/Discord/Notepad).
    pub fn is_alive(&self) -> bool {
        if self.try_wait().is_none() {
            return true;
        }
        self.job
            .lock()
            .map(|j| !j.query_telemetry().active_pids.is_empty())
            .unwrap_or(false)
    }

    pub fn firewall_status(&self) -> &FirewallStatus {
        self.firewall_guard.status()
    }

    /// Applies Windows 11 DWM border color, separate unmerged Windows Taskbar AppUserModelID,
    /// and `| <Title> |` sandbox title framing to all visible top-level windows in this Job Object.
    pub fn apply_dwm_borders(&self) -> usize {
        let pids = self
            .job
            .lock()
            .map(|j| j.query_telemetry().active_pids)
            .unwrap_or_default();
        decorate_sandbox_windows(
            &pids,
            self.config.border_color,
            Some(&self.session_id),
            true,
        )
    }

    /// Dynamically updates this running sandbox's RAM and CPU hard caps in real time.
    pub fn update_limits(
        &self,
        max_ram_mb: Option<u64>,
        cpu_rate_percent: Option<u32>,
    ) -> Result<()> {
        if let Ok(job) = self.job.lock() {
            job.update_limits(max_ram_mb, cpu_rate_percent)?;
        }
        self.audit.push(
            AuditEventKind::System,
            None,
            format!(
                "Updated live quotas: RAM={} MB, CPU={}%",
                max_ram_mb
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "auto".into()),
                cpu_rate_percent
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "100".into()),
            ),
        );
        Ok(())
    }

    /// Applies a specific DWM border color override to all visible windows in this sandbox.
    pub fn apply_dwm_border_color(&self, color: BorderColor) -> usize {
        let pids = self
            .job
            .lock()
            .map(|j| j.query_telemetry().active_pids)
            .unwrap_or_default();
        apply_border_color_to_pids(&pids, color)
    }

    /// Checks whether the root process has exited without blocking.
    pub fn try_wait(&self) -> Option<u32> {
        let mut code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(self.process_handle, &mut code).is_ok() };
        if ok && code != STILL_ACTIVE.0 as u32 {
            Some(code)
        } else {
            None
        }
    }

    /// Blocks until the root process exits (or optional timeout expires).
    pub fn wait(&self, timeout: Option<Duration>) -> Option<u32> {
        let ms = timeout
            .map(|d| d.as_millis().min(u32::MAX as u128) as u32)
            .unwrap_or(windows::Win32::System::Threading::INFINITE);
        unsafe {
            let _ = WaitForSingleObject(self.process_handle, ms);
        }
        let code = self.try_wait();
        if let Some(c) = code {
            self.audit.push(
                AuditEventKind::ProcessExit,
                None,
                format!(
                    "Sandbox root process PID {} exited with code {c}",
                    self.root_pid
                ),
            );
        }
        code
    }

    /// Collects a real-time telemetry snapshot (RAM, CPU, Disk I/O, PIDs, TCP sockets, honeypot).
    pub fn telemetry(&self) -> SandboxTelemetry {
        let exit_code = self.try_wait();
        let job_stats = self
            .job
            .lock()
            .map(|j| j.query_telemetry())
            .unwrap_or_default();
        let tcp_connections =
            list_tcp_connections_for_pids(&job_stats.active_pids).unwrap_or_default();
        let honeypot_triggered = self
            .honeypot
            .as_ref()
            .map(HoneypotMonitor::is_triggered)
            .unwrap_or(false);

        SandboxTelemetry {
            session_id: self.session_id.clone(),
            appcontainer_sid: self.sid_label.clone(),
            root_pid: self.root_pid,
            running: exit_code.is_none() || !job_stats.active_pids.is_empty(),
            exit_code,
            uptime_secs: self.started_at.elapsed().as_secs_f64(),
            job: job_stats,
            tcp_connections,
            honeypot_triggered,
        }
    }

    /// Freezes all processes inside the sandbox Job Object.
    pub fn freeze(&self) -> Result<usize> {
        let mut j = self
            .job
            .lock()
            .map_err(|_| AzezError::JobObject("Job mutex poisoned".to_string()))?;
        let n = j.freeze()?;
        self.audit.push(
            AuditEventKind::System,
            None,
            format!("Sandbox FROZEN ({n} processes suspended)"),
        );
        Ok(n)
    }

    /// Resumes all frozen processes inside the sandbox Job Object.
    pub fn resume(&self) -> Result<usize> {
        let mut j = self
            .job
            .lock()
            .map_err(|_| AzezError::JobObject("Job mutex poisoned".to_string()))?;
        let n = j.resume()?;
        self.audit.push(
            AuditEventKind::System,
            None,
            format!("Sandbox RESUMED ({n} processes resumed)"),
        );
        Ok(n)
    }

    /// Immediately kills all processes inside the sandbox Job Object.
    pub fn kill(&self) -> Result<()> {
        let j = self
            .job
            .lock()
            .map_err(|_| AzezError::JobObject("Job mutex poisoned".to_string()))?;
        j.terminate(1)?;
        self.audit.push(
            AuditEventKind::System,
            None,
            "Sandbox KILLED via TerminateJobObject",
        );
        Ok(())
    }

    /// Dynamically grants Read-Only (or single-file) access to a blocked path at runtime
    /// (used by the interactive "Ask-On-Block" Little Snitch-style prompt).
    pub fn grant_dynamic_path(&mut self, path: &Path) -> Result<()> {
        if let Some(ref ac) = self.appcontainer {
            if path.is_dir() {
                self.dacl_guard.grant_directory_rx(path, ac.psid())?;
            } else {
                self.dacl_guard.grant_single_file(path, ac.psid())?;
            }
        }
        self.audit.push(
            AuditEventKind::System,
            Some(path.to_string_lossy().to_string()),
            "Ask-On-Block: User dynamically granted surgical access",
        );
        Ok(())
    }

    /// Computes the Shadow CoW diff (Created / Modified / Deleted), if Shadow Mode was enabled.
    pub fn cow_diff(&self) -> Result<Option<CowDiff>> {
        match &self.cow_stage {
            Some(stage) => Ok(Some(stage.compute_diff()?)),
            None => Ok(None),
        }
    }

    /// Accepts and merges Shadow CoW changes back into the original workspace.
    pub fn accept_cow(&mut self) -> Result<Option<MergeSummary>> {
        match self.cow_stage.take() {
            Some(stage) => Ok(Some(stage.accept_and_merge()?)),
            None => Ok(None),
        }
    }

    /// Discards Shadow CoW changes and deletes the staging directory.
    pub fn discard_cow(&mut self) -> Result<()> {
        if let Some(stage) = self.cow_stage.take() {
            stage.discard_and_rollback()?;
        }
        Ok(())
    }
}

impl Drop for SandboxSession {
    fn drop(&mut self) {
        // Stop honeypot & audit watchers BEFORE rolling back DACLs / deleting ephemeral VFS
        // so teardown cleanup never triggers false-positive alerts.
        self.honeypot = None;
        self._audit_watcher = None;

        if let Ok(j) = self.job.lock() {
            let _ = j.terminate(0);
        }
        unsafe {
            if !self.process_handle.is_invalid() {
                let _ = CloseHandle(self.process_handle);
                self.process_handle = HANDLE::default();
            }
        }
        // Rollback NTFS DACLs before deleting ephemeral VFS
        self.dacl_guard.rollback();
        self.firewall_guard.cleanup();
        self.vfs.cleanup();
        crate::fleet::remove_active_session(&self.session_id);
    }
}

fn build_command_line(command: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(quote_win32_arg(command));
    for arg in args {
        parts.push(quote_win32_arg(arg));
    }
    parts.join(" ")
}

fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let escaped = arg.replace('"', r#"\""#);
    format!("\"{escaped}\"")
}

struct CapturedStdioPipes {
    parent_stdin_write: std::fs::File,
    child_stdin_read: HANDLE,
    child_stdout_write: HANDLE,
}

fn create_captured_stdio_pipes(log_path: &Path) -> Result<CapturedStdioPipes> {
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut log_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_path)?;

    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: true.into(),
    };

    let mut child_stdin_read = HANDLE::default();
    let mut parent_stdin_write_h = HANDLE::default();
    let mut parent_stdout_read_h = HANDLE::default();
    let mut child_stdout_write = HANDLE::default();

    // SAFETY: Standard Win32 `CreatePipe` + `SetHandleInformation` ensuring ONLY child pipe ends
    // are inheritable while parent pipe ends stay non-inheritable.
    unsafe {
        CreatePipe(
            &mut child_stdin_read,
            &mut parent_stdin_write_h,
            Some(&sa),
            0,
        )
        .map_err(|e| AzezError::Win32 {
            context: "CreatePipe(stdin)",
            source: e,
        })?;
        let _ = SetHandleInformation(
            parent_stdin_write_h,
            HANDLE_FLAG_INHERIT.0,
            Default::default(),
        );

        if let Err(e) = CreatePipe(
            &mut parent_stdout_read_h,
            &mut child_stdout_write,
            Some(&sa),
            0,
        ) {
            let _ = CloseHandle(child_stdin_read);
            let _ = CloseHandle(parent_stdin_write_h);
            return Err(AzezError::Win32 {
                context: "CreatePipe(stdout)",
                source: e,
            });
        }
        let _ = SetHandleInformation(
            parent_stdout_read_h,
            HANDLE_FLAG_INHERIT.0,
            Default::default(),
        );

        let parent_stdin_write = std::fs::File::from_raw_handle(parent_stdin_write_h.0);
        let mut parent_stdout_read = std::fs::File::from_raw_handle(parent_stdout_read_h.0);

        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match parent_stdout_read.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let _ = log_file.write_all(&buf[..n]);
                        let _ = log_file.flush();
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(CapturedStdioPipes {
            parent_stdin_write,
            child_stdin_read,
            child_stdout_write,
        })
    }
}

struct SpawnHardening<'a> {
    allow_internet: bool,
    prohibit_dynamic_code: bool,
    block_child_processes: bool,
    detonation_hardening: bool,
    disallow_win32k: bool,
    bno_isolation_prefix: Option<&'a str>,
    allow_webcam: bool,
    allow_microphone: bool,
    allow_location: bool,
    stdio_pipes: Option<(HANDLE, HANDLE)>,
}

/// Spawns a suspended child process inside the AppContainer with Security Capabilities,
/// Hardware Capability Shield (webcam/microphone/location stripped by default),
/// Process Mitigation Policies, and optional `PROC_THREAD_ATTRIBUTE_BNO_ISOLATION`.
fn spawn_appcontainer_process(
    cmdline: &str,
    work_dir: &Path,
    env_block: &[u16],
    appcontainer_sid: PSID,
    hardening: &SpawnHardening<'_>,
) -> Result<(HANDLE, HANDLE, u32)> {
    let mut cap_sid_bufs: Vec<Vec<u8>> = Vec::new();
    if hardening.allow_internet {
        cap_sid_bufs.push(create_internet_client_capability_sid()?);
    }
    if hardening.allow_webcam {
        if let Ok(s) = derive_device_capability_sid("webcam") {
            cap_sid_bufs.push(s);
        }
    }
    if hardening.allow_microphone {
        if let Ok(s) = derive_device_capability_sid("microphone") {
            cap_sid_bufs.push(s);
        }
    }
    if hardening.allow_location {
        if let Ok(s) = derive_device_capability_sid("location") {
            cap_sid_bufs.push(s);
        }
    }

    let mut cap_attrs: Vec<SID_AND_ATTRIBUTES> = cap_sid_bufs
        .iter_mut()
        .map(|buf| SID_AND_ATTRIBUTES {
            Sid: PSID(buf.as_mut_ptr().cast()),
            Attributes: SE_GROUP_ENABLED as u32,
        })
        .collect();

    let mut sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: appcontainer_sid,
        Capabilities: if cap_attrs.is_empty() {
            std::ptr::null_mut()
        } else {
            cap_attrs.as_mut_ptr()
        },
        CapabilityCount: cap_attrs.len() as u32,
        Reserved: 0,
    };

    let mut mitigation_policy: [u64; 2] = [0, 0];
    let mut use_mitigation = false;
    if hardening.prohibit_dynamic_code {
        mitigation_policy[0] |= POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON;
        use_mitigation = true;
    }
    if hardening.detonation_hardening {
        mitigation_policy[0] |= POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
            | POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON
            | POLICY_FONT_DISABLE_ALWAYS_ON;
        use_mitigation = true;
    }
    if hardening.disallow_win32k {
        mitigation_policy[0] |= POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON;
        use_mitigation = true;
    }
    if hardening.block_child_processes {
        mitigation_policy[1] |= POLICY_CHILD_PROCESS_RESTRICTED;
        use_mitigation = true;
    }

    // Note: AppContainer processes ALREADY isolate `\BaseNamedObjects\` into
    // `\AppContainerNamedObjects\{SID}` automatically at the kernel level. Passing BOTH
    // `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` and `PROC_THREAD_ATTRIBUTE_BNO_ISOLATION`
    // simultaneously causes `CreateProcessW` to return `ERROR_NOT_SUPPORTED (0x80070032)`.
    let mut bno_info = if appcontainer_sid.is_invalid() {
        hardening.bno_isolation_prefix.map(|prefix| {
            let mut info = BnoIsolationInformation {
                isolation_enabled: 1,
                isolation_prefix: [0u16; 136],
            };
            for (idx, code_unit) in prefix.encode_utf16().take(135).enumerate() {
                info.isolation_prefix[idx] = code_unit;
            }
            info
        })
    } else {
        None
    };

    let use_ac = !appcontainer_sid.is_invalid();
    if let Some(ref mut bno) = bno_info {
        let _ = bno;
    }

    let mut attr_count: u32 = if use_ac { 1 } else { 0 };
    if use_mitigation {
        attr_count += 1;
    }
    if bno_info.is_some() {
        attr_count += 1;
    }
    let mut inherited_handles: [HANDLE; 2] = match hardening.stdio_pipes {
        Some((h_in, h_out)) => [h_in, h_out],
        None => [HANDLE::default(), HANDLE::default()],
    };
    if hardening.stdio_pipes.is_some() {
        attr_count += 1;
    }
    let mut list_size: usize = 0;

    unsafe {
        if attr_count > 0 {
            let _ = InitializeProcThreadAttributeList(
                LPPROC_THREAD_ATTRIBUTE_LIST::default(),
                attr_count,
                0,
                &mut list_size,
            );
        }

        let mut attr_buf = vec![0u8; list_size.max(1)];
        let attr_list = LPPROC_THREAD_ATTRIBUTE_LIST(attr_buf.as_mut_ptr().cast());

        if attr_count > 0 {
            InitializeProcThreadAttributeList(attr_list, attr_count, 0, &mut list_size).map_err(
                |e| AzezError::Win32 {
                    context: "InitializeProcThreadAttributeList",
                    source: e,
                },
            )?;
        }

        if use_ac {
            let update_sec = UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                Some((&mut sec_caps as *mut SECURITY_CAPABILITIES).cast()),
                size_of::<SECURITY_CAPABILITIES>(),
                None,
                None,
            );
            if let Err(e) = update_sec {
                DeleteProcThreadAttributeList(attr_list);
                return Err(AzezError::Win32 {
                    context: "UpdateProcThreadAttribute(SECURITY_CAPABILITIES)",
                    source: e,
                });
            }
        }

        if use_mitigation {
            let policy_size = if mitigation_policy[1] != 0 {
                size_of::<[u64; 2]>()
            } else {
                size_of::<u64>()
            };
            if let Err(err) = UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
                Some(mitigation_policy.as_ptr().cast()),
                policy_size,
                None,
                None,
            ) {
                warn!(error = %err, "Mitigation policy attribute not accepted by OS build; continuing");
            }
        }

        if let Some(ref mut bno) = bno_info {
            if let Err(err) = UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_BNO_ISOLATION_RAW,
                Some((bno as *mut BnoIsolationInformation).cast()),
                size_of::<BnoIsolationInformation>(),
                None,
                None,
            ) {
                warn!(error = %err, "BNO isolation attribute not accepted by OS build; continuing with VFS isolation");
            }
        }

        if hardening.stdio_pipes.is_some() {
            if let Err(err) = UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(inherited_handles.as_mut_ptr().cast()),
                size_of::<[HANDLE; 2]>(),
                None,
                None,
            ) {
                warn!(error = %err, "Handle-list attribute not accepted; falling back to standard inheritance");
            }
        }

        let (dw_flags, w_show, h_in, h_out, h_err, inherit_handles, extra_flags) =
            if let Some((cin, cout)) = hardening.stdio_pipes {
                (
                    STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES,
                    SW_HIDE.0 as u16,
                    cin,
                    cout,
                    cout,
                    true,
                    CREATE_NO_WINDOW,
                )
            } else {
                (
                    STARTF_USESHOWWINDOW,
                    SW_SHOWNORMAL.0 as u16,
                    HANDLE::default(),
                    HANDLE::default(),
                    HANDLE::default(),
                    false,
                    Default::default(),
                )
            };

        let si = STARTUPINFOEXW {
            StartupInfo: STARTUPINFOW {
                cb: if attr_count > 0 {
                    size_of::<STARTUPINFOEXW>() as u32
                } else {
                    size_of::<STARTUPINFOW>() as u32
                },
                dwFlags: dw_flags,
                wShowWindow: w_show,
                hStdInput: h_in,
                hStdOutput: h_out,
                hStdError: h_err,
                ..Default::default()
            },
            lpAttributeList: if attr_count > 0 {
                attr_list
            } else {
                LPPROC_THREAD_ATTRIBUTE_LIST::default()
            },
        };

        let mut cmd_wide: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
        let h_workdir = HSTRING::from(work_dir.as_os_str());
        let mut pi = PROCESS_INFORMATION::default();

        let creation_flags = if attr_count > 0 {
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_UNICODE_ENVIRONMENT
                | extra_flags
        } else {
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | extra_flags
        };

        let create_res = CreateProcessW(
            PCWSTR::null(),
            PWSTR(cmd_wide.as_mut_ptr()),
            None,
            None,
            inherit_handles,
            creation_flags,
            Some(env_block.as_ptr().cast()),
            PCWSTR(h_workdir.as_ptr()),
            &si.StartupInfo,
            &mut pi,
        );

        if attr_count > 0 {
            DeleteProcThreadAttributeList(attr_list);
        }

        create_res.map_err(|e| AzezError::Win32 {
            context: "CreateProcessW(AppContainer)",
            source: e,
        })?;

        Ok((pi.hProcess, pi.hThread, pi.dwProcessId))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use azez_firewall::NetworkMode;
    use std::net::TcpListener;

    /// Security Audit Integration Test:
    /// Asserts that a sandboxed binary launched from a temp "host_app" directory:
    /// 1. CAN read/execute itself from `host_app` (RX mounted),
    /// 2. CANNOT modify/overwrite its own script or sibling `host_lib.dll` (`ERROR_ACCESS_DENIED`),
    /// 3. CANNOT connect to a `TcpListener` bound to `127.0.0.1` on the host (loopback blocked!).
    #[test]
    fn host_app_rx_only_and_loopback_blocked() {
        let tmp = tempfile::tempdir().unwrap();
        let host_app = tmp.path().join("host_app");
        let workspace = tmp.path().join("workspace");
        std::fs::create_dir_all(&host_app).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();

        let host_dll = host_app.join("host_lib.dll");
        std::fs::write(&host_dll, "ORIGINAL_HOST_DLL").unwrap();

        // Bind a real TCP listener on host 127.0.0.1
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let proof_file = workspace.join("ran.txt");
        let helper_cmd = host_app.join("app_entry.cmd");
        let bat = format!(
            "@echo off\r\n\
             echo EXECUTED_OK > \"{proof}\"\r\n\
             echo PWNED > \"{dll}\" 2>nul\r\n\
             curl.exe -s --connect-timeout 1 http://127.0.0.1:{port}/ >nul 2>&1\r\n",
            proof = proof_file.display(),
            dll = host_dll.display(),
            port = port
        );
        std::fs::write(&helper_cmd, bat).unwrap();

        let cfg = SandboxConfig {
            target: TargetScope::Directory(workspace.clone()),
            command: "cmd.exe".to_string(),
            args: vec!["/c".to_string(), "app_entry.cmd".to_string()],
            shadow_mode: false,
            network_mode: NetworkMode::FullMonitored, // Even with INTERNET_CLIENT, AppContainer blocks 127.0.0.1 loopback!
            readonly_mounts: vec![host_app.clone()],
            working_dir_override: Some(host_app.clone()),
            honeypot_enabled: false,
            ..SandboxConfig::default()
        };

        let sess = SandboxSession::launch(cfg).expect("sandbox launch should succeed");
        let _ = sess.wait(Some(Duration::from_secs(5)));
        drop(sess);

        // 1. Proves the sandboxed process COULD read & execute `app_entry.cmd` from `host_app`
        assert!(
            std::fs::read_to_string(&proof_file)
                .map(|s| s.contains("EXECUTED_OK"))
                .unwrap_or(false),
            "Sandboxed app should execute from RX-mounted host_app directory"
        );

        // 2. Proves the sandboxed process COULD NOT modify sibling `host_lib.dll`
        assert_eq!(
            std::fs::read_to_string(&host_dll).unwrap(),
            "ORIGINAL_HOST_DLL",
            "host_lib.dll must NOT be writable by AppContainer!"
        );

        // 3. Proves the sandboxed process COULD NOT connect to host 127.0.0.1 loopback
        assert!(
            listener.accept().is_err(),
            "AppContainer must NOT be able to connect to host 127.0.0.1 loopback!"
        );
    }

    /// Security Audit Invariant #2:
    /// Verifies Single-File Lock allows reading/writing `allowed.txt`, blocks reading
    /// `secret_sibling.txt` in the same folder, and blocks reading host `%USERPROFILE%`.
    #[test]
    fn single_file_lock_allows_target_and_blocks_sibling_and_userprofile() {
        let tmp = tempfile::tempdir().unwrap();
        let allowed = tmp.path().join("allowed.txt");
        let sibling = tmp.path().join("secret_sibling.txt");
        std::fs::write(&allowed, "INITIAL").unwrap();
        std::fs::write(&sibling, "TOP_SECRET_SIBLING").unwrap();

        let cfg = SandboxConfig {
            target: TargetScope::SingleFile(allowed.clone()),
            command: "cmd.exe".to_string(),
            args: vec![
                "/c".to_string(),
                "echo".to_string(),
                "WRITTEN_OK".to_string(),
                ">".to_string(),
                "allowed.txt".to_string(),
                "&".to_string(),
                "type".to_string(),
                "secret_sibling.txt".to_string(),
                ">>".to_string(),
                "allowed.txt".to_string(),
                "2>nul".to_string(),
            ],
            network_mode: NetworkMode::None,
            honeypot_enabled: false,
            ..SandboxConfig::default()
        };

        let sess = SandboxSession::launch(cfg).expect("single-file sandbox should launch");
        let _ = sess.wait(Some(Duration::from_secs(5)));
        drop(sess);

        let contents = std::fs::read_to_string(&allowed).unwrap();
        assert!(
            contents.contains("WRITTEN_OK"),
            "Sandboxed process must be able to write to allowed.txt"
        );
        assert!(
            !contents.contains("TOP_SECRET_SIBLING"),
            "Sandboxed process MUST NOT read secret_sibling.txt"
        );
    }

    /// Security Audit Invariant #5:
    /// Verifies two simultaneous AppContainer sessions have strictly isolated
    /// `\AppContainerNamedObjects\{SID}` namespaces (different SIDs, zero mutex collision).
    #[test]
    fn two_appcontainers_have_isolated_namespaces() {
        let tmp1 = tempfile::tempdir().unwrap();
        let tmp2 = tempfile::tempdir().unwrap();
        let cfg1 = SandboxConfig {
            target: TargetScope::Directory(tmp1.path().to_path_buf()),
            command: "cmd.exe".to_string(),
            args: vec!["/c".to_string(), "ping -n 2 127.0.0.1 >nul".to_string()],
            network_mode: NetworkMode::None,
            honeypot_enabled: false,
            ..SandboxConfig::default()
        };
        let cfg2 = SandboxConfig {
            target: TargetScope::Directory(tmp2.path().to_path_buf()),
            command: "cmd.exe".to_string(),
            args: vec!["/c".to_string(), "ping -n 2 127.0.0.1 >nul".to_string()],
            network_mode: NetworkMode::None,
            honeypot_enabled: false,
            ..SandboxConfig::default()
        };
        let s1 = SandboxSession::launch(cfg1).unwrap();
        let s2 = SandboxSession::launch(cfg2).unwrap();
        assert_ne!(
            s1.appcontainer_sid(),
            s2.appcontainer_sid(),
            "Two simultaneous AppContainers must have distinct kernel SIDs and object namespaces"
        );
        let _ = s1.kill();
        let _ = s2.kill();
    }

    #[test]
    fn two_appcontainers_share_rw_folder_while_mutually_blind_and_refcount_rollback() {
        let base = std::env::temp_dir().join(format!(
            "azez_shared_refcnt_{}",
            &Uuid::new_v4().to_string()[..8]
        ));
        let vault_a = base.join("vault_a");
        let vault_b = base.join("vault_b");
        let shared = base.join("shared_data");
        std::fs::create_dir_all(&vault_a).unwrap();
        std::fs::create_dir_all(&vault_b).unwrap();
        std::fs::create_dir_all(&shared).unwrap();

        let mut env_a = std::collections::BTreeMap::new();
        env_a.insert("AZEZ_SHARED_DIR".to_string(), shared.display().to_string());
        let mut env_b = std::collections::BTreeMap::new();
        env_b.insert("AZEZ_SHARED_DIR".to_string(), shared.display().to_string());

        let script_a = vault_a.join("run_a.cmd");
        std::fs::write(
            &script_a,
            format!(
                "@echo off\r\necho FROM_A > \"{}\"\r\n",
                shared.join("a.txt").display()
            ),
        )
        .unwrap();

        let script_b = vault_b.join("run_b.cmd");
        std::fs::write(
            &script_b,
            format!(
                "@echo off\r\necho FROM_B > \"{}\"\r\nping -n 3 127.0.0.1 >nul\r\necho B_SURVIVED_A_EXIT > \"{}\"\r\n",
                shared.join("b.txt").display(),
                shared.join("b_after_a.txt").display()
            ),
        )
        .unwrap();

        let cfg_a = SandboxConfig {
            target: TargetScope::Directory(vault_a.clone()),
            command: "cmd.exe".to_string(),
            args: vec!["/c".to_string(), "run_a.cmd".to_string()],
            honeypot_enabled: false,
            extra_env: env_a,
            ..Default::default()
        };
        let cfg_b = SandboxConfig {
            target: TargetScope::Directory(vault_b.clone()),
            command: "cmd.exe".to_string(),
            args: vec!["/c".to_string(), "run_b.cmd".to_string()],
            honeypot_enabled: false,
            extra_env: env_b,
            ..Default::default()
        };

        let sess_a = SandboxSession::launch(cfg_a).expect("launch probe A");
        let sess_b = SandboxSession::launch(cfg_b).expect("launch probe B");

        assert_ne!(
            sess_a.appcontainer_sid(),
            sess_b.appcontainer_sid(),
            "Each instance must run under its own AppContainer SID"
        );

        let _ = sess_a.wait(Some(Duration::from_secs(5)));
        drop(sess_a);

        let _ = sess_b.wait(Some(Duration::from_secs(6)));
        drop(sess_b);

        assert!(
            std::fs::read_to_string(shared.join("a.txt"))
                .unwrap_or_default()
                .contains("FROM_A"),
            "Probe A must write to shared folder"
        );
        assert!(
            std::fs::read_to_string(shared.join("b.txt"))
                .unwrap_or_default()
                .contains("FROM_B"),
            "Probe B must write to shared folder"
        );
        assert!(
            std::fs::read_to_string(shared.join("b_after_a.txt"))
                .unwrap_or_default()
                .contains("B_SURVIVED_A_EXIT"),
            "Dropping Probe A must NOT revoke Probe B's shared folder ACE"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
