//! AzezDefender - Clean, Uncluttered "Obsidian Sentinel" Desktop UI (`eframe`/`egui`).
//!
//! - Borderless custom top drag bar with high-res `A` logo (zero native Windows chrome)
//! - System Tray resident via `ITaskbarList::DeleteTab` + `Shell_NotifyIconW`
//! - Connected right-hand Live Monitor & Controls sidebar showing per-instance RAM, CPU, and Kill/Freeze
//! - Auto-indexed installed Windows `.exe` apps for 1-click Blind Multi-Instance Cloning
//! - Plain-English security descriptions (no unexplained buzzwords)
//! - 1-click File Explorer Right-Click Context Menu ("Launch in AzezDefender")

use crate::file_picker::{pick_file, pick_file_with_title, pick_folder};
use crate::panic_hotkey::spawn_global_panic_hotkey;
use crate::theme::{
    self, card_frame, status_pill, AMBER, AMBER_TINT, BG_CANVAS, BG_CARD, BG_CARD_HOVER,
    BG_SIDEBAR, BORDER_HAIRLINE, CRIMSON, CRIMSON_TINT, CYAN, EMERALD, EMERALD_TINT, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::tray::{remove_from_main_taskbar, spawn_system_tray, TrayAction};
use azez_core::{
    cleanup_stale_acls, create_windows_shortcut, desktop_dir, ensure_named_instance,
    install_context_menu, is_context_menu_installed, launch_cloned_instance, list_named_instances,
    normalize_instance_name, pending_journal_count, remove_context_menu, run_redteam_selftest,
    scan_installed_apps, snapshot_named_instance, wipe_named_instance, AuditEventKind, BorderColor,
    CloneInstanceConfig, CowDiff, IndexedApp, NamedInstanceConfig, NamedInstanceSummary,
    SandboxConfig, SandboxSession, SandboxTelemetry, SelfTestReport, ShortcutSpec, TargetScope,
    ToolchainKind,
};
use azez_firewall::NetworkMode;
use egui::{Color32, CornerRadius, RichText, Stroke, TextureHandle, Vec2, ViewportCommand};
use egui_plot::{Line, Plot, PlotPoints};
use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    QuickLaunch,
    Telemetry,
    AuditFeed,
    Instances,
}

const HISTORY_LEN: usize = 90;

/// Live tracked instance (either a Blind Clone or a Sandbox) with per-instance RAM/CPU history.
struct TrackedInstance {
    id: String,
    label: String,
    kind: &'static str,
    border: BorderColor,
    launched_at: Instant,
    session: SandboxSession,
    last_tel: SandboxTelemetry,
    prev_cpu_100ns: i64,
    cpu_pct: f64,
    ram_mb: f64,
    disk_mb: f64,
    cpu_history: VecDeque<[f64; 2]>,
    ram_history: VecDeque<[f64; 2]>,
    disk_history: VecDeque<[f64; 2]>,
    tick: f64,
}

impl TrackedInstance {
    fn new(
        label: String,
        kind: &'static str,
        border: BorderColor,
        session: SandboxSession,
    ) -> Self {
        let tel = session.telemetry();
        let id = session.session_id.clone();
        Self {
            id,
            label,
            kind,
            border,
            launched_at: Instant::now(),
            session,
            last_tel: tel,
            prev_cpu_100ns: 0,
            cpu_pct: 0.0,
            ram_mb: 0.0,
            disk_mb: 0.0,
            cpu_history: VecDeque::with_capacity(HISTORY_LEN),
            ram_history: VecDeque::with_capacity(HISTORY_LEN),
            disk_history: VecDeque::with_capacity(HISTORY_LEN),
            tick: 0.0,
        }
    }

    fn sample(&mut self, elapsed_secs: f64) {
        let _ = self.session.apply_dwm_borders();
        let tel = self.session.telemetry();
        let total_cpu = tel.job.total_user_time_100ns + tel.job.total_kernel_time_100ns;
        let delta_cpu_secs = (total_cpu - self.prev_cpu_100ns).max(0) as f64 / 10_000_000.0;
        self.cpu_pct = ((delta_cpu_secs / elapsed_secs.max(0.05)) * 100.0).clamp(0.0, 100.0);
        self.prev_cpu_100ns = total_cpu;
        self.ram_mb = tel.job.total_ram_bytes as f64 / (1024.0 * 1024.0);
        self.disk_mb = (tel.job.io_read_bytes + tel.job.io_write_bytes) as f64 / (1024.0 * 1024.0);
        self.tick += 1.0;
        push_ring(&mut self.cpu_history, [self.tick, self.cpu_pct]);
        push_ring(&mut self.ram_history, [self.tick, self.ram_mb]);
        push_ring(&mut self.disk_history, [self.tick, self.disk_mb]);
        self.last_tel = tel;
    }
}

pub struct AzezApp {
    view: ActiveView,
    logo_tex: Option<TextureHandle>,
    window_visible: bool,
    initial_focus_sent: bool,
    tray_rx: Receiver<TrayAction>,
    panic_flag: Arc<AtomicBool>,

    // Unified live running instances (both Blind Clones & Sandboxes) shown in connected right sidebar
    instances: Vec<TrackedInstance>,
    selected_instance_id: Option<String>,
    last_sample_at: Instant,
    pending_cow_diff: Option<(String, CowDiff)>,

    // Auto-indexed installed apps (.exe) on the computer
    indexed_apps: Vec<IndexedApp>,
    apps_rx: Option<Receiver<Vec<IndexedApp>>>,
    app_search: String,
    show_utility_apps: bool,

    // Blind Cloner form + Saved Named Persistent Instances (`@<name>`)
    clone_app_path: String,
    clone_instance_name: String,
    clone_border_color: BorderColor,
    clone_inject_userdata: bool,
    saved_instances: Vec<NamedInstanceSummary>,

    // Quick Launch form + Specific Controls
    single_file_lock: bool,
    target_path: String,
    command: String,
    args_text: String,
    persistent_state: bool,
    persistent_instance_name: String,
    safe_preview_copy: bool,
    decoy_trap_enabled: bool,
    decoy_auto_kill: bool,
    block_dynamic_code: bool,
    block_child_processes: bool,
    network_mode: NetworkMode,
    max_ram_mb: u64,
    cpu_rate_percent: u32,
    selected_toolchains: BTreeSet<ToolchainKind>,
    allow_webcam: bool,
    allow_microphone: bool,
    allow_location: bool,
    allow_localhost_loopback: bool,

    // Explorer Integration / Self-Test / About Modal
    context_menu_installed: bool,
    selftest_report: Option<SelfTestReport>,
    status_banner: Option<(String, Color32)>,
    show_about: bool,
}

impl AzezApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply_obsidian_sentinel_theme(&cc.egui_ctx);
        let logo_tex = theme::load_logo_texture(&cc.egui_ctx);

        // Background ACL self-heal (never blocks startup!)
        let mut status_banner = None;
        let stale = pending_journal_count();
        if stale > 0 {
            std::thread::spawn(|| {
                let _ = cleanup_stale_acls();
            });
            status_banner = Some((
                format!("Cleaned {stale} leftover permission entries from a previous crash."),
                AMBER,
            ));
        }

        // Background auto-indexer for installed Windows apps (.exe)
        let (tx, apps_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let apps = scan_installed_apps();
            let _ = tx.send(apps);
        });

        // Safe default sandbox workspace (dedicated empty folder so launching NEVER freezes the PC!)
        let safe_workspace = dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("AzezDefender")
            .join("workspace");
        let _ = std::fs::create_dir_all(&safe_workspace);

        // Support Explorer shell extension invocation: `azez-ui.exe --target "<path>"` or `--dir "<path>"`
        let cli_args: Vec<String> = std::env::args().collect();
        let mut initial_target = safe_workspace;
        let mut initial_single_file = false;
        let mut initial_command = "cmd.exe".to_string();
        let mut idx = 1;
        while idx < cli_args.len() {
            if matches!(cli_args[idx].as_str(), "--target" | "--dir") && idx + 1 < cli_args.len() {
                let p = PathBuf::from(&cli_args[idx + 1]);
                initial_single_file = p.is_file();
                if initial_single_file {
                    initial_command = p.display().to_string();
                }
                initial_target = p;
                break;
            }
            idx += 1;
        }

        Self {
            view: ActiveView::QuickLaunch,
            logo_tex,
            window_visible: true,
            initial_focus_sent: false,
            tray_rx: spawn_system_tray(),
            panic_flag: spawn_global_panic_hotkey(),
            instances: Vec::new(),
            selected_instance_id: None,
            last_sample_at: Instant::now(),
            pending_cow_diff: None,
            indexed_apps: Vec::new(),
            apps_rx: Some(apps_rx),
            app_search: String::new(),
            show_utility_apps: false,
            clone_app_path: String::new(),
            clone_instance_name: "Account 1".to_string(),
            clone_border_color: BorderColor::Cyan,
            clone_inject_userdata: true,
            saved_instances: list_named_instances(),
            single_file_lock: initial_single_file,
            target_path: initial_target.display().to_string(),
            command: initial_command,
            args_text: String::new(),
            persistent_state: false,
            persistent_instance_name: "work".to_string(),
            safe_preview_copy: false, // Off by default for instant <50ms launch
            decoy_trap_enabled: true,
            decoy_auto_kill: false,
            block_dynamic_code: false,
            block_child_processes: false,
            network_mode: NetworkMode::None,
            max_ram_mb: 2048,
            cpu_rate_percent: 80,
            selected_toolchains: BTreeSet::new(),
            allow_webcam: false,
            allow_microphone: false,
            allow_location: false,
            allow_localhost_loopback: false,
            context_menu_installed: is_context_menu_installed(),
            selftest_report: None,
            status_banner,
            show_about: false,
        }
    }

    fn kill_all_instances(&mut self, reason: &str) {
        let mut killed = 0usize;
        for inst in self.instances.drain(..) {
            let _ = inst.session.kill();
            killed += 1;
        }
        self.selected_instance_id = None;
        self.status_banner = Some((
            format!("{reason}: stopped {killed} active instance(s)."),
            CRIMSON,
        ));
    }

    fn trigger_selftest(&mut self) {
        let cli_exe = std::env::current_exe()
            .map(|e| {
                let azz = e.with_file_name("azz.exe");
                if azz.exists() {
                    azz
                } else {
                    let azez = e.with_file_name("azez.exe");
                    if azez.exists() {
                        azez
                    } else {
                        e
                    }
                }
            })
            .unwrap_or_else(|_| PathBuf::from("azz.exe"));
        match run_redteam_selftest(&cli_exe) {
            Ok(rep) => {
                let col = if rep.blocked_count == rep.total {
                    EMERALD
                } else {
                    CRIMSON
                };
                self.status_banner = Some((
                    format!(
                        "Security Self-Test: {}/{} Attacks Blocked in {}ms.",
                        rep.blocked_count, rep.total, rep.elapsed_ms
                    ),
                    col,
                ));
                self.selftest_report = Some(rep);
            }
            Err(e) => {
                self.status_banner = Some((format!("Self-Test failed: {e}"), CRIMSON));
            }
        }
    }

    fn launch_clone(&mut self) {
        let clean = self.clone_app_path.trim().trim_matches('"');
        if clean.is_empty() {
            self.status_banner = Some((
                "Pick an installed app or .exe file first.".to_string(),
                AMBER,
            ));
            return;
        }
        let cfg = CloneInstanceConfig {
            app_path: PathBuf::from(clean),
            instance_name: self.clone_instance_name.trim().to_string(),
            args: Vec::new(),
            border_color: self.clone_border_color,
            network_mode: NetworkMode::FullMonitored,
            inject_chromium_user_data_dir: self.clone_inject_userdata,
            max_ram_mb: Some(self.max_ram_mb),
            cpu_rate_percent: Some(self.cpu_rate_percent),
        };

        let clean_name = normalize_instance_name(&self.clone_instance_name);
        let _ = ensure_named_instance(NamedInstanceConfig {
            name: clean_name.clone(),
            command: clean.to_string(),
            args: Vec::new(),
            workspace_path: PathBuf::from(clean)
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".")),
            max_ram_mb: self.max_ram_mb,
            cpu_rate_percent: self.cpu_rate_percent,
            network_mode: NetworkMode::FullMonitored,
            border_color: self.clone_border_color,
        });

        let res =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| launch_cloned_instance(cfg)));
        match res {
            Ok(Ok(sess)) => {
                let app_stem = PathBuf::from(clean)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("App")
                    .to_string();
                let label = format!("@{clean_name} | {app_stem}");
                let id = sess.session_id.clone();
                let tracked =
                    TrackedInstance::new(label.clone(), "Clone", self.clone_border_color, sess);
                self.instances.push(tracked);
                self.selected_instance_id = Some(id);
                self.saved_instances = list_named_instances();
                self.status_banner = Some((
                    format!("Launched {label} in its own isolated window."),
                    EMERALD,
                ));
            }
            Ok(Err(e)) => self.status_banner = Some((format!("Launch failed: {e}"), CRIMSON)),
            Err(_) => self.status_banner = Some(("Launch aborted safely.".to_string(), CRIMSON)),
        }
    }

    fn launch_sandbox(&mut self) {
        let clean = self.target_path.trim().trim_matches('"');
        let p = PathBuf::from(clean);
        let target = if self.single_file_lock {
            TargetScope::SingleFile(p.clone())
        } else {
            TargetScope::Directory(p.clone())
        };
        let args: Vec<String> = self
            .args_text
            .split_whitespace()
            .map(ToString::to_string)
            .collect();
        let cmd_str = self.command.trim().trim_matches('"').to_string();

        let (persistent_profile_name, persistent_vfs_root, label) = if self.persistent_state {
            let inst_name = normalize_instance_name(&self.persistent_instance_name);
            let paths = ensure_named_instance(NamedInstanceConfig {
                name: inst_name.clone(),
                command: cmd_str.clone(),
                args: args.clone(),
                workspace_path: p,
                max_ram_mb: self.max_ram_mb,
                cpu_rate_percent: self.cpu_rate_percent,
                network_mode: self.network_mode,
                border_color: BorderColor::Emerald,
            });
            self.saved_instances = list_named_instances();
            match paths {
                Ok(np) => (
                    Some(format!("AzezDefender.Instance.{inst_name}")),
                    Some(np.vfs_dir),
                    format!("@{inst_name} | {cmd_str}"),
                ),
                Err(e) => {
                    self.status_banner = Some((format!("Instance setup failed: {e}"), CRIMSON));
                    return;
                }
            }
        } else {
            (None, None, format!("Burn | {cmd_str}"))
        };

        let cfg = SandboxConfig {
            target,
            command: cmd_str,
            args,
            shadow_mode: self.safe_preview_copy,
            network_mode: self.network_mode,
            allowlist_domains: Vec::new(),
            toolchains: self.selected_toolchains.iter().copied().collect(),
            max_ram_mb: Some(self.max_ram_mb),
            cpu_rate_percent: Some(self.cpu_rate_percent),
            prohibit_dynamic_code: self.block_dynamic_code,
            block_child_processes: self.block_child_processes,
            honeypot_enabled: self.decoy_trap_enabled,
            honeypot_auto_kill: self.decoy_auto_kill,
            extra_env: Default::default(),
            profile_name: None,
            persistent_profile_name,
            persistent_vfs_root,
            readonly_mounts: Vec::new(),
            border_color: Some(if self.persistent_state {
                BorderColor::Emerald
            } else {
                BorderColor::Crimson
            }),
            detonation_hardening: false,
            disallow_win32k: false,
            bno_isolation_prefix: None,
            allow_webcam: self.allow_webcam,
            allow_microphone: self.allow_microphone,
            allow_location: self.allow_location,
            use_appcontainer: true,
            uipi_restrict: true,
            working_dir_override: None,
            allow_localhost_loopback: self.allow_localhost_loopback,
        };

        match SandboxSession::launch(cfg) {
            Ok(sess) => {
                let id = sess.session_id.clone();
                let ms = sess.startup_ms;
                let border = if self.persistent_state {
                    BorderColor::Emerald
                } else {
                    BorderColor::Crimson
                };
                let tracked = TrackedInstance::new(label.clone(), "Sandbox", border, sess);
                self.instances.push(tracked);
                self.selected_instance_id = Some(id);
                self.status_banner = Some((format!("{label} started in {ms}ms."), EMERALD));
            }
            Err(err) => self.status_banner = Some((format!("Launch failed: {err}"), CRIMSON)),
        }
    }

    fn poll_live_state(&mut self) {
        // Receive auto-indexed apps when background scan completes
        if let Some(rx) = &self.apps_rx {
            if let Ok(apps) = rx.try_recv() {
                self.indexed_apps = apps;
                self.apps_rx = None;
            }
        }

        let elapsed = self.last_sample_at.elapsed().as_secs_f64();
        if elapsed < 0.25 {
            return;
        }
        self.last_sample_at = Instant::now();

        for inst in &mut self.instances {
            inst.sample(elapsed);
            if !inst.session.is_alive() && self.pending_cow_diff.is_none() {
                if let Ok(Some(diff)) = inst.session.cow_diff() {
                    if !diff.is_empty() {
                        self.pending_cow_diff = Some((inst.id.clone(), diff));
                    }
                }
            }
        }

        // Audit #2: Warn user if a launched instance exits in <300ms with 0 surviving child processes
        // (indicates possible single-instance IPC delegation to an existing host PID or instant crash).
        for inst in &self.instances {
            if !inst.session.is_alive() && inst.launched_at.elapsed().as_millis() < 300 {
                self.status_banner = Some((
                    format!(
                        "Warning: {} exited in <300ms - target may have delegated execution to an existing host instance or exited immediately.",
                        inst.label
                    ),
                    AMBER,
                ));
            }
        }

        // Remove exited instances (unless waiting on Safe Preview Copy diff review)
        let keep_id = self.pending_cow_diff.as_ref().map(|(id, _)| id.clone());
        self.instances
            .retain(|inst| inst.session.is_alive() || keep_id.as_deref() == Some(inst.id.as_str()));
    }

    fn handle_drag_and_drop(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(file) = dropped.first() {
            if let Some(path) = &file.path {
                match self.view {
                    ActiveView::Instances => {
                        self.clone_app_path = path.display().to_string();
                        self.status_banner =
                            Some((format!("Selected app: {}", path.display()), CYAN));
                    }
                    _ => {
                        self.single_file_lock = path.is_file();
                        self.target_path = path.display().to_string();
                        if path.is_file() {
                            self.command = path.display().to_string();
                        }
                        self.view = ActiveView::QuickLaunch;
                    }
                }
            }
        }
    }
}

impl eframe::App for AzezApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.initial_focus_sent {
            self.initial_focus_sent = true;
            ctx.send_viewport_cmd(ViewportCommand::Focus);
            remove_from_main_taskbar();
        }

        while let Ok(action) = self.tray_rx.try_recv() {
            match action {
                TrayAction::ToggleWindow => {
                    self.window_visible = !self.window_visible;
                    ctx.send_viewport_cmd(ViewportCommand::Visible(self.window_visible));
                    if self.window_visible {
                        ctx.send_viewport_cmd(ViewportCommand::Focus);
                        remove_from_main_taskbar();
                    }
                }
                TrayAction::RunSelfTest => {
                    self.window_visible = true;
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                    remove_from_main_taskbar();
                    self.view = ActiveView::AuditFeed;
                    self.trigger_selftest();
                }
                TrayAction::PanicKillAll => self.kill_all_instances("Tray Panic Kill"),
                TrayAction::Quit => {
                    self.kill_all_instances("Shutdown");
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        }

        if self.panic_flag.swap(false, Ordering::SeqCst) {
            self.kill_all_instances("Emergency Hotkey (Ctrl+Alt+Shift+K)");
        }

        self.handle_drag_and_drop(ctx);
        self.poll_live_state();
        handle_borderless_resize(ctx);

        ctx.request_repaint_after(std::time::Duration::from_millis(
            if !self.instances.is_empty() { 33 } else { 150 },
        ));

        // 1. Borderless Custom Top Drag Bar (NO native Windows controls)
        egui::TopBottomPanel::top("azez_topbar")
            .exact_height(46.0)
            .frame(
                egui::Frame::new()
                    .fill(BG_SIDEBAR)
                    .stroke(Stroke::new(1.0, BORDER_HAIRLINE))
                    .inner_margin(egui::Margin::symmetric(14, 0)),
            )
            .show(ctx, |ui| {
                let drag = ui.interact(
                    ui.max_rect(),
                    ui.id().with("drag"),
                    egui::Sense::click_and_drag(),
                );
                if drag.drag_started() {
                    ctx.send_viewport_cmd(ViewportCommand::StartDrag);
                }

                ui.horizontal_centered(|ui| {
                    if let Some(tex) = &self.logo_tex {
                        ui.image((tex.id(), Vec2::new(24.0, 24.0)));
                    }
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("AzezDefender")
                            .size(15.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(10.0);

                    let active_count = self.instances.len();
                    if active_count > 0 {
                        status_pill(ui, &format!("{active_count} ACTIVE"), EMERALD, EMERALD_TINT);
                    } else {
                        status_pill(ui, "READY", EMERALD, EMERALD_TINT);
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("X").size(13.0).strong().color(TEXT_SECONDARY),
                                )
                                .fill(Color32::TRANSPARENT)
                                .stroke(Stroke::NONE)
                                .min_size(Vec2::new(28.0, 26.0)),
                            )
                            .on_hover_text("Hide to System Tray (Right-click tray icon to Quit)")
                            .clicked()
                        {
                            self.window_visible = false;
                            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("-").size(15.0).strong().color(TEXT_SECONDARY),
                                )
                                .fill(Color32::TRANSPARENT)
                                .stroke(Stroke::NONE)
                                .min_size(Vec2::new(28.0, 26.0)),
                            )
                            .on_hover_text("Minimize to System Tray")
                            .clicked()
                        {
                            self.window_visible = false;
                            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("i").size(12.5).strong().color(TEXT_SECONDARY),
                                )
                                .fill(Color32::TRANSPARENT)
                                .stroke(Stroke::new(1.0, BORDER_HAIRLINE))
                                .min_size(Vec2::new(24.0, 24.0)),
                            )
                            .on_hover_text("About AzezDefender")
                            .clicked()
                        {
                            self.show_about = !self.show_about;
                        }
                    });
                });
            });

        // 2. Clean Left Navigation Rail (4 focused views)
        egui::SidePanel::left("azez_left_nav")
            .exact_width(180.0)
            .frame(
                egui::Frame::new()
                    .fill(BG_SIDEBAR)
                    .stroke(Stroke::new(1.0, BORDER_HAIRLINE))
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ctx, |ui| {
                ui.add_space(6.0);
                nav_item(ui, &mut self.view, ActiveView::QuickLaunch, "Quick Launch");
                nav_item(ui, &mut self.view, ActiveView::Telemetry, "Live Telemetry");
                nav_item(
                    ui,
                    &mut self.view,
                    ActiveView::AuditFeed,
                    "Audit & Honeypot",
                );
                nav_item(
                    ui,
                    &mut self.view,
                    ActiveView::Instances,
                    "Instances & Clones",
                );
            });

        // 3. Connected Right-Hand Live Monitor & Controls Sidebar (RAM, CPU, Freeze/Kill, Limits!)
        egui::SidePanel::right("azez_live_monitor")
            .exact_width(295.0)
            .frame(
                egui::Frame::new()
                    .fill(BG_SIDEBAR)
                    .stroke(Stroke::new(1.0, BORDER_HAIRLINE))
                    .inner_margin(egui::Margin::same(14)),
            )
            .show(ctx, |ui| {
                self.render_connected_monitor_sidebar(ui);
            });

        // 4. Main Workspace Canvas
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG_CANVAS)
                    .inner_margin(egui::Margin::same(20)),
            )
            .show(ctx, |ui| {
                if let Some((msg, color)) = self.status_banner.clone() {
                    egui::Frame::new()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0, color.linear_multiply(0.75)))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(egui::Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(msg).color(color).size(12.5));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("X").clicked() {
                                            self.status_banner = None;
                                        }
                                    },
                                );
                            });
                        });
                    ui.add_space(12.0);
                }

                egui::ScrollArea::vertical().show(ui, |ui| match self.view {
                    ActiveView::QuickLaunch => self.render_quick_launch_view(ui),
                    ActiveView::Telemetry => self.render_telemetry_view(ui),
                    ActiveView::AuditFeed => self.render_audit_feed_view(ui),
                    ActiveView::Instances => self.render_cloner_view(ui),
                });
            });

        // Clean About Modal (keeps main toolbar purely product-focused)
        if self.show_about {
            egui::Window::new("About AzezDefender")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        if let Some(tex) = &self.logo_tex {
                            ui.image((tex.id(), Vec2::new(36.0, 36.0)));
                        }
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("AzezDefender v0.1.0")
                                    .size(16.0)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.label(
                                RichText::new("Created by Omar Kamal (@blueto100)")
                                    .size(12.5)
                                    .color(TEXT_SECONDARY),
                            );
                        });
                    });
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("Licensed under MIT OR Apache-2.0")
                            .size(12.0)
                            .color(EMERALD),
                    );
                    ui.hyperlink_to(
                        "https://github.com/blueto100/AzezDefender",
                        "https://github.com/blueto100/AzezDefender",
                    );
                    ui.add_space(8.0);
                    if ui.button("Close").clicked() {
                        self.show_about = false;
                    }
                });
        }
    }
}

impl AzezApp {
    /// Connected right-hand sidebar showing live per-instance RAM/CPU + Specific Controls.
    fn render_connected_monitor_sidebar(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("LIVE INSTANCES").size(11.0).strong().color(TEXT_MUTED));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !self.instances.is_empty()
                        && ui
                            .add(
                                egui::Button::new(RichText::new("Stop All").size(11.0).color(CRIMSON))
                                    .fill(CRIMSON_TINT)
                                    .stroke(Stroke::new(1.0, CRIMSON)),
                            )
                            .clicked()
                    {
                        self.kill_all_instances("Stopped All");
                    }
                });
            });
            ui.add_space(6.0);

            if self.instances.is_empty() {
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("No running instances yet.\nLaunch an App Clone or Sandbox to inspect live RAM & CPU here.")
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                    );
                });
            } else {
                let mut kill_idx = None;
                let mut toggle_freeze_idx = None;
                for (idx, inst) in self.instances.iter().enumerate() {
                    let selected = self.selected_instance_id.as_deref() == Some(inst.id.as_str());
                    egui::Frame::new()
                        .fill(if selected { BG_CARD_HOVER } else { BG_CARD })
                        .stroke(Stroke::new(1.0, if selected { CYAN } else { BORDER_HAIRLINE }))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            let header = ui.horizontal(|ui| {
                                ui.label(RichText::new(&inst.label).strong().size(12.5).color(TEXT_PRIMARY));
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.label(RichText::new(inst.kind).size(10.5).color(CYAN));
                                });
                            });
                            if header.response.interact(egui::Sense::click()).clicked() {
                                self.selected_instance_id = Some(inst.id.clone());
                            }
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "RAM: {:.1} MB  |  CPU: {:.1}%",
                                        inst.ram_mb, inst.cpu_pct
                                    ))
                                    .monospace()
                                    .size(11.5)
                                    .color(EMERALD),
                                );
                            });
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "PID {} | {} border",
                                        inst.last_tel.root_pid,
                                        inst.border.label()
                                    ))
                                    .size(10.5)
                                    .color(TEXT_MUTED),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.small_button("Kill").clicked() {
                                        kill_idx = Some(idx);
                                    }
                                    let f_lbl = if inst.last_tel.job.frozen { "Resume" } else { "Freeze" };
                                    if ui.small_button(f_lbl).clicked() {
                                        toggle_freeze_idx = Some(idx);
                                    }
                                });
                            });
                        });
                    ui.add_space(6.0);
                }

                if let Some(i) = toggle_freeze_idx {
                    let inst = &self.instances[i];
                    if inst.last_tel.job.frozen {
                        let _ = inst.session.resume();
                    } else {
                        let _ = inst.session.freeze();
                    }
                }
                if let Some(i) = kill_idx {
                    let inst = self.instances.remove(i);
                    let _ = inst.session.kill();
                }

                // Live RAM & CPU Sparkline for the selected instance
                let active_sel = self
                    .selected_instance_id
                    .as_deref()
                    .and_then(|id| self.instances.iter().find(|i| i.id == id))
                    .or_else(|| self.instances.first());
                if let Some(inst) = active_sel {
                    ui.add_space(4.0);
                    mini_plot(ui, "RAM (MB)", &inst.ram_history, CYAN);
                    ui.add_space(6.0);
                    mini_plot(ui, "CPU (%)", &inst.cpu_history, EMERALD);
                }
            }

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(8.0);

            // Specific Controls Panel (always accessible!)
            ui.label(RichText::new("CONTROLS & LIMITS").size(11.0).strong().color(TEXT_MUTED));
            ui.add_space(6.0);

            ui.label(RichText::new(format!("Max Memory Limit: {} MB", self.max_ram_mb)).size(12.0).color(TEXT_PRIMARY));
            ui.add(egui::Slider::new(&mut self.max_ram_mb, 256..=16384).show_value(false));

            ui.label(RichText::new(format!("Max CPU Limit: {}%", self.cpu_rate_percent)).size(12.0).color(TEXT_PRIMARY));
            ui.add(egui::Slider::new(&mut self.cpu_rate_percent, 10..=100).show_value(false));

            ui.add_space(6.0);
            ui.label(RichText::new("Hardware Permissions (Sandbox)").size(11.5).color(TEXT_SECONDARY));
            ui.checkbox(&mut self.allow_webcam, "Allow Webcam");
            ui.checkbox(&mut self.allow_microphone, "Allow Microphone");
            ui.checkbox(&mut self.allow_location, "Allow GPS Location");
            ui.checkbox(&mut self.allow_localhost_loopback, "Allow Localhost Loopback (127.0.0.1)");

            ui.add_space(6.0);
            ui.label(
                RichText::new("Emergency Kill All: Ctrl + Alt + Shift + K")
                    .size(11.0)
                    .color(CRIMSON),
            );
        });
    }

    fn render_cloner_view(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("App Cloner").size(22.0).strong());
        ui.label(
            RichText::new("Launch multiple separate instances of any app with isolated accounts, cookies, and color-coded borders.")
                .size(13.0)
                .color(TEXT_SECONDARY),
        );
        ui.add_space(12.0);

        // Selected App + Launch Card
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.clone_app_path)
                        .desired_width(ui.available_width() - 105.0)
                        .hint_text("Pick an app below or browse for any .exe..."),
                );
                if ui.button("Pick .exe...").clicked() {
                    if let Some(p) =
                        pick_file_with_title("AzezDefender - Select Application (.exe)")
                    {
                        self.clone_app_path = p.display().to_string();
                    }
                }
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Instance Name:").color(TEXT_SECONDARY));
                ui.add(
                    egui::TextEdit::singleline(&mut self.clone_instance_name).desired_width(160.0),
                );
                ui.checkbox(
                    &mut self.clone_inject_userdata,
                    "Separate browser/Electron profile",
                );
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Window Border:").color(TEXT_SECONDARY));
                for &color in BorderColor::presets() {
                    ui.selectable_value(&mut self.clone_border_color, color, color.label());
                }
            });

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("Launch Instance")
                                .size(14.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        )
                        .fill(CRIMSON)
                        .min_size(Vec2::new(160.0, 38.0)),
                    )
                    .clicked()
                {
                    self.launch_clone();
                }
                if ui.button("Create Desktop Shortcut").clicked() {
                    let app = PathBuf::from(self.clone_app_path.trim().trim_matches('"'));
                    let exe = std::env::current_exe()
                        .map(|e| {
                            let cli = e.with_file_name("azez.exe");
                            if cli.exists() {
                                cli
                            } else {
                                e
                            }
                        })
                        .unwrap_or_else(|_| PathBuf::from("azez.exe"));
                    let stem = app.file_stem().and_then(|s| s.to_str()).unwrap_or("App");
                    let spec = ShortcutSpec {
                        name: format!("{stem}-{}", self.clone_instance_name.trim()),
                        target_exe: exe,
                        arguments: format!(
                            r#"clone "{}" --instance "{}" --border-color {}"#,
                            app.display(),
                            self.clone_instance_name.trim(),
                            self.clone_border_color.label().to_lowercase()
                        ),
                        working_dir: app
                            .parent()
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from(".")),
                        description: format!("AzezDefender Instance: {stem}"),
                        icon_path: Some(app),
                        output_dir: desktop_dir(),
                    };
                    match create_windows_shortcut(&spec) {
                        Ok(p) => {
                            self.status_banner =
                                Some((format!("Shortcut saved: {}", p.display()), EMERALD))
                        }
                        Err(e) => {
                            self.status_banner = Some((format!("Shortcut error: {e}"), CRIMSON))
                        }
                    }
                }
            });
        });

        // Saved Named Persistent Instances (`@<name>`) & Memory Cards
        if !self.saved_instances.is_empty() {
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "SAVED PERSISTENT INSTANCES & MEMORY ({})",
                            self.saved_instances.len()
                        ))
                        .size(11.0)
                        .strong()
                        .color(TEXT_MUTED),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Refresh").clicked() {
                            self.saved_instances = list_named_instances();
                        }
                    });
                });
                ui.add_space(6.0);

                let mut launch_item: Option<NamedInstanceSummary> = None;
                let mut snap_name: Option<String> = None;
                let mut wipe_name: Option<String> = None;

                for item in &self.saved_instances {
                    let live_ram = self
                        .instances
                        .iter()
                        .find(|i| i.label.starts_with(&format!("@{}", item.name)))
                        .map(|i| i.ram_mb);
                    let disk_mb = item.disk_bytes as f64 / (1024.0 * 1024.0);
                    let quota = item.config.max_ram_mb.max(1) as f32;
                    let used = live_ram.unwrap_or(0.0) as f32;
                    let frac = (used / quota).clamp(0.0, 1.0);

                    egui::Frame::new()
                        .fill(BG_CANVAS)
                        .stroke(Stroke::new(1.0, BORDER_HAIRLINE))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("@{}", item.name))
                                        .strong()
                                        .size(13.5)
                                        .color(TEXT_PRIMARY),
                                );
                                status_pill(
                                    ui,
                                    item.config.border_color.label(),
                                    CYAN,
                                    BG_CARD_HOVER,
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "{disk_mb:.2} MB on disk | {} files",
                                        item.file_count
                                    ))
                                    .size(11.5)
                                    .color(TEXT_SECONDARY),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Wipe State").clicked() {
                                            wipe_name = Some(item.name.clone());
                                        }
                                        if ui.small_button("Snapshot Memory").clicked() {
                                            snap_name = Some(item.name.clone());
                                        }
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Launch")
                                                        .size(11.5)
                                                        .color(Color32::BLACK)
                                                        .strong(),
                                                )
                                                .fill(EMERALD),
                                            )
                                            .clicked()
                                        {
                                            launch_item = Some(item.clone());
                                        }
                                    },
                                );
                            });
                            ui.add(egui::ProgressBar::new(frac).desired_height(10.0).text(
                                format!("RAM: {:.0} MB / {} MB", used, item.config.max_ram_mb),
                            ));
                        });
                    ui.add_space(6.0);
                }

                if let Some(it) = launch_item {
                    self.clone_app_path = it.config.command.clone();
                    self.clone_instance_name = it.name.clone();
                    self.clone_border_color = it.config.border_color;
                    self.max_ram_mb = it.config.max_ram_mb;
                    self.cpu_rate_percent = it.config.cpu_rate_percent;
                    self.launch_clone();
                }
                if let Some(name) = snap_name {
                    match snapshot_named_instance(&name) {
                        Ok(p) => {
                            self.status_banner =
                                Some((format!("Snapshot saved: {}", p.display()), EMERALD))
                        }
                        Err(e) => {
                            self.status_banner = Some((format!("Snapshot error: {e}"), CRIMSON))
                        }
                    }
                }
                if let Some(name) = wipe_name {
                    match wipe_named_instance(&name) {
                        Ok(()) => {
                            self.saved_instances = list_named_instances();
                            self.status_banner =
                                Some((format!("Wiped all saved state for @{name}."), AMBER));
                        }
                        Err(e) => self.status_banner = Some((format!("Wipe error: {e}"), CRIMSON)),
                    }
                }
            });
        }

        ui.add_space(12.0);

        // Curated Settings-Grade Installed Apps Card
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let visible_count = self
                .indexed_apps
                .iter()
                .filter(|a| self.show_utility_apps || !a.is_utility)
                .count();
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("INSTALLED APPS ({visible_count})"))
                        .size(11.0)
                        .strong()
                        .color(TEXT_MUTED),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Browse custom .exe...").clicked() {
                        if let Some(p) =
                            pick_file_with_title("AzezDefender — Select Custom Executable")
                        {
                            self.clone_app_path = p.display().to_string();
                        }
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.app_search)
                            .desired_width(180.0)
                            .hint_text("Search apps..."),
                    );
                });
            });
            ui.checkbox(&mut self.show_utility_apps, "Show system & utility tools");
            ui.add_space(4.0);

            if self.indexed_apps.is_empty() {
                ui.label(RichText::new("Scanning installed applications...").color(TEXT_SECONDARY));
            } else {
                let q = self.app_search.to_lowercase();
                let mut shown_recommended_hdr = false;
                let mut shown_other_hdr = false;
                egui::ScrollArea::vertical()
                    .max_height(260.0)
                    .show(ui, |ui| {
                        for app in &self.indexed_apps {
                            if !self.show_utility_apps && app.is_utility {
                                continue;
                            }
                            if !q.is_empty() && !app.name.to_lowercase().contains(&q) {
                                continue;
                            }
                            if app.recommended && !shown_recommended_hdr {
                                shown_recommended_hdr = true;
                                ui.label(
                                    RichText::new("RECOMMENDED")
                                        .size(10.0)
                                        .strong()
                                        .color(EMERALD),
                                );
                            } else if !app.recommended && shown_recommended_hdr && !shown_other_hdr
                            {
                                shown_other_hdr = true;
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new("OTHER APPS")
                                        .size(10.0)
                                        .strong()
                                        .color(TEXT_MUTED),
                                );
                            }
                            let selected = self
                                .clone_app_path
                                .eq_ignore_ascii_case(&app.path.to_string_lossy());
                            let row = ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(&app.name).size(12.5).color(if selected {
                                            CYAN
                                        } else {
                                            TEXT_PRIMARY
                                        }),
                                    )
                                    .fill(if selected {
                                        BG_CARD_HOVER
                                    } else {
                                        Color32::TRANSPARENT
                                    })
                                    .stroke(Stroke::NONE)
                                    .min_size(Vec2::new(ui.available_width(), 28.0)),
                                )
                                .on_hover_text(app.path.display().to_string());
                            if row.clicked() {
                                self.clone_app_path = app.path.display().to_string();
                            }
                        }
                    });
            }
        });
    }

    fn render_quick_launch_view(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new("Quick Launch & Drop Zone")
                .size(22.0)
                .strong(),
        );
        ui.label(
            RichText::new("Drop any file or folder here to launch an AI agent, script, browser --app, or .exe locked strictly to 1 file or 1 folder inside a native Windows AppContainer.")
                .size(13.0)
                .color(TEXT_SECONDARY),
        );
        ui.add_space(12.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.single_file_lock, false, "Folder Lock");
                ui.selectable_value(&mut self.single_file_lock, true, "Single-File Lock");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Pick Folder...").clicked() {
                        if let Some(p) = pick_folder() {
                            self.single_file_lock = false;
                            self.target_path = p.display().to_string();
                        }
                    }
                    if ui.button("Pick File...").clicked() {
                        if let Some(p) = pick_file() {
                            self.single_file_lock = true;
                            self.target_path = p.display().to_string();
                        }
                    }
                });
            });

            ui.add(
                egui::TextEdit::singleline(&mut self.target_path)
                    .desired_width(ui.available_width())
                    .hint_text("Allowed folder or single file path (or drag & drop anywhere)..."),
            );

            ui.add_space(8.0);
            ui.label(
                RichText::new("COMMAND / APPLICATION")
                    .size(11.0)
                    .strong()
                    .color(TEXT_MUTED),
            );
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.command)
                        .desired_width(180.0)
                        .hint_text("claude, python, cmd.exe, or .exe"),
                );
                if ui.button("Pick .exe").clicked() {
                    if let Some(p) = pick_file_with_title("AzezDefender — Select Executable") {
                        self.command = p.display().to_string();
                    }
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.args_text)
                        .desired_width(ui.available_width())
                        .hint_text("Arguments (optional, e.g. --app=https://chatgpt.com)"),
                );
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Quick Fill:").size(11.5).color(TEXT_MUTED));
                if ui.small_button("cmd.exe").clicked() {
                    self.command = "cmd.exe".to_string();
                    self.args_text.clear();
                }
                if ui.small_button("python").clicked() {
                    self.command = "python".to_string();
                    self.args_text.clear();
                }
                if ui.small_button("claude").clicked() {
                    self.command = "claude".to_string();
                    self.args_text.clear();
                }
                if ui.small_button("Edge --app").clicked() {
                    self.command =
                        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".to_string();
                    self.args_text = "--app=https://chatgpt.com".to_string();
                }
            });

            ui.add_space(10.0);
            ui.label(
                RichText::new("STATE LIFECYCLE")
                    .size(11.0)
                    .strong()
                    .color(TEXT_MUTED),
            );
            ui.horizontal(|ui| {
                ui.selectable_value(
                    &mut self.persistent_state,
                    false,
                    "Auto-Burn (--burn · Disposable VFS)",
                );
                ui.selectable_value(
                    &mut self.persistent_state,
                    true,
                    "Persistent State (@instance)",
                );
                if self.persistent_state {
                    ui.label(RichText::new("@").monospace().color(EMERALD));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.persistent_instance_name)
                            .desired_width(120.0)
                            .hint_text("work"),
                    );
                }
            });

            ui.add_space(10.0);
            ui.label(
                RichText::new("NETWORK MODE")
                    .size(11.0)
                    .strong()
                    .color(TEXT_MUTED),
            );
            ui.horizontal(|ui| {
                ui.selectable_value(
                    &mut self.network_mode,
                    NetworkMode::None,
                    "No Internet (Air-Gapped)",
                );
                ui.selectable_value(
                    &mut self.network_mode,
                    NetworkMode::Allowlist,
                    "AI APIs Only",
                );
                ui.selectable_value(
                    &mut self.network_mode,
                    NetworkMode::FullMonitored,
                    "Full Internet (Monitored)",
                );
            });

            ui.add_space(10.0);
            ui.label(
                RichText::new("KERNEL ISOLATION CONTROLS")
                    .size(11.0)
                    .strong()
                    .color(TEXT_MUTED),
            );

            ui.checkbox(
                &mut self.safe_preview_copy,
                "Shadow Copy-on-Write (-s · Review Changes Before Saving)",
            );
            ui.label(
                RichText::new("    Stages your folder to a temporary copy so you can Accept or Discard file edits after exit (max 256 MB).")
                    .size(11.5)
                    .color(TEXT_MUTED),
            );

            ui.checkbox(
                &mut self.decoy_trap_enabled,
                "Decoy File Trap (Credential Theft Detection)",
            );
            ui.label(
                RichText::new("    Plants canary .aws / .ssh files inside the sandbox VFS and fires a TRIPWIRE alert if accessed.")
                    .size(11.5)
                    .color(TEXT_MUTED),
            );

            ui.checkbox(&mut self.block_dynamic_code, "Block Dynamic Code Generation");
            ui.label(
                RichText::new("    Enforces ACG mitigation to block JIT/shellcode allocation (leave off for Python, Node.js, and browsers).")
                    .size(11.5)
                    .color(TEXT_MUTED),
            );

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.allow_webcam, "Allow Webcam");
                ui.checkbox(&mut self.allow_microphone, "Allow Microphone");
                ui.checkbox(&mut self.allow_location, "Allow Location");
                ui.checkbox(&mut self.allow_localhost_loopback, "Allow Localhost (127.0.0.1)");
            });

            ui.add_space(12.0);
            if ui
                .add(
                    egui::Button::new(
                        RichText::new("Launch Isolated Sandbox")
                            .size(14.5)
                            .strong()
                            .color(TEXT_PRIMARY),
                    )
                    .fill(CRIMSON)
                    .min_size(Vec2::new(220.0, 42.0)),
                )
                .clicked()
            {
                self.launch_sandbox();
            }
        });

        // Shadow Copy-on-Write Diff Review
        if let Some((inst_id, diff)) = self.pending_cow_diff.clone() {
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(format!(
                        "SHADOW COPY-ON-WRITE — {} CHANGE(S)",
                        diff.total_changes()
                    ))
                    .size(11.5)
                    .strong()
                    .color(CYAN),
                );
                for p in &diff.created {
                    ui.label(
                        RichText::new(format!("+ Created  {}", p.display()))
                            .monospace()
                            .color(EMERALD),
                    );
                }
                for p in &diff.modified {
                    ui.label(
                        RichText::new(format!("~ Modified {}", p.display()))
                            .monospace()
                            .color(AMBER),
                    );
                }
                for p in &diff.deleted {
                    ui.label(
                        RichText::new(format!("- Deleted  {}", p.display()))
                            .monospace()
                            .color(CRIMSON),
                    );
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Apply Changes")
                                    .color(Color32::BLACK)
                                    .strong(),
                            )
                            .fill(EMERALD),
                        )
                        .clicked()
                    {
                        if let Some(inst) = self.instances.iter_mut().find(|i| i.id == inst_id) {
                            let _ = inst.session.accept_cow();
                        }
                        self.pending_cow_diff = None;
                        self.status_banner =
                            Some(("Applied changes to workspace.".to_string(), EMERALD));
                    }
                    if ui.button("Discard Changes").clicked() {
                        if let Some(inst) = self.instances.iter_mut().find(|i| i.id == inst_id) {
                            let _ = inst.session.discard_cow();
                        }
                        self.pending_cow_diff = None;
                        self.status_banner = Some((
                            "Discarded changes. Original folder untouched.".to_string(),
                            AMBER,
                        ));
                    }
                });
            });
        }
    }

    fn render_telemetry_view(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Live Sandbox Telemetry").size(22.0).strong());
        ui.label(
            RichText::new("Real-time CPU, RAM, and Disk I/O graphs, active PIDs, active kernel TCP sockets, and instant Freeze / Kill controls.")
                .size(13.0)
                .color(TEXT_SECONDARY),
        );
        ui.add_space(12.0);

        if self.instances.is_empty() {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("No active sandbox instances running. Launch one from Quick Launch or Instances & Clones to inspect live telemetry.")
                        .color(TEXT_SECONDARY),
                );
            });
            return;
        }

        ui.horizontal_wrapped(|ui| {
            for inst in &self.instances {
                let selected = self.selected_instance_id.as_deref() == Some(inst.id.as_str());
                if ui.selectable_label(selected, &inst.label).clicked() {
                    self.selected_instance_id = Some(inst.id.clone());
                }
            }
        });
        ui.add_space(10.0);

        let sel_idx = self
            .selected_instance_id
            .as_deref()
            .and_then(|id| self.instances.iter().position(|i| i.id == id))
            .unwrap_or(0);

        let mut do_freeze_toggle = false;
        let mut do_kill = false;

        if let Some(inst) = self.instances.get(sel_idx) {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(&inst.label)
                            .size(15.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(8.0);
                    status_pill(
                        ui,
                        if inst.last_tel.job.frozen {
                            "FROZEN"
                        } else {
                            "RUNNING"
                        },
                        if inst.last_tel.job.frozen {
                            AMBER
                        } else {
                            EMERALD
                        },
                        if inst.last_tel.job.frozen {
                            AMBER_TINT
                        } else {
                            EMERALD_TINT
                        },
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Kill Tree").strong().color(TEXT_PRIMARY),
                                )
                                .fill(CRIMSON),
                            )
                            .clicked()
                        {
                            do_kill = true;
                        }
                        let flbl = if inst.last_tel.job.frozen {
                            "Resume"
                        } else {
                            "Freeze"
                        };
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(flbl).strong().color(Color32::BLACK),
                                )
                                .fill(AMBER),
                            )
                            .clicked()
                        {
                            do_freeze_toggle = true;
                        }
                    });
                });

                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "SID: {}  |  Root PID: {}  |  Uptime: {:.1}s  |  Disk I/O: {:.2} MB",
                        inst.last_tel.appcontainer_sid,
                        inst.last_tel.root_pid,
                        inst.last_tel.uptime_secs,
                        inst.disk_mb
                    ))
                    .monospace()
                    .size(11.0)
                    .color(TEXT_SECONDARY),
                );

                ui.add_space(10.0);
                mini_plot(ui, "CPU USAGE (%)", &inst.cpu_history, CYAN);
                ui.add_space(8.0);
                mini_plot(ui, "MEMORY WORKING SET (MB)", &inst.ram_history, EMERALD);
                ui.add_space(8.0);
                mini_plot(ui, "DISK I/O CUMULATIVE (MB)", &inst.disk_history, AMBER);
            });

            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(format!(
                        "ACTIVE PIDS ({})",
                        inst.last_tel.job.active_pids.len()
                    ))
                    .size(11.0)
                    .strong()
                    .color(TEXT_MUTED),
                );
                let pid_str = inst
                    .last_tel
                    .job
                    .active_pids
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                ui.label(
                    RichText::new(if pid_str.is_empty() {
                        "(none)".to_string()
                    } else {
                        pid_str
                    })
                    .monospace()
                    .size(12.0)
                    .color(TEXT_PRIMARY),
                );

                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!(
                        "ACTIVE TCP SOCKETS ({})",
                        inst.last_tel.tcp_connections.len()
                    ))
                    .size(11.0)
                    .strong()
                    .color(TEXT_MUTED),
                );
                if inst.last_tel.tcp_connections.is_empty() {
                    ui.label(
                        RichText::new("No open TCP sockets (air-gapped or idle).")
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                    );
                } else {
                    for conn in &inst.last_tel.tcp_connections {
                        ui.label(
                            RichText::new(format!(
                                "PID {}  {}:{}  ->  {}:{}  [{:?}]",
                                conn.pid,
                                conn.local_addr,
                                conn.local_port,
                                conn.remote_addr,
                                conn.remote_port,
                                conn.state
                            ))
                            .monospace()
                            .size(11.5)
                            .color(CYAN),
                        );
                    }
                }
            });
        }

        if do_freeze_toggle {
            if let Some(inst) = self.instances.get_mut(sel_idx) {
                if inst.last_tel.job.frozen {
                    let _ = inst.session.resume();
                } else {
                    let _ = inst.session.freeze();
                }
            }
        }
        if do_kill {
            let inst = self.instances.remove(sel_idx);
            let _ = inst.session.kill();
            self.selected_instance_id = self.instances.first().map(|i| i.id.clone());
        }
    }

    fn render_audit_feed_view(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Audit & Honeypot Feed").size(22.0).strong());
        ui.label(
            RichText::new("Live kernel audit stream (READ / WRITE / BLOCKED / TRIPWIRE), report export, 12-Attack Security Self-Test, and Explorer integration.")
                .size(13.0)
                .color(TEXT_SECONDARY),
        );
        ui.add_space(12.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("LIVE AUDIT & TRIPWIRE STREAM")
                        .size(11.0)
                        .strong()
                        .color(TEXT_MUTED),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Export Audit Report (JSON)").clicked() {
                        let mut all_events = Vec::new();
                        for inst in &self.instances {
                            all_events.extend(inst.session.audit.snapshot());
                        }
                        let out = desktop_dir().join(format!(
                            "azez-audit-{}.json",
                            chrono::Local::now().format("%Y%m%d-%H%M%S")
                        ));
                        match serde_json::to_string_pretty(&all_events)
                            .ok()
                            .and_then(|s| std::fs::write(&out, s).ok())
                        {
                            Some(()) => {
                                self.status_banner = Some((
                                    format!(
                                        "Exported {} audit event(s) to {}",
                                        all_events.len(),
                                        out.display()
                                    ),
                                    EMERALD,
                                ));
                            }
                            None => {
                                self.status_banner =
                                    Some(("Failed to export audit report.".to_string(), CRIMSON));
                            }
                        }
                    }
                });
            });
            ui.add_space(6.0);

            let mut events = Vec::new();
            for inst in &self.instances {
                for ev in inst.session.audit.snapshot() {
                    events.push((inst.label.clone(), ev));
                }
            }
            events.sort_by_key(|(_, e)| e.timestamp);

            if events.is_empty() {
                ui.label(
                    RichText::new("No audit events yet. Launch a sandbox to stream READ / WRITE / BLOCKED / TRIPWIRE telemetry here.")
                        .size(12.0)
                        .color(TEXT_SECONDARY),
                );
            } else {
                egui::ScrollArea::vertical()
                    .max_height(240.0)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for (lbl, ev) in events.iter().rev().take(80) {
                            let col = match ev.kind {
                                AuditEventKind::Blocked | AuditEventKind::HoneypotAlert => CRIMSON,
                                AuditEventKind::ProcessStart => EMERALD,
                                AuditEventKind::Network => CYAN,
                                AuditEventKind::Write
                                | AuditEventKind::Create
                                | AuditEventKind::Delete => AMBER,
                                _ => TEXT_SECONDARY,
                            };
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(ev.timestamp.format("%H:%M:%S").to_string())
                                        .monospace()
                                        .size(11.0)
                                        .color(TEXT_MUTED),
                                );
                                ui.label(
                                    RichText::new(ev.kind.badge())
                                        .monospace()
                                        .size(11.0)
                                        .strong()
                                        .color(col),
                                );
                                ui.label(
                                    RichText::new(format!("[{lbl}] {}", ev.detail))
                                        .size(11.5)
                                        .color(TEXT_PRIMARY),
                                );
                            });
                        }
                    });
            }
        });

        ui.add_space(12.0);

        // Windows File Explorer Right-Click Context Menu
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("FILE EXPLORER RIGHT-CLICK MENU")
                        .size(11.0)
                        .strong()
                        .color(TEXT_MUTED),
                );
                ui.add_space(8.0);
                if self.context_menu_installed {
                    status_pill(ui, "INSTALLED", EMERALD, EMERALD_TINT);
                } else {
                    status_pill(ui, "NOT INSTALLED", AMBER, AMBER_TINT);
                }
            });
            ui.label(
                RichText::new("Adds \"Run Isolated\" with the AzezDefender logo directly on the top-level Windows 11 right-click menu for any folder or app (zero Admin prompt).")
                    .size(12.5)
                    .color(TEXT_SECONDARY),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("Enable 'Run Isolated' Menu")
                                .strong()
                                .color(Color32::BLACK),
                        )
                        .fill(EMERALD),
                    )
                    .clicked()
                {
                    if let Ok(exe) = std::env::current_exe() {
                        let cli = exe.with_file_name("azz.exe");
                        let target = if cli.exists() { cli } else { exe };
                        match install_context_menu(&target) {
                            Ok(()) => {
                                self.context_menu_installed = true;
                                self.status_banner = Some((
                                    "Enabled top-level right-click 'Run Isolated' menu."
                                        .to_string(),
                                    EMERALD,
                                ));
                            }
                            Err(e) => self.status_banner = Some((format!("Error: {e}"), CRIMSON)),
                        }
                    }
                }
                if ui.button("Remove Right-Click Menu").clicked() {
                    let _ = remove_context_menu();
                    self.context_menu_installed = false;
                    self.status_banner = Some((
                        "Removed File Explorer right-click menu.".to_string(),
                        AMBER,
                    ));
                }
                if ui
                    .button(format!(
                        "Clean Up Leftover Permissions ({})",
                        pending_journal_count()
                    ))
                    .clicked()
                {
                    if let Ok(rep) = cleanup_stale_acls() {
                        self.status_banner = Some((
                            format!("Cleaned {} leftover entries.", rep.restored),
                            EMERALD,
                        ));
                    }
                }
            });
        });

        ui.add_space(12.0);

        // Built-In 12-Attack Security Self-Test
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("12-ATTACK KERNEL SECURITY SELF-TEST")
                        .size(11.0)
                        .strong()
                        .color(TEXT_MUTED),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Run Self-Test").clicked() {
                        self.trigger_selftest();
                    }
                });
            });
            ui.label(
                RichText::new("Runs 12 attack probes inside a real Windows AppContainer to verify every kernel wall is holding.")
                    .size(12.5)
                    .color(TEXT_SECONDARY),
            );
            if let Some(rep) = &self.selftest_report {
                ui.add_space(8.0);
                let ok = rep.blocked_count == rep.total;
                status_pill(
                    ui,
                    &format!(
                        "{}/{} BLOCKED ({}ms)",
                        rep.blocked_count, rep.total, rep.elapsed_ms
                    ),
                    if ok { EMERALD } else { CRIMSON },
                    if ok { EMERALD_TINT } else { CRIMSON_TINT },
                );
                ui.add_space(6.0);
                for c in &rep.checks {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(if c.blocked { "BLOCKED" } else { "FAILED" })
                                .size(10.5)
                                .strong()
                                .color(if c.blocked { EMERALD } else { CRIMSON }),
                        );
                        ui.label(RichText::new(&c.name).size(12.0).color(TEXT_PRIMARY));
                    });
                }
            }
        });
    }
}

fn handle_borderless_resize(ctx: &egui::Context) {
    let rect = ctx.screen_rect();
    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    let margin = 6.0;
    let left = pos.x <= rect.left() + margin;
    let right = pos.x >= rect.right() - margin;
    let top = pos.y <= rect.top() + margin;
    let bottom = pos.y >= rect.bottom() - margin;

    let (dir, cursor) = match (left, right, top, bottom) {
        (true, _, true, _) => (
            egui::ResizeDirection::NorthWest,
            egui::CursorIcon::ResizeNwSe,
        ),
        (_, true, true, _) => (
            egui::ResizeDirection::NorthEast,
            egui::CursorIcon::ResizeNeSw,
        ),
        (true, _, _, true) => (
            egui::ResizeDirection::SouthWest,
            egui::CursorIcon::ResizeNeSw,
        ),
        (_, true, _, true) => (
            egui::ResizeDirection::SouthEast,
            egui::CursorIcon::ResizeNwSe,
        ),
        (true, _, _, _) => (
            egui::ResizeDirection::West,
            egui::CursorIcon::ResizeHorizontal,
        ),
        (_, true, _, _) => (
            egui::ResizeDirection::East,
            egui::CursorIcon::ResizeHorizontal,
        ),
        (_, _, true, _) => (
            egui::ResizeDirection::North,
            egui::CursorIcon::ResizeVertical,
        ),
        (_, _, _, true) => (
            egui::ResizeDirection::South,
            egui::CursorIcon::ResizeVertical,
        ),
        _ => return,
    };

    ctx.set_cursor_icon(cursor);
    if ctx.input(|i| i.pointer.primary_pressed()) {
        ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
    }
}

fn nav_item(ui: &mut egui::Ui, current: &mut ActiveView, target: ActiveView, label: &str) {
    let active = *current == target;
    let resp = ui.add(
        egui::Button::new(RichText::new(label).size(13.5).color(if active {
            TEXT_PRIMARY
        } else {
            TEXT_SECONDARY
        }))
        .fill(if active {
            BG_CARD_HOVER
        } else {
            Color32::TRANSPARENT
        })
        .stroke(if active {
            Stroke::new(1.0, BORDER_HAIRLINE)
        } else {
            Stroke::NONE
        })
        .min_size(Vec2::new(ui.available_width(), 34.0)),
    );
    if active {
        let r = resp.rect;
        ui.painter().rect_filled(
            egui::Rect::from_min_max(
                egui::pos2(r.left() + 1.0, r.top() + 6.0),
                egui::pos2(r.left() + 4.0, r.bottom() - 6.0),
            ),
            CornerRadius::same(2),
            CRIMSON,
        );
    }
    if resp.clicked() {
        *current = target;
    }
}

fn mini_plot(ui: &mut egui::Ui, title: &str, pts: &VecDeque<[f64; 2]>, color: Color32) {
    let latest = pts.back().map(|p| p[1]).unwrap_or(0.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(title).size(10.5).strong().color(TEXT_MUTED));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(format!("{latest:.1}"))
                    .monospace()
                    .size(11.5)
                    .strong()
                    .color(color),
            );
        });
    });
    let plot_pts: PlotPoints = pts.iter().copied().collect();
    Plot::new(title)
        .height(64.0)
        .show_axes([false, true])
        .allow_drag(false)
        .allow_zoom(false)
        .allow_scroll(false)
        .show(ui, |plot_ui| {
            plot_ui.line(Line::new(plot_pts).color(color).width(1.8));
        });
}

fn push_ring(ring: &mut VecDeque<[f64; 2]>, pt: [f64; 2]) {
    if ring.len() >= HISTORY_LEN {
        ring.pop_front();
    }
    ring.push_back(pt);
}
