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
    self, amber, amber_tint, bg_canvas, bg_card, bg_card_hover, bg_sidebar, border_hairline,
    btn_on_accent, card_frame, crimson, crimson_tint, cyan, cyan_tint, dark_lab_frame,
    draw_desktop_tile_preview, draw_split_resource_bar, emerald, emerald_tint, ink_surface,
    paper_text, status_pill, studio_marker, text_muted, text_primary, text_secondary, PreviewTile,
    UiTheme,
};
use crate::tray::{
    remove_from_main_taskbar, remove_tray_icon, spawn_system_tray, sync_rounded_window_corners,
    TrayAction,
};
use azez_core::{
    cleanup_stale_acls, compute_auto_split, create_windows_shortcut, delete_group, desktop_dir,
    detect_host_hardware, ensure_named_instance, enumerate_input_devices, find_window_for_pids,
    get_window_rect, install_context_menu, is_context_menu_installed, launch_cloned_instance,
    list_active_sessions, list_named_instances, list_routable_windows, load_groups,
    load_instance_window_rect, normalize_instance_name, pending_journal_count, remove_context_menu,
    run_redteam_selftest, save_fleet_state, save_instance_window_rect, scan_installed_apps,
    send_session_command, set_window_rect, snapshot_named_instance, upsert_group, verify_egress_ip,
    wipe_named_instance, AuditEventKind, BorderColor, CloneInstanceConfig, CloneIsolationMode,
    CowDiff, DetectedInputDevice, DevicePersona, FleetInstanceSnapshot, FleetStateFile,
    GamepadPreset, GeoRegion, HostHardwareInfo, IndexedApp, InputDeviceId, InputDeviceKind,
    InputRouteBinding, InputRouterHandle, InstanceGroup, InstanceGroupMember, NamedInstanceConfig,
    NamedInstanceSummary, RegionalProxyPool, SandboxConfig, SandboxSession, SandboxTelemetry,
    SelfTestReport, ShortcutSpec, TargetScope, ToolchainKind, WindowRect,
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
    InputRouting,
}

const HISTORY_LEN: usize = 90;

fn border_to_color32(color: BorderColor) -> Color32 {
    match color {
        BorderColor::Cyan => Color32::from_rgb(56, 189, 248),
        BorderColor::Purple => Color32::from_rgb(168, 85, 247),
        BorderColor::Emerald => Color32::from_rgb(16, 185, 129),
        BorderColor::Amber => Color32::from_rgb(245, 158, 11),
        BorderColor::Crimson => Color32::from_rgb(239, 68, 68),
        BorderColor::Custom(bgr) => {
            let r = (bgr & 0xFF) as u8;
            let g = ((bgr >> 8) & 0xFF) as u8;
            let b = ((bgr >> 16) & 0xFF) as u8;
            Color32::from_rgb(r, g, b)
        }
    }
}

/// Live tracked instance (either a Blind Clone or a Sandbox) with per-instance RAM/CPU history.
struct TrackedInstance {
    id: String,
    instance_name: String,
    app_path: PathBuf,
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
    cpu_cap_pct: u32,
    ram_cap_mb: u64,
    gpu_cap_pct: u32,
    isolation_mode: CloneIsolationMode,
    persona: Option<DevicePersona>,
    shared_folder: Option<PathBuf>,
    strict_egress: bool,
    verified_egress: Option<String>,
    target_rect: Option<WindowRect>,
    rect_applied: Arc<AtomicBool>,
    last_rect: Option<WindowRect>,
    cpu_history: VecDeque<[f64; 2]>,
    ram_history: VecDeque<[f64; 2]>,
    disk_history: VecDeque<[f64; 2]>,
    tick: f64,
}

impl TrackedInstance {
    #[allow(clippy::too_many_arguments)]
    fn new(
        label: String,
        kind: &'static str,
        border: BorderColor,
        session: SandboxSession,
        cpu_cap_pct: u32,
        ram_cap_mb: u64,
        gpu_cap_pct: u32,
        isolation_mode: CloneIsolationMode,
        persona: Option<DevicePersona>,
        shared_folder: Option<PathBuf>,
        strict_egress: bool,
    ) -> Self {
        let tel = session.telemetry();
        let id = session.session_id.clone();
        let instance_name = label
            .split('|')
            .next()
            .unwrap_or(&label)
            .trim()
            .trim_start_matches('@')
            .to_string();
        let app_path = PathBuf::from(&session.config.command);
        let saved_rect = load_instance_window_rect(&instance_name);
        Self {
            id,
            instance_name,
            app_path,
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
            cpu_cap_pct,
            ram_cap_mb,
            gpu_cap_pct,
            isolation_mode,
            persona,
            shared_folder,
            strict_egress,
            verified_egress: None,
            target_rect: saved_rect,
            rect_applied: Arc::new(AtomicBool::new(saved_rect.is_none())),
            last_rect: saved_rect,
            cpu_history: VecDeque::with_capacity(HISTORY_LEN),
            ram_history: VecDeque::with_capacity(HISTORY_LEN),
            disk_history: VecDeque::with_capacity(HISTORY_LEN),
            tick: 0.0,
        }
    }

    fn sample(&mut self, elapsed_secs: f64) {
        let _ = self.session.apply_dwm_borders();
        self.session
            .sync_active_session_record(Some(&self.label), "gui");
        let tel = self.session.telemetry();

        // Restore saved window position once the window appears, then continuously remember where the user moves it.
        let mut pids = tel.job.active_pids.clone();
        if !pids.contains(&tel.root_pid) {
            pids.push(tel.root_pid);
        }
        if let Some((hwnd, _)) = find_window_for_pids(&pids) {
            if !self.rect_applied.load(Ordering::Relaxed) {
                if let Some(r) = self.target_rect {
                    if set_window_rect(hwnd, r) {
                        self.rect_applied.store(true, Ordering::Relaxed);
                        self.last_rect = Some(r);
                    }
                } else {
                    self.rect_applied.store(true, Ordering::Relaxed);
                }
            } else if let Some(cur) = get_window_rect(hwnd) {
                if self.last_rect != Some(cur) {
                    self.last_rect = Some(cur);
                    if !self.instance_name.is_empty() {
                        save_instance_window_rect(&self.instance_name, cur);
                    }
                }
            }
        }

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

struct CloneLaunchOutcome {
    label: String,
    border: BorderColor,
    cpu_cap: u32,
    ram_cap: u64,
    gpu_cap: u32,
    mode: CloneIsolationMode,
    persona: DevicePersona,
    shared_folder: Option<PathBuf>,
    strict_egress: bool,
    target_rect: Option<WindowRect>,
    result: Result<SandboxSession, String>,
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

    // Blind Cloner form + Device Persona + Shared Folder + Saved Named Persistent Instances (`@<name>`)
    clone_app_path: String,
    clone_instance_name: String,
    clone_border_color: BorderColor,
    clone_inject_userdata: bool,
    clone_isolation_mode: CloneIsolationMode,
    clone_region: GeoRegion,
    clone_proxy_url: String,
    clone_same_region_unique_ip: bool,
    regional_proxy_pool: RegionalProxyPool,
    regional_pool_text: String,
    clone_persona_preview: DevicePersona,
    clone_gpu_budget_pct: u32,
    clone_shared_folder: String,
    clone_strict_egress: bool,
    clone_restrict_to_folder: bool,
    saved_instances: Vec<NamedInstanceSummary>,
    saved_groups: Vec<InstanceGroup>,
    new_group_name: String,

    // Host PC Resource Reserve & Auto-Split Pool (CPU / RAM / DXGI GPU VRAM)
    host_hw: HostHardwareInfo,
    total_pc_ram_mb: u64,
    host_reserve_cpu: u32,
    host_reserve_ram_mb: u64,
    host_reserve_gpu: u32,
    auto_split_on_launch: bool,
    egress_rx: Option<Receiver<(String, String)>>,
    clone_launch_rxs: Vec<Receiver<CloneLaunchOutcome>>,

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

    // Explorer Integration / Self-Test / About Modal / Theme / Mode
    context_menu_installed: bool,
    selftest_report: Option<SelfTestReport>,
    status_banner: Option<(String, Color32)>,
    show_about: bool,
    ui_theme: UiTheme,
    cloner_only: bool,

    // Multi-Device Per-Window Input Router (Controllers, Keyboards, Mice)
    input_router: InputRouterHandle,
    detected_devices: Vec<DetectedInputDevice>,
    routable_windows: Vec<(isize, String)>,
    input_bindings: Vec<InputRouteBinding>,
    selected_input_device: Option<InputDeviceId>,
    selected_target_hwnd: isize,
    selected_gamepad_preset: GamepadPreset,
    last_rounded_size: (i32, i32),
}

impl AzezApp {
    pub fn new(cc: &eframe::CreationContext<'_>, cloner_only: bool) -> Self {
        let ui_theme = theme::load_saved_theme();
        theme::install_windows_fonts(&cc.egui_ctx);
        theme::apply_theme(&cc.egui_ctx, ui_theme);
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
                amber(),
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

        let host_hw = detect_host_hardware();
        let total_pc_ram_mb = host_hw.total_ram_mb;
        let default_host_ram =
            (total_pc_ram_mb / 3).clamp(2048, total_pc_ram_mb.saturating_sub(1024));
        let initial_persona = DevicePersona::generate_random(GeoRegion::AutoRandom, None, 50);
        let regional_proxy_pool = RegionalProxyPool::load();
        let regional_pool_text = regional_proxy_pool.pool_text(GeoRegion::UsTexas);

        Self {
            view: if cloner_only {
                ActiveView::Instances
            } else {
                ActiveView::QuickLaunch
            },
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
            clone_isolation_mode: CloneIsolationMode::FullSandbox,
            clone_region: GeoRegion::AutoRandom,
            clone_proxy_url: String::new(),
            clone_same_region_unique_ip: false,
            regional_proxy_pool,
            regional_pool_text,
            clone_persona_preview: initial_persona,
            clone_gpu_budget_pct: 50,
            clone_shared_folder: initial_target.display().to_string(),
            clone_strict_egress: false,
            clone_restrict_to_folder: true,
            saved_instances: list_named_instances(),
            saved_groups: load_groups(),
            new_group_name: "4x Freebuff".to_string(),
            host_hw,
            total_pc_ram_mb,
            host_reserve_cpu: 30,
            host_reserve_ram_mb: default_host_ram,
            host_reserve_gpu: 30,
            auto_split_on_launch: true,
            egress_rx: None,
            clone_launch_rxs: Vec::new(),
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
            ui_theme,
            cloner_only,
            input_router: InputRouterHandle::spawn(),
            detected_devices: enumerate_input_devices(),
            routable_windows: list_routable_windows(),
            input_bindings: Vec::new(),
            selected_input_device: Some(InputDeviceId::Gamepad(0)),
            selected_target_hwnd: 0,
            selected_gamepad_preset: GamepadPreset::TrackmaniaRacing,
            last_rounded_size: (0, 0),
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
            crimson(),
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
                    emerald()
                } else {
                    crimson()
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
                self.status_banner = Some((format!("Self-Test failed: {e}"), crimson()));
            }
        }
    }

    /// Divides the remaining PC capacity (not reserved for the host PC) evenly across all
    /// currently open instances and updates their Win32 Job Object quotas live in real time.
    fn auto_split_all_instances(&mut self) {
        let count = self.instances.len().max(1);
        let (per_cpu, per_ram, per_gpu) = compute_auto_split(
            self.host_reserve_cpu,
            self.host_reserve_ram_mb,
            self.host_reserve_gpu,
            self.total_pc_ram_mb,
            count,
        );
        self.cpu_rate_percent = per_cpu;
        self.max_ram_mb = per_ram;
        self.clone_gpu_budget_pct = per_gpu;

        let mut updated = 0usize;
        for inst in &mut self.instances {
            inst.cpu_cap_pct = per_cpu;
            inst.ram_cap_mb = per_ram;
            inst.gpu_cap_pct = per_gpu;
            if inst
                .session
                .update_limits(Some(per_ram), Some(per_cpu))
                .is_ok()
            {
                updated += 1;
            }
        }
        self.status_banner = Some((
            format!(
                "Auto-Split applied to {updated} instance(s): {per_cpu}% CPU, {per_ram} MB RAM, {per_gpu}% GPU each (Host reserved: {}% CPU, {} MB RAM).",
                self.host_reserve_cpu, self.host_reserve_ram_mb
            ),
            emerald(),
        ));
        self.persist_fleet_snapshot();
    }

    fn persist_fleet_snapshot(&self) {
        let state = FleetStateFile {
            reserve_cpu_pct: self.host_reserve_cpu,
            reserve_ram_mb: self.host_reserve_ram_mb,
            reserve_gpu_pct: self.host_reserve_gpu,
            auto_split_enabled: self.auto_split_on_launch,
            instances: self
                .instances
                .iter()
                .map(|inst| FleetInstanceSnapshot {
                    name: inst.label.clone(),
                    pid: inst.last_tel.root_pid,
                    mode: inst.isolation_mode.short_badge().to_string(),
                    cpu_pct: inst.cpu_pct,
                    cpu_cap_pct: inst.cpu_cap_pct,
                    ram_mb: inst.ram_mb,
                    ram_cap_mb: inst.ram_cap_mb,
                    gpu_cap_pct: inst.gpu_cap_pct,
                    egress: inst
                        .verified_egress
                        .clone()
                        .or_else(|| inst.persona.as_ref().and_then(|p| p.proxy_url.clone()))
                        .unwrap_or_else(|| "Direct".to_string()),
                    shared_dir: inst.shared_folder.as_ref().map(|p| p.display().to_string()),
                })
                .collect(),
        };
        let _ = save_fleet_state(&state);
    }

    fn launch_clone(&mut self) {
        let clean = self.clone_app_path.trim().trim_matches('"');
        if clean.is_empty() {
            self.status_banner = Some((
                "Pick an installed app or .exe file first.".to_string(),
                amber(),
            ));
            return;
        }

        // If Auto-Split on Launch is enabled, compute the split including this new instance
        let (cpu_cap, ram_cap, gpu_cap) = if self.auto_split_on_launch {
            compute_auto_split(
                self.host_reserve_cpu,
                self.host_reserve_ram_mb,
                self.host_reserve_gpu,
                self.total_pc_ram_mb,
                self.instances.len() + 1,
            )
        } else {
            (
                self.cpu_rate_percent,
                self.max_ram_mb,
                self.clone_gpu_budget_pct,
            )
        };

        let mut persona = self.clone_persona_preview.clone();
        persona.region = if self.clone_region == GeoRegion::AutoRandom {
            persona.region
        } else {
            self.clone_region
        };
        persona.proxy_url = if self.clone_same_region_unique_ip {
            let active_proxies: Vec<String> = self
                .instances
                .iter()
                .filter_map(|i| i.persona.as_ref().and_then(|p| p.proxy_url.clone()))
                .collect();
            let assigned = self.regional_proxy_pool.assign_for_instance(
                persona.region,
                self.clone_instance_name.trim(),
                &active_proxies,
            );
            self.regional_proxy_pool.save();
            assigned.or_else(|| {
                let t = self.clone_proxy_url.trim().to_string();
                if t.is_empty() {
                    None
                } else {
                    Some(t)
                }
            })
        } else {
            let t = self.clone_proxy_url.trim().to_string();
            if t.is_empty() {
                None
            } else {
                Some(t)
            }
        };
        persona.gpu_budget_percent = gpu_cap;

        let shared_folder = {
            let s = self
                .clone_shared_folder
                .trim()
                .trim_matches('"')
                .to_string();
            if s.is_empty() {
                None
            } else {
                Some(PathBuf::from(s))
            }
        };

        let effective_mode = if self.clone_restrict_to_folder {
            CloneIsolationMode::FullSandbox
        } else {
            CloneIsolationMode::HardwareMaskingOnly
        };
        self.clone_isolation_mode = effective_mode;

        let cfg = CloneInstanceConfig {
            app_path: PathBuf::from(clean),
            instance_name: self.clone_instance_name.trim().to_string(),
            args: Vec::new(),
            border_color: self.clone_border_color,
            network_mode: NetworkMode::FullMonitored,
            inject_chromium_user_data_dir: self.clone_inject_userdata,
            max_ram_mb: Some(ram_cap),
            cpu_rate_percent: Some(cpu_cap),
            isolation_mode: effective_mode,
            persona: Some(persona.clone()),
            shared_folder: shared_folder.clone(),
            strict_egress: self.clone_strict_egress,
            restrict_to_single_folder: self.clone_restrict_to_folder,
        };

        let clean_name = normalize_instance_name(&self.clone_instance_name);
        let _ = ensure_named_instance(NamedInstanceConfig {
            name: clean_name.clone(),
            command: clean.to_string(),
            args: Vec::new(),
            workspace_path: shared_folder.clone().unwrap_or_else(|| {
                PathBuf::from(clean)
                    .parent()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."))
            }),
            max_ram_mb: ram_cap,
            cpu_rate_percent: cpu_cap,
            network_mode: NetworkMode::FullMonitored,
            border_color: self.clone_border_color,
        });

        let app_stem = PathBuf::from(clean)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("App")
            .to_string();
        let label = format!("@{clean_name} | {app_stem}");
        let border = self.clone_border_color;
        let strict_egress = self.clone_strict_egress;

        // Run launch on a background thread so NTFS ACL setup or Electron startup NEVER freezes the GUI!
        let (tx, rx) = mpsc::channel();
        self.clone_launch_rxs.push(rx);
        self.status_banner = Some((format!("Launching {label}..."), cyan()));

        // Generate a fresh unique persona for the next instance automatically
        self.clone_persona_preview =
            DevicePersona::generate_random(self.clone_region, None, self.clone_gpu_budget_pct);
        let saved_rect = load_instance_window_rect(&clean_name);

        std::thread::spawn(move || {
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                launch_cloned_instance(cfg)
            }));
            let result = match res {
                Ok(Ok(sess)) => Ok(sess),
                Ok(Err(e)) => Err(format!("Launch failed: {e}")),
                Err(_) => Err("Launch aborted safely.".to_string()),
            };
            let _ = tx.send(CloneLaunchOutcome {
                label,
                border,
                cpu_cap,
                ram_cap,
                gpu_cap,
                mode: effective_mode,
                persona,
                shared_folder,
                strict_egress,
                target_rect: saved_rect,
                result,
            });
        });
    }

    /// Launches every member in a saved Instance Group simultaneously, auto-balancing CPU/RAM/GPU
    /// across all of them and restoring every window to its exact saved screen position.
    fn launch_group(&mut self, group: &InstanceGroup) {
        if group.members.is_empty() {
            self.status_banner = Some(("Group has no members to launch.".to_string(), amber()));
            return;
        }
        if group.auto_balance {
            self.auto_split_on_launch = true;
        }
        let total_after = self.instances.len() + group.members.len();
        let (cpu_cap, ram_cap, gpu_cap) = compute_auto_split(
            self.host_reserve_cpu,
            self.host_reserve_ram_mb,
            self.host_reserve_gpu,
            self.total_pc_ram_mb,
            total_after.max(1),
        );

        for (idx, m) in group.members.iter().enumerate() {
            let clean_name = normalize_instance_name(&m.instance_name);
            // If this group member is already running, just snap it to its saved position instead of duplicating
            if let Some(existing) = self
                .instances
                .iter()
                .find(|i| i.instance_name.eq_ignore_ascii_case(&clean_name))
            {
                if let Some(rect) = m.saved_rect {
                    let mut pids = existing.last_tel.job.active_pids.clone();
                    if !pids.contains(&existing.last_tel.root_pid) {
                        pids.push(existing.last_tel.root_pid);
                    }
                    if let Some((hwnd, _)) = find_window_for_pids(&pids) {
                        set_window_rect(hwnd, rect);
                    }
                }
                continue;
            }
            let persona = DevicePersona::generate_random(m.region, None, gpu_cap);
            let restrict_folder =
                m.isolation_mode == CloneIsolationMode::FullSandbox && m.shared_dir.is_some();
            let cfg = CloneInstanceConfig {
                app_path: m.app_path.clone(),
                instance_name: clean_name.clone(),
                args: Vec::new(),
                border_color: m.border_color,
                network_mode: NetworkMode::FullMonitored,
                inject_chromium_user_data_dir: true,
                max_ram_mb: Some(ram_cap),
                cpu_rate_percent: Some(cpu_cap),
                isolation_mode: m.isolation_mode,
                persona: Some(persona.clone()),
                shared_folder: m.shared_dir.clone(),
                strict_egress: false,
                restrict_to_single_folder: restrict_folder,
            };
            let _ = ensure_named_instance(NamedInstanceConfig {
                name: clean_name.clone(),
                command: m.app_path.display().to_string(),
                args: Vec::new(),
                workspace_path: m.shared_dir.clone().unwrap_or_else(|| {
                    m.app_path
                        .parent()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("."))
                }),
                max_ram_mb: ram_cap,
                cpu_rate_percent: cpu_cap,
                network_mode: NetworkMode::FullMonitored,
                border_color: m.border_color,
            });
            let app_stem = m
                .app_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("App")
                .to_string();
            let label = format!("@{clean_name} | {app_stem}");
            let border = m.border_color;
            let shared_folder = m.shared_dir.clone();
            let mode = m.isolation_mode;
            let target_rect = m
                .saved_rect
                .or_else(|| load_instance_window_rect(&clean_name));

            let (tx, rx) = mpsc::channel();
            self.clone_launch_rxs.push(rx);
            std::thread::spawn(move || {
                if idx > 0 {
                    std::thread::sleep(std::time::Duration::from_millis((idx as u64) * 180));
                }
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    launch_cloned_instance(cfg)
                }));
                let result = match res {
                    Ok(Ok(sess)) => Ok(sess),
                    Ok(Err(e)) => Err(format!("Launch failed: {e}")),
                    Err(_) => Err("Launch aborted safely.".to_string()),
                };
                let _ = tx.send(CloneLaunchOutcome {
                    label,
                    border,
                    cpu_cap,
                    ram_cap,
                    gpu_cap,
                    mode,
                    persona,
                    shared_folder,
                    strict_egress: false,
                    target_rect,
                    result,
                });
            });
        }
        self.status_banner = Some((
            format!(
                "Launching group '{}' ({} instances, auto-balanced: {}% CPU / {} MB RAM each)...",
                group.name,
                group.members.len(),
                cpu_cap,
                ram_cap
            ),
            emerald(),
        ));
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
                    self.status_banner = Some((format!("Instance setup failed: {e}"), crimson()));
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
            capture_output_log: None,
            rw_extra_dirs: Vec::new(),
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
                let tracked = TrackedInstance::new(
                    label.clone(),
                    "Sandbox",
                    border,
                    sess,
                    self.cpu_rate_percent,
                    self.max_ram_mb,
                    100,
                    CloneIsolationMode::FullSandbox,
                    None,
                    None,
                    false,
                );
                self.instances.push(tracked);
                self.selected_instance_id = Some(id);
                self.persist_fleet_snapshot();
                self.status_banner = Some((format!("{label} started in {ms}ms."), emerald()));
            }
            Err(err) => self.status_banner = Some((format!("Launch failed: {err}"), crimson())),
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
        // Receive background clone & group launch completions (keeps UI 100% responsive)
        let mut completed = Vec::new();
        self.clone_launch_rxs.retain(|rx| match rx.try_recv() {
            Ok(outcome) => {
                completed.push(outcome);
                false
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => true,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => false,
        });
        for outcome in completed {
            match outcome.result {
                Ok(sess) => {
                    let id = sess.session_id.clone();
                    let mut tracked = TrackedInstance::new(
                        outcome.label.clone(),
                        "Clone",
                        outcome.border,
                        sess,
                        outcome.cpu_cap,
                        outcome.ram_cap,
                        outcome.gpu_cap,
                        outcome.mode,
                        Some(outcome.persona.clone()),
                        outcome.shared_folder,
                        outcome.strict_egress,
                    );
                    if outcome.target_rect.is_some() {
                        tracked.target_rect = outcome.target_rect;
                        tracked.rect_applied.store(false, Ordering::Relaxed);
                    }
                    // Fast 15ms placement watcher so windows snap to their saved screen position
                    // the millisecond they appear (eliminating the 250ms UI-tick launch stutter).
                    if let Some(rect) = tracked.target_rect {
                        let applied_flag = Arc::clone(&tracked.rect_applied);
                        let root_pid = tracked.last_tel.root_pid;
                        std::thread::spawn(move || {
                            let deadline = Instant::now() + std::time::Duration::from_secs(8);
                            while Instant::now() < deadline && !applied_flag.load(Ordering::Relaxed)
                            {
                                if let Some((hwnd, _)) = find_window_for_pids(&[root_pid]) {
                                    if set_window_rect(hwnd, rect) {
                                        applied_flag.store(true, Ordering::Relaxed);
                                        break;
                                    }
                                }
                                std::thread::sleep(std::time::Duration::from_millis(15));
                            }
                        });
                    }
                    self.instances.push(tracked);
                    self.selected_instance_id = Some(id);
                    self.saved_instances = list_named_instances();
                    self.persist_fleet_snapshot();
                    if self.auto_split_on_launch && self.instances.len() > 1 {
                        self.auto_split_all_instances();
                    } else {
                        self.status_banner = Some((
                            format!(
                                "Launched {} [{} | {}].",
                                outcome.label,
                                outcome.mode.short_badge(),
                                outcome.persona.region.label()
                            ),
                            emerald(),
                        ));
                    }
                }
                Err(msg) => {
                    self.status_banner = Some((msg, crimson()));
                }
            }
        }
        // Receive background Egress IP verification result
        if let Some(rx) = &self.egress_rx {
            if let Ok((inst_id, summary)) = rx.try_recv() {
                if let Some(inst) = self.instances.iter_mut().find(|i| i.id == inst_id) {
                    inst.verified_egress = Some(summary.clone());
                }
                self.status_banner = Some((summary, cyan()));
                self.egress_rx = None;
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
                    amber(),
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
                            Some((format!("Selected app: {}", path.display()), cyan()));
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
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        egui::Rgba::TRANSPARENT.to_array()
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.initial_focus_sent {
            self.initial_focus_sent = true;
            ctx.send_viewport_cmd(ViewportCommand::Focus);
            remove_from_main_taskbar();
        }
        let scr = ctx.screen_rect();
        let ppp = ctx.pixels_per_point();
        sync_rounded_window_corners(
            &mut self.last_rounded_size,
            (scr.width() * ppp).round() as i32,
            (scr.height() * ppp).round() as i32,
        );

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
                    remove_tray_icon();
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

        // Outer GPU-antialiased rounded window frame (single crisp 1px border, zero double borders)
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(bg_canvas())
                    .corner_radius(CornerRadius::same(14))
                    .stroke(Stroke::NONE)
                    .inner_margin(egui::Margin::same(0)),
            )
            .show(ctx, |ui| {
                let outer_rect = ui.max_rect();
                // 1. Borderless Custom Top Drag Bar (NO native Windows controls)
                egui::TopBottomPanel::top("azez_topbar")
                    .exact_height(46.0)
                    .show_separator_line(true)
                    .frame(
                        egui::Frame::new()
                            .fill(bg_sidebar())
                            .corner_radius(CornerRadius {
                                nw: 14,
                                ne: 14,
                                sw: 0,
                                se: 0,
                            })
                            .stroke(Stroke::NONE)
                            .inner_margin(egui::Margin::symmetric(14, 0)),
                    )
                    .show_inside(ui, |ui| {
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
                                RichText::new(if self.cloner_only {
                                    "AzezDefender Cloner"
                                } else {
                                    "AzezDefender"
                                })
                                .size(15.0)
                                .strong()
                                .color(text_primary()),
                            );
                            ui.add_space(10.0);

                            let active_count = self.instances.len();
                            if active_count > 0 {
                                status_pill(
                                    ui,
                                    &format!("{active_count} ACTIVE"),
                                    emerald(),
                                    emerald_tint(),
                                );
                            } else {
                                status_pill(ui, "READY", emerald(), emerald_tint());
                            }

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let close_tip = if self.instances.is_empty() {
                                        "Close AzezDefender"
                                    } else {
                                        "Hide to System Tray while instances stay running (Right-click tray icon to Quit)"
                                    };
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("X")
                                                    .size(13.0)
                                                    .strong()
                                                    .color(text_secondary()),
                                            )
                                            .fill(Color32::TRANSPARENT)
                                            .stroke(Stroke::NONE)
                                            .min_size(Vec2::new(28.0, 26.0)),
                                        )
                                        .on_hover_text(close_tip)
                                        .clicked()
                                    {
                                        if self.instances.is_empty() {
                                            remove_tray_icon();
                                            ctx.send_viewport_cmd(ViewportCommand::Close);
                                        } else {
                                            self.window_visible = false;
                                            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                                        }
                                    }
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("-")
                                                    .size(15.0)
                                                    .strong()
                                                    .color(text_secondary()),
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
                                                RichText::new("i")
                                                    .size(12.5)
                                                    .strong()
                                                    .color(text_secondary()),
                                            )
                                            .fill(Color32::TRANSPARENT)
                                            .stroke(Stroke::new(1.0, border_hairline()))
                                            .min_size(Vec2::new(24.0, 24.0)),
                                        )
                                        .on_hover_text("About AzezDefender")
                                        .clicked()
                                    {
                                        self.show_about = !self.show_about;
                                    }
                                    ui.add_space(6.0);
                                    let mut chosen_theme = self.ui_theme;
                                    egui::ComboBox::from_id_salt("azez_theme_selector")
                                        .width(106.0)
                                        .selected_text(
                                            RichText::new(chosen_theme.label())
                                                .size(11.5)
                                                .color(text_secondary()),
                                        )
                                        .show_ui(ui, |ui| {
                                            for candidate in UiTheme::ALL {
                                                ui.selectable_value(
                                                    &mut chosen_theme,
                                                    candidate,
                                                    candidate.label(),
                                                );
                                            }
                                        });
                                    if chosen_theme != self.ui_theme {
                                        self.ui_theme = chosen_theme;
                                        theme::apply_theme(ctx, chosen_theme);
                                        theme::save_theme(chosen_theme);
                                    }
                                    if self.cloner_only {
                                        ui.add_space(6.0);
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Full UI")
                                                        .size(11.0)
                                                        .color(text_secondary()),
                                                )
                                                .fill(Color32::TRANSPARENT)
                                                .stroke(Stroke::new(1.0, border_hairline()))
                                                .min_size(Vec2::new(56.0, 24.0)),
                                            )
                                            .on_hover_text("Switch to full AzezDefender dashboard")
                                            .clicked()
                                        {
                                            self.cloner_only = false;
                                        }
                                    }
                                },
                            );
                        });
                    });

                // 2. Clean Left Navigation Rail (hidden in compact `--cloner-only` mini mode)
                if !self.cloner_only {
                    egui::SidePanel::left("azez_left_nav")
                        .resizable(true)
                        .default_width(180.0)
                        .width_range(148.0..=240.0)
                        .show_separator_line(true)
                        .frame(
                            egui::Frame::new()
                                .fill(bg_sidebar())
                                .corner_radius(CornerRadius {
                                    nw: 0,
                                    ne: 0,
                                    sw: 14,
                                    se: 0,
                                })
                                .stroke(Stroke::NONE)
                                .inner_margin(egui::Margin::same(12)),
                        )
                        .show_inside(ui, |ui| {
                            ui.add_space(6.0);
                            nav_item(ui, &mut self.view, ActiveView::QuickLaunch, "Quick Launch");
                            nav_item(
                                ui,
                                &mut self.view,
                                ActiveView::Telemetry,
                                "Performance & Split",
                            );
                            nav_item(
                                ui,
                                &mut self.view,
                                ActiveView::AuditFeed,
                                "Activity & Security",
                            );
                            nav_item(
                                ui,
                                &mut self.view,
                                ActiveView::Instances,
                                "Instances & Clones",
                            );
                            nav_item(
                                ui,
                                &mut self.view,
                                ActiveView::InputRouting,
                                "Input Routing",
                            );
                        });
                }

                // 3. Connected Right-Hand Live Monitor & Controls Sidebar (fluidly resizable; auto-hides on narrow windows)
                if ctx.screen_rect().width() >= 680.0 {
                    egui::SidePanel::right("azez_live_monitor")
                        .resizable(true)
                        .default_width(290.0)
                        .width_range(220.0..=420.0)
                        .show_separator_line(true)
                        .frame(
                            egui::Frame::new()
                                .fill(bg_sidebar())
                                .corner_radius(CornerRadius {
                                    nw: 0,
                                    ne: 0,
                                    sw: 0,
                                    se: 14,
                                })
                                .stroke(Stroke::NONE)
                                .inner_margin(egui::Margin::same(14)),
                        )
                        .show_inside(ui, |ui| {
                            self.render_connected_monitor_sidebar(ui);
                        });
                }

                // 4. Main Workspace Canvas
                egui::CentralPanel::default()
                    .frame(
                        egui::Frame::new()
                            .fill(bg_canvas())
                            .corner_radius(CornerRadius {
                                nw: 0,
                                ne: 0,
                                sw: if self.cloner_only { 14 } else { 0 },
                                se: if ctx.screen_rect().width() < 680.0 {
                                    14
                                } else {
                                    0
                                },
                            })
                            .stroke(Stroke::NONE)
                            .inner_margin(egui::Margin::same(20)),
                    )
                    .show_inside(ui, |ui| {
                        if let Some((msg, color)) = self.status_banner.clone() {
                            egui::Frame::new()
                                .fill(bg_card())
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

                        if self.cloner_only {
                            egui::Frame::new()
                                .fill(bg_card())
                                .stroke(Stroke::new(1.0, border_hairline()))
                                .corner_radius(CornerRadius::same(18))
                                .inner_margin(egui::Margin::same(4))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let cloner_active = self.view == ActiveView::Instances;
                                        let input_active = self.view == ActiveView::InputRouting;
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Instances & Clones")
                                                        .size(12.0)
                                                        .strong()
                                                        .color(if cloner_active {
                                                            bg_canvas()
                                                        } else {
                                                            text_secondary()
                                                        }),
                                                )
                                                .fill(if cloner_active {
                                                    text_primary()
                                                } else {
                                                    Color32::TRANSPARENT
                                                })
                                                .stroke(Stroke::NONE)
                                                .corner_radius(CornerRadius::same(14))
                                                .min_size(Vec2::new(148.0, 28.0)),
                                            )
                                            .clicked()
                                        {
                                            self.view = ActiveView::Instances;
                                        }
                                        let routing_label = if self.input_router.is_active() {
                                            format!(
                                                "Input Routing · {} LIVE",
                                                self.input_bindings.len()
                                            )
                                        } else {
                                            "Input Routing".to_string()
                                        };
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new(routing_label)
                                                        .size(12.0)
                                                        .strong()
                                                        .color(if input_active {
                                                            bg_canvas()
                                                        } else {
                                                            text_secondary()
                                                        }),
                                                )
                                                .fill(if input_active {
                                                    if self.input_router.is_active() {
                                                        emerald()
                                                    } else {
                                                        text_primary()
                                                    }
                                                } else {
                                                    Color32::TRANSPARENT
                                                })
                                                .stroke(Stroke::NONE)
                                                .corner_radius(CornerRadius::same(14))
                                                .min_size(Vec2::new(148.0, 28.0)),
                                            )
                                            .clicked()
                                        {
                                            self.detected_devices = enumerate_input_devices();
                                            self.routable_windows = self.collect_routable_targets();
                                            self.view = ActiveView::InputRouting;
                                        }
                                    });
                                });
                            ui.add_space(12.0);
                        }

                        egui::ScrollArea::vertical().show(ui, |ui| match self.view {
                            ActiveView::QuickLaunch => self.render_quick_launch_view(ui),
                            ActiveView::Telemetry => self.render_telemetry_view(ui),
                            ActiveView::AuditFeed => self.render_audit_feed_view(ui),
                            ActiveView::Instances => self.render_cloner_view(ui),
                            ActiveView::InputRouting => self.render_input_routing_view(ui),
                        });
                    });

                // Single clean 1px rounded outline over the entire window perimeter (zero double borders)
                ui.painter().rect_stroke(
                    outer_rect.shrink(0.5),
                    CornerRadius::same(14),
                    Stroke::new(1.0, border_hairline()),
                    egui::StrokeKind::Inside,
                );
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
                                RichText::new(format!(
                                    "AzezDefender v{}",
                                    env!("CARGO_PKG_VERSION")
                                ))
                                .size(16.0)
                                .strong()
                                .color(text_primary()),
                            );
                            ui.label(
                                RichText::new("Created by Omar Kamal (@blueto100)")
                                    .size(12.5)
                                    .color(text_secondary()),
                            );
                        });
                    });
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("Licensed under MIT OR Apache-2.0")
                            .size(12.0)
                            .color(emerald()),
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
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        remove_tray_icon();
    }
}

impl Drop for AzezApp {
    fn drop(&mut self) {
        remove_tray_icon();
    }
}

impl AzezApp {
    /// Connected right-hand sidebar showing live per-instance RAM/CPU + Specific Controls.
    fn render_connected_monitor_sidebar(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("LIVE INSTANCES").size(11.0).strong().color(text_muted()));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !self.instances.is_empty()
                        && ui
                            .add(
                                egui::Button::new(RichText::new("Stop All").size(11.0).color(crimson()))
                                    .fill(crimson_tint())
                                    .stroke(Stroke::new(1.0, crimson())),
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
                            .color(text_secondary()),
                    );
                });
            } else {
                let mut kill_idx = None;
                let mut toggle_freeze_idx = None;
                let mut toggle_folders_idx = None;
                for (idx, inst) in self.instances.iter().enumerate() {
                    let selected = self.selected_instance_id.as_deref() == Some(inst.id.as_str());
                    egui::Frame::new()
                        .fill(if selected { bg_card_hover() } else { bg_card() })
                        .stroke(Stroke::new(1.0, if selected { cyan() } else { border_hairline() }))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            let header = ui.horizontal(|ui| {
                                ui.label(RichText::new(&inst.label).strong().size(12.5).color(text_primary()));
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.label(RichText::new(inst.kind).size(10.5).color(cyan()));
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
                                    .color(emerald()),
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
                                    .color(text_muted()),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.small_button("Kill").clicked() {
                                        kill_idx = Some(idx);
                                    }
                                    let f_lbl = if inst.last_tel.job.frozen { "Resume" } else { "Freeze" };
                                    if ui.small_button(f_lbl).clicked() {
                                        toggle_freeze_idx = Some(idx);
                                    }
                                    let restricted =
                                        inst.isolation_mode == CloneIsolationMode::FullSandbox;
                                    let folder_lbl = if restricted {
                                        "Unrestrict"
                                    } else {
                                        "Restrict"
                                    };
                                    if ui
                                        .small_button(folder_lbl)
                                        .on_hover_text(if restricted {
                                            "Expose Downloads, Desktop, Documents & Pictures in this running instance immediately"
                                        } else {
                                            "Hide host user folders from this instance's home folder"
                                        })
                                        .clicked()
                                    {
                                        toggle_folders_idx = Some(idx);
                                    }
                                });
                            });
                        });
                    ui.add_space(6.0);
                }

                if let Some(i) = toggle_folders_idx {
                    let inst = &mut self.instances[i];
                    let app_stem = inst
                        .app_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("app");
                    let vault = azez_core::instance_vault_dir(app_stem, &inst.instance_name);
                    let now_unrestricted =
                        inst.isolation_mode == CloneIsolationMode::FullSandbox;
                    if now_unrestricted {
                        inst.isolation_mode = CloneIsolationMode::HardwareMaskingOnly;
                        azez_core::vfs::sync_user_folder_links(&vault, true);
                        self.status_banner = Some((
                            format!(
                                "Unrestricted @{} — Downloads, Desktop, Documents & Pictures are now visible in file pickers.",
                                inst.instance_name
                            ),
                            emerald(),
                        ));
                    } else {
                        inst.isolation_mode = CloneIsolationMode::FullSandbox;
                        azez_core::vfs::sync_user_folder_links(&vault, false);
                        self.status_banner = Some((
                            format!(
                                "Restricted @{} — hid host user folders from its home directory.",
                                inst.instance_name
                            ),
                            amber(),
                        ));
                    }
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
                    mini_plot(ui, "RAM (MB)", &inst.ram_history, cyan());
                    ui.add_space(6.0);
                    mini_plot(ui, "CPU (%)", &inst.cpu_history, emerald());
                }
            }

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(8.0);

            // Specific Controls Panel (always accessible!)
            ui.label(RichText::new("CONTROLS & LIMITS").size(11.0).strong().color(text_muted()));
            ui.add_space(6.0);

            ui.label(RichText::new(format!("Max Memory Limit: {} MB", self.max_ram_mb)).size(12.0).color(text_primary()));
            ui.add(egui::Slider::new(&mut self.max_ram_mb, 256..=16384).show_value(false));

            ui.label(RichText::new(format!("Max CPU Limit: {}%", self.cpu_rate_percent)).size(12.0).color(text_primary()));
            ui.add(egui::Slider::new(&mut self.cpu_rate_percent, 10..=100).show_value(false));

            ui.add_space(6.0);
            egui::CollapsingHeader::new("Advanced Permissions")
                .default_open(false)
                .show(ui, |ui| {
                    ui.checkbox(&mut self.allow_webcam, "Allow Camera");
                    ui.checkbox(&mut self.allow_microphone, "Allow Microphone");
                    ui.checkbox(&mut self.allow_location, "Allow Location");
                    ui.checkbox(&mut self.allow_localhost_loopback, "Allow Local PC Connections");
                });

            ui.add_space(6.0);
            ui.label(
                RichText::new("Emergency Kill All: Ctrl + Alt + Shift + K")
                    .size(11.0)
                    .color(crimson()),
            );
        });
    }

    fn collect_routable_targets(&self) -> Vec<(isize, String)> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        // 1. Prioritize live Azez Cloner / Sandbox instances first
        for inst in &self.instances {
            let mut pids = inst.last_tel.job.active_pids.clone();
            if !pids.contains(&inst.last_tel.root_pid) {
                pids.push(inst.last_tel.root_pid);
            }
            if let Some((hwnd, title)) = find_window_for_pids(&pids) {
                if seen.insert(hwnd) {
                    let clean_title = if title.is_empty() {
                        inst.label.clone()
                    } else {
                        title
                    };
                    out.push((hwnd, format!("@{} — {}", inst.instance_name, clean_title)));
                }
            }
        }
        // 2. Include all other visible desktop game/app windows (e.g. Minecraft, Trackmania)
        for (hwnd, title) in list_routable_windows() {
            if seen.insert(hwnd) {
                out.push((hwnd, title));
            }
        }
        out
    }

    fn render_input_routing_view(&mut self, ui: &mut egui::Ui) {
        let snap = self.input_router.snapshot();

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                studio_marker(ui, "INPUT ROUTING · MULTI-SEAT");
                ui.add_space(2.0);
                ui.label(
                    RichText::new("Multi-Device Input Routing")
                        .size(20.0)
                        .strong()
                        .color(text_primary()),
                );
                ui.label(
                    RichText::new("Bind a specific Controller, Keyboard, or Mouse exclusively to one window — play two games (e.g. Minecraft or Trackmania) side-by-side at the same time.")
                        .size(12.0)
                        .color(text_secondary()),
                );
            });
        });
        ui.add_space(12.0);

        // Master Control Bar
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                let is_live = snap.routing_active;
                let toggle_label = if is_live {
                    "Stop Input Routing"
                } else {
                    "Start Input Routing"
                };
                if ui
                    .add_enabled(
                        is_live || !self.input_bindings.is_empty(),
                        egui::Button::new(
                            RichText::new(toggle_label)
                                .size(13.0)
                                .color(btn_on_accent())
                                .strong(),
                        )
                        .fill(if is_live { crimson() } else { emerald() })
                        .corner_radius(CornerRadius::same(16))
                        .min_size(Vec2::new(165.0, 34.0)),
                    )
                    .clicked()
                {
                    let next = !is_live;
                    self.input_router.set_bindings(self.input_bindings.clone());
                    self.input_router.set_active(next);
                    self.status_banner = Some((
                        if next {
                            format!(
                                "Input Routing LIVE across {} device binding(s).",
                                self.input_bindings.iter().filter(|b| b.enabled).count()
                            )
                        } else {
                            "Input Routing paused — all held keys released cleanly.".to_string()
                        },
                        if next { emerald() } else { amber() },
                    ));
                }

                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("Rescan Devices & Windows")
                                .size(12.0)
                                .color(text_primary()),
                        )
                        .fill(bg_card_hover())
                        .stroke(Stroke::new(1.0, border_hairline()))
                        .min_size(Vec2::new(165.0, 32.0)),
                    )
                    .clicked()
                {
                    self.detected_devices = enumerate_input_devices();
                    self.routable_windows = self.collect_routable_targets();
                    if self.selected_target_hwnd == 0 {
                        if let Some((h, _)) = self.routable_windows.first() {
                            self.selected_target_hwnd = *h;
                        }
                    }
                }

                ui.add_space(8.0);
                status_pill(
                    ui,
                    if is_live { "ROUTING LIVE" } else { "PAUSED" },
                    if is_live { emerald() } else { text_muted() },
                    if is_live {
                        emerald_tint()
                    } else {
                        bg_card_hover()
                    },
                );
                status_pill(
                    ui,
                    &format!("{} events routed", snap.events_routed),
                    cyan(),
                    cyan_tint(),
                );
            });

            // Live Device Identifier Strip
            ui.add_space(8.0);
            egui::Frame::new()
                .fill(bg_canvas())
                .stroke(Stroke::new(1.0, border_hairline()))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(egui::Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new("Device Identifier:")
                                .size(11.5)
                                .strong()
                                .color(text_secondary()),
                        );
                        if let (Some(last_id), Some(last_lbl)) =
                            (snap.last_active_device, snap.last_active_label.as_ref())
                        {
                            let friendly = self
                                .detected_devices
                                .iter()
                                .find(|d| d.id == last_id)
                                .map(|d| d.label.clone())
                                .unwrap_or_else(|| last_lbl.clone());
                            status_pill(ui, &friendly, cyan(), cyan_tint());
                            if ui.small_button("Select This Device").clicked() {
                                self.selected_input_device = Some(last_id);
                            }
                        } else {
                            ui.label(
                                RichText::new(
                                    "Press any button on a controller, tap a keyboard, or click a mouse to identify it.",
                                )
                                .size(11.5)
                                .color(text_muted()),
                            );
                        }
                    });
                });
        });

        ui.add_space(12.0);

        // Bind Device -> Window Builder Card
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("BIND DEVICE TO TARGET WINDOW")
                    .size(11.0)
                    .strong()
                    .color(text_muted()),
            );
            ui.add_space(8.0);

            if self.routable_windows.is_empty() {
                self.routable_windows = self.collect_routable_targets();
            }
            if self.selected_target_hwnd == 0 {
                if let Some((h, _)) = self.routable_windows.first() {
                    self.selected_target_hwnd = *h;
                }
            }

            let selected_dev_label = self
                .selected_input_device
                .and_then(|id| {
                    self.detected_devices
                        .iter()
                        .find(|d| d.id == id)
                        .map(|d| d.label.clone())
                })
                .unwrap_or_else(|| "Select Controller / Keyboard / Mouse...".to_string());

            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Input Device:").color(text_secondary()));
                let combo_w = (ui.available_width() - 12.0).clamp(220.0, 460.0);
                egui::ComboBox::from_id_salt("azez_input_device_picker")
                    .width(combo_w)
                    .selected_text(RichText::new(&selected_dev_label).size(12.0))
                    .show_ui(ui, |ui| {
                        for dev in &self.detected_devices {
                            let tag = format!("[{}] {}", dev.kind.label(), dev.label);
                            ui.selectable_value(&mut self.selected_input_device, Some(dev.id), tag);
                        }
                    });
            });

            ui.add_space(6.0);
            let selected_win_label = self
                .routable_windows
                .iter()
                .find(|(h, _)| *h == self.selected_target_hwnd)
                .map(|(_, t)| t.clone())
                .unwrap_or_else(|| "Select Target Game / Instance Window...".to_string());

            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Target Window:").color(text_secondary()));
                let combo_w = (ui.available_width() - 12.0).clamp(220.0, 520.0);
                egui::ComboBox::from_id_salt("azez_input_window_picker")
                    .width(combo_w)
                    .selected_text(RichText::new(&selected_win_label).size(12.0))
                    .show_ui(ui, |ui| {
                        for (hwnd, title) in &self.routable_windows {
                            let short = if title.len() > 64 {
                                format!("{}...", &title[..64])
                            } else {
                                title.clone()
                            };
                            ui.selectable_value(&mut self.selected_target_hwnd, *hwnd, short);
                        }
                    });
            });

            let is_gamepad = matches!(self.selected_input_device, Some(InputDeviceId::Gamepad(_)));
            if is_gamepad {
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Game Preset:").color(text_secondary()));
                    egui::ComboBox::from_id_salt("azez_gamepad_preset_picker")
                        .width(340.0)
                        .selected_text(
                            RichText::new(self.selected_gamepad_preset.label()).size(11.5),
                        )
                        .show_ui(ui, |ui| {
                            for preset in GamepadPreset::ALL {
                                ui.selectable_value(
                                    &mut self.selected_gamepad_preset,
                                    *preset,
                                    preset.label(),
                                );
                            }
                        });
                });
            }

            ui.add_space(10.0);
            let can_bind = self.selected_input_device.is_some() && self.selected_target_hwnd != 0;
            if ui
                .add_enabled(
                    can_bind,
                    egui::Button::new(
                        RichText::new("+ Bind Device to Window")
                            .size(12.5)
                            .color(btn_on_accent())
                            .strong(),
                    )
                    .fill(ink_surface())
                    .corner_radius(CornerRadius::same(16))
                    .min_size(Vec2::new(190.0, 32.0)),
                )
                .clicked()
            {
                if let Some(dev_id) = self.selected_input_device {
                    let binding = InputRouteBinding {
                        device_id: dev_id,
                        device_label: selected_dev_label.clone(),
                        target_hwnd: self.selected_target_hwnd,
                        target_label: selected_win_label.clone(),
                        preset: self.selected_gamepad_preset,
                        enabled: true,
                    };
                    if let Some(existing) = self
                        .input_bindings
                        .iter_mut()
                        .find(|b| b.device_id == dev_id)
                    {
                        *existing = binding;
                    } else {
                        self.input_bindings.push(binding);
                    }
                    self.input_router.set_bindings(self.input_bindings.clone());
                    self.status_banner = Some((
                        format!("Bound '{selected_dev_label}' -> '{selected_win_label}'."),
                        emerald(),
                    ));
                }
            }
        });

        ui.add_space(12.0);

        // Active Routes List
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(format!(
                    "ACTIVE DEVICE ROUTES ({})",
                    self.input_bindings.len()
                ))
                .size(11.0)
                .strong()
                .color(text_muted()),
            );
            ui.add_space(6.0);

            if self.input_bindings.is_empty() {
                ui.label(
                    RichText::new("No devices bound yet. Example: Bind Controller 1 -> Window 1 (Trackmania) and Controller 2 -> Window 2 (Trackmania or Minecraft), then click Start Input Routing.")
                        .size(12.0)
                        .color(text_muted()),
                );
            } else {
                let mut remove_idx: Option<usize> = None;
                let mut changed = false;

                for (idx, b) in self.input_bindings.iter_mut().enumerate() {
                    egui::Frame::new()
                        .fill(bg_canvas())
                        .stroke(Stroke::new(1.0, border_hairline()))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                if ui.checkbox(&mut b.enabled, "").changed() {
                                    changed = true;
                                }
                                status_pill(
                                    ui,
                                    &format!("[{}] {}", b.device_id.kind().label(), b.device_label),
                                    cyan(),
                                    cyan_tint(),
                                );
                                ui.label(RichText::new("->").strong().color(text_muted()));
                                status_pill(
                                    ui,
                                    &b.target_label,
                                    emerald(),
                                    emerald_tint(),
                                );
                                if b.device_id.kind() == InputDeviceKind::Gamepad {
                                    egui::ComboBox::from_id_salt(format!("route_preset_{idx}"))
                                        .width(165.0)
                                        .selected_text(
                                            RichText::new(b.preset.short_label()).size(11.0),
                                        )
                                        .show_ui(ui, |ui| {
                                            for p in GamepadPreset::ALL {
                                                if ui
                                                    .selectable_value(
                                                        &mut b.preset,
                                                        *p,
                                                        p.short_label(),
                                                    )
                                                    .changed()
                                                {
                                                    changed = true;
                                                }
                                            }
                                        });
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Remove").clicked() {
                                            remove_idx = Some(idx);
                                        }
                                    },
                                );
                            });
                        });
                    ui.add_space(6.0);
                }

                if let Some(i) = remove_idx {
                    self.input_bindings.remove(i);
                    changed = true;
                }
                if changed {
                    self.input_router.set_bindings(self.input_bindings.clone());
                }
            }
        });

        ui.add_space(10.0);
        ui.label(
            RichText::new("Gaming Tip: In Minecraft, press F3 + P once per window to disable auto-pause when unfocused. In Trackmania and other games, set Display Mode to Borderless Windowed so both windows run at full FPS.")
                .size(11.5)
                .color(text_muted()),
        );
    }

    fn render_cloner_view(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("App Cloner").size(22.0).strong());
        ui.label(
            RichText::new("Launch multiple separate instances of any app with isolated accounts, cookies, and color-coded borders.")
                .size(13.0)
                .color(text_secondary()),
        );
        ui.add_space(12.0);

        // Selected App + Launch Card
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let mut picked = self.clone_app_path.clone();
                let dropdown_w = (ui.available_width() - 105.0).max(200.0);
                self.render_app_picker_dropdown(ui, "cloner_app_dropdown", &mut picked, dropdown_w);
                if picked != self.clone_app_path {
                    self.clone_app_path = picked;
                }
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
                ui.label(RichText::new("Instance Name:").color(text_secondary()));
                let name_w = (ui.available_width() * 0.48).clamp(160.0, 360.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.clone_instance_name).desired_width(name_w),
                );
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Window Border:").color(text_secondary()));
                for &color in BorderColor::presets() {
                    let c32 = border_to_color32(color);
                    let selected = self.clone_border_color == color;
                    let text = RichText::new(format!("● {}", color.label()))
                        .color(c32)
                        .strong();
                    if ui.selectable_label(selected, text).clicked() {
                        self.clone_border_color = color;
                    }
                }
            });

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);
            ui.checkbox(
                &mut self.clone_restrict_to_folder,
                "Restrict instance access to one folder",
            );
            if self.clone_restrict_to_folder {
                ui.label(
                    RichText::new("    Only lets this instance see and edit the folder below — everything else on your PC is blocked. Pick the same folder on 2 instances to let them share files without seeing each other.")
                        .size(11.5)
                        .color(emerald()),
                );
            } else {
                ui.label(
                    RichText::new("    Off: separates accounts, logins, and device identity only (normal access to your PC folders remains open).")
                        .size(11.5)
                        .color(amber()),
                );
            }

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.clone_shared_folder)
                        .desired_width(ui.available_width() - 165.0)
                        .hint_text("Allowed folder (only folder this instance can see)..."),
                );
                if ui.button("Pick Folder...").clicked() {
                    if let Some(p) = pick_folder() {
                        self.clone_shared_folder = p.display().to_string();
                    }
                }
                if ui.button("Clear").clicked() {
                    self.clone_shared_folder.clear();
                }
            });

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Location:").color(text_secondary()));
                egui::ComboBox::from_id_salt("clone_region_combo")
                    .selected_text(self.clone_region.label())
                    .show_ui(ui, |ui| {
                        for &reg in GeoRegion::ALL {
                            if ui
                                .selectable_value(&mut self.clone_region, reg, reg.label())
                                .changed()
                            {
                                self.regional_pool_text =
                                    self.regional_proxy_pool.pool_text(reg);
                                self.clone_persona_preview = DevicePersona::generate_random(
                                    reg,
                                    None,
                                    self.clone_gpu_budget_pct,
                                );
                            }
                        }
                    });
                if !self.clone_same_region_unique_ip {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.clone_proxy_url)
                            .desired_width(210.0)
                            .hint_text("Optional proxy address (for different IP)"),
                    );
                }
                ui.checkbox(
                    &mut self.clone_strict_egress,
                    "Block direct IP if proxy drops",
                );
            });
            ui.horizontal(|ui| {
                if ui
                    .checkbox(
                        &mut self.clone_same_region_unique_ip,
                        "Different IP per instance in this region (e.g. multiple Texas IPs)",
                    )
                    .changed()
                {
                    if self.clone_same_region_unique_ip
                        && self.clone_region == GeoRegion::AutoRandom
                    {
                        self.clone_region = GeoRegion::UsTexas;
                        self.clone_persona_preview = DevicePersona::generate_random(
                            GeoRegion::UsTexas,
                            None,
                            self.clone_gpu_budget_pct,
                        );
                    }
                    self.regional_pool_text =
                        self.regional_proxy_pool.pool_text(self.clone_region);
                }
                if self.clone_same_region_unique_ip {
                    let cnt = self.regional_proxy_pool.count_for(self.clone_region);
                    if self
                        .regional_proxy_pool
                        .has_session_template(self.clone_region)
                    {
                        status_pill(ui, "STICKY SESSION POOL", emerald(), emerald_tint());
                    } else if cnt > 0 {
                        status_pill(
                            ui,
                            &format!("{cnt} REGIONAL IPs READY"),
                            emerald(),
                            emerald_tint(),
                        );
                    } else {
                        status_pill(ui, "ADD PROXIES BELOW", amber(), amber_tint());
                    }
                }
            });
            if self.clone_same_region_unique_ip {
                ui.add_space(4.0);
                egui::Frame::new()
                    .fill(bg_canvas())
                    .stroke(Stroke::new(1.0, border_hairline()))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} IP Pool — paste 1 proxy per line (auto-assigns an unused IP to each instance) or a {{session}} gateway URL:",
                                self.clone_region.label()
                            ))
                            .size(11.0)
                            .color(text_secondary()),
                        );
                        ui.add_space(4.0);
                        let resp = ui.add(
                            egui::TextEdit::multiline(&mut self.regional_pool_text)
                                .desired_rows(3)
                                .desired_width(ui.available_width())
                                .font(egui::TextStyle::Monospace)
                                .hint_text(
                                    "socks5://127.0.0.1:1081\nsocks5://127.0.0.1:1082\n# or sticky gateway: http://user-state-tx-session-{session}:pass@host:port",
                                ),
                        );
                        if resp.changed() {
                            self.regional_proxy_pool
                                .set_pool_text(self.clone_region, &self.regional_pool_text);
                            self.regional_proxy_pool.save();
                        }
                    });
            }

            ui.add_space(6.0);
            egui::CollapsingHeader::new("Advanced Instance Settings")
                .default_open(false)
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Device Name: {}  |  Virtual Address: {}",
                                self.clone_persona_preview.hostname,
                                self.clone_persona_preview.virtual_mac,
                            ))
                            .monospace()
                            .size(11.0)
                            .color(cyan()),
                        );
                        if ui.small_button("New Device ID").clicked() {
                            self.clone_persona_preview = DevicePersona::generate_random(
                                self.clone_region,
                                None,
                                self.clone_gpu_budget_pct,
                            );
                        }
                    });
                    ui.checkbox(
                        &mut self.clone_inject_userdata,
                        "Keep separate browser & app profile",
                    );
                    ui.checkbox(
                        &mut self.auto_split_on_launch,
                        "Automatically split remaining PC power when launching",
                    );
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Graphics (GPU) Limit:").size(11.5).color(text_secondary()));
                        ui.add(
                            egui::Slider::new(&mut self.clone_gpu_budget_pct, 0..=100)
                                .suffix("%")
                                .step_by(5.0),
                        );
                    });
                });

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("Launch Instance")
                                .size(13.5)
                                .strong()
                                .color(btn_on_accent()),
                        )
                        .fill(crimson())
                        .corner_radius(CornerRadius::same(18))
                        .min_size(Vec2::new(168.0, 38.0)),
                    )
                    .clicked()
                {
                    self.launch_clone();
                }
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("Add Desktop Shortcut")
                                .size(12.5)
                                .strong()
                                .color(text_primary()),
                        )
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::new(1.0, border_hairline()))
                        .corner_radius(CornerRadius::same(18))
                        .min_size(Vec2::new(165.0, 38.0)),
                    )
                    .clicked()
                {
                    let clean_app = self.clone_app_path.trim().trim_matches('"');
                    if clean_app.is_empty() {
                        self.status_banner = Some((
                            "Pick an application first to create a Desktop shortcut.".to_string(),
                            amber(),
                        ));
                    } else {
                        let app = PathBuf::from(clean_app);
                        let exe = std::env::current_exe()
                            .map(|e| {
                                let azz = e.with_file_name("azz.exe");
                                if azz.exists() {
                                    azz
                                } else {
                                    let cli = e.with_file_name("azez.exe");
                                    if cli.exists() { cli } else { e }
                                }
                            })
                            .unwrap_or_else(|_| PathBuf::from("azz.exe"));
                        let stem = app.file_stem().and_then(|s| s.to_str()).unwrap_or("App");
                        let mode_flag = if self.clone_restrict_to_folder {
                            "full"
                        } else {
                            "mask"
                        };
                        let mut args_str = format!(
                            r#"clone "{}" --instance "{}" --border-color {} --mode {}"#,
                            app.display(),
                            self.clone_instance_name.trim(),
                            self.clone_border_color.label().to_lowercase(),
                            mode_flag,
                        );
                        let sf = self.clone_shared_folder.trim().trim_matches('"');
                        if !sf.is_empty() {
                            args_str.push_str(&format!(r#" --shared-dir "{sf}""#));
                        }
                        let prx = self.clone_proxy_url.trim();
                        if !prx.is_empty() {
                            args_str.push_str(&format!(r#" --proxy "{prx}""#));
                            if self.clone_strict_egress {
                                args_str.push_str(" --strict-egress");
                            }
                        }
                        let spec = ShortcutSpec {
                            name: format!("{stem} ({})", self.clone_instance_name.trim()),
                            target_exe: exe,
                            arguments: args_str,
                            working_dir: app
                                .parent()
                                .map(PathBuf::from)
                                .unwrap_or_else(|| PathBuf::from(".")),
                            description: format!(
                                "Launch {stem} ({}) isolated in AzezDefender",
                                self.clone_instance_name.trim()
                            ),
                            icon_path: Some(app),
                            output_dir: desktop_dir(),
                        };
                        match create_windows_shortcut(&spec) {
                            Ok(p) => {
                                self.status_banner = Some((
                                    format!("Desktop shortcut added: {}", p.display()),
                                    emerald(),
                                ))
                            }
                            Err(e) => {
                                self.status_banner =
                                    Some((format!("Shortcut error: {e}"), crimson()))
                            }
                        }
                    }
                }
            });
        });

        // Instance Groups — Signature Dark-Ink Studio Fleet Board (`azezify-beta` `.lab`)
        ui.add_space(14.0);
        dark_lab_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                studio_marker(
                    ui,
                    &format!("FLEET GROUPS · 1-CLICK LAUNCH ({})", self.saved_groups.len()),
                );
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Group Name:")
                        .size(12.0)
                        .color(Color32::from_rgb(0xC8, 0xC1, 0xB0)),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_group_name)
                        .desired_width(175.0)
                        .hint_text("e.g. 4x Freebuff"),
                );
                let open_count = self.instances.len();
                let save_label = format!("Save {open_count} Open Window(s) as Group");
                if ui
                    .add_enabled(
                        open_count > 0,
                        egui::Button::new(
                            RichText::new(save_label)
                                .size(11.5)
                                .color(btn_on_accent())
                                .strong(),
                        )
                        .fill(Color32::from_rgb(0xD8, 0x45, 0x2E))
                        .corner_radius(CornerRadius::same(15))
                        .min_size(Vec2::new(0.0, 30.0)),
                    )
                    .clicked()
                {
                    let chosen_name = if self.new_group_name.trim().is_empty() {
                        format!("Group {}", self.saved_groups.len() + 1)
                    } else {
                        self.new_group_name.trim().to_string()
                    };
                    self.new_group_name = chosen_name.clone();
                    let members: Vec<InstanceGroupMember> = self
                        .instances
                        .iter()
                        .map(|inst| {
                            let mut pids = inst.last_tel.job.active_pids.clone();
                            if !pids.contains(&inst.last_tel.root_pid) {
                                pids.push(inst.last_tel.root_pid);
                            }
                            let live_rect = find_window_for_pids(&pids)
                                .and_then(|(h, _)| get_window_rect(h))
                                .or(inst.last_rect);
                            if let Some(r) = live_rect {
                                save_instance_window_rect(&inst.instance_name, r);
                            }
                            InstanceGroupMember {
                                instance_name: inst.instance_name.clone(),
                                app_path: inst.app_path.clone(),
                                border_color: inst.border,
                                isolation_mode: inst.isolation_mode,
                                region: inst
                                    .persona
                                    .as_ref()
                                    .map(|p| p.region)
                                    .unwrap_or(GeoRegion::AutoRandom),
                                shared_dir: inst.shared_folder.clone(),
                                saved_rect: live_rect,
                            }
                        })
                        .collect();
                    let grp = InstanceGroup {
                        name: chosen_name,
                        auto_balance: true,
                        members,
                    };
                    match upsert_group(grp.clone()) {
                        Ok(all) => {
                            self.saved_groups = all;
                            self.status_banner = Some((
                                format!(
                                    "Saved group '{}' with {} instance(s) and exact screen positions.",
                                    grp.name,
                                    grp.members.len()
                                ),
                                emerald(),
                            ));
                        }
                        Err(e) => {
                            self.status_banner =
                                Some((format!("Failed to save group: {e}"), crimson()));
                        }
                    }
                }
            });

            if self.saved_groups.is_empty() {
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Open your instances (e.g. 2 or 4 apps), arrange them on screen, then click Save to launch & auto-balance them all in 1 click.")
                        .size(11.5)
                        .color(Color32::from_rgb(0xA6, 0xA0, 0x92)),
                );
            } else {
                ui.add_space(10.0);
                let mut group_to_launch: Option<InstanceGroup> = None;
                let mut group_to_delete: Option<String> = None;
                let mut group_to_add_open: Option<String> = None;
                let mut member_to_remove: Option<(String, String)> = None;
                let open_count = self.instances.len();

                for grp in &self.saved_groups {
                    egui::Frame::new()
                        .fill(Color32::from_rgb(0x21, 0x1F, 0x17))
                        .stroke(Stroke::new(1.0, Color32::from_rgb(0x3B, 0x36, 0x2A)))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(egui::Margin::same(14))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(&grp.name)
                                        .strong()
                                        .size(14.5)
                                        .color(paper_text()),
                                );
                                status_pill(
                                    ui,
                                    &format!("{} instances · Auto-Balance", grp.members.len()),
                                    Color32::from_rgb(0x86, 0xE3, 0xAB),
                                    Color32::from_rgb(0x16, 0x2B, 0x20),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Delete")
                                                        .size(11.0)
                                                        .color(Color32::from_rgb(0xC8, 0xC1, 0xB0)),
                                                )
                                                .fill(Color32::TRANSPARENT)
                                                .stroke(Stroke::new(
                                                    1.0,
                                                    Color32::from_rgb(0x4A, 0x44, 0x35),
                                                ))
                                                .corner_radius(CornerRadius::same(12)),
                                            )
                                            .clicked()
                                        {
                                            group_to_delete = Some(grp.name.clone());
                                        }
                                        if ui
                                            .add_enabled(
                                                open_count > 0,
                                                egui::Button::new(
                                                    RichText::new("+ Add Open")
                                                        .size(11.0)
                                                        .color(btn_on_accent())
                                                        .strong(),
                                                )
                                                .fill(Color32::from_rgb(0x3B, 0x6E, 0xD4))
                                                .corner_radius(CornerRadius::same(12)),
                                            )
                                            .on_hover_text(
                                                "Add any currently open windows into this group & update their saved screen positions",
                                            )
                                            .clicked()
                                        {
                                            group_to_add_open = Some(grp.name.clone());
                                        }
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Launch Group")
                                                        .size(11.5)
                                                        .color(btn_on_accent())
                                                        .strong(),
                                                )
                                                .fill(Color32::from_rgb(0x2F, 0x8F, 0x5B))
                                                .corner_radius(CornerRadius::same(14)),
                                            )
                                            .clicked()
                                        {
                                            group_to_launch = Some(grp.clone());
                                        }
                                    },
                                );
                            });
                            ui.add_space(8.0);
                            // Clean full-width wrapping row of compact member pills (never collides with preview!)
                            ui.horizontal_wrapped(|ui| {
                                for m in &grp.members {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 3.0;
                                        status_pill(
                                            ui,
                                            &format!("@{} · {}", m.instance_name, m.border_color.label()),
                                            border_to_color32(m.border_color),
                                            Color32::from_rgb(0x16, 0x15, 0x10),
                                        );
                                        if ui
                                            .small_button(
                                                RichText::new("x")
                                                    .size(10.0)
                                                    .color(Color32::from_rgb(0xA6, 0xA0, 0x92)),
                                            )
                                            .on_hover_text(format!(
                                                "Remove @{} from '{}'",
                                                m.instance_name, grp.name
                                            ))
                                            .clicked()
                                        {
                                            member_to_remove =
                                                Some((grp.name.clone(), m.instance_name.clone()));
                                        }
                                    });
                                }
                            });

                            ui.add_space(10.0);
                            let avail_w = ui.available_width();
                            let preview_tiles: Vec<PreviewTile> = grp
                                .members
                                .iter()
                                .map(|m| PreviewTile {
                                    label: m.instance_name.clone(),
                                    color: border_to_color32(m.border_color),
                                    rect: m.saved_rect.map(|r| (r.x, r.y, r.width, r.height)),
                                })
                                .collect();

                            // Responsive layout: side-by-side when wide enough, stacked cleanly when narrow
                            if avail_w >= 460.0 {
                                let preview_w = (avail_w * 0.34).clamp(185.0, 310.0);
                                let bars_w = (avail_w - preview_w - 20.0).max(180.0);
                                ui.horizontal_top(|ui| {
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(bars_w, 0.0),
                                        egui::Layout::top_down(egui::Align::Min),
                                        |ui| {
                                            ui.label(
                                                RichText::new("AUTO-BALANCED RESOURCES")
                                                    .monospace()
                                                    .size(9.5)
                                                    .strong()
                                                    .color(Color32::from_rgb(0xA6, 0xA0, 0x92)),
                                            );
                                            ui.add_space(6.0);
                                            draw_split_resource_bar(
                                                ui,
                                                "CPU",
                                                self.host_reserve_cpu,
                                                grp.members.len(),
                                                Color32::from_rgb(0xFF, 0x77, 0x57),
                                                bars_w,
                                            );
                                            ui.add_space(4.0);
                                            draw_split_resource_bar(
                                                ui,
                                                "RAM",
                                                30,
                                                grp.members.len(),
                                                Color32::from_rgb(0x8A, 0xB4, 0xFF),
                                                bars_w,
                                            );
                                            ui.add_space(4.0);
                                            draw_split_resource_bar(
                                                ui,
                                                "GPU",
                                                30,
                                                grp.members.len(),
                                                Color32::from_rgb(0x86, 0xE3, 0xAB),
                                                bars_w,
                                            );
                                        },
                                    );
                                    ui.add_space(16.0);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(preview_w, 0.0),
                                        egui::Layout::top_down(egui::Align::Min),
                                        |ui| {
                                            ui.label(
                                                RichText::new("SAVED DESKTOP LAYOUT")
                                                    .monospace()
                                                    .size(9.5)
                                                    .strong()
                                                    .color(Color32::from_rgb(0xA6, 0xA0, 0x92)),
                                            );
                                            ui.add_space(4.0);
                                            draw_desktop_tile_preview(ui, &preview_tiles);
                                        },
                                    );
                                });
                            } else {
                                ui.label(
                                    RichText::new("AUTO-BALANCED RESOURCES")
                                        .monospace()
                                        .size(9.5)
                                        .strong()
                                        .color(Color32::from_rgb(0xA6, 0xA0, 0x92)),
                                );
                                ui.add_space(4.0);
                                draw_split_resource_bar(
                                    ui,
                                    "CPU",
                                    self.host_reserve_cpu,
                                    grp.members.len(),
                                    Color32::from_rgb(0xFF, 0x77, 0x57),
                                    avail_w,
                                );
                                draw_split_resource_bar(
                                    ui,
                                    "RAM",
                                    30,
                                    grp.members.len(),
                                    Color32::from_rgb(0x8A, 0xB4, 0xFF),
                                    avail_w,
                                );
                                draw_split_resource_bar(
                                    ui,
                                    "GPU",
                                    30,
                                    grp.members.len(),
                                    Color32::from_rgb(0x86, 0xE3, 0xAB),
                                    avail_w,
                                );
                                ui.add_space(8.0);
                                ui.label(
                                    RichText::new("SAVED DESKTOP LAYOUT")
                                        .monospace()
                                        .size(9.5)
                                        .strong()
                                        .color(Color32::from_rgb(0xA6, 0xA0, 0x92)),
                                );
                                ui.add_space(4.0);
                                draw_desktop_tile_preview(ui, &preview_tiles);
                            }
                        });
                    ui.add_space(6.0);
                }

                if let Some(g) = group_to_launch {
                    self.launch_group(&g);
                }
                if let Some(target_name) = group_to_add_open {
                    if let Some(mut grp) = self
                        .saved_groups
                        .iter()
                        .find(|g| g.name.eq_ignore_ascii_case(&target_name))
                        .cloned()
                    {
                        let mut added = 0usize;
                        let mut updated = 0usize;
                        for inst in &self.instances {
                            let mut pids = inst.last_tel.job.active_pids.clone();
                            if !pids.contains(&inst.last_tel.root_pid) {
                                pids.push(inst.last_tel.root_pid);
                            }
                            let live_rect = find_window_for_pids(&pids)
                                .and_then(|(h, _)| get_window_rect(h))
                                .or(inst.last_rect);
                            if let Some(r) = live_rect {
                                save_instance_window_rect(&inst.instance_name, r);
                            }
                            let new_member = InstanceGroupMember {
                                instance_name: inst.instance_name.clone(),
                                app_path: inst.app_path.clone(),
                                border_color: inst.border,
                                isolation_mode: inst.isolation_mode,
                                region: inst
                                    .persona
                                    .as_ref()
                                    .map(|p| p.region)
                                    .unwrap_or(GeoRegion::AutoRandom),
                                shared_dir: inst.shared_folder.clone(),
                                saved_rect: live_rect,
                            };
                            if let Some(existing) = grp
                                .members
                                .iter_mut()
                                .find(|m| m.instance_name.eq_ignore_ascii_case(&new_member.instance_name))
                            {
                                *existing = new_member;
                                updated += 1;
                            } else {
                                grp.members.push(new_member);
                                added += 1;
                            }
                        }
                        match upsert_group(grp.clone()) {
                            Ok(all) => {
                                self.saved_groups = all;
                                self.status_banner = Some((
                                    format!(
                                        "Updated group '{}' (+{} added, {} updated — {} total).",
                                        grp.name,
                                        added,
                                        updated,
                                        grp.members.len()
                                    ),
                                    emerald(),
                                ));
                            }
                            Err(e) => {
                                self.status_banner =
                                    Some((format!("Failed to update group: {e}"), crimson()));
                            }
                        }
                    }
                }
                if let Some((grp_name, inst_name)) = member_to_remove {
                    if let Some(mut grp) = self
                        .saved_groups
                        .iter()
                        .find(|g| g.name.eq_ignore_ascii_case(&grp_name))
                        .cloned()
                    {
                        grp.members
                            .retain(|m| !m.instance_name.eq_ignore_ascii_case(&inst_name));
                        if grp.members.is_empty() {
                            if let Ok(all) = delete_group(&grp.name) {
                                self.saved_groups = all;
                                self.status_banner = Some((
                                    format!("Removed last member; deleted group '{}'.", grp.name),
                                    amber(),
                                ));
                            }
                        } else if let Ok(all) = upsert_group(grp.clone()) {
                            self.saved_groups = all;
                            self.status_banner = Some((
                                format!("Removed @{inst_name} from group '{}'.", grp.name),
                                amber(),
                            ));
                        }
                    }
                }
                if let Some(del) = group_to_delete {
                    if let Ok(all) = delete_group(&del) {
                        self.saved_groups = all;
                        self.status_banner = Some((format!("Deleted group '{del}'."), amber()));
                    }
                }
            }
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
                        .color(text_muted()),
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
                        .fill(bg_canvas())
                        .stroke(Stroke::new(1.0, border_hairline()))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("@{}", item.name))
                                        .strong()
                                        .size(13.5)
                                        .color(text_primary()),
                                );
                                status_pill(
                                    ui,
                                    item.config.border_color.label(),
                                    border_to_color32(item.config.border_color),
                                    bg_card_hover(),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "{disk_mb:.2} MB on disk | {} files",
                                        item.file_count
                                    ))
                                    .size(11.5)
                                    .color(text_secondary()),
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
                                                .fill(emerald()),
                                            )
                                            .clicked()
                                        {
                                            launch_item = Some(item.clone());
                                        }
                                    },
                                );
                            });
                            ui.add_space(4.0);
                            ui.add(
                                egui::ProgressBar::new(frac).desired_height(20.0).text(
                                    RichText::new(format!(
                                        "RAM: {:.0} MB / {} MB",
                                        used, item.config.max_ram_mb
                                    ))
                                    .size(11.5),
                                ),
                            );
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
                                Some((format!("Snapshot saved: {}", p.display()), emerald()))
                        }
                        Err(e) => {
                            self.status_banner = Some((format!("Snapshot error: {e}"), crimson()))
                        }
                    }
                }
                if let Some(name) = wipe_name {
                    match wipe_named_instance(&name) {
                        Ok(()) => {
                            self.saved_instances = list_named_instances();
                            self.status_banner =
                                Some((format!("Wiped all saved state for @{name}."), amber()));
                        }
                        Err(e) => {
                            self.status_banner = Some((format!("Wipe error: {e}"), crimson()))
                        }
                    }
                }
            });
        }
    }

    /// Reusable searchable dropdown of curated installed Windows apps (used in Cloner & Full UI).
    fn render_app_picker_dropdown(
        &mut self,
        ui: &mut egui::Ui,
        id_salt: &str,
        target_path: &mut String,
        width: f32,
    ) {
        let selected_label = if target_path.trim().is_empty() {
            if self.indexed_apps.is_empty() {
                "Scanning installed apps...".to_string()
            } else {
                "Select an installed app...".to_string()
            }
        } else {
            self.indexed_apps
                .iter()
                .find(|a| {
                    target_path
                        .trim()
                        .trim_matches('"')
                        .eq_ignore_ascii_case(&a.path.to_string_lossy())
                })
                .map(|a| a.name.clone())
                .unwrap_or_else(|| {
                    PathBuf::from(target_path.trim().trim_matches('"'))
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| target_path.clone())
                })
        };

        egui::ComboBox::from_id_salt(id_salt)
            .width(width)
            .selected_text(RichText::new(selected_label).size(12.5).color(
                if target_path.trim().is_empty() {
                    text_secondary()
                } else {
                    text_primary()
                },
            ))
            .show_ui(ui, |ui| {
                ui.set_min_width(width.max(260.0));
                ui.add(
                    egui::TextEdit::singleline(&mut self.app_search)
                        .desired_width(ui.available_width())
                        .hint_text("Search apps..."),
                );
                ui.checkbox(&mut self.show_utility_apps, "Show system & utility tools");
                ui.separator();

                if self.indexed_apps.is_empty() {
                    ui.label(
                        RichText::new("Scanning installed applications...")
                            .size(12.0)
                            .color(text_secondary()),
                    );
                    return;
                }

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
                                        .color(emerald()),
                                );
                            } else if !app.recommended && shown_recommended_hdr && !shown_other_hdr
                            {
                                shown_other_hdr = true;
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new("OTHER APPS")
                                        .size(10.0)
                                        .strong()
                                        .color(text_muted()),
                                );
                            }
                            let app_path_str = app.path.display().to_string();
                            let is_sel = target_path
                                .trim()
                                .trim_matches('"')
                                .eq_ignore_ascii_case(&app_path_str);
                            if ui
                                .selectable_label(is_sel, RichText::new(&app.name).size(12.5))
                                .on_hover_text(&app_path_str)
                                .clicked()
                            {
                                *target_path = app_path_str;
                            }
                        }
                    });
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
                .color(text_secondary()),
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
                    .color(text_muted()),
            );
            ui.horizontal(|ui| {
                let mut picked_cmd = self.command.clone();
                self.render_app_picker_dropdown(
                    ui,
                    "quick_launch_app_dropdown",
                    &mut picked_cmd,
                    200.0,
                );
                if picked_cmd != self.command {
                    self.command = picked_cmd;
                }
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
                ui.label(RichText::new("Quick Fill:").size(11.5).color(text_muted()));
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
                RichText::new("MEMORY & HISTORY")
                    .size(11.0)
                    .strong()
                    .color(text_muted()),
            );
            ui.horizontal(|ui| {
                ui.selectable_value(
                    &mut self.persistent_state,
                    false,
                    "Temporary (Wipe on Close)",
                );
                ui.selectable_value(&mut self.persistent_state, true, "Remember Account & Files");
                if self.persistent_state {
                    ui.label(RichText::new("@").monospace().color(emerald()));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.persistent_instance_name)
                            .desired_width(120.0)
                            .hint_text("work"),
                    );
                }
            });

            ui.add_space(10.0);
            ui.label(
                RichText::new("INTERNET ACCESS")
                    .size(11.0)
                    .strong()
                    .color(text_muted()),
            );
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.network_mode, NetworkMode::None, "No Internet");
                ui.selectable_value(
                    &mut self.network_mode,
                    NetworkMode::Allowlist,
                    "AI Services Only",
                );
                ui.selectable_value(
                    &mut self.network_mode,
                    NetworkMode::FullMonitored,
                    "Full Internet",
                );
            });

            ui.add_space(8.0);
            egui::CollapsingHeader::new("Advanced Protection Options")
                .default_open(false)
                .show(ui, |ui| {
                    ui.checkbox(
                        &mut self.safe_preview_copy,
                        "Preview changes before saving to your real folder",
                    );
                    ui.checkbox(
                        &mut self.decoy_trap_enabled,
                        "Alert if app tries to steal saved passwords or keys",
                    );
                    ui.checkbox(
                        &mut self.block_dynamic_code,
                        "Block dynamic code generation in memory",
                    );
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut self.allow_webcam, "Allow Camera");
                        ui.checkbox(&mut self.allow_microphone, "Allow Microphone");
                        ui.checkbox(&mut self.allow_location, "Allow Location");
                        ui.checkbox(
                            &mut self.allow_localhost_loopback,
                            "Allow Local PC Connections",
                        );
                    });
                });

            ui.add_space(12.0);
            if ui
                .add(
                    egui::Button::new(
                        RichText::new("Launch Isolated")
                            .size(14.5)
                            .strong()
                            .color(text_primary()),
                    )
                    .fill(crimson())
                    .min_size(Vec2::new(200.0, 42.0)),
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
                    .color(cyan()),
                );
                for p in &diff.created {
                    ui.label(
                        RichText::new(format!("+ Created  {}", p.display()))
                            .monospace()
                            .color(emerald()),
                    );
                }
                for p in &diff.modified {
                    ui.label(
                        RichText::new(format!("~ Modified {}", p.display()))
                            .monospace()
                            .color(amber()),
                    );
                }
                for p in &diff.deleted {
                    ui.label(
                        RichText::new(format!("- Deleted  {}", p.display()))
                            .monospace()
                            .color(crimson()),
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
                            .fill(emerald()),
                        )
                        .clicked()
                    {
                        if let Some(inst) = self.instances.iter_mut().find(|i| i.id == inst_id) {
                            let _ = inst.session.accept_cow();
                        }
                        self.pending_cow_diff = None;
                        self.status_banner =
                            Some(("Applied changes to workspace.".to_string(), emerald()));
                    }
                    if ui.button("Discard Changes").clicked() {
                        if let Some(inst) = self.instances.iter_mut().find(|i| i.id == inst_id) {
                            let _ = inst.session.discard_cow();
                        }
                        self.pending_cow_diff = None;
                        self.status_banner = Some((
                            "Discarded changes. Original folder untouched.".to_string(),
                            amber(),
                        ));
                    }
                });
            });
        }
    }

    fn render_telemetry_view(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new("Live Sandbox Telemetry & Resource Splitter")
                .size(22.0)
                .strong(),
        );
        ui.label(
            RichText::new("Track live CPU, RAM, and Disk I/O across all cloned instances, reserve capacity for your main PC, and auto-split remaining resources in 1 click.")
                .size(13.0)
                .color(text_secondary()),
        );
        ui.add_space(12.0);

        // Host PC Reserve & 1-Click Auto-Split Resource Pool Card
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "HOST PC RESERVE & AUTO-SPLIT POOL ({} CORES | {} MB RAM | {} · {} MB VRAM)",
                        self.host_hw.logical_cores,
                        self.total_pc_ram_mb,
                        self.host_hw.gpu_name,
                        self.host_hw.total_vram_mb
                    ))
                    .size(11.0)
                    .strong()
                    .color(text_muted()),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.checkbox(&mut self.auto_split_on_launch, "Auto-Split on Launch");
                });
            });
            ui.add_space(6.0);

            // Visual Dual Allocation Bar: [Main PC Reserved] vs [Sandbox Pool]
            let res_frac = (self.host_reserve_cpu as f32 / 100.0).clamp(0.05, 0.95);
            let (bar_rect, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 16.0), egui::Sense::hover());
            let split_x = bar_rect.left() + bar_rect.width() * res_frac;
            let left_rect =
                egui::Rect::from_min_max(bar_rect.min, egui::pos2(split_x, bar_rect.bottom()));
            let right_rect =
                egui::Rect::from_min_max(egui::pos2(split_x, bar_rect.top()), bar_rect.max);
            ui.painter()
                .rect_filled(left_rect, CornerRadius::same(4), cyan_tint());
            ui.painter()
                .rect_filled(right_rect, CornerRadius::same(4), emerald_tint());
            ui.painter().rect_stroke(
                bar_rect,
                CornerRadius::same(4),
                Stroke::new(1.0, border_hairline()),
                egui::StrokeKind::Inside,
            );
            ui.painter().text(
                left_rect.center(),
                egui::Align2::CENTER_CENTER,
                format!(
                    "Main PC: {}% CPU / {:.1} GB",
                    self.host_reserve_cpu,
                    self.host_reserve_ram_mb as f64 / 1024.0
                ),
                egui::FontId::proportional(10.0),
                cyan(),
            );
            ui.painter().text(
                right_rect.center(),
                egui::Align2::CENTER_CENTER,
                format!(
                    "Sandbox Pool: {}% CPU / {:.1} GB",
                    100u32.saturating_sub(self.host_reserve_cpu),
                    self.total_pc_ram_mb.saturating_sub(self.host_reserve_ram_mb) as f64 / 1024.0
                ),
                egui::FontId::proportional(10.0),
                emerald(),
            );
            ui.add_space(6.0);

            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Reserve CPU for My PC:").size(12.0).color(text_secondary()));
                ui.add(
                    egui::Slider::new(&mut self.host_reserve_cpu, 10..=90)
                        .suffix("%"),
                );
                ui.add_space(10.0);
                ui.label(RichText::new("Reserve GPU for My PC:").size(12.0).color(text_secondary()));
                ui.add(
                    egui::Slider::new(&mut self.host_reserve_gpu, 0..=100)
                        .suffix("%"),
                );
            });
            ui.horizontal(|ui| {
                let max_res = self.total_pc_ram_mb.saturating_sub(512).max(1024);
                ui.label(RichText::new("Reserve RAM for My PC:").size(12.0).color(text_secondary()));
                ui.add(
                    egui::Slider::new(&mut self.host_reserve_ram_mb, 1024..=max_res)
                        .suffix(" MB"),
                );
            });

            let avail_cpu = 100u32.saturating_sub(self.host_reserve_cpu);
            let avail_ram = self.total_pc_ram_mb.saturating_sub(self.host_reserve_ram_mb);
            let avail_gpu = 100u32.saturating_sub(self.host_reserve_gpu);
            let n_open = self.instances.len();
            let (per_cpu, per_ram, per_gpu) = compute_auto_split(
                self.host_reserve_cpu,
                self.host_reserve_ram_mb,
                self.host_reserve_gpu,
                self.total_pc_ram_mb,
                n_open,
            );

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Remaining Pool: {avail_cpu}% CPU | {avail_ram} MB RAM | {avail_gpu}% GPU   ->   Per Instance ({}): {per_cpu}% CPU | {per_ram} MB RAM | {per_gpu}% GPU",
                        n_open.max(1)
                    ))
                    .monospace()
                    .size(11.0)
                    .color(cyan()),
                );
            });

            ui.add_space(6.0);
            if ui
                .add(
                    egui::Button::new(
                        RichText::new(format!(
                            "Auto-Split Remaining Across All Open Instances ({n_open})"
                        ))
                        .size(12.5)
                        .strong()
                        .color(Color32::BLACK),
                    )
                    .fill(emerald())
                    .min_size(Vec2::new(300.0, 32.0)),
                )
                .clicked()
            {
                self.auto_split_all_instances();
            }
        });

        ui.add_space(12.0);

        // Live MCP Fleet & External Sessions (discovered from `%LOCALAPPDATA%\AzezDefender\active_sessions\`)
        let mcp_sessions = list_active_sessions();
        if !mcp_sessions.is_empty() {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "LIVE MCP FLEET & EXTERNAL SESSIONS ({} ACTIVE)",
                            mcp_sessions.len()
                        ))
                        .size(11.0)
                        .strong()
                        .color(cyan()),
                    );
                    status_pill(ui, "MCP LIVE", emerald(), emerald_tint());
                });
                ui.add_space(6.0);
                for ext in &mcp_sessions {
                    egui::Frame::new()
                        .fill(bg_canvas())
                        .stroke(Stroke::new(1.0, border_hairline()))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(egui::Margin::same(8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(&ext.label)
                                        .strong()
                                        .size(12.5)
                                        .color(text_primary()),
                                );
                                let is_frozen = ext.state == "frozen";
                                status_pill(
                                    ui,
                                    &ext.state.to_uppercase(),
                                    if is_frozen { amber() } else { emerald() },
                                    if is_frozen {
                                        amber_tint()
                                    } else {
                                        emerald_tint()
                                    },
                                );
                                if let Some(ref br) = ext.branch {
                                    ui.label(
                                        RichText::new(format!("branch: {br}"))
                                            .monospace()
                                            .size(11.0)
                                            .color(cyan()),
                                    );
                                }
                                ui.label(
                                    RichText::new(format!(
                                        "PID {} | RAM {:.1}/{} MB | CPU cap {}%",
                                        ext.pid, ext.ram_mb, ext.ram_cap_mb, ext.cpu_cap_pct
                                    ))
                                    .monospace()
                                    .size(11.0)
                                    .color(text_secondary()),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Kill")
                                                        .size(11.0)
                                                        .color(Color32::WHITE),
                                                )
                                                .fill(crimson()),
                                            )
                                            .clicked()
                                        {
                                            let _ = send_session_command(&ext.session_id, "kill");
                                            self.status_banner = Some((
                                                format!("Sent Kill signal to {}.", ext.label),
                                                crimson(),
                                            ));
                                        }
                                        let freeze_lbl =
                                            if is_frozen { "Resume" } else { "Freeze" };
                                        if ui.small_button(freeze_lbl).clicked() {
                                            let cmd = if is_frozen { "resume" } else { "freeze" };
                                            let _ = send_session_command(&ext.session_id, cmd);
                                            self.status_banner = Some((
                                                format!("Sent {freeze_lbl} to {}.", ext.label),
                                                amber(),
                                            ));
                                        }
                                    },
                                );
                            });
                        });
                    ui.add_space(4.0);
                }
            });
            ui.add_space(12.0);
        }

        if self.instances.is_empty() {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("No active instances running yet. Launch one or more cloned instances to compare live CPU/RAM/GPU and adjust limits in real time.")
                        .color(text_secondary()),
                );
            });
            return;
        }

        // Combined Multi-Instance Live CPU Comparison Graph
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(format!(
                    "MULTI-INSTANCE LIVE CPU TRACKER ({} ACTIVE)",
                    self.instances.len()
                ))
                .size(11.0)
                .strong()
                .color(text_muted()),
            );
            let palette = [
                cyan(),
                emerald(),
                amber(),
                crimson(),
                Color32::from_rgb(168, 85, 247),
            ];
            Plot::new("multi_instance_cpu_plot")
                .height(130.0)
                .legend(egui_plot::Legend::default())
                .allow_drag(false)
                .allow_zoom(false)
                .allow_scroll(false)
                .show(ui, |plot_ui| {
                    for (idx, inst) in self.instances.iter().enumerate() {
                        let pts: PlotPoints = inst.cpu_history.iter().copied().collect();
                        let col = palette[idx % palette.len()];
                        plot_ui.line(Line::new(pts).name(&inst.label).color(col).width(2.0));
                    }
                });

            ui.add_space(8.0);
            // Per-instance live quota rows
            let mut apply_idx: Option<(usize, u32, u64)> = None;
            let mut verify_idx: Option<(String, Option<String>)> = None;
            let mut freeze_idx: Option<usize> = None;
            let mut kill_idx: Option<usize> = None;
            let max_inst_ram = self.total_pc_ram_mb.max(4096);

            for (idx, inst) in self.instances.iter_mut().enumerate() {
                let col = palette[idx % palette.len()];
                egui::Frame::new()
                    .fill(bg_card_hover())
                    .stroke(Stroke::new(1.0, border_hairline()))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&inst.label).strong().size(12.5).color(col));
                            status_pill(
                                ui,
                                inst.isolation_mode.short_badge(),
                                if inst.isolation_mode == CloneIsolationMode::FullSandbox {
                                    emerald()
                                } else {
                                    cyan()
                                },
                                bg_card(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "Live: {:.1}% CPU | {:.1} MB RAM",
                                    inst.cpu_pct, inst.ram_mb
                                ))
                                .monospace()
                                .size(11.0)
                                .color(text_primary()),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("Kill").clicked() {
                                        kill_idx = Some(idx);
                                    }
                                    let fl = if inst.last_tel.job.frozen {
                                        "Resume"
                                    } else {
                                        "Freeze"
                                    };
                                    if ui.small_button(fl).clicked() {
                                        freeze_idx = Some(idx);
                                    }
                                },
                            );
                        });
                        if let Some(ref p) = inst.persona {
                            let proxy_lbl = p.proxy_url.as_deref().unwrap_or("Direct");
                            let ks_lbl = if inst.strict_egress {
                                " [Kill-Switch ON]"
                            } else {
                                ""
                            };
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "Device: {} | MAC: {} | Region: {} | Proxy: {}{}",
                                        p.hostname,
                                        p.virtual_mac,
                                        p.region.label(),
                                        proxy_lbl,
                                        ks_lbl
                                    ))
                                    .monospace()
                                    .size(10.5)
                                    .color(text_secondary()),
                                );
                                if ui.small_button("Verify Egress IP").clicked() {
                                    verify_idx = Some((inst.id.clone(), p.proxy_url.clone()));
                                }
                                if let Some(ref verified) = inst.verified_egress {
                                    status_pill(ui, verified, emerald(), emerald_tint());
                                }
                            });
                        }
                        if let Some(ref sf) = inst.shared_folder {
                            ui.label(
                                RichText::new(format!("Shared Folder: {}", sf.display()))
                                    .monospace()
                                    .size(10.5)
                                    .color(emerald()),
                            );
                        }
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("CPU:").size(11.0).color(text_muted()));
                            ui.add(egui::Slider::new(&mut inst.cpu_cap_pct, 5..=100).suffix("%"));
                            ui.label(RichText::new("RAM:").size(11.0).color(text_muted()));
                            ui.add(
                                egui::Slider::new(&mut inst.ram_cap_mb, 256..=max_inst_ram)
                                    .suffix(" MB"),
                            );
                            ui.label(RichText::new("GPU:").size(11.0).color(text_muted()));
                            ui.add(egui::Slider::new(&mut inst.gpu_cap_pct, 0..=100).suffix("%"));
                            if ui.small_button("Apply Limits").clicked() {
                                apply_idx = Some((idx, inst.cpu_cap_pct, inst.ram_cap_mb));
                            }
                        });
                    });
                ui.add_space(4.0);
            }

            if let Some((inst_id, proxy_opt)) = verify_idx {
                let (tx, rx) = mpsc::channel();
                self.egress_rx = Some(rx);
                self.status_banner = Some(("Probing instance egress IP...".to_string(), cyan()));
                std::thread::spawn(move || {
                    let res = verify_egress_ip(proxy_opt.as_deref());
                    let _ = tx.send((inst_id, res.summary));
                });
            }
            if let Some((idx, cpu, ram)) = apply_idx {
                if let Some(inst) = self.instances.get(idx) {
                    match inst.session.update_limits(Some(ram), Some(cpu)) {
                        Ok(()) => {
                            self.status_banner = Some((
                                format!(
                                    "Updated {} live limits to {cpu}% CPU / {ram} MB RAM.",
                                    inst.label
                                ),
                                emerald(),
                            ));
                        }
                        Err(e) => {
                            self.status_banner =
                                Some((format!("Quota update error: {e}"), crimson()));
                        }
                    }
                }
            }
            if let Some(idx) = freeze_idx {
                if let Some(inst) = self.instances.get_mut(idx) {
                    if inst.last_tel.job.frozen {
                        let _ = inst.session.resume();
                    } else {
                        let _ = inst.session.freeze();
                    }
                }
            }
            if let Some(idx) = kill_idx {
                let inst = self.instances.remove(idx);
                let _ = inst.session.kill();
                self.selected_instance_id = self.instances.first().map(|i| i.id.clone());
            }
        });

        ui.add_space(12.0);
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
                            .color(text_primary()),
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
                            amber()
                        } else {
                            emerald()
                        },
                        if inst.last_tel.job.frozen {
                            amber_tint()
                        } else {
                            emerald_tint()
                        },
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Kill Tree").strong().color(text_primary()),
                                )
                                .fill(crimson()),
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
                                .fill(amber()),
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
                    .color(text_secondary()),
                );

                ui.add_space(10.0);
                mini_plot(ui, "CPU USAGE (%)", &inst.cpu_history, cyan());
                ui.add_space(8.0);
                mini_plot(ui, "MEMORY WORKING SET (MB)", &inst.ram_history, emerald());
                ui.add_space(8.0);
                mini_plot(ui, "DISK I/O CUMULATIVE (MB)", &inst.disk_history, amber());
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
                    .color(text_muted()),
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
                    .color(text_primary()),
                );

                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!(
                        "ACTIVE TCP SOCKETS ({})",
                        inst.last_tel.tcp_connections.len()
                    ))
                    .size(11.0)
                    .strong()
                    .color(text_muted()),
                );
                if inst.last_tel.tcp_connections.is_empty() {
                    ui.label(
                        RichText::new("No open TCP sockets (air-gapped or idle).")
                            .size(12.0)
                            .color(text_secondary()),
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
                            .color(cyan()),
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
                .color(text_secondary()),
        );
        ui.add_space(12.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("LIVE AUDIT & TRIPWIRE STREAM")
                        .size(11.0)
                        .strong()
                        .color(text_muted()),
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
                                    emerald(),
                                ));
                            }
                            None => {
                                self.status_banner =
                                    Some(("Failed to export audit report.".to_string(), crimson()));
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
                        .color(text_secondary()),
                );
            } else {
                egui::ScrollArea::vertical()
                    .max_height(240.0)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for (lbl, ev) in events.iter().rev().take(80) {
                            let col = match ev.kind {
                                AuditEventKind::Blocked | AuditEventKind::HoneypotAlert => crimson(),
                                AuditEventKind::ProcessStart => emerald(),
                                AuditEventKind::Network => cyan(),
                                AuditEventKind::Write
                                | AuditEventKind::Create
                                | AuditEventKind::Delete => amber(),
                                _ => text_secondary(),
                            };
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(ev.timestamp.format("%H:%M:%S").to_string())
                                        .monospace()
                                        .size(11.0)
                                        .color(text_muted()),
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
                                        .color(text_primary()),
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
                        .color(text_muted()),
                );
                ui.add_space(8.0);
                if self.context_menu_installed {
                    status_pill(ui, "INSTALLED", emerald(), emerald_tint());
                } else {
                    status_pill(ui, "NOT INSTALLED", amber(), amber_tint());
                }
            });
            ui.label(
                RichText::new("Adds \"Run Isolated\" with the AzezDefender logo directly on the top-level Windows 11 right-click menu for any folder or app (zero Admin prompt).")
                    .size(12.5)
                    .color(text_secondary()),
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
                        .fill(emerald()),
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
                                    emerald(),
                                ));
                            }
                            Err(e) => self.status_banner = Some((format!("Error: {e}"), crimson())),
                        }
                    }
                }
                if ui.button("Remove Right-Click Menu").clicked() {
                    let _ = remove_context_menu();
                    self.context_menu_installed = false;
                    self.status_banner = Some((
                        "Removed File Explorer right-click menu.".to_string(),
                        amber(),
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
                            emerald(),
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
                        .color(text_muted()),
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
                    .color(text_secondary()),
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
                    if ok { emerald() } else { crimson() },
                    if ok { emerald_tint() } else { crimson_tint() },
                );
                ui.add_space(6.0);
                for c in &rep.checks {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(if c.blocked { "BLOCKED" } else { "FAILED" })
                                .size(10.5)
                                .strong()
                                .color(if c.blocked { emerald() } else { crimson() }),
                        );
                        ui.label(RichText::new(&c.name).size(12.0).color(text_primary()));
                    });
                }
            }
        });
    }
}

fn handle_borderless_resize(ctx: &egui::Context) {
    let rect = ctx.screen_rect();

    // Always draw a crisp visible bottom-right resize grip on the Foreground layer
    let grip_size = 16.0;
    let grip_pos = egui::pos2(rect.right() - grip_size, rect.bottom() - grip_size);
    egui::Area::new(egui::Id::new("azez_resize_grip"))
        .order(egui::Order::Foreground)
        .fixed_pos(grip_pos)
        .show(ctx, |ui| {
            let (r, resp) =
                ui.allocate_exact_size(Vec2::splat(grip_size), egui::Sense::click_and_drag());
            let col = if resp.hovered() { cyan() } else { text_muted() };
            let p = ui.painter();
            for offset in [4.0, 8.0, 12.0] {
                p.line_segment(
                    [
                        egui::pos2(r.right() - offset, r.bottom() - 2.0),
                        egui::pos2(r.right() - 2.0, r.bottom() - offset),
                    ],
                    Stroke::new(1.3, col),
                );
            }
            if resp.hovered() {
                ctx.set_cursor_icon(egui::CursorIcon::ResizeNwSe);
            }
            if resp.drag_started() || resp.is_pointer_button_down_on() {
                trigger_win32_resize(0xF008); // SC_SIZE + WMSZ_BOTTOMRIGHT
                ctx.send_viewport_cmd(ViewportCommand::BeginResize(
                    egui::ResizeDirection::SouthEast,
                ));
            }
        });

    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    let margin = 8.0;
    let left = pos.x <= rect.left() + margin;
    let right = pos.x >= rect.right() - margin;
    let top = pos.y <= rect.top() + margin;
    let bottom = pos.y >= rect.bottom() - margin;

    let (dir, cursor, sc_cmd) = match (left, right, top, bottom) {
        (true, _, true, _) => (
            egui::ResizeDirection::NorthWest,
            egui::CursorIcon::ResizeNwSe,
            0xF004usize,
        ),
        (_, true, true, _) => (
            egui::ResizeDirection::NorthEast,
            egui::CursorIcon::ResizeNeSw,
            0xF005usize,
        ),
        (true, _, _, true) => (
            egui::ResizeDirection::SouthWest,
            egui::CursorIcon::ResizeNeSw,
            0xF007usize,
        ),
        (_, true, _, true) => (
            egui::ResizeDirection::SouthEast,
            egui::CursorIcon::ResizeNwSe,
            0xF008usize,
        ),
        (true, _, _, _) => (
            egui::ResizeDirection::West,
            egui::CursorIcon::ResizeHorizontal,
            0xF001usize,
        ),
        (_, true, _, _) => (
            egui::ResizeDirection::East,
            egui::CursorIcon::ResizeHorizontal,
            0xF002usize,
        ),
        (_, _, true, _) => (
            egui::ResizeDirection::North,
            egui::CursorIcon::ResizeVertical,
            0xF003usize,
        ),
        (_, _, _, true) => (
            egui::ResizeDirection::South,
            egui::CursorIcon::ResizeVertical,
            0xF006usize,
        ),
        _ => return,
    };

    ctx.set_cursor_icon(cursor);
    if ctx.input(|i| i.pointer.primary_pressed()) {
        trigger_win32_resize(sc_cmd);
        ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
    }
}

/// Triggers native Windows borderless resizing via `ReleaseCapture` + `WM_SYSCOMMAND` (`SC_SIZE`),
/// which works reliably even on borderless (`with_decorations(false)`) Win32 windows.
fn trigger_win32_resize(sc_size_cmd: usize) {
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM, WPARAM};
    use windows::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture;
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_SYSCOMMAND,
    };

    let my_pid = std::process::id();
    let mut target_hwnd: Option<HWND> = None;

    struct FindSelf {
        pid: u32,
        found: *mut Option<HWND>,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &*(lparam.0 as *const FindSelf);
        let mut wpid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut wpid));
        if wpid == ctx.pid && IsWindowVisible(hwnd).as_bool() {
            *ctx.found = Some(hwnd);
            return BOOL(0);
        }
        BOOL(1)
    }

    let ctx = FindSelf {
        pid: my_pid,
        found: &mut target_hwnd,
    };
    // SAFETY: `ctx` lives for the entire synchronous `EnumWindows` call; `ReleaseCapture` +
    // `PostMessageW(WM_SYSCOMMAND)` initiates native Windows OS interactive resizing.
    unsafe {
        let _ = EnumWindows(Some(enum_cb), LPARAM(&ctx as *const FindSelf as isize));
        if let Some(hwnd) = target_hwnd {
            let _ = ReleaseCapture();
            let _ = PostMessageW(hwnd, WM_SYSCOMMAND, WPARAM(sc_size_cmd), LPARAM(0));
        }
    }
}

fn nav_item(ui: &mut egui::Ui, current: &mut ActiveView, target: ActiveView, label: &str) {
    let active = *current == target;
    let resp = ui.add(
        egui::Button::new(RichText::new(label).size(13.5).color(if active {
            text_primary()
        } else {
            text_secondary()
        }))
        .fill(if active {
            bg_card_hover()
        } else {
            Color32::TRANSPARENT
        })
        .stroke(if active {
            Stroke::new(1.0, border_hairline())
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
            crimson(),
        );
    }
    if resp.clicked() {
        *current = target;
    }
}

fn mini_plot(ui: &mut egui::Ui, title: &str, pts: &VecDeque<[f64; 2]>, color: Color32) {
    let latest = pts.back().map(|p| p[1]).unwrap_or(0.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(title).size(10.5).strong().color(text_muted()));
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
