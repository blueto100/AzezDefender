//! `azez-core` — SOTA Native Windows AI Agent Sandbox Engine.
//!
//! Combines Windows AppContainer isolation, Process Mitigation Policies, a crash-safe
//! transactional NTFS DACL journal, Copy-on-Write staging/rollback, ephemeral VFS
//! credential shielding, active honeypot tripwires, Job Object resource & UIPI limits,
//! and plug-and-play Windows `.lnk` / Explorer Context Menu integration.

pub mod app_indexer;
pub mod appcontainer;
pub mod audit;
pub mod box_session;
pub mod browser_guard;
pub mod clone;
pub mod config;
pub mod cow;
pub mod dacl;
pub mod detonate;
pub mod dwm_border;
pub mod error;
pub mod fleet;
pub mod groups;
pub mod gui_bridge;
pub mod honeypot;
pub mod input_router;
pub mod instance;
pub mod integration;
pub mod job;
pub mod persona;
pub mod sandbox;
pub mod selftest;
pub mod toolchain;
pub mod triage;
pub mod vfs;

pub use app_indexer::{scan_installed_apps, IndexedApp};
pub use audit::{AuditEvent, AuditEventKind, AuditLog};
pub use box_session::{
    burn_root_dir, cleanup_stale_burn_dirs, run_auto_burn_hygiene_test, run_persistent_state_test,
    BoxConfig, BoxLifecycle, BoxSession, BurnSummary, GuiIsolationTier, SecureDesktopGuard,
};
pub use clone::{
    instance_profile_name, instance_vault_dir, instances_root_dir, is_chromium_or_electron_app,
    launch_cloned_instance, list_cloned_instances, CloneInstanceConfig, ClonedInstanceRecord,
};
pub use config::{
    builtin_profiles, parse_ram_mb, resolve_profile, SandboxConfig, SandboxProfile, TargetScope,
};
pub use cow::{CowDiff, CowStage, MergeSummary};
pub use dacl::{cleanup_stale_acls, journal_path, pending_journal_count, CleanupReport};
pub use detonate::{DetonateConfig, DetonationReport, DetonationSession, DroppedFileInfo};
pub use dwm_border::{apply_border_color_to_pids, decorate_sandbox_windows, BorderColor};
pub use error::{AzezError, Result};
pub use fleet::{
    active_sessions_dir, detect_host_hardware, fleet_state_path, list_active_sessions,
    load_fleet_state, query_dxgi_gpu_vram, remove_active_session, save_fleet_state,
    send_session_command, send_session_inbox, take_gui_request, take_session_command,
    take_session_inbox, wait_gui_response, write_active_session, write_gui_request,
    write_gui_response, ActiveExternalSession, FleetInstanceSnapshot, FleetResourceManager,
    FleetStateFile, GuiRelayRequest, GuiRelayResponse, HostHardwareInfo,
};
pub use groups::{
    delete_group, groups_file_path, load_groups, save_groups, upsert_group, InstanceGroup,
    InstanceGroupMember,
};
pub use gui_bridge::{
    find_window_for_pids, get_window_rect, load_instance_window_rect, pick_free_localhost_port,
    read_gui_instance_text, save_instance_window_rect, send_text_to_gui_instance, set_window_rect,
    GuiSnapshot, WindowRect,
};
pub use input_router::{
    enumerate_input_devices, list_routable_windows, DetectedInputDevice, GamepadPreset,
    InputDeviceId, InputDeviceKind, InputRouteBinding, InputRouterHandle, InputRouterSnapshot,
};
pub use instance::{
    ensure_named_instance, inspect_named_instance, list_named_instances, named_instance_dir,
    normalize_instance_name, snapshot_named_instance, wipe_named_instance, NamedInstanceConfig,
    NamedInstanceSummary,
};
pub use integration::{
    add_to_user_path, create_windows_shortcut, desktop_dir, install_context_menu,
    is_context_menu_installed, remove_context_menu, remove_from_user_path, ShortcutSpec,
};
pub use job::{query_process_image_name, JobTelemetry};
pub use persona::{
    compute_auto_split, total_system_ram_mb, verify_egress_ip, CloneIsolationMode, DevicePersona,
    EgressProbeResult, GeoRegion, RegionalProxyPool,
};
pub use sandbox::{SandboxSession, SandboxTelemetry};
pub use selftest::{run_probe_inside_sandbox, run_redteam_selftest, AttackCheck, SelfTestReport};
pub use toolchain::{collect_toolchain_roots, detect_toolchain, DetectedToolchain, ToolchainKind};
pub use triage::{
    export_stix_2_1_bundle, triage_binary, verify_authenticode_signature, PreExecutionTriage,
    SignatureStatus,
};
