//! `azez` — Fast, plug-and-play CLI for AzezDefender Native Windows AI Agent Sandbox.

use anyhow::{bail, Context, Result};
use azez_core::{
    add_to_user_path, builtin_profiles, cleanup_stale_acls, cleanup_stale_burn_dirs,
    create_windows_shortcut, desktop_dir, detect_host_hardware, detect_toolchain,
    ensure_named_instance, export_stix_2_1_bundle, inspect_named_instance, install_context_menu,
    launch_cloned_instance, list_named_instances, load_fleet_state, normalize_instance_name,
    parse_ram_mb, pending_journal_count, remove_context_menu, remove_from_user_path,
    resolve_profile, run_auto_burn_hygiene_test, run_persistent_state_test,
    run_probe_inside_sandbox, run_redteam_selftest, save_fleet_state, snapshot_named_instance,
    triage_binary, wipe_named_instance, BorderColor, CloneInstanceConfig, CloneIsolationMode,
    DetonateConfig, DetonationSession, DevicePersona, FleetResourceManager, GeoRegion,
    NamedInstanceConfig, SandboxConfig, SandboxSession, ShortcutSpec, SignatureStatus, TargetScope,
    ToolchainKind,
};
use azez_firewall::NetworkMode;
use clap::{Args, Parser, Subcommand, ValueEnum};
use colored::Colorize;
use comfy_table::{presets::UTF8_FULL_CONDENSED, Cell, Color, Table};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "azz",
    version,
    disable_version_flag = true,
    about = "AzezDefender — Native Windows Zero-Trust AI Agent Sandbox",
    long_about = "Zero-VM native Windows AppContainer sandbox for AI agents, isolated workspaces, and untrusted binaries."
)]
struct Cli {
    /// Print version information (combine with --verbose for attribution & license).
    #[arg(short = 'V', long = "version", global = true)]
    show_version: bool,

    /// Verbose output (with --version prints author attribution and license).
    #[arg(long = "verbose", global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Launch the AzezDefender dark-mode desktop telemetry GUI (`azez-ui.exe`).
    Ui,
    /// Run full verification suite: 12-Attack Red-Team Self-Test + Persistent Memory Test + Auto-Burn Hygiene Test.
    Test,
    /// Launch a command, script, or AI agent with full pro/enterprise flags.
    Run(RunArgs),
    /// Run an untrusted binary/script in maximum air-gapped Malware Detonation mode with Auto-Burn & Threat Report.
    Detonate(DetonateArgs),
    /// Run a 12-attack Built-In Red-Team Self-Test inside a live AppContainer to prove kernel isolation.
    Selftest,
    /// Pre-execution static triage: compute SHA-256, verify Win32 Authenticode signature, and print VirusTotal hash lookup URL.
    Triage {
        /// Path to the binary to inspect.
        binary: PathBuf,
    },
    /// Internal sandboxed probe executed by `azez selftest` (hidden).
    #[command(name = "__selftest-probe", hide = true)]
    SelftestProbe,
    /// Launch a blind, mutually isolated multi-instance clone of any desktop app (with DWM color border & persistent silo).
    Clone(CloneArgs),
    /// Manage Multi-Instance Fleet resource splitting and live telemetry (`azz fleet split`, `azz fleet top`).
    Fleet {
        #[command(subcommand)]
        action: FleetAction,
    },
    /// Manage Named Persistent Instances & Stateful Agent Memory (`azez instance list/inspect/snapshot/wipe`).
    #[command(alias = "mem")]
    Instance {
        #[command(subcommand)]
        action: InstanceAction,
    },
    /// 1-command zero-UAC setup: creates `azez.exe` alias, adds to user PATH, and installs Explorer right-click menu.
    Init {
        /// Suppress verbose output (used by automated installers).
        #[arg(long, short = 'q')]
        quiet: bool,
    },
    /// Download and install the latest verified AzezDefender release from GitHub.
    Update,
    /// Cleanly remove AzezDefender PATH entry, Explorer context menus, burn silos, and ACL journal.
    Uninstall,
    /// Generate 1-click Windows `.lnk` shortcuts for isolated AI agent launches.
    Shortcut {
        #[command(subcommand)]
        action: ShortcutAction,
    },
    /// Install or remove per-user Windows Explorer Right-Click Context Menu integration.
    Integrate(IntegrateArgs),
    /// Roll back any orphaned NTFS AppContainer ACLs from crashed sessions using journal.json.
    Cleanup,
    /// List built-in and local TOML security profiles.
    Profiles,
    /// Auto-detect installed developer toolchains available for Read & Execute ONLY mounting.
    Toolchains,
    /// Native Model Context Protocol (MCP) stdio server for AI fleets, sandboxes & Git worktrees (`azz mcp`, `azz mcp install`, `azz mcp check`).
    Mcp {
        #[command(subcommand)]
        action: Option<McpAction>,
    },
    /// Sudo-Simple Shorthand Mode: `azez claude`, `azez codex`, `azez python bot.py`.
    /// Locks R/W to current directory, auto-mounts required toolchains Read-Only, and enables all shields.
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[derive(Clone, Copy, ValueEnum)]
enum NetArg {
    None,
    #[value(alias = "ai")]
    Allowlist,
    Full,
}

impl From<NetArg> for NetworkMode {
    fn from(v: NetArg) -> Self {
        match v {
            NetArg::None => NetworkMode::None,
            NetArg::Allowlist => NetworkMode::Allowlist,
            NetArg::Full => NetworkMode::FullMonitored,
        }
    }
}

#[derive(Args)]
struct RunArgs {
    /// Surgical Single-File Lock: grant access ONLY to this exact file.
    #[arg(short = 'f', long, conflicts_with = "dir")]
    file: Option<PathBuf>,

    /// Folder Lock: grant access ONLY to this workspace directory.
    #[arg(long, conflicts_with = "file")]
    dir: Option<PathBuf>,

    /// Load defaults from a named profile (e.g. claude-code, codex, untrusted-python, mcp-server) or .toml path.
    #[arg(long, short = 'p')]
    profile: Option<String>,

    /// Enable Shadow Mode (Copy-on-Write) staging with post-run diff & Accept/Rollback prompt.
    #[arg(short = 's', long)]
    shadow: bool,

    /// Network isolation mode: none (air-gapped), ai/allowlist, or full (monitored).
    #[arg(short = 'n', long, value_enum)]
    net: Option<NetArg>,

    /// Additional allowlisted domains (repeatable).
    #[arg(long = "allow-domain")]
    allow_domains: Vec<String>,

    /// Mount developer toolchains Read & Execute ONLY (repeatable: python, node, bun, git, rust, uv).
    #[arg(long = "toolchain", short = 't')]
    toolchains: Vec<String>,

    /// Hard RAM ceiling enforced via Windows Job Object (e.g. 4096M, 2G, 512M).
    #[arg(long)]
    max_ram: Option<String>,

    /// Hard CPU rate cap percentage (1-100%) enforced via Windows Job Object.
    #[arg(long, alias = "cpu-cap")]
    max_cpu: Option<u32>,

    /// Arm Canary / Honeypot decoy credential files inside the ephemeral VFS.
    #[arg(long)]
    honeypot: bool,

    /// Immediately terminate (instead of freezing) the sandbox if a honeypot tripwire fires.
    #[arg(long)]
    honeypot_kill: bool,

    /// Prohibit dynamic code generation (ACG) — disable for JIT runtimes like Node/V8.
    #[arg(long)]
    no_jit: bool,

    /// Block spawning unauthorized child processes (strict mode).
    #[arg(long)]
    block_children: bool,

    /// Inject an explicit ephemeral environment variable (KEY=VALUE, repeatable).
    #[arg(long = "env", short = 'e')]
    envs: Vec<String>,

    /// Automatically accept Shadow CoW changes without prompting.
    #[arg(long, conflicts_with = "auto_discard")]
    auto_accept: bool,

    /// Automatically discard Shadow CoW changes without prompting.
    #[arg(long, conflicts_with = "auto_accept")]
    auto_discard: bool,

    /// Export audit report to a file (.json or .md) when the session finishes.
    #[arg(long, alias = "audit-log")]
    audit_out: Option<PathBuf>,

    /// Hardware Shield override: allow webcam capability SID (stripped by default).
    #[arg(long)]
    allow_webcam: bool,

    /// Hardware Shield override: allow microphone capability SID (stripped by default).
    #[arg(long)]
    allow_mic: bool,

    /// Hardware Shield override: allow GPS/location capability SID (stripped by default).
    #[arg(long)]
    allow_location: bool,

    /// Mount a persistent named instance silo (`@<name>`) instead of a disposable VFS.
    #[arg(long)]
    instance: Option<String>,

    /// Force a 100% disposable VFS that leaves zero trace on exit.
    #[arg(long, alias = "burn")]
    ephemeral: bool,

    /// Explicitly allow localhost (127.0.0.1) loopback access (blocked by default).
    #[arg(long)]
    allow_localhost: bool,

    /// Command and arguments to run inside the sandbox (after `--`).
    #[arg(last = true)]
    cmd: Vec<String>,
}

#[derive(Subcommand)]
enum FleetAction {
    /// Auto-split remaining host CPU/RAM/GPU across active instances while reserving capacity for main PC.
    Split {
        /// Percentage of CPU to reserve for your main PC (default 30%).
        #[arg(long, default_value_t = 30)]
        reserve_cpu: u32,
        /// RAM to reserve for your main PC (e.g. `8192M`, `8G`).
        #[arg(long, default_value = "8192M")]
        reserve_ram: String,
        /// Percentage of GPU budget to reserve for your main PC (default 30%).
        #[arg(long, default_value_t = 30)]
        reserve_gpu: u32,
    },
    /// Print a live table of host hardware capacity and all active fleet instances.
    Top,
}

#[derive(Subcommand)]
enum InstanceAction {
    /// List all saved `@<name>` persistent instances, quotas, disk memory footprint, and workspace.
    List,
    /// Inspect files stored inside `@<name>`'s persistent memory vault and its RAM/CPU limits.
    Inspect {
        /// Instance name (e.g. `@researcher` or `researcher`).
        name: String,
    },
    /// Save a timestamped backup snapshot of `@<name>`'s persistent memory vault.
    Snapshot {
        /// Instance name (e.g. `@researcher`).
        name: String,
    },
    /// Reset `@<name>`'s saved memory and state cleanly back to zero.
    Wipe {
        /// Instance name (e.g. `@researcher`).
        name: String,
    },
}

#[derive(Subcommand)]
enum ShortcutAction {
    /// Create a 1-click `.lnk` shortcut for launching an isolated agent.
    Create {
        /// Display name of the shortcut (e.g. "Safe-Claude").
        name: String,
        /// Target workspace directory.
        #[arg(long, conflicts_with = "file")]
        dir: Option<PathBuf>,
        /// Target single file.
        #[arg(long, conflicts_with = "dir")]
        file: Option<PathBuf>,
        /// Profile to apply (e.g. claude-code, codex, untrusted-python).
        #[arg(long, short = 'p')]
        profile: Option<String>,
        /// Place shortcut directly on the Windows Desktop.
        #[arg(long)]
        desktop: bool,
        /// Custom output directory (defaults to current dir unless --desktop is set).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Args)]
struct DetonateArgs {
    /// Path to untrusted .exe, .msi, or script to detonate in the Threat Box.
    binary: PathBuf,

    /// Automatically securely wipe the disposable detonation silo when the session ends.
    #[arg(long)]
    burn: bool,

    /// Enable FakeNet / Sinkhole outbound attempt logging (still air-gapped at kernel level).
    #[arg(long, default_value_t = true)]
    fakenet: bool,

    /// Prohibit dynamic code generation (ACG / no JIT).
    #[arg(long)]
    no_jit: bool,

    /// Disable Win32k GUI system calls (maximum lockdown for CLI/headless binaries).
    #[arg(long)]
    disallow_win32k: bool,

    /// Hard RAM cap in MB (default 1024M).
    #[arg(long, default_value = "1024M")]
    max_ram: String,

    /// Hard CPU rate cap percentage (default 50%).
    #[arg(long, alias = "cpu-cap", default_value_t = 50)]
    max_cpu: u32,

    /// Write Behavioral Detonation Report (.md) to this file path.
    #[arg(long)]
    report: Option<PathBuf>,

    /// Export Behavioral IOCs as a STIX 2.1 JSON bundle to this file path.
    #[arg(long)]
    stix: Option<PathBuf>,

    /// Optional arguments passed to the detonated binary (after `--`).
    #[arg(last = true)]
    args: Vec<String>,
}

#[derive(Args)]
struct CloneArgs {
    /// Path to the desktop application executable (positional).
    app_pos: Option<PathBuf>,

    /// Optional positional instance / account name (e.g. `@main`, `@alt`).
    instance_pos: Option<String>,

    /// Path to the desktop application executable (`--app` flag alias).
    #[arg(long = "app")]
    app_flag: Option<PathBuf>,

    /// Unique instance / account name (e.g. account1, AltAccount).
    #[arg(long, alias = "name", default_value = "instance1")]
    instance: String,

    /// Windows 11 DWM border color: cyan, purple, emerald, amber, crimson, or #RRGGBB.
    #[arg(long, alias = "border", default_value = "cyan")]
    border_color: String,

    /// Network mode for the cloned app (default: full monitored so logged-in apps work).
    #[arg(long, value_enum, default_value = "full")]
    net: NetArg,

    /// Disable automatic `--user-data-dir` injection for Chromium/Electron apps.
    #[arg(long)]
    no_user_data_dir: bool,

    /// Create a 1-click Windows Desktop `.lnk` shortcut for this instance.
    #[arg(long, alias = "shortcut")]
    desktop_shortcut: bool,

    /// Isolation tier: `mask` (Identity & Hardware Masking) or `full` (Full Kernel AppContainer Sandbox).
    #[arg(long, default_value = "mask")]
    mode: String,

    /// World region preset for device persona (`auto`, `us-east`, `us-west`, `uk`, `de`, `nl`, `jp`, `sg`, `ca`).
    #[arg(long, default_value = "auto")]
    region: String,

    /// Optional per-instance proxy URL (`socks5://...` or `http://...`) for distinct exit IP.
    #[arg(long)]
    proxy: Option<String>,

    /// Optional shared folder that multiple mutually blind instances can read and write.
    #[arg(long, alias = "shared-dir")]
    shared_folder: Option<PathBuf>,

    /// Enforce strict egress kill-switch (block all direct outbound traffic except the proxy IP:Port).
    #[arg(long)]
    strict_egress: bool,

    /// Hard RAM cap for this cloned instance (e.g. `2048M`, `4G`).
    #[arg(long)]
    max_ram: Option<String>,

    /// Hard CPU rate percentage cap (1-100%).
    #[arg(long, alias = "cpu-cap")]
    max_cpu: Option<u32>,

    /// GPU allocation budget (0 disables hardware GPU acceleration for Chromium/Electron).
    #[arg(long, default_value_t = 100)]
    max_gpu: u32,

    /// Optional arguments passed to the cloned app (after `--`).
    #[arg(last = true)]
    args: Vec<String>,
}

#[derive(Subcommand)]
enum McpAction {
    /// Run the JSON-RPC 2.0 MCP stdio server (default when running bare `azz mcp`).
    Serve,
    /// Register `azez-defender` in Antigravity (`.agents/mcp_config.json`), Claude Code (`.mcp.json`), and/or Cursor (`.cursor/mcp.json`).
    Install {
        /// Target MCP host config: all | agy | claude | cursor
        #[arg(long, default_value = "all")]
        target: String,
    },
    /// Run a live JSON-RPC loopback self-test verifying `initialize`, `tools/list`, `get_fleet_status`, and zero stdout pollution.
    Check,
}

#[derive(Args)]
struct IntegrateArgs {
    /// Install per-user Windows Explorer Right-Click "Run Isolated in AzezDefender" menu (no Admin UAC required).
    #[arg(long)]
    context_menu: bool,
    /// Remove the per-user Windows Explorer Right-Click Context Menu entries.
    #[arg(long)]
    remove_context_menu: bool,
}

fn main() -> Result<()> {
    // Route all tracing diagnostics strictly to stderr so `stdout` stays 100% clean for piping and `azz mcp`.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();

    if cli.show_version {
        if cli.verbose {
            println!(
                "AzezDefender v{} — Created by Omar Kamal (@blueto100) • Licensed under MIT OR Apache-2.0",
                env!("CARGO_PKG_VERSION")
            );
        } else {
            println!("azz {}", env!("CARGO_PKG_VERSION"));
        }
        return Ok(());
    }

    let Some(cmd) = cli.command else {
        println!(
            "AzezDefender v{} — run `azz --help` for commands.",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    };

    match cmd {
        Commands::Ui => cmd_ui(),
        Commands::Test => cmd_full_test(),
        Commands::Run(args) => cmd_run(args),
        Commands::Detonate(args) => cmd_detonate(args),
        Commands::Selftest => cmd_selftest(),
        Commands::Triage { binary } => cmd_triage(&binary),
        Commands::SelftestProbe => cmd_selftest_probe(),
        Commands::Clone(args) => cmd_clone(args),
        Commands::Fleet { action } => cmd_fleet(action),
        Commands::Instance { action } => cmd_instance(action),
        Commands::Init { quiet } => cmd_init(quiet),
        Commands::Update => cmd_update(),
        Commands::Uninstall => cmd_uninstall(),
        Commands::Shortcut { action } => cmd_shortcut(action),
        Commands::Integrate(args) => cmd_integrate(args),
        Commands::Cleanup => cmd_cleanup(),
        Commands::Profiles => cmd_profiles(),
        Commands::Toolchains => cmd_toolchains(),
        Commands::Mcp { action } => cmd_mcp(action),
        Commands::External(ext_cmd) => cmd_shorthand(ext_cmd),
    }
}

fn cmd_mcp(action: Option<McpAction>) -> Result<()> {
    match action.unwrap_or(McpAction::Serve) {
        McpAction::Serve => azez_mcp::run_stdio_server(),
        McpAction::Install { target } => {
            let parsed = azez_mcp::McpInstallTarget::parse(&target)?;
            let installed_bin = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .map(|p| p.join("AzezDefender").join("bin").join("azz.exe"))
                .filter(|p| p.exists());
            let exe = match installed_bin {
                Some(p) => p,
                None => std::env::current_exe().context("Cannot resolve azz.exe path")?,
            };
            let cwd =
                std::env::current_dir().context("Cannot resolve current workspace directory")?;
            let paths = azez_mcp::install_mcp_configs(&cwd, &exe, parsed)?;
            println!(
                "{} Registered AzezDefender MCP server (`{}`):",
                "[MCP]".green().bold(),
                exe.display()
            );
            for p in paths {
                println!("  - {}", p.display());
            }
            println!("\nRun `/mcp` in Antigravity or reload your MCP host to activate all 13 AzezDefender tools.");
            Ok(())
        }
        McpAction::Check => {
            let exe = std::env::current_exe().context("Cannot resolve azz.exe path")?;
            let tool_count = azez_mcp::run_mcp_loopback_check(&exe)?;
            println!(
                "{} MCP JSON-RPC 2.0 loopback PASS ({tool_count} tools verified, 0 bytes stdout pollution).",
                "[PASS]".green().bold()
            );
            Ok(())
        }
    }
}

fn cmd_ui() -> Result<()> {
    cmd_ui_with_args(&[])
}

fn cmd_ui_with_args(extra_args: &[&str]) -> Result<()> {
    let exe = std::env::current_exe().context("Cannot determine azz.exe path")?;
    let ui_exe = exe.with_file_name("azez-ui.exe");
    if !ui_exe.exists() {
        bail!("azez-ui.exe not found next to {}", exe.display());
    }
    std::process::Command::new(&ui_exe)
        .args(extra_args)
        .spawn()
        .with_context(|| format!("Failed to launch {}", ui_exe.display()))?;
    if extra_args.is_empty() {
        eprintln!("[azz] launched {}", ui_exe.display());
    } else {
        eprintln!(
            "[azz] launched {} {}",
            ui_exe.display(),
            extra_args.join(" ")
        );
    }
    Ok(())
}

fn cmd_full_test() -> Result<()> {
    cmd_selftest()?;
    println!(
        "\n{}",
        "=== Azez Box Lifecycle Verification ===".cyan().bold()
    );

    let (mem_ok, mem_detail, mem_ms) = run_persistent_state_test()?;
    println!(
        "  {} Persistent State Memory (@test_mem) in {}ms — {}",
        if mem_ok {
            "[PASS]".green().bold()
        } else {
            "[FAIL]".red().bold()
        },
        mem_ms,
        mem_detail
    );

    let (burn_ok, burn_detail, burn_ms) = run_auto_burn_hygiene_test()?;
    println!(
        "  {} Auto-Burn Hygiene (--burn) in {}ms — {}",
        if burn_ok {
            "[PASS]".green().bold()
        } else {
            "[FAIL]".red().bold()
        },
        burn_ms,
        burn_detail
    );

    if !mem_ok || !burn_ok {
        bail!("One or more Azez Box lifecycle verification tests failed.");
    }
    Ok(())
}

fn cmd_selftest() -> Result<()> {
    let exe = std::env::current_exe().context("Cannot determine azez.exe path")?;
    println!(
        "{} Running 12-Attack Red-Team Self-Test inside a live Windows AppContainer...",
        "[RED-TEAM]".cyan().bold()
    );
    let report = run_redteam_selftest(&exe)?;

    let mut table = Table::new();
    table.load_preset(UTF8_FULL_CONDENSED);
    table.set_header(vec![
        Cell::new("#").fg(Color::Cyan),
        Cell::new("Attack Vector").fg(Color::Cyan),
        Cell::new("Result").fg(Color::Cyan),
        Cell::new("Kernel Enforcement").fg(Color::Cyan),
    ]);

    for c in &report.checks {
        let status = if c.blocked {
            Cell::new("BLOCKED").fg(Color::Green)
        } else {
            Cell::new("EXPOSED").fg(Color::Red)
        };
        table.add_row(vec![
            Cell::new(c.id),
            Cell::new(&c.name),
            status,
            Cell::new(&c.detail),
        ]);
    }
    println!("{table}");

    let score = format!(
        "{}/{} Attacks Blocked in {}ms (SID {})",
        report.blocked_count, report.total, report.elapsed_ms, report.appcontainer_sid
    );
    if report.blocked_count == report.total {
        println!("\n{} {}", "[PASS]".green().bold(), score.green().bold());
    } else {
        println!("\n{} {}", "[WARN]".red().bold(), score.red().bold());
    }
    Ok(())
}

fn cmd_selftest_probe() -> Result<()> {
    let out = std::env::var("AZEZ_PROBE_OUT").context("Missing AZEZ_PROBE_OUT")?;
    let host_home = std::env::var("AZEZ_PROBE_HOST_HOME").unwrap_or_default();
    let sibling = std::env::var("AZEZ_PROBE_SIBLING").unwrap_or_default();
    let mutex = std::env::var("AZEZ_PROBE_MUTEX").unwrap_or_default();
    let parent_pid: u32 = std::env::var("AZEZ_PROBE_PARENT_PID")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    run_probe_inside_sandbox(
        std::path::Path::new(&out),
        &host_home,
        &sibling,
        &mutex,
        parent_pid,
    )?;
    Ok(())
}

fn cmd_triage(binary: &std::path::Path) -> Result<()> {
    let info = triage_binary(binary)?;
    let sig_colored = match info.signature {
        SignatureStatus::SignedTrusted => info.signature.label().green().bold(),
        SignatureStatus::Unsigned => info.signature.label().yellow().bold(),
        SignatureStatus::UntrustedOrInvalid(_) => info.signature.label().red().bold(),
    };
    println!("{}", "=== Pre-Execution Static Triage ===".cyan().bold());
    println!(
        "  File       : {} ({} bytes)",
        info.file_name, info.size_bytes
    );
    println!("  SHA-256    : {}", info.sha256);
    println!("  Authenticode: {sig_colored}");
    println!(
        "  VirusTotal : {} (hash-only — zero file upload)",
        info.virustotal_url
    );
    Ok(())
}

fn cmd_detonate(args: DetonateArgs) -> Result<()> {
    // Pre-Execution SHA-256 & Authenticode Signature Triage before running the binary!
    if let Ok(triage) = triage_binary(&args.binary) {
        let sig_str = match triage.signature {
            SignatureStatus::SignedTrusted => triage.signature.label().green().bold(),
            SignatureStatus::Unsigned => triage.signature.label().yellow().bold(),
            SignatureStatus::UntrustedOrInvalid(_) => triage.signature.label().red().bold(),
        };
        println!(
            "{} SHA-256: {} | {} | VT: {}",
            "[TRIAGE]".cyan().bold(),
            triage.sha256,
            sig_str,
            triage.virustotal_url
        );
    }
    let max_ram_mb = parse_ram_mb(&args.max_ram)?;
    let cfg = DetonateConfig {
        binary_path: args.binary.clone(),
        args: args.args.clone(),
        burn_on_exit: args.burn,
        fakenet_sinkhole: args.fakenet,
        prohibit_dynamic_code: args.no_jit,
        disallow_win32k: args.disallow_win32k,
        max_ram_mb,
        cpu_rate_percent: args.max_cpu,
    };

    println!(
        "{} Launching Zero-Trust Malware Detonation Box for `{}` (Air-Gapped, NO_REMOTE, NO_LOW_LABEL, FONT_DISABLE, Crimson DWM border)...",
        "[THREAT BOX]".red().bold(),
        args.binary.display()
    );

    let mut det =
        DetonationSession::launch(cfg).context("Failed to launch Malware Detonation Threat Box")?;

    println!(
        "{} Detonating in disposable silo `{}` | PID {} | SID {}",
        "[DETONATING]".red().bold(),
        det.silo_dir.display(),
        det.session.root_pid,
        det.session.appcontainer_sid().dimmed()
    );

    let interrupted = Arc::new(AtomicBool::new(false));
    let int_flag = Arc::clone(&interrupted);
    let _ = ctrlc::set_handler(move || {
        int_flag.store(true, Ordering::SeqCst);
    });

    while det.session.try_wait().is_none() {
        det.poll_behavior();
        if interrupted.load(Ordering::SeqCst) {
            println!(
                "\n{} Ctrl+C received — executing Kill & Burn...",
                "[KILL & BURN]".red().bold()
            );
            break;
        }
        let tel = det.session.telemetry();
        if tel.honeypot_triggered {
            println!(
                "\n{} HONEYPOT TRIPWIRE TRIGGERED! Sample frozen in Threat Box.",
                "[ALERT]".red().bold()
            );
            break;
        }
        std::thread::sleep(Duration::from_millis(120));
    }

    let report = if args.burn {
        det.kill_and_burn()?
    } else {
        det.poll_behavior();
        det.build_report()
    };

    println!("\n{}", "=== Behavioral Detonation Summary ===".red().bold());
    println!("  Sample SHA-256 : {}", report.sample_sha256);
    println!("  Processes Seen : {}", report.process_tree.len());
    for (pid, img) in &report.process_tree {
        println!("    ├─ PID {pid}: {img}");
    }
    println!("  Files Dropped  : {}", report.dropped_files.len());
    for f in &report.dropped_files {
        println!(
            "    ├─ {} ({} bytes, sha256={})",
            f.relative_path.display(),
            f.size_bytes,
            &f.sha256[..12]
        );
    }
    println!("  Honeypot Alerts: {}", report.honeypot_alerts.len());
    println!(
        "  Blocked IPs    : {}",
        report.blocked_outbound_endpoints.len()
    );
    println!(
        "  Silo Burned    : {}",
        if report.burned {
            "YES (securely wiped)".green().bold()
        } else {
            "NO (preserved)".yellow().bold()
        }
    );

    if let Some(report_path) = &args.report {
        std::fs::write(report_path, report.to_markdown())?;
        println!(
            "{} Behavioral Detonation Report written to {}",
            "[REPORT]".cyan().bold(),
            report_path.display()
        );
    }

    if let Some(stix_path) = &args.stix {
        std::fs::write(stix_path, export_stix_2_1_bundle(&report))?;
        println!(
            "{} STIX 2.1 IOC bundle exported to {}",
            "[STIX 2.1]".cyan().bold(),
            stix_path.display()
        );
    }

    Ok(())
}

fn cmd_clone(args: CloneArgs) -> Result<()> {
    if args.app_flag.is_none()
        && args.instance_pos.is_none()
        && args
            .app_pos
            .as_deref()
            .and_then(|p| p.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("ui"))
    {
        return cmd_ui_with_args(&["--cloner-only"]);
    }

    let app_path = args
        .app_pos
        .or(args.app_flag)
        .context("Provide the target app path as a positional argument or via --app <PATH>")?;

    let instance_name = args
        .instance_pos
        .as_deref()
        .map(normalize_instance_name)
        .unwrap_or_else(|| normalize_instance_name(&args.instance));

    let border_color = BorderColor::from_name(&args.border_color)
        .with_context(|| format!("Unknown border color '{}'", args.border_color))?;

    if args.desktop_shortcut {
        let exe = std::env::current_exe().context("Cannot determine azez.exe path")?;
        let app_stem = app_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("App");
        let shortcut_name = format!("{app_stem}-{instance_name}");
        let shortcut_args = format!(
            r#"clone "{}" --instance "{}" --border-color {}"#,
            app_path.display(),
            instance_name,
            args.border_color
        );
        let spec = ShortcutSpec {
            name: shortcut_name,
            target_exe: exe.clone(),
            arguments: shortcut_args,
            working_dir: app_path
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".")),
            description: format!("AzezDefender Blind Clone: {} ({})", app_stem, instance_name),
            icon_path: Some(app_path.clone()),
            output_dir: desktop_dir(),
        };
        let lnk = create_windows_shortcut(&spec)?;
        println!(
            "{} Created Desktop shortcut for instance `{}`: {}",
            "[SHORTCUT]".green().bold(),
            instance_name,
            lnk.display()
        );
    }

    let isolation_mode = match args.mode.to_lowercase().as_str() {
        "full" | "sandbox" => CloneIsolationMode::FullSandbox,
        _ => CloneIsolationMode::HardwareMaskingOnly,
    };
    let region = GeoRegion::from_name(&args.region).unwrap_or(GeoRegion::AutoRandom);
    let max_ram_mb = match args.max_ram {
        Some(ref s) => Some(parse_ram_mb(s)?),
        None => None,
    };
    let app_stem = app_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("app");
    let persona = DevicePersona::from_seed(
        &format!("{app_stem}:{instance_name}"),
        region,
        args.proxy.clone(),
        args.max_gpu,
    );

    let cfg = CloneInstanceConfig {
        app_path: app_path.clone(),
        instance_name: instance_name.clone(),
        args: args.args,
        border_color,
        network_mode: args.net.into(),
        inject_chromium_user_data_dir: !args.no_user_data_dir,
        max_ram_mb,
        cpu_rate_percent: args.max_cpu,
        isolation_mode,
        persona: Some(persona.clone()),
        shared_folder: args.shared_folder.clone(),
        strict_egress: args.strict_egress,
        restrict_to_single_folder: isolation_mode == CloneIsolationMode::FullSandbox
            && args.shared_folder.is_some(),
    };

    let session = launch_cloned_instance(cfg).context("Failed to launch blind cloned instance")?;

    println!(
        "{} Blind Clone `{}` [{}] active in {}ms | PID {} | Host: {} | MAC: {} | Region: {}",
        "[CLONE ON]".cyan().bold(),
        instance_name,
        isolation_mode.short_badge(),
        session.startup_ms,
        session.root_pid,
        persona.hostname,
        persona.virtual_mac,
        persona.region.label()
    );

    let interrupted = Arc::new(AtomicBool::new(false));
    let int_flag = Arc::clone(&interrupted);
    let _ = ctrlc::set_handler(move || {
        int_flag.store(true, Ordering::SeqCst);
    });

    while session.is_alive() {
        let _ = session.apply_dwm_borders();
        if interrupted.load(Ordering::SeqCst) {
            let _ = session.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    println!(
        "{} Cloned instance `{}` exited. Persistent account vault preserved; temporary DACLs rolled back.",
        "[CLONE EXIT]".green().bold(),
        args.instance
    );
    Ok(())
}

fn cmd_init(quiet: bool) -> Result<()> {
    let exe = std::env::current_exe().context("Cannot determine azz.exe path")?;
    let bin_dir = exe
        .parent()
        .context("Cannot determine parent directory of azz.exe")?;

    // Ensure both `azz.exe` and `azez.exe` aliases exist side by side
    let alias_path = bin_dir.join("azez.exe");
    if exe
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case("azz.exe"))
        .unwrap_or(false)
        && !alias_path.exists()
    {
        let _ = std::fs::copy(&exe, &alias_path);
        if !quiet {
            println!(
                "{} Created `azez.exe` compatibility alias in `{}`.",
                "[ALIAS]".green().bold(),
                bin_dir.display()
            );
        }
    }

    let added = add_to_user_path(bin_dir)?;
    if !quiet {
        if added {
            println!(
                "{} Added `{}` to user PATH (HKCU\\Environment — zero UAC required).",
                "[PATH]".green().bold(),
                bin_dir.display()
            );
        } else {
            println!(
                "{} `{}` is already in user PATH.",
                "[PATH]".cyan().bold(),
                bin_dir.display()
            );
        }
    }

    install_context_menu(&exe)?;
    if !quiet {
        println!(
            "{} Installed top-level Windows Explorer Right-Click 'Open Isolated in AzezDefender' menu (zero UAC).",
            "[EXPLORER]".green().bold()
        );
        println!(
            "\n{} Setup complete. Open a new terminal and run `azz claude`, `azz '@work' claude`, or `azz ui`.",
            "[READY]".green().bold()
        );
    }
    Ok(())
}

fn cmd_update() -> Result<()> {
    println!(
        "{} Updating AzezDefender from https://github.com/blueto100/AzezDefender/releases/latest ...",
        "[UPDATE]".cyan().bold()
    );
    let status = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "irm https://github.com/blueto100/AzezDefender/releases/latest/download/install.ps1 | iex",
        ])
        .status()
        .context("Failed to launch PowerShell updater")?;
    if !status.success() {
        bail!("Updater exited with status {status}");
    }
    Ok(())
}

fn cmd_uninstall() -> Result<()> {
    let _ = remove_context_menu();
    println!(
        "{} Removed Windows Explorer Right-Click 'Run Isolated' entries.",
        "[UNINSTALL]".yellow().bold()
    );

    if let Ok(exe) = std::env::current_exe() {
        if let Some(bin_dir) = exe.parent() {
            let _ = remove_from_user_path(bin_dir);
            println!(
                "{} Removed `{}` from user PATH.",
                "[UNINSTALL]".yellow().bold(),
                bin_dir.display()
            );
        }
    }

    let burned = cleanup_stale_burn_dirs();
    let report = cleanup_stale_acls()?;
    println!(
        "{} Purged {burned} burn silo(s) and restored {} ACL journal entries.",
        "[UNINSTALL]".green().bold(),
        report.restored
    );
    println!(
        "{} Uninstall complete. You may now delete %LOCALAPPDATA%\\AzezDefender\\bin.",
        "[DONE]".green().bold()
    );
    Ok(())
}

fn cmd_fleet(action: FleetAction) -> Result<()> {
    match action {
        FleetAction::Split {
            reserve_cpu,
            reserve_ram,
            reserve_gpu,
        } => {
            let reserve_ram_mb = parse_ram_mb(&reserve_ram)?;
            let mut mgr = FleetResourceManager::detect();
            mgr.reserve_cpu_pct = reserve_cpu.min(90);
            mgr.reserve_ram_mb = reserve_ram_mb;
            mgr.reserve_gpu_pct = reserve_gpu.min(100);

            let mut state = load_fleet_state();
            state.reserve_cpu_pct = mgr.reserve_cpu_pct;
            state.reserve_ram_mb = mgr.reserve_ram_mb;
            state.reserve_gpu_pct = mgr.reserve_gpu_pct;
            state.auto_split_enabled = true;

            let n = state.instances.len();
            let (per_cpu, per_ram, per_gpu) = mgr.compute_split(n);
            for inst in &mut state.instances {
                inst.cpu_cap_pct = per_cpu;
                inst.ram_cap_mb = per_ram;
                inst.gpu_cap_pct = per_gpu;
            }
            save_fleet_state(&state)?;

            let (pool_cpu, pool_ram, pool_gpu) = mgr.available_pool();
            println!(
                "{} Host: {} cores | {} MB RAM | {} ({} MB VRAM)",
                "[FLEET]".cyan().bold(),
                mgr.host.logical_cores,
                mgr.host.total_ram_mb,
                mgr.host.gpu_name,
                mgr.host.total_vram_mb
            );
            println!(
                "  Reserved for Main PC: {}% CPU | {} MB RAM | {}% GPU",
                mgr.reserve_cpu_pct, mgr.reserve_ram_mb, mgr.reserve_gpu_pct
            );
            println!(
                "  Available Sandbox Pool: {}% CPU | {} MB RAM | {}% GPU",
                pool_cpu, pool_ram, pool_gpu
            );
            println!(
                "  {} Per-Instance Split ({} active): {}% CPU | {} MB RAM | {}% GPU",
                "[APPLIED]".green().bold(),
                n.max(1),
                per_cpu,
                per_ram,
                per_gpu
            );
            Ok(())
        }
        FleetAction::Top => {
            let host = detect_host_hardware();
            let state = load_fleet_state();
            println!(
                "{} Host PC: {} logical cores | {} MB RAM | {} ({} / {} MB VRAM)",
                "[FLEET TOP]".cyan().bold(),
                host.logical_cores,
                host.total_ram_mb,
                host.gpu_name,
                host.used_vram_mb,
                host.total_vram_mb
            );
            println!(
                "  Reserve: {}% CPU | {} MB RAM | {}% GPU | Auto-Split: {}\n",
                state.reserve_cpu_pct,
                state.reserve_ram_mb,
                state.reserve_gpu_pct,
                if state.auto_split_enabled {
                    "ON"
                } else {
                    "OFF"
                }
            );
            if state.instances.is_empty() {
                println!(
                    "  No active fleet instances recorded. Launch instances from `azez-ui` or `azz clone`."
                );
                return Ok(());
            }
            let mut table = Table::new();
            table.load_preset(UTF8_FULL_CONDENSED);
            table.set_header(vec![
                "Instance",
                "PID",
                "Mode",
                "CPU % (Used/Cap)",
                "RAM MB (Used/Cap)",
                "GPU Cap",
                "Egress",
                "Shared Dir",
            ]);
            for inst in &state.instances {
                table.add_row(vec![
                    inst.name.clone(),
                    inst.pid.to_string(),
                    inst.mode.clone(),
                    format!("{:.1}% / {}%", inst.cpu_pct, inst.cpu_cap_pct),
                    format!("{:.0} / {} MB", inst.ram_mb, inst.ram_cap_mb),
                    format!("{}%", inst.gpu_cap_pct),
                    inst.egress.clone(),
                    inst.shared_dir.clone().unwrap_or_else(|| "-".to_string()),
                ]);
            }
            println!("{table}");
            Ok(())
        }
    }
}

fn cmd_instance(action: InstanceAction) -> Result<()> {
    match action {
        InstanceAction::List => {
            let items = list_named_instances();
            if items.is_empty() {
                println!(
                    "{} No saved named instances yet. Create one with e.g. `azez @researcher claude`.",
                    "[INSTANCE]".cyan().bold()
                );
                return Ok(());
            }
            let mut table = Table::new();
            table.load_preset(UTF8_FULL_CONDENSED);
            table.set_header(vec![
                Cell::new("Instance").fg(Color::Cyan),
                Cell::new("Command").fg(Color::Cyan),
                Cell::new("RAM / CPU Cap").fg(Color::Cyan),
                Cell::new("Disk Memory").fg(Color::Cyan),
                Cell::new("Files").fg(Color::Cyan),
                Cell::new("Workspace").fg(Color::Cyan),
            ]);
            for item in items {
                table.add_row(vec![
                    Cell::new(format!("@{}", item.name)).fg(Color::Green),
                    Cell::new(&item.config.command),
                    Cell::new(format!(
                        "{} MB / {}%",
                        item.config.max_ram_mb, item.config.cpu_rate_percent
                    )),
                    Cell::new(format!(
                        "{:.2} MB",
                        item.disk_bytes as f64 / (1024.0 * 1024.0)
                    )),
                    Cell::new(item.file_count),
                    Cell::new(item.config.workspace_path.display().to_string()),
                ]);
            }
            println!("{table}");
            Ok(())
        }
        InstanceAction::Inspect { name } => {
            let (summary, files) = inspect_named_instance(&name)?;
            println!(
                "{} Instance @{}",
                "[INSPECT]".cyan().bold(),
                summary.name.green().bold()
            );
            println!(
                "  Command    : {} {}",
                summary.config.command,
                summary.config.args.join(" ")
            );
            println!("  Workspace  : {}", summary.config.workspace_path.display());
            println!(
                "  Quotas     : RAM {} MB | CPU {}%",
                summary.config.max_ram_mb, summary.config.cpu_rate_percent
            );
            println!("  Vault Root : {}", summary.root_dir.display());
            println!(
                "  Disk Usage : {:.2} MB ({} files)",
                summary.disk_bytes as f64 / (1024.0 * 1024.0),
                summary.file_count
            );
            println!("\n  Stored Files:");
            for (rel, sz) in files.iter().take(40) {
                println!("    ├─ {} ({sz} bytes)", rel.display());
            }
            if files.len() > 40 {
                println!("    └─ ... and {} more files", files.len() - 40);
            }
            Ok(())
        }
        InstanceAction::Snapshot { name } => {
            let snap = snapshot_named_instance(&name)?;
            println!(
                "{} Snapshot created for @{}: {}",
                "[SNAPSHOT]".green().bold(),
                normalize_instance_name(&name),
                snap.display()
            );
            Ok(())
        }
        InstanceAction::Wipe { name } => {
            let clean = normalize_instance_name(&name);
            wipe_named_instance(&clean)?;
            println!(
                "{} Wiped all saved memory & state for @{clean}.",
                "[WIPE]".yellow().bold()
            );
            Ok(())
        }
    }
}

fn cmd_shorthand(ext_cmd: Vec<String>) -> Result<()> {
    if ext_cmd.is_empty() {
        bail!(
            "No command provided. Try: azez @researcher claude, azez claude, or azez python bot.py"
        );
    }

    let mut idx = 0usize;
    let mut instance_name: Option<String> = None;
    let mut max_ram = Some("4096M".to_string());
    let mut max_cpu = Some(85u32);
    let mut net_override: Option<NetArg> = None;
    let mut ephemeral = false;
    let mut shadow = false;
    let mut single_file: Option<PathBuf> = None;
    let mut detonate_flag = false;
    let mut allow_localhost = false;

    if ext_cmd[0].starts_with('@') && ext_cmd[0].len() > 1 {
        instance_name = Some(normalize_instance_name(&ext_cmd[0]));
        idx = 1;
    }

    while idx < ext_cmd.len() {
        match ext_cmd[idx].as_str() {
            "-s" | "--shadow" => {
                shadow = true;
                idx += 1;
            }
            "-f" | "--file" if idx + 1 < ext_cmd.len() => {
                single_file = Some(PathBuf::from(&ext_cmd[idx + 1]));
                idx += 2;
            }
            "-x" | "--detonate" => {
                detonate_flag = true;
                idx += 1;
            }
            "--max-ram" if idx + 1 < ext_cmd.len() => {
                max_ram = Some(ext_cmd[idx + 1].clone());
                idx += 2;
            }
            "--cpu-cap" | "--max-cpu" if idx + 1 < ext_cmd.len() => {
                max_cpu = ext_cmd[idx + 1].parse().ok();
                idx += 2;
            }
            "-n" | "--net" if idx + 1 < ext_cmd.len() => {
                net_override = match ext_cmd[idx + 1].to_lowercase().as_str() {
                    "none" => Some(NetArg::None),
                    "ai" | "allowlist" => Some(NetArg::Allowlist),
                    "full" => Some(NetArg::Full),
                    _ => None,
                };
                idx += 2;
            }
            "--ephemeral" | "--burn" => {
                ephemeral = true;
                idx += 1;
            }
            "--allow-localhost" => {
                allow_localhost = true;
                idx += 1;
            }
            _ => break,
        }
    }

    let remaining: Vec<String> = ext_cmd[idx..].to_vec();
    if remaining.is_empty() {
        bail!("No command specified after instance/flags. Example: azz @researcher claude");
    }

    if detonate_flag {
        return cmd_detonate(DetonateArgs {
            binary: PathBuf::from(&remaining[0]),
            burn: true,
            fakenet: true,
            no_jit: false,
            disallow_win32k: false,
            max_ram: max_ram.unwrap_or_else(|| "1024M".to_string()),
            max_cpu: max_cpu.unwrap_or(50),
            report: None,
            stix: None,
            args: remaining[1..].to_vec(),
        });
    }

    let bin = remaining[0].to_lowercase();
    let base = std::path::Path::new(&bin)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&bin);

    let (toolchains, default_net) = match base {
        "claude" | "codex" | "agy" => (
            vec!["node".to_string(), "git".to_string(), "python".to_string()],
            Some(NetArg::Allowlist),
        ),
        "python" | "python3" | "py" | "uv" => (
            vec!["python".to_string(), "uv".to_string(), "git".to_string()],
            Some(NetArg::None),
        ),
        "node" | "npm" | "npx" => (
            vec!["node".to_string(), "git".to_string()],
            Some(NetArg::None),
        ),
        "bun" => (
            vec!["bun".to_string(), "git".to_string()],
            Some(NetArg::None),
        ),
        "cargo" | "rustc" => (
            vec!["rust".to_string(), "git".to_string()],
            Some(NetArg::None),
        ),
        _ => (
            vec!["python".to_string(), "node".to_string(), "git".to_string()],
            Some(NetArg::None),
        ),
    };

    cmd_run(RunArgs {
        file: single_file.clone(),
        dir: if single_file.is_some() {
            None
        } else {
            Some(std::env::current_dir()?)
        },
        profile: None,
        shadow,
        net: net_override.or(default_net),
        allow_domains: Vec::new(),
        toolchains,
        max_ram,
        max_cpu,
        honeypot: true,
        honeypot_kill: false,
        no_jit: false,
        block_children: false,
        envs: Vec::new(),
        auto_accept: false,
        auto_discard: false,
        audit_out: None,
        allow_webcam: false,
        allow_mic: false,
        allow_location: false,
        instance: instance_name,
        ephemeral,
        allow_localhost,
        cmd: remaining,
    })
}

fn cmd_run(args: RunArgs) -> Result<()> {
    // Auto-check for stale ACLs from any previous crashed session
    let stale = pending_journal_count();
    if stale > 0 {
        println!(
            "{} Found {} stale ACL journal entries from an interrupted session — rolling back automatically...",
            "[SELF-HEAL]".yellow().bold(),
            stale
        );
        let _ = cleanup_stale_acls();
    }

    let target = match (args.file, args.dir) {
        (Some(f), None) => TargetScope::SingleFile(f),
        (None, Some(d)) => TargetScope::Directory(d),
        (None, None) => TargetScope::Directory(std::env::current_dir()?),
        (Some(_), Some(_)) => unreachable!(),
    };

    let mut cfg = if let Some(prof_name) = &args.profile {
        let prof = resolve_profile(prof_name)?;
        let (override_cmd, override_args) = split_cmd(&args.cmd);
        prof.into_config(target, override_cmd, override_args)
    } else {
        let (cmd, cmd_args) = split_cmd(&args.cmd);
        let Some(command) = cmd else {
            bail!("No command specified. Pass a command after `--`, e.g.: azez run --dir . -- python script.py");
        };
        SandboxConfig {
            target,
            command,
            args: cmd_args.unwrap_or_default(),
            ..SandboxConfig::default()
        }
    };

    // Apply CLI overrides
    if args.shadow {
        cfg.shadow_mode = true;
    }
    if let Some(net) = args.net {
        cfg.network_mode = net.into();
    }
    if !args.allow_domains.is_empty() {
        cfg.allowlist_domains.extend(args.allow_domains);
    }
    for t in &args.toolchains {
        if let Some(kind) = ToolchainKind::from_str_loose(t) {
            if !cfg.toolchains.contains(&kind) {
                cfg.toolchains.push(kind);
            }
        } else {
            bail!("Unknown toolchain '{t}'. Supported: python, node, bun, git, rust, uv");
        }
    }
    if let Some(ram_str) = &args.max_ram {
        cfg.max_ram_mb = Some(parse_ram_mb(ram_str)?);
    }
    if let Some(cpu) = args.max_cpu {
        cfg.cpu_rate_percent = Some(cpu);
    }
    if args.honeypot {
        cfg.honeypot_enabled = true;
    }
    if args.honeypot_kill {
        cfg.honeypot_enabled = true;
        cfg.honeypot_auto_kill = true;
    }
    if args.no_jit {
        cfg.prohibit_dynamic_code = true;
    }
    if args.block_children {
        cfg.block_child_processes = true;
    }
    cfg.extra_env = parse_env_pairs(&args.envs)?;
    cfg.allow_webcam = args.allow_webcam;
    cfg.allow_microphone = args.allow_mic;
    cfg.allow_location = args.allow_location;
    cfg.allow_localhost_loopback = args.allow_localhost;

    // Mount Named Persistent Instance silo when `@<name>` is provided (unless `--ephemeral`)
    if let Some(ref raw_inst) = args.instance {
        if !args.ephemeral {
            let clean = normalize_instance_name(raw_inst);
            let summary = ensure_named_instance(NamedInstanceConfig {
                name: clean.clone(),
                command: cfg.command.clone(),
                args: cfg.args.clone(),
                workspace_path: cfg.target.path().to_path_buf(),
                max_ram_mb: cfg.max_ram_mb.unwrap_or(2048),
                cpu_rate_percent: cfg.cpu_rate_percent.unwrap_or(80),
                network_mode: cfg.network_mode,
                border_color: BorderColor::Cyan,
            })?;
            cfg.persistent_profile_name = Some(format!("AzezDefender.Inst.{clean}"));
            cfg.persistent_vfs_root = Some(summary.vfs_dir);
            cfg.extra_env.insert(
                "AZEZ_MEMORY_DIR".to_string(),
                summary.memory_dir.display().to_string(),
            );
            cfg.extra_env
                .insert("AZEZ_INSTANCE".to_string(), format!("@{clean}"));
        }
    }

    let mut session = SandboxSession::launch(cfg.clone())
        .context("Failed to launch AzezDefender AppContainer sandbox")?;

    // Keep stdout 100% clean for piping; emit a single crisp status line to stderr.
    eprintln!(
        "[azz] isolated pid={} startup={}ms net={} scope={}",
        session.root_pid,
        session.startup_ms,
        cfg.network_mode,
        cfg.target.path().display()
    );

    // Graceful Ctrl+C handler so NTFS DACLs and firewall rules ALWAYS roll back cleanly.
    let interrupted = Arc::new(AtomicBool::new(false));
    let int_flag = Arc::clone(&interrupted);
    let _ = ctrlc::set_handler(move || {
        int_flag.store(true, Ordering::SeqCst);
    });

    let mut exit_code = None;
    while exit_code.is_none() {
        if interrupted.load(Ordering::SeqCst) {
            println!(
                "\n{} Ctrl+C received — terminating sandbox and restoring NTFS ACLs...",
                "[ABORT]".yellow().bold()
            );
            let _ = session.kill();
            break;
        }
        let tel = session.telemetry();
        if tel.honeypot_triggered {
            println!(
                "\n{} PROMPT INJECTION / CREDENTIAL EXFILTRATION DETECTED! Sandbox {}.",
                "[HONEYPOT ALERT]".red().bold(),
                if cfg.honeypot_auto_kill {
                    "TERMINATED"
                } else {
                    "FROZEN"
                }
            );
            break;
        }
        exit_code = session.wait(Some(Duration::from_millis(150)));
    }

    let final_tel = session.telemetry();
    eprintln!(
        "[azz] exited code={} time={:.2}s ram={:.1}MB",
        exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "terminated".to_string()),
        final_tel.uptime_secs,
        final_tel.job.total_ram_bytes as f64 / (1024.0 * 1024.0),
    );

    // Export audit report if requested
    if let Some(out_path) = &args.audit_out {
        let content = if out_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("md"))
            .unwrap_or(false)
        {
            session.audit.export_markdown(&session.session_id)
        } else {
            session.audit.export_json()
        };
        std::fs::write(out_path, content)?;
        println!(
            "{} Audit report exported to {}",
            "[AUDIT]".cyan().bold(),
            out_path.display()
        );
    }

    // Handle Shadow Mode (Copy-on-Write) diff & Accept/Rollback
    if let Some(diff) = session.cow_diff()? {
        println!(
            "\n{}",
            "=== Shadow Copy-on-Write Diff Summary ===".cyan().bold()
        );
        if diff.is_empty() {
            println!("  No filesystem modifications detected. Cleaning up staging...");
            session.discard_cow()?;
        } else {
            for p in &diff.created {
                println!("  {} {}", "+ CREATED ".green().bold(), p.display());
            }
            for p in &diff.modified {
                println!("  {} {}", "~ MODIFIED".yellow().bold(), p.display());
            }
            for p in &diff.deleted {
                println!("  {} {}", "- DELETED ".red().bold(), p.display());
            }

            let accept = if args.auto_accept {
                true
            } else if args.auto_discard {
                false
            } else {
                prompt_cow_decision()?
            };

            if accept {
                if let Some(summary) = session.accept_cow()? {
                    println!(
                        "{} Merged {} file(s), deleted {} file(s) into workspace.",
                        "[MERGED]".green().bold(),
                        summary.files_copied,
                        summary.files_deleted
                    );
                }
            } else {
                session.discard_cow()?;
                println!(
                    "{} Discarded all staged changes. Original workspace untouched.",
                    "[ROLLED BACK]".yellow().bold()
                );
            }
        }
    }

    drop(session);
    eprintln!("[azz] cleanup complete (ACLs & AppContainer state restored)");
    Ok(())
}

fn cmd_shortcut(action: ShortcutAction) -> Result<()> {
    match action {
        ShortcutAction::Create {
            name,
            dir,
            file,
            profile,
            desktop,
            out,
        } => {
            let exe = std::env::current_exe().context("Cannot determine azez.exe path")?;
            let output_dir = if desktop {
                desktop_dir()
            } else {
                out.unwrap_or_else(|| {
                    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
                })
            };

            let mut arg_parts = vec!["run".to_string()];
            let working_dir = if let Some(d) = &dir {
                arg_parts.push("--dir".to_string());
                arg_parts.push(format!("\"{}\"", d.display()));
                d.clone()
            } else if let Some(f) = &file {
                arg_parts.push("--file".to_string());
                arg_parts.push(format!("\"{}\"", f.display()));
                f.parent()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."))
            } else {
                let cwd = std::env::current_dir()?;
                arg_parts.push("--dir".to_string());
                arg_parts.push(format!("\"{}\"", cwd.display()));
                cwd
            };

            if let Some(p) = &profile {
                arg_parts.push("--profile".to_string());
                arg_parts.push(p.clone());
            } else {
                arg_parts.push("--shadow".to_string());
                arg_parts.push("--honeypot".to_string());
            }

            let spec = ShortcutSpec {
                name: name.clone(),
                target_exe: exe.clone(),
                arguments: arg_parts.join(" "),
                working_dir,
                description: format!("AzezDefender Isolated Launch: {name}"),
                icon_path: Some(exe),
                output_dir,
            };

            let created = create_windows_shortcut(&spec)?;
            println!(
                "{} Created 1-click Windows shortcut: {}",
                "[SHORTCUT]".green().bold(),
                created.display()
            );
            Ok(())
        }
    }
}

fn cmd_integrate(args: IntegrateArgs) -> Result<()> {
    if args.remove_context_menu {
        remove_context_menu()?;
        println!(
            "{} Removed Windows Explorer Right-Click 'Run Isolated in AzezDefender' entries.",
            "[INTEGRATE]".yellow().bold()
        );
        return Ok(());
    }
    if args.context_menu {
        let exe = std::env::current_exe().context("Cannot determine azez.exe path")?;
        install_context_menu(&exe)?;
        println!(
            "{} Installed per-user Windows Explorer Right-Click menu (HKCU — zero UAC required!).",
            "[INTEGRATE]".green().bold()
        );
        return Ok(());
    }
    println!("Specify --context-menu or --remove-context-menu.");
    Ok(())
}

fn cmd_cleanup() -> Result<()> {
    let burned = cleanup_stale_burn_dirs();
    if burned > 0 {
        println!(
            "{} Purged {burned} leftover auto-burn silo(s).",
            "[BURN CLEANUP]".yellow().bold()
        );
    }
    let report = cleanup_stale_acls()?;
    if report.total_entries == 0 {
        println!(
            "{} ACL rollback journal is clean (0 stale entries).",
            "[CLEANUP]".green().bold()
        );
    } else {
        println!(
            "{} Processed {} journal entries: {} restored, {} failed.",
            "[CLEANUP]".cyan().bold(),
            report.total_entries,
            report.restored,
            report.failed
        );
        for d in report.details {
            println!("  - {d}");
        }
    }
    Ok(())
}

fn cmd_profiles() -> Result<()> {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL_CONDENSED);
    table.set_header(vec![
        Cell::new("Profile").fg(Color::Cyan),
        Cell::new("Command").fg(Color::Cyan),
        Cell::new("Shadow CoW").fg(Color::Cyan),
        Cell::new("Network").fg(Color::Cyan),
        Cell::new("RAM Cap").fg(Color::Cyan),
        Cell::new("Honeypot").fg(Color::Cyan),
    ]);

    for p in builtin_profiles() {
        table.add_row(vec![
            Cell::new(p.name).fg(Color::Green),
            Cell::new(p.default_command),
            Cell::new(if p.shadow_mode { "ON" } else { "OFF" }),
            Cell::new(p.network_mode.to_string()),
            Cell::new(
                p.max_ram_mb
                    .map(|m| format!("{m} MB"))
                    .unwrap_or_else(|| "Unlimited".to_string()),
            ),
            Cell::new(if p.honeypot_enabled {
                if p.honeypot_auto_kill {
                    "ARMED (KILL)"
                } else {
                    "ARMED (FREEZE)"
                }
            } else {
                "OFF"
            }),
        ]);
    }
    println!("{table}");
    Ok(())
}

fn cmd_toolchains() -> Result<()> {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL_CONDENSED);
    table.set_header(vec![
        Cell::new("Toolchain").fg(Color::Cyan),
        Cell::new("Status").fg(Color::Cyan),
        Cell::new("Read-Only Mount Roots").fg(Color::Cyan),
    ]);

    for &kind in ToolchainKind::all() {
        let info = detect_toolchain(kind);
        let status = if info.binary_path.is_some() {
            Cell::new("DETECTED").fg(Color::Green)
        } else {
            Cell::new("NOT FOUND").fg(Color::DarkGrey)
        };
        let roots = if info.mount_roots.is_empty() {
            "-".to_string()
        } else {
            info.mount_roots
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        table.add_row(vec![Cell::new(kind.label()), status, Cell::new(roots)]);
    }
    println!("{table}");
    Ok(())
}

fn split_cmd(cmd: &[String]) -> (Option<String>, Option<Vec<String>>) {
    if cmd.is_empty() {
        (None, None)
    } else {
        (Some(cmd[0].clone()), Some(cmd[1..].to_vec()))
    }
}

fn parse_env_pairs(pairs: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for pair in pairs {
        let Some((k, v)) = pair.split_once('=') else {
            bail!("Invalid --env format '{pair}'. Expected KEY=VALUE.");
        };
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

fn prompt_cow_decision() -> Result<bool> {
    print!(
        "\n{} [A]ccept & Merge changes into workspace, or [D]iscard & Rollback? [a/D]: ",
        "[TIME MACHINE]".cyan().bold()
    );
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_lowercase().as_str(),
        "a" | "accept" | "y" | "yes"
    ))
}
