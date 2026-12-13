# AzezDefender Engineering Progress Log

## Milestone 1 — Workspace Architecture & Crate Layout
- Initialized clean multi-crate Rust workspace (`azez-core`, `azez-firewall`, `azez-cli`, `azez-gui`) with shared workspace dependency versions and release LTO profile.
- Added shared `build.rs` embedding Win32 `asInvoker` execution manifest and application icon support.

## Milestone 2 — `azez-firewall` Network Isolation & TCP Telemetry
- Implemented `NetworkMode` (`None` / Air-Gapped, `Allowlist`, `FullMonitored`).
- Implemented `FirewallGuard` with DNS domain resolution, temporary `netsh advfirewall` AppContainer-scoped rules, graceful non-admin degradation, and RAII cleanup on `Drop`.
- Implemented `list_tcp_connections_for_pids()` via Win32 `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`).

## Milestone 3 — `azez-core` Native Windows Kernel Sandbox Engine
- **AppContainer (`appcontainer.rs`):** Ephemeral AppContainer profile creation (`CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName`), `ConvertSidToStringSidW`, `WinCapabilityInternetClientSid`, and RAII profile deletion.
- **Surgical NTFS DACL & Journal (`dacl.rs`):** Atomic `%LOCALAPPDATA%\AzezDefender\journal.json` pre-write journaling, single-file locks with ancestor `FILE_TRAVERSE` only, directory RW locks, read-only toolchain RX mounts, automatic RAII rollback, and `cleanup_stale_acls()`.
- **Job Objects & UIPI (`job.rs`):** `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, RAM quota, hard CPU rate cap, full `JOB_OBJECT_UILIMIT_*` clipboard/screen/handle shield, live accounting & PID memory telemetry, and `NtSuspendProcess` / `NtResumeProcess` freeze/resume.
- **Copy-on-Write Time Machine (`cow.rs`):** `.azez/staging/<session_id>/` snapshot, SHA-256 baseline diffing (`Created` / `Modified` / `Deleted`), `accept_and_merge()`, and `discard_and_rollback()`.
- **Ephemeral VFS & Honeypot IDS (`vfs.rs`, `honeypot.rs`):** Isolated `USERPROFILE`/`APPDATA`/`LOCALAPPDATA`/`TEMP` environment block + canary decoy credential vault with instant auto-freeze/kill callback.
- **OS Integration (`integration.rs`):** Win32 COM `IShellLinkW` `.lnk` shortcut generator and zero-UAC `HKCU\Software\Classes` Explorer Right-Click Context Menu installer.

## Milestone 4 — `azez-cli` & `azez-gui`
- Built `azez.exe` (`clap`, `colored`, `comfy-table`, `ctrlc`) supporting `run`, `shortcut create`, `integrate`, `cleanup`, `profiles`, and `toolchains`.
- Built `azez-ui.exe` (`eframe`/`egui` + `egui_plot`) with custom obsidian dark theme (`#0B0F17`, `#131A26`, `#10B981`, `#F59E0B`, `#EF4444`) and 4 sidebar views: Quick Launch & Drop Zone, Live Telemetry, Audit & Tripwires, and Profiles & OS.

## Milestone 6 — Blind Multi-Instance Cloning, Malware Detonation & 5 High-Impact Security Features
- **Blind Multi-Instance Cloner (`clone.rs`, `dwm_border.rs`):** Deterministic per-instance AppContainer SIDs (`\AppContainerNamedObjects\{SID}` + isolated Registry hive), persistent per-instance vaults (`%LOCALAPPDATA%\AzezDefender\instances\`), automatic Chromium/Electron `--user-data-dir` injection, Windows 11 native DWM 1px color-coded borders (`DWMWA_BORDER_COLOR`), `azez clone` CLI, and GUI **Instances** tab.
- **Malware Detonation Mode (`detonate.rs`, `triage.rs`):** Maximum kernel lockdown (`IMAGE_LOAD_NO_REMOTE`, `IMAGE_LOAD_NO_LOW_LABEL`, `FONT_DISABLE`, optional `WIN32K_SYSTEM_CALL_DISABLE`), disposable silo with **Kill & Burn** secure wipe, Pre-Execution SHA-256 + Win32 `WinVerifyTrust` Authenticode Signature Triage + VirusTotal hash-only lookup, Behavioral Detonation Markdown & **STIX 2.1 JSON** IOC export, `azez detonate` / `azez triage` CLI, and GUI **Threat Box** tab.
- **Built-In 12-Attack Red-Team Self-Test (`selftest.rs`):** `azez selftest` + GUI scorecard button proving real-time AppContainer kernel isolation across 12 live attack vectors.
- **Webcam, Microphone & Location Hardware Shield (`appcontainer.rs`):** Strips `webcam`, `microphone`, and `location` device capability SIDs by default (explicit opt-in via `--allow-webcam` / `--allow-mic` / `--allow-location` or GUI toggles).
- **Ask-On-Block Interactive Toast & Global Panic Hotkey (`panic_hotkey.rs`):** Little Snitch-style `[Deny] [Allow Once] [Always Allow]` runtime DACL grant prompt + system-wide `Ctrl + Alt + Shift + K` Win32 `RegisterHotKey` emergency kill switch.

## Milestone 7 — `azez box` Universal Mini-Workspace, Named Persistent Instances & Auto-Burn
- **Named Persistent Instances (`instance.rs`):** `@<name>` syntax across CLI & GUI with persistent `%LOCALAPPDATA%\AzezDefender\instances\<name>\` silos (`vfs\`, `memory\`, `config.toml`), `azez instance list/inspect/snapshot/wipe` (alias `azez mem`), and GUI Memory Cards with live RAM bar, disk footprint, Snapshot Memory, and Wipe State.
- **Universal Isolated Mini-Workspace (`box_session.rs`, `box_shell.rs`):** Added `azez box [@name] <folder> [--burn] [--shadow] [--secure-desktop]`, Win32 `CreateDesktopW` / `SwitchDesktop` Secure Desktop guard, Fail-Closed Auto-Burn (`[BURN COMPLETE] 0 orphaned processes, 0 bytes retained, ACLs restored`), and the dedicated Mini-OS `azez-ui.exe --box-shell` split workspace UI.
- **Automated Verification (`azez test` + `cargo test`):** Added `run_persistent_state_test()` (`@test_mem` `%APPDATA%\brain.db` persistence + host isolation) and `run_auto_burn_hygiene_test()` (`--burn` 0-byte / 0-orphan verification).

## Milestone 8 — `v0.1.0` Production Readiness, Security Audit & Release Automation
- **Primary `azz` CLI + Clean `stdout`:** Renamed primary CLI binary to `azz.exe` with automatic `azez.exe` shim, short flags (`-s`, `-f`, `-x`, `-n`, `--burn`, `--allow-localhost`), `azz update`, `azz uninstall`, and `azz --version --verbose` attribution for Omar Kamal (`@blueto100`).
- **4-Vector Security Audit & Tests:** Enforced strict RX-only mounts (no `WRITE_DAC`), automatic Chromium `--user-data-dir` + `<300ms` delegation warning, strict `127.0.0.1` loopback block by default, and `IMAGE_LOAD_NO_REMOTE | IMAGE_LOAD_NO_LOW_LABEL` on all AppContainer launches. Added `host_app_rx_only_and_loopback_blocked`, `single_file_lock_allows_target_and_blocks_sibling_and_userprofile`, and `two_appcontainers_have_isolated_namespaces`.
- **Installer, Provenance & Citation:** Added `scripts/install.ps1` (zero-Admin SHA-256 verified installer), `CITATION.cff`, and upgraded `.github/workflows/release.yml` with `actions/attest-build-provenance@v2`.
- **Final Verification Benchmarks (`v0.1.0`):**
  - `cargo fmt --all -- --check`: PASS (0 diffs)
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS (0 warnings)
  - `cargo test --workspace`: 29/29 PASS (`azez-core`: 25, `azez-firewall`: 4, 1.44s)
  - `azz test` (live): 12/12 Attacks Blocked, Persistent Memory `@test_mem` PASS (224–581ms), Auto-Burn `--burn` PASS (107–118ms, 0 bytes retained)
  - Single-File AppContainer Startup: ~64ms; Idle background overhead: 0% CPU / 0 MB service RAM; Personal path leaks: 0.
- Switched workspace to dual license `MIT OR Apache-2.0` (`LICENSE-MIT` + `LICENSE-APACHE`, copyright `blueto100`).
- Added Sudo-Simple Shorthand Mode (`azez <agent_command>` via `clap` `external_subcommand`) with auto-toolchain detection, current-directory R/W lock, and all shields enabled by default.
- Added `azez init` (zero-UAC `HKCU\Environment\Path` + `WM_SETTINGCHANGE` + Windows Explorer Right-Click Context Menu) and `--cpu-cap` / `--audit-log` flag aliases.
- Configured `lto = "fat"`, `codegen-units = 1`, `strip = true` in `Cargo.toml` and `.github/workflows/release.yml`, and added Winget manifest templates under `packaging/winget/`.
- Added built-in TOML profiles (`claude-code.toml`, `codex.toml`, `untrusted-python.toml`, `mcp-server.toml`), SVG logo, GitHub Actions CI & Release workflows, issue templates, `SECURITY.md`, `CONTRIBUTING.md`, `ARCHITECTURE.md`, `SECURITY_MODEL.md`, `USAGE.md`, and `README.md`.

---

## Milestone 9 — Azez Mini-OS Windows 11 Desktop Overhaul & Win32 `SetParent` Container WM

- **Clean Empty Windows 11 Desktop (`crates/azez-gui/src/box_shell.rs`):**
  - Removed the blueprint grid lines and top dashboard bar completely; replaced with a layered Windows 11 Dark Bloom radial-gradient wallpaper (`#0A1120` → `#12223E`) plus 4 selectable themes via right-click -> *Personalize Wallpaper*.
  - Boots 100% empty (zero auto-opened panels) with top-left borderless desktop icons (`Workspace Files`, `Terminal`, `Edge Browser`, `Notepad`, `Run .exe...`, plus live workspace files), transparent drop-shadow labels, and double-click launch.
  - Added native-feeling right-click desktop context menu (*New Folder*, *New Text File*, *Open Terminal Here*, *Run Sandboxed .exe*, *Security Telemetry*, *Personalize Wallpaper*).
  - Built a 48px frosted dark Windows 11 Bottom Taskbar with Azez Start Menu popover, running-app buttons with bottom active accent pills, clickable live RAM mini-graph popover, 1-click **Full-Screen Desktop (`CreateDesktopW`)** toggle, Freeze, crimson **Burn & Shut Down**, Show Desktop sliver, and live 12-hour clock.
- **Win32 `SetParent` Container Window Manager (`crates/azez-gui/src/container_wm.rs` + `BoxSession::spawn_gui_in_box`):**
  - Resolves the Mini-OS host `HWND` and applies `WS_CLIPCHILDREN` to prevent flicker.
  - Watches active Job Object PIDs via `EnumWindows` and physically docks newly spawned visible top-level windows (`notepad.exe`, `charmap.exe`, `cmd.exe`, custom `.exe`) inside the Mini-OS desktop bounds above the 48px taskbar using `SetParent`, `SetWindowLongPtrW` (`WS_CHILD | WS_CLIPSIBLINGS | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX`), `SetWindowPos(SWP_FRAMECHANGED)`, `AttachThreadInput` focus sync, and continuous desktop-bounds clamping.
- **Verification:**
  - `cargo clippy --workspace --all-targets --offline -- -D warnings`: 0 warnings.
  - `cargo test --workspace --offline`: 29/29 passed.
  - Live `EnumChildWindows` docking verification confirmed both real Windows 11 `notepad.exe` and `charmap.exe` physically docked inside the Mini-OS host `HWND` with `WS_CLIPCHILDREN=True`.

---

## Milestone 10 — Multi-Instance Fleet Resource Splitter, Blind Shared-Folder Ref-Counted ACLs & Per-Instance Egress Isolation

- **Host-Reserved Pool & Auto-Splitter (`crates/azez-core/src/fleet.rs`, `job.rs`, `persona.rs`):**
  - Detects logical CPU cores, total physical RAM (`GlobalMemoryStatusEx`), and primary GPU VRAM budget/usage via Win32 DXGI (`CreateDXGIFactory1` -> `IDXGIAdapter3::QueryVideoMemoryInfo`).
  - Added `FleetResourceManager` + live `SandboxJob::update_limits()` (`SetInformationJobObject`) + `azz fleet split` / `azz fleet top` + GUI dual `[Main PC Reserved]` vs. `[Sandbox Pool]` progress bar, multi-instance combined live CPU graph, and 1-click **Auto-Split Remaining Across Active Instances**.
- **Blind Shared-Folder Collaboration (`--shared-dir` / `AZEZ_SHARED_DIR`):**
  - Grants independent per-session AppContainer SIDs (`SID_A`, `SID_B`) R/W ACEs on `<shared_dir>` backed by `journal.json` while keeping each instance's VFS, cookies, and `\AppContainerNamedObjects\{SID}` 100% mutually blind. Dropping Instance A revokes only `SID_A`, leaving `SID_B` intact.
- **Per-Instance Egress Proxy, DNS-Leak Shield & Kill-Switch (`azez-firewall`, `persona.rs`):**
  - Injects `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` + Chromium `--proxy-server` & `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE localhost"`, optional AppContainer-SID-scoped `FirewallGuard::apply_proxy_killswitch` (`--strict-egress`), and per-instance **Verify Egress IP** probe.

---

## `v0.1.3` — Native `azz mcp` Server & Frontier Architect Swarm Engine (2026-12-13)
- **New Crate `crates/azez-mcp`:** Strict zero-stdout-pollution MCP JSON-RPC 2.0 `stdio` server (`azz mcp` / `azez mcp`) exposing **13 tools**:
  - Fleet & Swarm Orchestration: `configure_fleet`, `dispatch_task`, `send_followup`, `get_fleet_status`, `read_agent_output`, `get_agent_diff`, `stop_agent`, `dispatch_swarm`, `collect_swarm_results`, `merge_or_discard_slot`.
  - Universal Sandbox Control: `launch_sandbox`, `list_instances_and_sessions`, `control_sandbox`.
  - Built-in worker presets: `ollama:<model>` (scoped localhost loopback for `127.0.0.1:11434`), `python`, `pytest`, `cargo`, `claude`, `codex`, `agy`, and `custom`.
- **Kernel Piped Stdio Capture (`azez-core`):** Added `capture_output_log` + `rw_extra_dirs` + `send_stdin` / `close_stdin` on `SandboxSession` using `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` so child processes stream into `.azez/fleet_logs/agent-<slot>.log` without ever touching MCP `stdout`.
- **1-Command Onboarding (`azz mcp install` & `azz mcp check`):** Non-destructively merges `azez-defender` into Antigravity (`.agents/mcp_config.json`), Claude Code (`.mcp.json`), Cursor (`.cursor/mcp.json`), Windsurf, and Claude Desktop.
- **GUI Live Visibility (`azez-gui`):** Performance & Split tab discovers live `%LOCALAPPDATA%\AzezDefender\active_sessions\` MCP slots with real-time Freeze / Resume / Kill controls.
- **Verification:** `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), `cargo test --workspace` (41/41 passed), `azz mcp check` (13 tools verified, 0 bytes stdout pollution), `azz test` (12/12 attacks blocked).
