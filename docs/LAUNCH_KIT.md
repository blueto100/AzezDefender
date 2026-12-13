# AzezDefender Launch Kit (Zero-Hype Engineering Posts)

All metrics below are measured directly on Windows 11 (`v0.1.4`, `cargo test --workspace` 41/41 passing, live `azz test` 12/12 blocked, live 2-slot `azz mcp` swarm E2E verified):

- **Cold-start latency:** < 25 ms (native Win32 AppContainer + Job Object)
- **Idle / active overhead:** 0 MB idle / ~4 MB active (no daemon, no VM, no `.sys` kernel driver)
- **Live red-team self-test (`azz test`):** 12/12 attack vectors blocked in 730 ms
- **Live 2-slot MCP Git worktree swarm E2E:** 1.91 s end-to-end (`initialize` -> `dispatch_swarm` -> isolated worktrees -> `git diff` -> cleanup)
- **OS compatibility:** Windows 10 & 11 (Home and Pro, zero Hyper-V, zero Admin/UAC)

---

## 1. Show HN (Hacker News)

**Title (77 chars):**
`Show HN: AzezDefender – Native Windows AppContainer sandbox & MCP swarm (Rust)`

**URL:**
`https://github.com/blueto100/AzezDefender`

**Top-Level Author Comment:**

I built AzezDefender (`azz`) because I wanted to run autonomous coding agents (`claude`, `codex`, local `ollama` models) and untrusted Windows binaries at native speed without spinning up a 2 GB WSL2/Docker VM or losing support on Windows Home (where Windows Sandbox is unavailable). Prompt-level rules like `.agentignore` break down as soon as an agent reads a prompt-injected file, and legacy sandboxes rely on `.sys` minifilter drivers that hook syscalls globally.

AzezDefender enforces containment directly through documented Windows NT user-mode kernel primitives in Rust (`windows-rs`), with zero background services and zero kernel drivers:

- **AppContainer SIDs + `PROC_THREAD_ATTRIBUTE_BNO_ISOLATION`:** Each sandboxed process runs at Low/Untrusted integrity inside an isolated `\AppContainerNamedObjects\{SID}` namespace. Host `%USERPROFILE%`, `.ssh`, `.aws`, browser cookie vaults, and `127.0.0.1` loopback services return `ERROR_ACCESS_DENIED` unless explicitly unlocked.
- **Surgical NTFS DACLs with crash-safe rollback (`journal.json`):** Access is locked strictly to a single file or single folder (with strict `READ | EXECUTE` on launched host binaries/toolchains so a sandboxed process cannot modify its own `.exe` or sibling `.dll`s). Every ACE is journaled before launch and ref-counted across concurrent instances so `azz cleanup` restores exact pre-run `icacls` state even after a hard kill.
- **Job Object UIPI & resource caps + native MCP `stdio` server (`azz mcp`):** Enforces `JOB_OBJECT_UILIMIT_*` clipboard/handle shields, optional Shadow Copy-on-Write (`-s`) with SHA-256 diff/rollback, canary honeypot tripwires, and a built-in 13-tool MCP server that lets a frontier model fan out parallel worker slots into isolated Git worktrees with automatic host-reserved CPU/RAM splitting.

In live self-tests on Windows 11, cold start is under 25 ms, `azz test` blocks 12/12 red-team probes in 730 ms, and a 2-slot parallel Git worktree MCP swarm completes end-to-end in 1.91 s. Threat scope is strictly user-mode containment (for Ring-0 `.sys` rootkits, use a hardware hypervisor). Feedback on the Win32 security model and DACL rollback design is very welcome.

---

## 2. r/rust

**Title:**
`AzezDefender: Zero-driver Windows AppContainer sandbox & MCP worker swarm written in Rust`

**Body:**

I've been building **AzezDefender** (`https://github.com/blueto100/AzezDefender`), a native Windows 10/11 (Home & Pro) containment runtime and MCP server written in Rust (`windows-rs` 0.58 + `egui`/`eframe`).

Instead of wrapping WSL2/Docker or shipping a `.sys` minifilter driver, it composes documented Win32 NT kernel primitives directly:

- **AppContainer + BNO Isolation (`crates/azez-core`):** Creates per-session or persistent `@instance` AppContainer profiles (`CreateAppContainerProfile`), attaches `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` and `PROC_THREAD_ATTRIBUTE_BNO_ISOLATION` via `InitializeProcThreadAttributeList` / `UpdateProcThreadAttribute`, and applies `IMAGE_LOAD_NO_REMOTE_ALWAYS_ON` + `IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON` exploit mitigations.
- **Ref-counted transactional NTFS DACL journal (`journal.json`):** Grants surgical `READ | WRITE` strictly to a single file or directory (and strict `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE` to launched host binaries/toolchains). Multiple concurrent instances can share a single `--shared-dir` while remaining mutually blind in separate `\AppContainerNamedObjects\{SID}` namespaces; ACEs are ref-counted so terminating instance A preserves instance B's access, and baseline `icacls` permissions are restored once the final instance exits (or on `azz cleanup` after a crash).
- **Cross-platform MCP `stdio` crate (`crates/azez-mcp`):** Implements newline-delimited MCP JSON-RPC 2.0 (`2024-11-05`) with zero `stdout` pollution (all tracing/diagnostics routed to `stderr` / `%LOCALAPPDATA%\AzezDefender\logs\mcp.log`). Win32 runtime crates are gated under `[target.'cfg(windows)'.dependencies]` so the standalone `azez-mcp` binary cross-compiles cleanly on Linux for container introspection (`initialize`, `ping`, `tools/list`, `resources/list`, `prompts/list`) while running the full AppContainer + Git worktree orchestrator on Windows.

**Numbers from the live verification suite (`v0.1.4`):**
- 41/41 workspace unit & kernel integration tests passing, 0 `clippy -D warnings` issues
- `azz test` live red-team suite: 12/12 attacks blocked in 730 ms (SSH/AWS/Chrome vault reads, System32 writes, HKCU Run keys, clipboard scraping, loopback sockets, mutex visibility, process injection)
- Live 2-slot `azz mcp` Git worktree swarm E2E: 1.91 s total
- Zero idle RAM/CPU tax, ~4 MB active overhead, < 25 ms cold start

Repo: `https://github.com/blueto100/AzezDefender` (dual-licensed MIT / Apache-2.0).

---

## 3. r/LocalLLaMA

**Title:**
`Running local Ollama / Qwen-Coder swarms safely on Windows Home with native AppContainer isolation (<25ms startup, no Docker/WSL2)`

**Body:**

One recurring friction point with running autonomous coding agents or local `ollama` models (like `qwen2.5-coder:7b`) on Windows is blast radius: letting a small local model run shell commands directly on your host OS risks accidental `rm -rf`, corrupted sibling projects, or prompt-injected reads of `.ssh` / `.aws` / browser vaults—while spinning up Docker/WSL2 eats gigabytes of VRAM/RAM you want for model weights, and Windows Sandbox doesn't exist on Windows Home.

I built **AzezDefender** (`azz`) — an open-source, zero-VM native Windows AppContainer sandbox with a built-in **MCP server (`azz mcp`)** designed for a "Frontier Architect -> Sandboxed Local Worker Swarm" workflow:

- **Built-in `ollama:<model>` preset:** Grants scoped localhost access to `127.0.0.1:11434` while keeping the worker's filesystem strictly jailed to its assigned Git worktree (`./worktrees/agent-<slot>`) via Win32 AppContainer SIDs and NTFS DACLs. Everything else on `C:\` and `%USERPROFILE%` returns `ERROR_ACCESS_DENIED`.
- **Parallel Git worktree swarm via MCP (`dispatch_swarm`):** Connect `azz mcp` to Claude Code, Cursor, Windsurf, or Antigravity (`azz mcp install`). The orchestrator can fan out up to 20 parallel worker slots into separate Git branches, inspect `git diff` patches (`get_agent_diff`), and cleanly merge or reset each branch (`merge_or_discard_slot`).
- **Host-reserved CPU/RAM auto-splitting:** Reserve e.g. 30% CPU and 8 GB RAM for Windows and your local inference server, and let `FleetResourceManager` automatically divide the remaining budget across all active Windows Job Objects so runaway build/test loops cannot freeze your PC.
- **Shadow Copy-on-Write (`azz -s`) & Auto-Burn (`--burn`):** Stage untrusted scripts with SHA-256 diff + 1-click rollback, or run disposable sessions that shred temp writes and orphaned child processes to `0 bytes` on exit.

**Measured overhead on Windows 11:**
- `< 25 ms` cold start, `0 MB` idle RAM, `~4 MB` active overhead
- Works on Windows 10 & 11 Home and Pro (zero Hyper-V, zero Admin/UAC)
- 12/12 live red-team isolation probes blocked in 730 ms (`azz test`)
- 2-slot parallel Git worktree MCP swarm E2E completes in 1.91 s

Install via PowerShell (`irm https://defender.azezify.com/install.ps1 | iex`) or build from source (`cargo build --workspace --release`).

GitHub: `https://github.com/blueto100/AzezDefender`
