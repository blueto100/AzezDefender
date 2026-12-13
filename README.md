<p align="center">
  <img src="assets/logo.svg" alt="AzezDefender Logo" width="96"/>
</p>

<h1 align="center">AzezDefender (<code>azz</code>)</h1>

<p align="center">
  <strong>Zero-overhead native Windows containment for AI agents, untrusted binaries, and blind multi-account apps.</strong>
</p>

<p align="center">
  <a href="https://github.com/blueto100/AzezDefender/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/blueto100/AzezDefender/ci.yml?style=for-the-badge&label=CI" alt="CI Status"/></a>
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20(Home%20%26%20Pro)-0078D6?style=for-the-badge&logo=windows" alt="Windows 10 | 11"/>
  <img src="https://img.shields.io/badge/Rust-1.80%2B-F74C00?style=for-the-badge&logo=rust" alt="Rust 1.80+"/>
  <img src="https://img.shields.io/badge/Cold%20Start-%3C%2025ms-10B981?style=for-the-badge" alt="Cold Start"/>
  <img src="https://img.shields.io/badge/Kernel%20Drivers-Zero-10B981?style=for-the-badge" alt="Zero Drivers"/>
  <img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-38BDF8?style=for-the-badge" alt="License"/>
  <a href="https://glama.ai/mcp/servers/blueto100/AzezDefender"><img src="https://glama.ai/mcp/servers/blueto100/AzezDefender/badges/score.svg" alt="blueto100/AzezDefender MCP server"/></a>
</p>

<p align="center">
  <img src="assets/demo.gif" width="780" alt="AzezDefender live 12-attack Win32 kernel self-test and MCP swarm verification"/>
</p>

---

## Install (Zero Admin / Works on Windows Home & Pro)

```powershell
# PowerShell 1-Liner (installs azz CLI, azez-ui dashboard, and Win11 shell extension)
irm https://github.com/blueto100/AzezDefender/releases/latest/download/install.ps1 | iex

# Register PATH + Top-Level Windows 11 Right-Click "Open Isolated in AzezDefender" menu
azz init
```

Or build from source (`msvc` toolchain):
```powershell
git clone https://github.com/blueto100/AzezDefender.git
cd AzezDefender
cargo build --workspace --release
```

---

## Quick Usage

Prefix any AI coding agent, script, or application with `azz` (or `azez`):

```powershell
# 1. Zero-config AI agent containment (locks R/W strictly to current folder + tripwires + AI API allowlist)
azz agy
azz claude
azz codex

# 2. Named Persistent Memory (@instance retains logins, caches & agent DBs across runs inside an isolated vault)
azz '@researcher' claude
azz instance list

# 3. Shadow Copy-on-Write mode ("Time Machine" — prompts Accept / Diff / Rollback when the agent exits)
azz -s python refactor.py

# 4. Surgical single-file lock (every other file on C:\ and D:\ returns ERROR_ACCESS_DENIED)
azz -f ./dataset.csv --net none python train.py

# 5. Air-gapped Malware / Untrusted Binary Threat Box (shreds all temp writes to 0 bytes on close)
azz detonate ./sketchy_installer.exe --burn --report detonation.md

# 6. Blind multi-account app cloning (isolated mutexes, separate cookies, Win11 colored DWM borders)
azz clone "C:\Path\To\App.exe" '@main'
azz clone "C:\Path\To\App.exe" '@alt' --border purple --shortcut

# 7. Launch the real-time dark-mode telemetry GUI or run the live kernel self-test suite
azz ui
azz test
```

---

## MCP Swarm Server (Works With Claude, Cursor, Windsurf, `agy`)

Turn any Frontier AI model into a Tech Lead that orchestrates parallel local/small-model workers inside isolated Windows AppContainers and Git worktrees—zero Python glue, zero VMs:

```powershell
winget install azez
azz mcp install
```

Or add directly to any MCP client config (`.agents/mcp_config.json`, `.mcp.json`, `.cursor/mcp.json`, Claude Desktop, Windsurf):

```json
{
  "mcpServers": {
    "azez-defender": {
      "command": "azz",
      "args": ["mcp"]
    }
  }
}
```

- **Frontier Architect + Sandboxed Worker Swarm:** Fan out up to 20 parallel Git worktree workers (`dispatch_swarm` / `dispatch_task`) using local Ollama models (`ollama:qwen2.5-coder:7b`), `python`, `pytest`, `cargo`, `claude`, `codex`, or custom CLIs across isolated `@profile` vaults.
- **Hard Kernel Guardrails:** Every worker runs inside a Windows AppContainer + Job Object with single-worktree NTFS DACLs and automatic CPU/RAM splitting (`FleetResourceManager`), so hallucinating models cannot corrupt sibling files or freeze Windows.
- **Review Before Merge:** Inspect live worker output (`read_agent_output`, `collect_swarm_results`) and `git diff` patches (`get_agent_diff`), then cleanly apply or burn each branch (`merge_or_discard_slot`).

---

## Why AzezDefender?

Prompt rules (`.agentignore`) fail as soon as an AI agent reads a prompt-injected file or web page. Docker and WSL2 consume gigabytes of RAM, and `Windows Sandbox` isn't even available on Windows Home. Legacy sandboxes rely on aging kernel `.sys` drivers that hook syscalls and slow down disk I/O.

**AzezDefender** enforces containment directly through documented Windows NT kernel primitives—**AppContainer SIDs**, **`BaseNamedObjects` namespace isolation**, **Job Object UIPI & resource quotas**, a **crash-safe NTFS DACL rollback journal**, **Copy-on-Write staging**, and **canary honeypot tripwires**—with zero background services, zero VMs, and zero kernel drivers.

| Capability | `.agentignore` | Docker / WSL2 | Windows Sandbox | Sandboxie-Plus | **AzezDefender (`azz`)** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Works on Windows Home** | Yes | Slow (WSL2) | **No (Pro only)** | Yes | **Yes (100% Native)** |
| **Isolation Primitive** | Text prompt | Linux VM | Hyper-V VM | `.sys` driver | **Win32 AppContainer + Job** |
| **Cold-Start Latency** | 0 ms | 2,000–12,000 ms | 4,000–10,000 ms | ~150 ms | **< 25 ms** |
| **Idle / Active RAM Tax** | 0 MB | 1.5–4 GB | ~2 GB | ~40 MB + svc | **0 MB idle / ~4 MB active** |
| **Surgical Single-File Lock** | No | Volume mounts | Folder only | Partial | **Exact file + `FILE_TRAVERSE`** |
| **Persistent `@instance` Memory** | N/A | Manual volumes | Wipes on close | Manual boxes | **Built-in `@name` Vaults** |
| **Crash-Safe ACL Rollback** | N/A | N/A | N/A | N/A | **Atomic `journal.json`** |
| **Shadow CoW Rollback** | No | Manual | No | Yes | **SHA-256 Diff + 1-Click Undo** |
| **Prompt-Injection Honeypots** | No | No | No | No | **Decoy Vault + Auto-Freeze** |
| **Top-Level Win11 Right-Click** | No | No | No | Classic menu | **Native `IExplorerCommand`** |

---

## Architecture & Storage Layout

- **Fail-Closed Execution:** If any Win32 primitive (`AppContainer`, `DACL`, `JobObject`, or firewall rule) fails to initialize, `azz` aborts immediately and never falls back to unsandboxed execution.
- **Persistent vs. Auto-Burn Storage:**
  - **Persistent (`@<name>`):** Redirects `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, and `--user-data-dir` into `%LOCALAPPDATA%\AzezDefender\instances\<name>\vfs\` while keeping your real `C:\Users\<You>` folder completely invisible.
  - **Auto-Burn (`--burn`):** Routes writes into `%LOCALAPPDATA%\AzezDefender\burn\<uuid>\` and wipes processes, SIDs, and bytes to `0` on exit.
- **Host Binary Protection:** Launched host binaries and mounted toolchains (`python`, `node`, `git`) receive strict `READ | EXECUTE` permissions only and cannot modify themselves or communicate with host `127.0.0.1` loopback services unless explicitly allowed.
- **Threat Scope:** AzezDefender isolates user-mode processes, prompt-injected AI agents, droppers, info-stealers, and multi-account desktop apps via the host Windows NT kernel. For detonating Ring-0 kernel driver (`.sys`) rootkits, use a hardware hypervisor.

## Documentation

- [Architecture & Win32 Internals](docs/ARCHITECTURE.md)
- [Security & Threat Model](docs/SECURITY_MODEL.md)
- [CLI Reference & Agent Recipes](docs/USAGE.md)
- [Engineering Progress Log](docs/PROGRESS_LOG.md)
- [Responsible Disclosure (`SECURITY.md`)](SECURITY.md)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
