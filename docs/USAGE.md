# AzezDefender Usage Guide & AI Agent Recipes

## 1. Sudo-Simple Shorthand Mode (Zero Flags)

Run any AI agent or script with zero configuration:
```powershell
azez claude
azez codex
azez python bot.py
```
Shorthand mode automatically:
1. Locks read/write access strictly to the current working directory.
2. Auto-detects and mounts required toolchains (`python`, `node`, `git`, `uv`, `bun`, `rust`) **Read & Execute ONLY**.
3. Enables the Clipboard/Screen Shield, Ephemeral Credential Vault, and Canary Honeypot Tripwires.

### 1-Command Zero-UAC Setup (`azez init`)
```powershell
azez init
```
Adds `azez` to your user `PATH` (`HKCU\Environment\Path`) and installs the per-user Windows Explorer Right-Click **"Run Isolated in AzezDefender"** menu—no Admin UAC required.

---

## 2. Pro / Enterprise CLI Reference (`azez.exe`)

### `azez run`
Launch any binary, script, or AI coding agent inside a hardened Windows AppContainer.

```powershell
azez run [OPTIONS] -- <COMMAND> [ARGS...]
```

| Flag | Description |
| :--- | :--- |
| `--file <PATH>` | Surgical Single-File Lock (ancestors receive `FILE_TRAVERSE` only). |
| `--dir <PATH>` | Workspace Folder Lock (default: current directory). |
| `-p, --profile <NAME\|PATH>` | Load a built-in profile (`claude-code`, `codex`, `untrusted-python`, `mcp-server`) or custom `.toml`. |
| `--shadow` | Enable Copy-on-Write staging with post-run diff and Accept/Rollback prompt. |
| `--net <none\|allowlist\|full>` | Network mode: Air-Gapped, AI API Allowlist, or Full Monitored. |
| `--allow-domain <DOMAIN>` | Add custom allowlisted hostnames (repeatable). |
| `-t, --toolchain <KIND>` | Mount runtime Read & Execute ONLY (`python`, `node`, `bun`, `git`, `rust`, `uv`). |
| `--max-ram <SIZE>` | Hard RAM cap via Job Object (e.g., `4096M`, `2G`, `512M`). |
| `--max-cpu`, `--cpu-cap <1-100>` | Hard CPU rate percentage cap via Job Object. |
| `--honeypot` | Arm decoy credential files (`.aws/credentials`, `.env.production`, `.ssh/id_rsa`, Chrome Cookies). |
| `--honeypot-kill` | Terminate instead of freeze if a honeypot decoy is accessed. |
| `--no-jit` | Enable `PROHIBIT_DYNAMIC_CODE_ALWAYS_ON` (avoid for Node/V8/Python JIT). |
| `--block-children` | Enable `CHILD_PROCESS_RESTRICTED` strict mode. |
| `-e, --env KEY=VAL` | Inject an explicit ephemeral environment variable (e.g. an API key). |
| `--audit-out`, `--audit-log <PATH>` | Export session audit log to `.json` or `.md`. |

### `azez shortcut create`
Generate a 1-click Windows `.lnk` Desktop shortcut:
```powershell
azez shortcut create "Safe-Claude" --dir C:\Projects\my-repo --profile claude-code --desktop
```

### `azez integrate`
Install or remove per-user Windows Explorer Right-Click Context Menu entries (zero Admin UAC):
```powershell
azez integrate --context-menu
azez integrate --remove-context-menu
```

### `azez cleanup` / `azez profiles` / `azez toolchains`
```powershell
azez cleanup      # Revoke any orphaned ACLs from journal.json
azez profiles     # Display built-in security profiles
azez toolchains   # Inspect auto-detected Python/Node/Bun/Git/Rust/UV paths
```

---

## 2. AI Agent Recipes

### Claude Code (Shadow CoW + AI API Allowlist + 4GB Cap)
```powershell
azez run --dir ./my-repo --profile claude-code -e ANTHROPIC_API_KEY=$env:ANTHROPIC_API_KEY
```

### Untrusted Python Script (Air-Gapped Single-File Lock)
```powershell
azez run --file ./untrusted.py --toolchain python --net none --max-ram 512M --honeypot-kill -- python ./untrusted.py
```

### Local MCP Server (Monitored Network + Vault Shield)
```powershell
azez run --dir ./mcp-workspace --profile mcp-server -- node ./dist/server.js
```

---

## 3. Desktop GUI (`azez-ui.exe`)

Launch `azez-ui.exe` for the obsidian dark-mode dashboard:
1. **Quick Launch & Drop Zone:** Drag & drop any `.py`, `.js`, `.exe`, `.bat`, or folder directly onto the window, pick lock mode + toolchains + network shield, and click **Launch Isolated**.
2. **Live Telemetry:** Watch 60fps `egui_plot` sparklines for CPU %, RAM MB, and Disk I/O KB/s, inspect the live child PID tree and outbound TCP table, and click **Freeze** or **Kill Sandbox** anytime.
3. **Audit & Tripwires:** Search/filter real-time filesystem, network, and honeypot events and export JSON or Markdown reports in one click.
4. **Profiles & OS:** Load built-in profiles, install the zero-UAC Windows Explorer Right-Click menu, or clean up stale ACL journal entries.
