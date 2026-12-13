# `azez-defender-mcp`

Zero-dependency MCP `stdio` launcher for **[AzezDefender](https://github.com/blueto100/AzezDefender)** (`azz mcp`) — native Windows AppContainer sandboxing & 20-slot Git worktree AI worker swarm orchestration.

## Usage

```json
{
  "mcpServers": {
    "azez-defender": {
      "command": "npx",
      "args": ["-y", "azez-defender-mcp"]
    }
  }
}
```

On Windows 10/11, this launcher automatically invokes your local `azz.exe mcp` (or downloads and SHA-256 verifies the official GitHub Release bundle into `%LOCALAPPDATA%\AzezDefender\bin\`).

For full CLI, GUI dashboard, and Win11 shell integration:

```powershell
winget install azez
azz mcp install
```
