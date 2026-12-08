# AzezDefender Architecture

AzezDefender achieves sub-50ms Zero-Trust isolation on native Windows without Hyper-V, Docker, or WSL2 by layering six Win32 kernel boundaries inside `azez-core` and `azez-firewall`.

## 1. End-to-End Isolation Pipeline

```mermaid
sequenceDiagram
    participant CLI as azez-cli / azez-gui
    participant Core as azez-core (SandboxSession)
    participant Kernel as Windows Kernel (NT / Win32)
    participant Journal as %LOCALAPPDATA%/AzezDefender/journal.json

    CLI->>Core: SandboxSession::launch(config)
    Core->>Kernel: CreateAppContainerProfile() -> Ephemeral SID (S-1-15-2-*)
    opt Shadow Mode (CoW)
        Core->>Core: Snapshot target into .azez/staging/<session_id>/ + SHA-256 baseline
    end
    Core->>Core: Create Ephemeral VFS (.azez/vfs/<session_id>/) & Plant Honeypot Canaries
    Core->>Journal: Atomic write (temp + rename) BEFORE NTFS ACL mutation
    Core->>Kernel: SetNamedSecurityInfoW() -> FILE_TRAVERSE on ancestors, RW on target, RX on toolchains
    Core->>Kernel: CreateJobObjectW() -> RAM Cap, CPU Hard Cap, UIPI/Clipboard Shield, KILL_ON_JOB_CLOSE
    Core->>Kernel: CreateProcessW(CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT + SECURITY_CAPABILITIES + MITIGATION_POLICY)
    Core->>Kernel: AssignProcessToJobObject() -> ResumeThread()
    Note over Core,Kernel: Live Telemetry (Job Accounting + GetExtendedTcpTable) & Honeypot IDS active
    Kernel-->>Core: Process exits or Honeypot Tripwire fires (NtSuspendProcess / TerminateJobObject)
    Core->>Kernel: Revoke AppContainer SID from all paths (reverse order)
    Core->>Journal: Remove session entries atomically
    Core->>Kernel: DeleteAppContainerProfile() & cleanup FirewallGuard + VFS
```

## 2. Surgical NTFS DACL & Crash-Safe Journal

When locking an AI agent to a single file (`C:\Users\dev\repo\task.py`):

```text
C:\Users\dev\repo\           --> FILE_TRAVERSE (0x0020) ONLY (Cannot list directory or read siblings!)
C:\Users\dev\repo\task.py    --> FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE
C:\Python312\                --> FILE_GENERIC_READ | FILE_GENERIC_EXECUTE (Read-Only Toolchain Mount)
C:\Users\dev\.ssh\           --> NO ACE (Kernel returns ERROR_ACCESS_DENIED)
C:\Users\dev\.aws\           --> NO ACE (Kernel returns ERROR_ACCESS_DENIED)
```

Every path modified via `SetNamedSecurityInfoW` is first recorded atomically in `%LOCALAPPDATA%\AzezDefender\journal.json`.
- On normal exit, `Ctrl+C`, or Rust panic: `DaclGuard::drop()` revokes every ACE in reverse order and removes the journal entries.
- On sudden power loss or `taskkill /F`: the next `azez run`, `azez-ui` startup, or `azez cleanup` replays the journal to revoke any orphaned AppContainer SIDs automatically.

## 3. Copy-on-Write (CoW) Time Machine

1. Before launching the agent, `CowStage::create()` clones the target file/workspace (excluding `.azez/`) into `.azez/staging/<session_id>/` and records a `BTreeMap<PathBuf, Sha256Hex>` baseline.
2. The AppContainer receives NTFS permissions **only** to `.azez/staging/<session_id>/`, never to the original workspace.
3. On completion, `CowStage::compute_diff()` compares current staging hashes against the baseline to classify **Created**, **Modified**, and **Deleted** files.
4. The user chooses **Accept & Merge** or **Discard & Rollback**.

## 4. Dual State Lifecycles: Persistent Memory (`@<name>`) vs. Auto-Burn (`--burn`)

`crates/azez-core/src/instance.rs` and `crates/azez-core/src/box_session.rs` enforce two clean state lifecycles on Windows Home & Pro:

- **Persistent State Memory (`@<name>`):** Mounts `%LOCALAPPDATA%\AzezDefender\instances\<name>\` (`vfs\`, `memory\`, `config.toml`) so agents retain logins, cookies, and databases across restarts without touching host `%USERPROFILE%`.
- **Auto-Burn (`--burn`):** Mounts `%LOCALAPPDATA%\AzezDefender\burn\<uuid>\`; on close/Ctrl+C/panic, terminates the Job Object (`KILL_ON_JOB_CLOSE`), rolls back NTFS ACLs, deletes the AppContainer profile, and zero-wipes `burn\<uuid>\` (`0 bytes` retained).
