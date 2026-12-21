//! Per-instance Browser Isolation Guard (`BrowserIsolationGuard`).
//!
//! Prevents any sandboxed or cloned application (e.g. Electron apps like Freebuff,
//! Discord, Cursor, VS Code, or CLI OAuth flows) from leaking URLs into the host's
//! already-running, signed-in Chrome / Edge / Brave / Firefox profile.
//!
//! How it works (zero kernel drivers, zero host registry mutations):
//! 1. **Layer 1 (`install_browser_shims`):** Writes a per-instance `azez-browser.cmd`
//!    wrapper into `<vault>\bin\` and exposes it via `BROWSER` so CLI / Node / Python
//!    tools launch an isolated signed-out browser directly.
//! 2. **Layer 2 (`BrowserIsolationGuard`):** Attaches a `THREAD_PRIORITY_HIGHEST`
//!    Win32 I/O Completion Port (`JOB_OBJECT_MSG_NEW_PROCESS`) to the session's
//!    `SandboxJob`. Whenever a child process spawns a known browser executable
//!    (`chrome.exe`, `msedge.exe`, `brave.exe`, `vivaldi.exe`, `opera.exe`,
//!    `firefox.exe`) WITHOUT `--type=` (subprocess) and WITHOUT `--user-data-dir`
//!    (e.g. via Win32 `ShellExecuteExW` / Electron `shell.openExternal`), the guard:
//!    - Immediately suspends the process (`NtSuspendProcess`) before `chrome.dll`
//!      can contact the host browser's `ProcessSingleton`.
//!    - Reads its exact command line (`NtQueryInformationProcess(ProcessCommandLineInformation)`).
//!    - Terminates the un-isolated browser process while still suspended.
//!    - Re-launches the exact same browser binary inside the same Job Object with
//!      `--user-data-dir="<vault>\BrowserData" --no-first-run --no-default-browser-check --new-window`
//!      (plus the instance's proxy flags, if any) and the original URL.

use crate::audit::{AuditEventKind, AuditLog};
use crate::error::{AzezError, Result};
use crate::vfs::EphemeralVfs;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};
use tracing::{debug, info, warn};
use windows::core::{s, w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, UNICODE_STRING};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, JobObjectAssociateCompletionPortInformation, SetInformationJobObject,
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Threading::{
    CreateProcessW, GetCurrentThread, OpenProcess, QueryFullProcessImageNameW, ResumeThread,
    SetThreadPriority, TerminateProcess, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, INFINITE,
    PROCESS_INFORMATION, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, STARTUPINFOW, THREAD_PRIORITY_HIGHEST,
};
use windows::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, PostQueuedCompletionStatus,
};

/// `JOB_OBJECT_MSG_NEW_PROCESS` from `WinNT.h`.
const JOB_OBJECT_MSG_NEW_PROCESS: u32 = 6;
/// `ProcessCommandLineInformation` (`PROCESSINFOCLASS = 60`, Windows 8.1+).
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
/// Completion key identifying Job Object notifications.
const JOB_COMPLETION_KEY: usize = 0xA2E2_0001;
/// Completion key telling the IOCP worker thread to exit cleanly.
const SHUTDOWN_COMPLETION_KEY: usize = 0xA2E2_FFFF;

type NtSuspendResumeFn = unsafe extern "system" fn(HANDLE) -> i32;
type NtQueryInformationProcessFn =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BrowserKind {
    Chromium,
    Firefox,
}

fn classify_browser_exe(image_path: &Path) -> Option<BrowserKind> {
    let name = image_path.file_name()?.to_str()?.to_ascii_lowercase();
    match name.as_str() {
        "chrome.exe" | "msedge.exe" | "brave.exe" | "vivaldi.exe" | "opera.exe"
        | "chromium.exe" => Some(BrowserKind::Chromium),
        "firefox.exe" | "librewolf.exe" | "waterfox.exe" => Some(BrowserKind::Firefox),
        _ => None,
    }
}

/// Returns `true` if `cmdline` is either a browser internal subprocess (`--type=...`)
/// or already carries an explicit isolated profile flag (`--user-data-dir` / `-profile`).
pub fn is_already_isolated_or_subprocess(cmdline: &str, is_firefox: bool) -> bool {
    let lower = cmdline.to_ascii_lowercase();
    if is_firefox {
        lower.contains("-contentproc")
            || lower.contains(" -profile ")
            || lower.contains(" --profile ")
            || lower.contains("--profile=")
    } else {
        lower.contains("--type=") || lower.contains("--user-data-dir")
    }
}

/// Extracts the target URL(s) / positional arguments from a raw Windows browser
/// command line, stripping `argv[0]` and handling Chrome/Edge's `--single-argument`.
pub fn extract_browser_target_args(cmdline: &str) -> Vec<String> {
    let trimmed = cmdline.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    // Strip argv[0] (either `"C:\Path With Spaces\chrome.exe"` or `C:\...\chrome.exe`).
    let rest = if let Some(after_open) = trimmed.strip_prefix('"') {
        match after_open.find('"') {
            Some(end_q) => after_open[end_q + 1..].trim_start(),
            None => "",
        }
    } else {
        match trimmed.find(char::is_whitespace) {
            Some(ws) => trimmed[ws..].trim_start(),
            None => "",
        }
    };

    if rest.is_empty() {
        return Vec::new();
    }

    // Windows `ChromeHTML` / `MSEdgeHTM` protocol handlers pass:
    // `"C:\...\chrome.exe" --single-argument https://example.com/auth?a=1&b=2`
    // Everything after `--single-argument ` is one literal URL argument.
    let rest_lower = rest.to_ascii_lowercase();
    if let Some(pos) = rest_lower.find("--single-argument") {
        let after = rest[pos + "--single-argument".len()..].trim();
        let unquoted = after.trim_matches('"').trim();
        if !unquoted.is_empty() {
            return vec![unquoted.to_string()];
        }
        return Vec::new();
    }

    // Otherwise split shell-style arguments, skipping bare `--` / `--new-window` / `--source-shortcut-*`.
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in rest.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        out.push(current);
    }

    out.into_iter()
        .filter(|a| {
            let l = a.to_ascii_lowercase();
            l != "--"
                && !l.starts_with("--source-shortcut-")
                && !l.starts_with("--profile-directory")
        })
        .collect()
}

/// Builds the isolated command line for re-launching an intercepted browser inside the
/// instance's own signed-out `BrowserData` directory.
pub fn build_isolated_browser_cmdline(
    browser_exe: &Path,
    browser_data_dir: &Path,
    is_firefox: bool,
    proxy_url: Option<&str>,
    target_args: &[String],
) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push(quote_win_arg(&browser_exe.to_string_lossy()));

    if is_firefox {
        let ff_dir = browser_data_dir.join("firefox");
        let _ = std::fs::create_dir_all(&ff_dir);
        parts.push("-no-remote".to_string());
        parts.push("-profile".to_string());
        parts.push(quote_win_arg(&ff_dir.to_string_lossy()));
    } else {
        parts.push(quote_win_arg(&format!(
            "--user-data-dir={}",
            browser_data_dir.display()
        )));
        parts.push("--no-first-run".to_string());
        parts.push("--no-default-browser-check".to_string());
        parts.push("--new-window".to_string());
        if let Some(proxy) = proxy_url {
            let p = proxy.trim();
            if !p.is_empty() {
                parts.push(quote_win_arg(&format!("--proxy-server={p}")));
                parts.push(quote_win_arg(
                    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost",
                ));
            }
        }
    }

    for arg in target_args {
        parts.push(quote_win_arg(arg));
    }

    parts.join(" ")
}

fn quote_win_arg(arg: &str) -> String {
    if arg.is_empty() || arg.contains([' ', '\t', '"']) {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

/// Detects the preferred installed Chromium browser on the host for `BROWSER` env shims.
pub fn detect_host_browser_exe() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    for env_key in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
        if let Ok(root) = std::env::var(env_key) {
            let p = PathBuf::from(root);
            candidates.push(p.join(r"Google\Chrome\Application\chrome.exe"));
            candidates.push(p.join(r"Microsoft\Edge\Application\msedge.exe"));
            candidates.push(p.join(r"BraveSoftware\Brave-Browser\Application\brave.exe"));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Installs Layer-1 per-instance browser shims under `<vfs_root>\bin\azez-browser.cmd`
/// and populates `BROWSER` in `extra_env` so CLI / Node / Python OAuth flows open a
/// signed-out isolated browser automatically.
pub fn install_browser_shims(
    vfs_root: &Path,
    proxy_url: Option<&str>,
    extra_env: &mut BTreeMap<String, String>,
) {
    let browser_data_dir = vfs_root.join("BrowserData");
    let _ = std::fs::create_dir_all(&browser_data_dir);

    let Some(browser_exe) = detect_host_browser_exe() else {
        return;
    };

    let bin_dir = vfs_root.join("bin");
    if std::fs::create_dir_all(&bin_dir).is_err() {
        return;
    }

    let mut proxy_flags = String::new();
    if let Some(p) = proxy_url {
        let p = p.trim();
        if !p.is_empty() {
            proxy_flags = format!(
                " --proxy-server=\"{p}\" --host-resolver-rules=\"MAP * ~NOTFOUND , EXCLUDE localhost\""
            );
        }
    }

    let shim_body = format!(
        "@echo off\r\n\"{}\" --user-data-dir=\"{}\" --no-first-run --no-default-browser-check --new-window{} %*\r\n",
        browser_exe.display(),
        browser_data_dir.display(),
        proxy_flags
    );

    let shim_path = bin_dir.join("azez-browser.cmd");
    if std::fs::write(&shim_path, &shim_body).is_ok() {
        extra_env
            .entry("BROWSER".to_string())
            .or_insert_with(|| shim_path.to_string_lossy().to_string());
    }
}

/// Active Win32 Job Object IOCP watcher that intercepts any un-isolated browser launch
/// inside a sandboxed/cloned instance and transparently redirects it to an isolated
/// signed-out browser profile under `<vfs_root>\BrowserData`.
pub struct BrowserIsolationGuard {
    iocp_raw: isize,
    worker: Option<JoinHandle<()>>,
}

impl BrowserIsolationGuard {
    /// Attaches an I/O Completion Port to `job_handle` and starts a high-priority
    /// watcher thread that isolates any child browser spawns.
    pub fn attach(
        job_handle: HANDLE,
        vfs_root: PathBuf,
        env_map: BTreeMap<String, String>,
        audit: AuditLog,
    ) -> Result<Self> {
        let browser_data_dir = vfs_root.join("BrowserData");
        let _ = std::fs::create_dir_all(&browser_data_dir);

        let proxy_url = env_map
            .get("ALL_PROXY")
            .or_else(|| env_map.get("HTTPS_PROXY"))
            .or_else(|| env_map.get("HTTP_PROXY"))
            .cloned()
            .filter(|s| !s.trim().is_empty());

        // SAFETY: Creating a standalone I/O completion port with INVALID_HANDLE_VALUE is documented Win32.
        let iocp = unsafe {
            CreateIoCompletionPort(INVALID_HANDLE_VALUE, None, 0, 1).map_err(|e| {
                AzezError::Win32 {
                    context: "CreateIoCompletionPort(BrowserIsolationGuard)",
                    source: e,
                }
            })?
        };

        let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: JOB_COMPLETION_KEY as *mut c_void,
            CompletionPort: iocp,
        };

        // SAFETY: `job_handle` is a live Job Object and `assoc` matches `JobObjectAssociateCompletionPortInformation`.
        if let Err(e) = unsafe {
            SetInformationJobObject(
                job_handle,
                JobObjectAssociateCompletionPortInformation,
                (&assoc as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT).cast(),
                size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
            )
        } {
            unsafe {
                let _ = CloseHandle(iocp);
            }
            return Err(AzezError::Win32 {
                context: "SetInformationJobObject(AssociateCompletionPort)",
                source: e,
            });
        }

        let iocp_raw = iocp.0 as isize;
        let job_raw = job_handle.0 as isize;

        let worker = thread::Builder::new()
            .name("azez-browser-guard".to_string())
            .spawn(move || {
                // Elevate priority so we suspend un-isolated browser spawns in <0.5ms
                // before `chrome.dll` can reach the host Chrome ProcessSingleton.
                // SAFETY: `GetCurrentThread()` returns a valid pseudo-handle for this worker thread.
                unsafe {
                    let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
                }

                let iocp_h = HANDLE(iocp_raw as *mut c_void);
                let job_h = HANDLE(job_raw as *mut c_void);

                loop {
                    let mut msg_id: u32 = 0;
                    let mut comp_key: usize = 0;
                    let mut overlapped: *mut windows::Win32::System::IO::OVERLAPPED =
                        std::ptr::null_mut();

                    // SAFETY: `iocp_h` stays valid until this thread exits (closed in Drop after join).
                    let ok = unsafe {
                        GetQueuedCompletionStatus(
                            iocp_h,
                            &mut msg_id,
                            &mut comp_key,
                            &mut overlapped,
                            INFINITE,
                        )
                    };

                    if ok.is_err() || comp_key == SHUTDOWN_COMPLETION_KEY {
                        break;
                    }

                    if comp_key == JOB_COMPLETION_KEY && msg_id == JOB_OBJECT_MSG_NEW_PROCESS {
                        let pid = overlapped as usize as u32;
                        if pid != 0 {
                            handle_new_job_process(
                                pid,
                                job_h,
                                &browser_data_dir,
                                proxy_url.as_deref(),
                                &env_map,
                                &audit,
                            );
                        }
                    }
                }
            })
            .map_err(|e| {
                unsafe {
                    let _ = CloseHandle(iocp);
                }
                AzezError::Io(e)
            })?;

        Ok(Self {
            iocp_raw,
            worker: Some(worker),
        })
    }
}

impl Drop for BrowserIsolationGuard {
    fn drop(&mut self) {
        let iocp_h = HANDLE(self.iocp_raw as *mut c_void);
        // SAFETY: Posting shutdown key wakes `GetQueuedCompletionStatus` cleanly before joining.
        unsafe {
            let _ = PostQueuedCompletionStatus(iocp_h, 0, SHUTDOWN_COMPLETION_KEY, None);
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        // SAFETY: Worker thread has exited, so no remaining readers of `iocp_h`.
        unsafe {
            let _ = CloseHandle(iocp_h);
        }
    }
}

fn handle_new_job_process(
    pid: u32,
    job_handle: HANDLE,
    browser_data_dir: &Path,
    proxy_url: Option<&str>,
    env_map: &BTreeMap<String, String>,
    audit: &AuditLog,
) {
    // SAFETY: Standard Win32 `OpenProcess` on a child PID inside our own Job Object.
    let Ok(proc_h) = (unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME,
            false,
            pid,
        )
    }) else {
        return;
    };

    let image_path = match query_process_image_path(proc_h) {
        Some(p) => p,
        None => {
            unsafe {
                let _ = CloseHandle(proc_h);
            }
            return;
        }
    };

    let Some(kind) = classify_browser_exe(&image_path) else {
        unsafe {
            let _ = CloseHandle(proc_h);
        }
        return;
    };

    // Suspend IMMEDIATELY before `chrome.dll` loads and contacts the host browser singleton!
    let suspended = nt_suspend_process(proc_h);

    let cmdline = query_process_command_line(proc_h).unwrap_or_default();
    let is_firefox = kind == BrowserKind::Firefox;

    if is_already_isolated_or_subprocess(&cmdline, is_firefox) {
        if suspended {
            nt_resume_process(proc_h);
        }
        unsafe {
            let _ = CloseHandle(proc_h);
        }
        return;
    }

    // Un-isolated top-level browser launch detected (e.g. from `ShellExecuteExW` / OAuth)!
    // Terminate it while still suspended so it NEVER forwards the URL to the host's signed-in Chrome.
    // SAFETY: `proc_h` has `PROCESS_TERMINATE`.
    unsafe {
        let _ = TerminateProcess(proc_h, 0);
        let _ = CloseHandle(proc_h);
    }

    let target_args = extract_browser_target_args(&cmdline);
    let isolated_cmdline = build_isolated_browser_cmdline(
        &image_path,
        browser_data_dir,
        is_firefox,
        proxy_url,
        &target_args,
    );

    info!(
        intercepted_pid = pid,
        browser = %image_path.display(),
        profile = %browser_data_dir.display(),
        "Intercepted un-isolated browser launch; redirecting to isolated signed-out profile"
    );
    audit.push(
        AuditEventKind::System,
        Some(browser_data_dir.to_string_lossy().to_string()),
        format!(
            "Browser Isolation Guard: redirected {} (PID {pid}) into isolated signed-out profile",
            image_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("browser")
        ),
    );

    if let Err(err) =
        spawn_isolated_browser_in_job(&image_path, &isolated_cmdline, env_map, job_handle)
    {
        warn!(%err, "Failed to re-launch isolated browser after intercept");
    }
}

fn query_process_image_path(proc_h: HANDLE) -> Option<PathBuf> {
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` is a valid writable UTF-16 buffer of length `len`.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            proc_h,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok()
    };
    if ok && len > 0 {
        Some(PathBuf::from(String::from_utf16_lossy(
            &buf[..len as usize],
        )))
    } else {
        None
    }
}

fn query_process_command_line(proc_h: HANDLE) -> Option<String> {
    // SAFETY: `ntdll.dll` is always loaded in every Win32 process; `NtQueryInformationProcess`
    // with `ProcessCommandLineInformation (60)` is standard on Windows 8.1/10/11.
    unsafe {
        let ntdll = GetModuleHandleW(w!("ntdll.dll")).ok()?;
        let sym = GetProcAddress(ntdll, s!("NtQueryInformationProcess"))?;
        let query_fn: NtQueryInformationProcessFn = std::mem::transmute(sym);

        let mut needed: u32 = 4096;
        let mut buf = vec![0u8; needed as usize];
        let mut status = query_fn(
            proc_h,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut needed,
        );
        // Retry once if buffer was too small (STATUS_INFO_LENGTH_MISMATCH / STATUS_BUFFER_OVERFLOW)
        if status < 0 && needed as usize > buf.len() && needed <= 65536 {
            buf.resize(needed as usize, 0);
            status = query_fn(
                proc_h,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut needed,
            );
        }
        if status < 0 || buf.len() < size_of::<UNICODE_STRING>() {
            return None;
        }
        let ustr = &*(buf.as_ptr().cast::<UNICODE_STRING>());
        if ustr.Buffer.is_null() || ustr.Length == 0 {
            return Some(String::new());
        }
        let u16_len = (ustr.Length / 2) as usize;
        let slice = std::slice::from_raw_parts(ustr.Buffer.0, u16_len);
        Some(String::from_utf16_lossy(slice))
    }
}

fn nt_suspend_process(proc_h: HANDLE) -> bool {
    // SAFETY: `ntdll.dll` is always loaded; `NtSuspendProcess` requires `PROCESS_SUSPEND_RESUME`.
    unsafe {
        let Ok(ntdll) = GetModuleHandleW(w!("ntdll.dll")) else {
            return false;
        };
        let Some(sym) = GetProcAddress(ntdll, s!("NtSuspendProcess")) else {
            return false;
        };
        let f: NtSuspendResumeFn = std::mem::transmute(sym);
        f(proc_h) >= 0
    }
}

fn nt_resume_process(proc_h: HANDLE) {
    // SAFETY: `ntdll.dll` is always loaded; `NtResumeProcess` requires `PROCESS_SUSPEND_RESUME`.
    unsafe {
        let Ok(ntdll) = GetModuleHandleW(w!("ntdll.dll")) else {
            return;
        };
        let Some(sym) = GetProcAddress(ntdll, s!("NtResumeProcess")) else {
            return;
        };
        let f: NtSuspendResumeFn = std::mem::transmute(sym);
        let _ = f(proc_h);
    }
}

fn spawn_isolated_browser_in_job(
    browser_exe: &Path,
    cmdline: &str,
    env_map: &BTreeMap<String, String>,
    job_handle: HANDLE,
) -> Result<u32> {
    let app_w: Vec<u16> = browser_exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut cmd_w: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
    let env_block = EphemeralVfs::encode_win32_env_block(env_map);

    let si = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();

    // SAFETY: All UTF-16 buffers (`app_w`, `cmd_w`, `env_block`) remain alive across `CreateProcessW`.
    unsafe {
        CreateProcessW(
            PCWSTR(app_w.as_ptr()),
            PWSTR(cmd_w.as_mut_ptr()),
            None,
            None,
            false,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            Some(env_block.as_ptr().cast()),
            None,
            &si,
            &mut pi,
        )
        .map_err(|e| AzezError::Win32 {
            context: "CreateProcessW(IsolatedBrowser)",
            source: e,
        })?;

        if let Err(err) = AssignProcessToJobObject(job_handle, pi.hProcess) {
            debug!(
                ?err,
                "AssignProcessToJobObject(IsolatedBrowser) returned error"
            );
        }
        ResumeThread(pi.hThread);
        let pid = pi.dwProcessId;
        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
        Ok(pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_isolated_and_subprocess_command_lines() {
        assert!(is_already_isolated_or_subprocess(
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --type=renderer --lang=en-US"#,
            false
        ));
        assert!(is_already_isolated_or_subprocess(
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --user-data-dir="C:\vault\BrowserData" https://example.com"#,
            false
        ));
        assert!(!is_already_isolated_or_subprocess(
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --single-argument https://freebuff.com/login?code=123"#,
            false
        ));
        assert!(!is_already_isolated_or_subprocess(
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" "https://example.com""#,
            false
        ));
    }

    #[test]
    fn extracts_single_argument_and_standard_urls() {
        let args = extract_browser_target_args(
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --single-argument https://auth.example.com/login?a=1&b=2"#,
        );
        assert_eq!(args, vec!["https://auth.example.com/login?a=1&b=2"]);

        let args2 = extract_browser_target_args(
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" -- "https://example.com/oauth""#,
        );
        assert_eq!(args2, vec!["https://example.com/oauth"]);
    }

    #[test]
    fn builds_isolated_chromium_command_line_with_proxy() {
        let cmd = build_isolated_browser_cmdline(
            Path::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            Path::new(r"C:\Vault\Agent_4\BrowserData"),
            false,
            Some("socks5://127.0.0.1:1080"),
            &["https://freebuff.com/login".to_string()],
        );
        assert!(cmd.contains("--user-data-dir=C:\\Vault\\Agent_4\\BrowserData"));
        assert!(cmd.contains("--no-first-run"));
        assert!(cmd.contains("--no-default-browser-check"));
        assert!(cmd.contains("--new-window"));
        assert!(cmd.contains("--proxy-server=socks5://127.0.0.1:1080"));
        assert!(cmd.contains("https://freebuff.com/login"));
    }
}
