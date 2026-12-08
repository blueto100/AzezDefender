//! Settings-Grade Windows Installed Applications Discovery for AzezDefender.
//!
//! Queries authoritative Windows Registry Uninstall keys (`HKLM`, `WOW6432Node`, `HKCU`),
//! `App Paths`, `%LOCALAPPDATA%\Programs`, and Start Menu `.lnk` shortcuts (`IShellLinkW`),
//! filters out system components, hotfixes, uninstallers, and background utilities,
//! deduplicates by canonical `.exe` path, and pins high-value sandboxable apps to the top.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;
use windows::core::{Interface, HSTRING, PCWSTR};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED, STGM_READ,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

/// An indexed executable discovered on the user's Windows PC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexedApp {
    pub name: String,
    pub path: PathBuf,
    /// Pinned to the top ("Recommended"): AI agents, browsers, IDEs, and multi-account desktop apps.
    #[serde(default)]
    pub recommended: bool,
    /// True for background utilities, archivers, runtimes, or SDK tools (hidden by default in UI).
    #[serde(default)]
    pub is_utility: bool,
}

/// Metadata extracted from a Windows Uninstall registry subkey for filtering.
#[derive(Debug, Clone, Default)]
pub struct UninstallEntryMeta {
    pub display_name: String,
    pub system_component: u32,
    pub parent_key_name: Option<String>,
    pub release_type: Option<String>,
}

/// Returns `true` if a Windows Uninstall registry entry should be skipped immediately.
pub fn should_skip_uninstall_entry(meta: &UninstallEntryMeta) -> bool {
    if meta.display_name.trim().is_empty() {
        return true;
    }
    if meta.system_component == 1 {
        return true;
    }
    if meta
        .parent_key_name
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(ref rt) = meta.release_type {
        let lower = rt.trim().to_lowercase();
        if matches!(lower.as_str(), "update" | "hotfix" | "security update") {
            return true;
        }
    }
    false
}

/// Scans authoritative Windows Registry Uninstall keys, `App Paths`, `%LOCALAPPDATA%\Programs`,
/// Start Menu `.lnk` shortcuts, and PATH CLIs to produce a clean, priority-sorted, deduplicated
/// list of launchable applications.
pub fn scan_installed_apps() -> Vec<IndexedApp> {
    let mut by_canon: BTreeMap<String, IndexedApp> = BTreeMap::new();

    // 1. Authoritative Registry Uninstall keys (HKLM, WOW6432Node, HKCU)
    let uninstall_roots = [
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ];
    for (root, subkey) in uninstall_roots {
        scan_uninstall_hive(root, subkey, &mut by_canon);
    }

    // 2. Registry `App Paths` (clean authoritative exe mapping for browsers, IDEs, etc.)
    let app_paths_roots = [
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        ),
    ];
    for (root, subkey) in app_paths_roots {
        scan_app_paths_hive(root, subkey, &mut by_canon);
    }

    // 3. Start Menu `.lnk` shortcuts (fills in clean display names for user-installed apps)
    scan_start_menu_shortcuts(&mut by_canon);

    // 4. `%LOCALAPPDATA%\Programs` (VS Code, Cursor, Python, Discord, Claude, etc.)
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let programs = PathBuf::from(local).join("Programs");
        if programs.exists() {
            for entry in WalkDir::new(&programs).max_depth(2).into_iter().flatten() {
                if !entry.file_type().is_file() {
                    continue;
                }
                let p = entry.path();
                if is_launchable_exe_path(p) {
                    let name = p
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("App")
                        .to_string();
                    insert_candidate(&mut by_canon, name, p.to_path_buf());
                }
            }
        }
    }

    // 5. High-value AI & developer CLIs on PATH (`claude`, `codex`, `agy`, `ollama`, `python`, `node`, `pwsh`)
    for (display, bin) in [
        ("Claude Code", "claude.exe"),
        ("Codex CLI", "codex.exe"),
        ("Antigravity CLI (agy)", "agy.exe"),
        ("Ollama", "ollama.exe"),
        ("Python", "python.exe"),
        ("Node.js", "node.exe"),
        ("PowerShell 7", "pwsh.exe"),
    ] {
        if let Some(found) = find_on_path(bin) {
            insert_candidate(&mut by_canon, display.to_string(), found);
        }
    }

    let mut apps: Vec<IndexedApp> = by_canon.into_values().collect();
    apps.sort_by(|a, b| {
        b.recommended
            .cmp(&a.recommended)
            .then(a.is_utility.cmp(&b.is_utility))
            .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    apps
}

fn insert_candidate(by_canon: &mut BTreeMap<String, IndexedApp>, name: String, path: PathBuf) {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    if is_hard_excluded(&name) || is_hard_excluded(&stem) {
        return;
    }
    if !is_launchable_exe_path(&path) {
        return;
    }
    let canon = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    let key = canon.to_string_lossy().to_lowercase();

    let recommended = is_recommended_app(&name, &stem);
    let is_utility = !recommended && (is_utility_pattern(&name) || is_utility_pattern(&stem));

    by_canon
        .entry(key)
        .and_modify(|existing| {
            // Prefer a cleaner human-readable display name over a raw filename stem
            if existing.name.eq_ignore_ascii_case(&stem) && !name.eq_ignore_ascii_case(&stem) {
                existing.name = name.clone();
            }
            existing.recommended |= recommended;
            if existing.recommended {
                existing.is_utility = false;
            }
        })
        .or_insert(IndexedApp {
            name,
            path,
            recommended,
            is_utility,
        });
}

fn scan_uninstall_hive(root: HKEY, subkey: &str, out: &mut BTreeMap<String, IndexedApp>) {
    let h_sub = HSTRING::from(subkey);
    let mut parent = HKEY::default();
    // SAFETY: `RegOpenKeyExW` opens a read-only registry handle; closed before returning.
    let ok =
        unsafe { RegOpenKeyExW(root, PCWSTR(h_sub.as_ptr()), 0, KEY_READ, &mut parent).is_ok() };
    if !ok {
        return;
    }

    let mut idx = 0u32;
    let mut name_buf = [0u16; 256];
    loop {
        let mut len = name_buf.len() as u32;
        // SAFETY: `parent` is an open registry key; `name_buf` is valid mutable UTF-16 memory.
        let status = unsafe {
            RegEnumKeyExW(
                parent,
                idx,
                windows::core::PWSTR(name_buf.as_mut_ptr()),
                &mut len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            )
        };
        if status.is_err() {
            break;
        }
        idx += 1;
        let child_name = String::from_utf16_lossy(&name_buf[..len as usize]);
        let h_child = HSTRING::from(&child_name);
        let mut child_key = HKEY::default();
        // SAFETY: `parent` is valid; `child_key` is closed at the end of this iteration.
        if unsafe {
            RegOpenKeyExW(
                parent,
                PCWSTR(h_child.as_ptr()),
                0,
                KEY_READ,
                &mut child_key,
            )
            .is_ok()
        } {
            let meta = UninstallEntryMeta {
                display_name: reg_read_string(child_key, "DisplayName").unwrap_or_default(),
                system_component: reg_read_dword(child_key, "SystemComponent").unwrap_or(0),
                parent_key_name: reg_read_string(child_key, "ParentKeyName"),
                release_type: reg_read_string(child_key, "ReleaseType"),
            };

            if !should_skip_uninstall_entry(&meta) {
                let exe = reg_read_string(child_key, "DisplayIcon")
                    .and_then(|raw| parse_exe_from_icon_string(&raw))
                    .or_else(|| {
                        reg_read_string(child_key, "InstallLocation")
                            .and_then(|loc| find_primary_exe_in_dir(Path::new(&loc)))
                    });
                if let Some(exe_path) = exe {
                    insert_candidate(out, meta.display_name, exe_path);
                }
            }
            // SAFETY: `child_key` was opened above.
            unsafe {
                let _ = RegCloseKey(child_key);
            }
        }
    }

    // SAFETY: `parent` was opened above.
    unsafe {
        let _ = RegCloseKey(parent);
    }
}

fn scan_app_paths_hive(root: HKEY, subkey: &str, out: &mut BTreeMap<String, IndexedApp>) {
    let h_sub = HSTRING::from(subkey);
    let mut parent = HKEY::default();
    // SAFETY: Read-only registry enumeration; handle closed before return.
    if unsafe { RegOpenKeyExW(root, PCWSTR(h_sub.as_ptr()), 0, KEY_READ, &mut parent).is_err() } {
        return;
    }

    let mut idx = 0u32;
    let mut name_buf = [0u16; 256];
    loop {
        let mut len = name_buf.len() as u32;
        // SAFETY: `parent` is valid; `name_buf` is valid mutable UTF-16 memory.
        let status = unsafe {
            RegEnumKeyExW(
                parent,
                idx,
                windows::core::PWSTR(name_buf.as_mut_ptr()),
                &mut len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            )
        };
        if status.is_err() {
            break;
        }
        idx += 1;
        let child_name = String::from_utf16_lossy(&name_buf[..len as usize]);
        let h_child = HSTRING::from(&child_name);
        let mut child_key = HKEY::default();
        // SAFETY: `child_key` is closed immediately after querying default value.
        if unsafe {
            RegOpenKeyExW(
                parent,
                PCWSTR(h_child.as_ptr()),
                0,
                KEY_READ,
                &mut child_key,
            )
            .is_ok()
        } {
            if let Some(raw_path) = reg_read_string(child_key, "") {
                if let Some(exe_path) = parse_exe_from_icon_string(&raw_path) {
                    let display = friendly_name_for_exe(&exe_path);
                    insert_candidate(out, display, exe_path);
                }
            }
            unsafe {
                let _ = RegCloseKey(child_key);
            }
        }
    }

    // SAFETY: `parent` was opened above.
    unsafe {
        let _ = RegCloseKey(parent);
    }
}

fn scan_start_menu_shortcuts(out: &mut BTreeMap<String, IndexedApp>) {
    let mut start_dirs = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        start_dirs.push(PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Ok(progdata) = std::env::var("PROGRAMDATA") {
        start_dirs.push(PathBuf::from(progdata).join(r"Microsoft\Windows\Start Menu\Programs"));
    }

    // SAFETY: COM apartment initialized and balanced with `CoUninitialize` if `CoInitializeEx` succeeded.
    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let needs_uninit = hr.is_ok();
        for dir in &start_dirs {
            if !dir.exists() {
                continue;
            }
            for entry in WalkDir::new(dir).max_depth(3).into_iter().flatten() {
                if !entry.file_type().is_file() {
                    continue;
                }
                let p = entry.path();
                if !p
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("lnk"))
                    .unwrap_or(false)
                {
                    continue;
                }
                if let Some(target) = resolve_lnk_target(p) {
                    let name = p
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("App")
                        .to_string();
                    insert_candidate(out, name, target);
                }
            }
        }
        if needs_uninit {
            CoUninitialize();
        }
    }
}

fn reg_read_string(hkey: HKEY, value_name: &str) -> Option<String> {
    let h_name = HSTRING::from(value_name);
    let name_ptr = if value_name.is_empty() {
        PCWSTR::null()
    } else {
        PCWSTR(h_name.as_ptr())
    };
    let mut val_type = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    // SAFETY: First `RegQueryValueExW` call queries required byte size.
    if unsafe {
        RegQueryValueExW(
            hkey,
            name_ptr,
            None,
            Some(&mut val_type),
            None,
            Some(&mut size),
        )
        .is_err()
    } || size == 0
    {
        return None;
    }
    if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is sized to `size` bytes returned by `RegQueryValueExW`.
    if unsafe {
        RegQueryValueExW(
            hkey,
            name_ptr,
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
        .is_err()
    } {
        return None;
    }
    let u16s: Vec<u16> = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16_lossy(&u16s)
        .trim_end_matches('\0')
        .trim()
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn reg_read_dword(hkey: HKEY, value_name: &str) -> Option<u32> {
    let h_name = HSTRING::from(value_name);
    let mut val_type = REG_VALUE_TYPE::default();
    let mut val = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: `val` is a 4-byte aligned `u32` buffer matching `size`.
    if unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(h_name.as_ptr()),
            None,
            Some(&mut val_type),
            Some((&mut val as *mut u32).cast()),
            Some(&mut size),
        )
        .is_ok()
    } && val_type == REG_DWORD
    {
        Some(val)
    } else {
        None
    }
}

/// Extracts a clean `.exe` path from a Registry `DisplayIcon` or `App Paths` string
/// (e.g., `"C:\Program Files\App\app.exe",0` -> `C:\Program Files\App\app.exe`).
pub fn parse_exe_from_icon_string(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip trailing icon index `,0` or `,-101`
    let without_idx = if let Some(comma) = trimmed.rfind(',') {
        let after = trimmed[comma + 1..].trim();
        if after
            .strip_prefix('-')
            .unwrap_or(after)
            .chars()
            .all(|c| c.is_ascii_digit())
            && !after.is_empty()
        {
            trimmed[..comma].trim()
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let unquoted = without_idx.trim_matches('"').trim();
    let p = PathBuf::from(unquoted);
    if p.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("exe"))
        .unwrap_or(false)
    {
        Some(p)
    } else {
        None
    }
}

fn find_primary_exe_in_dir(dir: &Path) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    for entry in WalkDir::new(dir).max_depth(1).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if is_launchable_exe_path(p) {
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if !is_hard_excluded(stem) && !is_utility_pattern(stem) {
                return Some(p.to_path_buf());
            }
        }
    }
    None
}

fn find_on_path(exe_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(exe_name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn friendly_name_for_exe(path: &Path) -> String {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("App");
    match stem.to_lowercase().as_str() {
        "msedge" => "Microsoft Edge".to_string(),
        "chrome" => "Google Chrome".to_string(),
        "brave" => "Brave Browser".to_string(),
        "firefox" => "Mozilla Firefox".to_string(),
        "code" => "Visual Studio Code".to_string(),
        "pwsh" => "PowerShell 7".to_string(),
        _ => stem.to_string(),
    }
}

fn is_launchable_exe_path(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let is_exe = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("exe"))
        .unwrap_or(false);
    if !is_exe {
        return false;
    }
    let lower = path.to_string_lossy().to_lowercase();
    if lower.contains("\\windows\\system32\\") || lower.contains("\\windows\\syswow64\\") {
        return false;
    }
    true
}

/// Hard-excluded binaries (uninstallers, crash handlers, updaters, setup stubs) — never shown.
pub fn is_hard_excluded(name: &str) -> bool {
    let l = name.to_lowercase();
    const EXCLUDED: &[&str] = &[
        "unins000",
        "unins",
        "uninstall",
        "setup",
        "updater",
        "crashpad",
        "crashhandler",
        "squirrel",
        "createdump",
        "notification_helper",
        "chrome_proxy",
        "chrome_pwa_launcher",
        "elevation_service",
        "maintenance",
        "repair",
    ];
    EXCLUDED.iter().any(|n| l.contains(n))
}

/// Background utilities, archivers, drivers, runtimes, and SDKs — hidden by default unless
/// the user enables "Show system & utility tools".
pub fn is_utility_pattern(name: &str) -> bool {
    let l = name.to_lowercase();
    const UTILITIES: &[&str] = &[
        "7-zip",
        "7zfm",
        "7zg",
        "winrar",
        "update",
        "helper",
        "redistributable",
        "vcredist",
        "vc_redist",
        "dotnet",
        ".net ",
        "sdk",
        "driver",
        "vulkan",
        "directx",
        "onedrive",
        "edgewebview",
        "webview2",
        "elevat",
    ];
    UTILITIES.iter().any(|u| l.contains(u))
}

/// High-value sandboxable apps pinned to the top ("Recommended").
pub fn is_recommended_app(name: &str, exe_stem: &str) -> bool {
    let nl = name.to_lowercase();
    let sl = exe_stem.to_lowercase();
    const REC_STEMS: &[&str] = &[
        "claude", "codex", "agy", "ollama", "msedge", "chrome", "brave", "firefox", "code",
        "cursor", "python", "node", "pwsh", "discord", "slack", "telegram", "steam", "spotify",
    ];
    if REC_STEMS.iter().any(|&s| sl == s) {
        return true;
    }
    const REC_NAMES: &[&str] = &[
        "claude",
        "codex",
        "antigravity",
        "ollama",
        "microsoft edge",
        "google chrome",
        "brave",
        "firefox",
        "visual studio code",
        "cursor",
        "discord",
        "slack",
        "telegram",
        "steam",
        "spotify",
    ];
    REC_NAMES.iter().any(|&n| nl.contains(n))
}

unsafe fn resolve_lnk_target(lnk_path: &Path) -> Option<PathBuf> {
    let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
    let persist: IPersistFile = link.cast().ok()?;
    let h_lnk = HSTRING::from(lnk_path.as_os_str());
    persist.Load(PCWSTR(h_lnk.as_ptr()), STGM_READ).ok()?;

    let mut buf = [0u16; 512];
    link.GetPath(&mut buf, std::ptr::null_mut(), 0).ok()?;
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    if end == 0 {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..end])))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_out_uninstallers_utilities_and_system_components() {
        // Hard-excluded uninstallers and crash helpers
        assert!(is_hard_excluded("unins000"));
        assert!(is_hard_excluded("unins000.exe"));
        assert!(is_hard_excluded("Uninstall Discord"));
        assert!(is_hard_excluded("crashpad_handler"));

        // Utility / noise patterns hidden by default
        assert!(is_utility_pattern("7-Zip 24.08 (x64)"));
        assert!(is_utility_pattern("WinRAR 7.01"));
        assert!(is_utility_pattern("Microsoft Visual C++ Redistributable"));
        assert!(is_utility_pattern("Microsoft Edge WebView2 Runtime"));
        assert!(is_utility_pattern("OneDrive"));
        assert!(is_utility_pattern("Vulkan Runtime Libraries"));

        // SystemComponent=1, ParentKeyName, and Hotfix ReleaseType skipped immediately
        assert!(should_skip_uninstall_entry(&UninstallEntryMeta {
            display_name: "Windows System Service".into(),
            system_component: 1,
            parent_key_name: None,
            release_type: None,
        }));
        assert!(should_skip_uninstall_entry(&UninstallEntryMeta {
            display_name: "KB5031234".into(),
            system_component: 0,
            parent_key_name: Some("OperatingSystem".into()),
            release_type: None,
        }));
        assert!(should_skip_uninstall_entry(&UninstallEntryMeta {
            display_name: "Security Patch".into(),
            system_component: 0,
            parent_key_name: None,
            release_type: Some("Hotfix".into()),
        }));

        // Valid high-value user apps retained and marked Recommended
        assert!(!should_skip_uninstall_entry(&UninstallEntryMeta {
            display_name: "Visual Studio Code".into(),
            system_component: 0,
            parent_key_name: None,
            release_type: None,
        }));
        assert!(!is_hard_excluded("Discord"));
        assert!(!is_utility_pattern("Discord"));
        assert!(is_recommended_app("Discord", "discord"));
        assert!(is_recommended_app("Visual Studio Code", "code"));
        assert!(is_recommended_app("Google Chrome", "chrome"));

        // Icon path parser strips `,0` and quotes
        assert_eq!(
            parse_exe_from_icon_string(r#""C:\Program Files\App\app.exe",0"#),
            Some(PathBuf::from(r"C:\Program Files\App\app.exe"))
        );
    }
}
