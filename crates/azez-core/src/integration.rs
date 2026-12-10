//! Plug-and-Play Windows OS Integration:
//! - 1-Click `.lnk` Desktop Shortcut Generator (Win32 COM `IShellLinkW` + `IPersistFile`)
//! - Per-User Windows Explorer Right-Click Context Menu (`HKCU\Software\Classes\*\shell\AzezDefender`) — zero Admin UAC required!

use crate::error::{AzezError, Result};
use std::path::{Path, PathBuf};
use windows::core::{Interface, HSTRING, PCWSTR};
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SZ,
    REG_VALUE_TYPE,
};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};

/// Options for creating a 1-click `.lnk` Windows shortcut.
#[derive(Debug, Clone)]
pub struct ShortcutSpec {
    pub name: String,
    pub target_exe: PathBuf,
    pub arguments: String,
    pub working_dir: PathBuf,
    pub description: String,
    pub icon_path: Option<PathBuf>,
    pub output_dir: PathBuf,
}

/// Creates a Windows `.lnk` shortcut file via COM `IShellLinkW` + `IPersistFile`.
pub fn create_windows_shortcut(spec: &ShortcutSpec) -> Result<PathBuf> {
    std::fs::create_dir_all(&spec.output_dir)?;
    let file_name = if spec.name.to_lowercase().ends_with(".lnk") {
        spec.name.clone()
    } else {
        format!("{}.lnk", spec.name)
    };
    let lnk_path = spec.output_dir.join(file_name);

    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let needs_uninit = hr.is_ok();

        let res = (|| -> Result<()> {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| AzezError::Win32 {
                    context: "CoCreateInstance(ShellLink)",
                    source: e,
                })?;

            let h_target = HSTRING::from(spec.target_exe.as_os_str());
            let h_args = HSTRING::from(&spec.arguments);
            let h_workdir = HSTRING::from(spec.working_dir.as_os_str());
            let h_desc = HSTRING::from(&spec.description);

            link.SetPath(PCWSTR(h_target.as_ptr()))
                .map_err(|e| AzezError::Win32 {
                    context: "IShellLinkW::SetPath",
                    source: e,
                })?;
            link.SetArguments(PCWSTR(h_args.as_ptr()))
                .map_err(|e| AzezError::Win32 {
                    context: "IShellLinkW::SetArguments",
                    source: e,
                })?;
            link.SetWorkingDirectory(PCWSTR(h_workdir.as_ptr()))
                .map_err(|e| AzezError::Win32 {
                    context: "IShellLinkW::SetWorkingDirectory",
                    source: e,
                })?;
            link.SetDescription(PCWSTR(h_desc.as_ptr()))
                .map_err(|e| AzezError::Win32 {
                    context: "IShellLinkW::SetDescription",
                    source: e,
                })?;

            if let Some(icon) = &spec.icon_path {
                let h_icon = HSTRING::from(icon.as_os_str());
                let _ = link.SetIconLocation(PCWSTR(h_icon.as_ptr()), 0);
            }

            let persist: IPersistFile = link.cast().map_err(|e| AzezError::Win32 {
                context: "IShellLinkW -> IPersistFile",
                source: e,
            })?;
            let h_lnk = HSTRING::from(lnk_path.as_os_str());
            persist
                .Save(PCWSTR(h_lnk.as_ptr()), true)
                .map_err(|e| AzezError::Win32 {
                    context: "IPersistFile::Save",
                    source: e,
                })?;
            Ok(())
        })();

        if needs_uninit {
            CoUninitialize();
        }
        res?;
    }

    Ok(lnk_path)
}

/// Returns the user's real Windows Desktop directory (resolves OneDrive Known Folder Move
/// via `SHGetKnownFolderPath(FOLDERID_Desktop)` so shortcuts always appear on the visible Desktop).
pub fn desktop_dir() -> PathBuf {
    // SAFETY: `SHGetKnownFolderPath` allocates a wide string freed with `CoTaskMemFree`.
    unsafe {
        if let Ok(pwstr) = windows::Win32::UI::Shell::SHGetKnownFolderPath(
            &windows::Win32::UI::Shell::FOLDERID_Desktop,
            windows::Win32::UI::Shell::KNOWN_FOLDER_FLAG(0),
            None,
        ) {
            let text = pwstr.to_string().ok();
            windows::Win32::System::Com::CoTaskMemFree(Some(pwstr.0.cast()));
            if let Some(p) = text.filter(|s| !s.is_empty()) {
                return PathBuf::from(p);
            }
        }
    }
    dirs::desktop_dir().unwrap_or_else(|| PathBuf::from("."))
}

const FILE_SHELL_KEY: &str = r"Software\Classes\*\shell\AzezDefender";
const DIR_SHELL_KEY: &str = r"Software\Classes\Directory\shell\AzezDefender";
const BG_SHELL_KEY: &str = r"Software\Classes\Directory\Background\shell\AzezDefender";
const SPARSE_PACKAGE_NAME: &str = "blueto100.AzezDefender";
const SPARSE_MANIFEST_XML: &str = include_str!("../../../packaging/sparse/AppxManifest.xml");

/// Installs Windows Explorer Right-Click Context Menu entries ("Open Isolated in AzezDefender"):
/// 1. Registers the Windows 11 Sparse MSIX package (`AppxManifest.xml` + `azez_shellext.dll`)
///    pointing `-ExternalLocation` to the binary directory so the verb appears on the FIRST
///    top-level Windows 11 context menu (if `azez_shellext.dll` is present and Developer Mode /
///    package trust permits registration).
/// 2. Always writes clean `HKCU\Software\Classes` fallback entries for `Directory`,
///    `Directory\Background`, and `*` (zero Admin UAC required, works on Windows 10 & classic menus).
pub fn install_context_menu(azez_exe: &Path) -> Result<()> {
    let bin_dir = azez_exe
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let ui_exe = {
        let candidate = bin_dir.join("azez-ui.exe");
        if candidate.exists() {
            candidate
        } else {
            azez_exe.to_path_buf()
        }
    };
    let ui_str = ui_exe.to_string_lossy();
    let label = "Open Isolated in AzezDefender";

    // Universal HKCU fallback entries (Windows 10 + classic Windows 11 menu, zero UAC)
    let file_cmd = format!(r#""{ui_str}" --target "%1""#);
    write_shell_menu_entry(FILE_SHELL_KEY, label, &ui_str, &file_cmd)?;

    let dir_cmd = format!(r#""{ui_str}" --target "%1""#);
    write_shell_menu_entry(DIR_SHELL_KEY, label, &ui_str, &dir_cmd)?;

    let bg_cmd = format!(r#""{ui_str}" --target "%V""#);
    write_shell_menu_entry(BG_SHELL_KEY, label, &ui_str, &bg_cmd)?;

    // Attempt Windows 11 top-level Sparse MSIX registration when `azez_shellext.dll` is present
    let shellext_dll = bin_dir.join("azez_shellext.dll");
    if shellext_dll.exists() {
        let sparse_dir = dirs::data_local_dir()
            .unwrap_or_else(|| bin_dir.clone())
            .join("AzezDefender")
            .join("sparse");
        let _ = std::fs::create_dir_all(&sparse_dir);
        let manifest_path = sparse_dir.join("AppxManifest.xml");
        if std::fs::write(&manifest_path, SPARSE_MANIFEST_XML).is_ok() {
            let ps_cmd = format!(
                "Add-AppxPackage -Register '{}' -ExternalLocation '{}' -ErrorAction SilentlyContinue",
                manifest_path.display().to_string().replace('\'', "''"),
                bin_dir.display().to_string().replace('\'', "''"),
            );
            let _ = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &ps_cmd])
                .status();
        }
    }

    Ok(())
}

/// Checks whether the per-user Windows Explorer Right-Click Context Menu is currently installed.
pub fn is_context_menu_installed() -> bool {
    let h_sub = HSTRING::from(FILE_SHELL_KEY);
    let mut hkey = HKEY::default();
    unsafe {
        let ok = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(h_sub.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .is_ok();
        if ok {
            let _ = RegCloseKey(hkey);
        }
        ok
    }
}

/// Removes both the Windows 11 Sparse MSIX package (`Remove-AppxPackage`) and the `HKCU`
/// fallback Explorer Right-Click Context Menu keys.
pub fn remove_context_menu() -> Result<()> {
    delete_hkcu_tree(FILE_SHELL_KEY);
    delete_hkcu_tree(DIR_SHELL_KEY);
    delete_hkcu_tree(BG_SHELL_KEY);
    delete_hkcu_tree(r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}");

    let ps_cmd = format!(
        "Get-AppxPackage -Name '{SPARSE_PACKAGE_NAME}' -ErrorAction SilentlyContinue | Remove-AppxPackage -ErrorAction SilentlyContinue"
    );
    let _ = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_cmd])
        .status();

    if let Some(local) = dirs::data_local_dir() {
        let _ = std::fs::remove_dir_all(local.join("AzezDefender").join("sparse"));
    }
    Ok(())
}

/// Adds `bin_dir` to the current user's `HKCU\Environment\Path` (zero Admin UAC required)
/// and broadcasts `WM_SETTINGCHANGE` so newly opened terminals pick up `azez` immediately.
/// Returns `Ok(true)` if added, or `Ok(false)` if already present on user PATH.
pub fn add_to_user_path(bin_dir: &Path) -> Result<bool> {
    let dir_str = bin_dir.to_string_lossy().trim_end_matches('\\').to_string();
    let h_env = HSTRING::from("Environment");
    let h_path = HSTRING::from("Path");

    unsafe {
        let mut hkey = HKEY::default();
        let status = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(h_env.as_ptr()),
            0,
            KEY_READ | KEY_WRITE,
            &mut hkey,
        );
        if status.is_err() {
            return Err(AzezError::Integration(format!(
                "Failed to open HKCU\\Environment (error {})",
                status.0
            )));
        }

        // Query existing user PATH
        let mut val_type = REG_VALUE_TYPE::default();
        let mut buf_bytes: u32 = 0;
        let _ = RegQueryValueExW(
            hkey,
            PCWSTR(h_path.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut buf_bytes),
        );

        let existing = if buf_bytes > 0 {
            let mut raw = vec![0u8; buf_bytes as usize];
            let q = RegQueryValueExW(
                hkey,
                PCWSTR(h_path.as_ptr()),
                None,
                Some(&mut val_type),
                Some(raw.as_mut_ptr()),
                Some(&mut buf_bytes),
            );
            if q.is_ok() {
                let u16_slice: &[u16] = std::slice::from_raw_parts(
                    raw.as_ptr().cast::<u16>(),
                    (buf_bytes as usize) / 2,
                );
                String::from_utf16_lossy(u16_slice)
                    .trim_end_matches('\0')
                    .to_string()
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        let already_present = existing.split(';').any(|seg| {
            seg.trim()
                .trim_end_matches('\\')
                .eq_ignore_ascii_case(&dir_str)
        });

        if already_present {
            let _ = RegCloseKey(hkey);
            return Ok(false);
        }

        let updated = if existing.trim().is_empty() {
            dir_str
        } else if existing.ends_with(';') {
            format!("{existing}{dir_str}")
        } else {
            format!("{existing};{dir_str}")
        };

        let wide: Vec<u16> = updated.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes: &[u8] = std::slice::from_raw_parts(wide.as_ptr().cast::<u8>(), wide.len() * 2);

        let set_status =
            RegSetValueExW(hkey, PCWSTR(h_path.as_ptr()), 0, REG_EXPAND_SZ, Some(bytes));
        let _ = RegCloseKey(hkey);

        if set_status.is_err() {
            return Err(AzezError::Integration(format!(
                "Failed to update HKCU\\Environment\\Path (error {})",
                set_status.0
            )));
        }

        // Notify Explorer / shells of updated user environment
        let mut _result: usize = 0;
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(h_env.as_ptr() as isize),
            SMTO_ABORTIFHUNG,
            1000,
            Some(&mut _result),
        );
    }

    Ok(true)
}

/// Removes `bin_dir` from `HKCU\Environment\Path` (zero Admin UAC) and broadcasts `WM_SETTINGCHANGE`.
pub fn remove_from_user_path(bin_dir: &Path) -> Result<bool> {
    let dir_str = bin_dir.to_string_lossy().trim_end_matches('\\').to_string();
    let h_env = HSTRING::from("Environment");
    let h_path = HSTRING::from("Path");

    // SAFETY: Standard Win32 Registry read/write on HKCU\Environment followed by RegCloseKey.
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(h_env.as_ptr()),
            0,
            KEY_READ | KEY_WRITE,
            &mut hkey,
        )
        .is_err()
        {
            return Ok(false);
        }

        let mut val_type = REG_VALUE_TYPE::default();
        let mut buf_bytes: u32 = 0;
        let _ = RegQueryValueExW(
            hkey,
            PCWSTR(h_path.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut buf_bytes),
        );
        if buf_bytes == 0 {
            let _ = RegCloseKey(hkey);
            return Ok(false);
        }

        let mut raw = vec![0u8; buf_bytes as usize];
        if RegQueryValueExW(
            hkey,
            PCWSTR(h_path.as_ptr()),
            None,
            Some(&mut val_type),
            Some(raw.as_mut_ptr()),
            Some(&mut buf_bytes),
        )
        .is_err()
        {
            let _ = RegCloseKey(hkey);
            return Ok(false);
        }

        let u16_slice: &[u16] =
            std::slice::from_raw_parts(raw.as_ptr().cast::<u16>(), (buf_bytes as usize) / 2);
        let existing = String::from_utf16_lossy(u16_slice)
            .trim_end_matches('\0')
            .to_string();

        let filtered: Vec<&str> = existing
            .split(';')
            .filter(|seg| {
                !seg.trim()
                    .trim_end_matches('\\')
                    .eq_ignore_ascii_case(&dir_str)
            })
            .collect();
        let updated = filtered.join(";");
        if updated == existing {
            let _ = RegCloseKey(hkey);
            return Ok(false);
        }

        let wide: Vec<u16> = updated.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes: &[u8] = std::slice::from_raw_parts(wide.as_ptr().cast::<u8>(), wide.len() * 2);
        let _ = RegSetValueExW(hkey, PCWSTR(h_path.as_ptr()), 0, REG_EXPAND_SZ, Some(bytes));
        let _ = RegCloseKey(hkey);

        let mut _result: usize = 0;
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(h_env.as_ptr() as isize),
            SMTO_ABORTIFHUNG,
            1000,
            Some(&mut _result),
        );
    }
    Ok(true)
}

fn write_shell_menu_entry(
    base_key: &str,
    label: &str,
    icon_exe: &str,
    command: &str,
) -> Result<()> {
    set_hkcu_sz(base_key, None, label)?;
    set_hkcu_sz(base_key, Some("Icon"), &format!("{icon_exe},0"))?;
    set_hkcu_sz(&format!(r"{base_key}\command"), None, command)?;
    Ok(())
}

fn set_hkcu_sz(subkey: &str, value_name: Option<&str>, data: &str) -> Result<()> {
    let h_subkey = HSTRING::from(subkey);
    let mut hkey = HKEY::default();

    unsafe {
        let status = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(h_subkey.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        );
        if status.is_err() {
            return Err(AzezError::Integration(format!(
                "RegCreateKeyExW failed for HKCU\\{subkey} (error {})",
                status.0
            )));
        }

        let wide: Vec<u16> = data.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes: &[u8] = std::slice::from_raw_parts(wide.as_ptr().cast::<u8>(), wide.len() * 2);

        let name_hstring = value_name.map(HSTRING::from);
        let name_pcwstr = name_hstring
            .as_ref()
            .map(|h| PCWSTR(h.as_ptr()))
            .unwrap_or(PCWSTR::null());

        let set_status = RegSetValueExW(hkey, name_pcwstr, 0, REG_SZ, Some(bytes));
        let _ = windows::Win32::System::Registry::RegCloseKey(hkey);

        if set_status.is_err() {
            return Err(AzezError::Integration(format!(
                "RegSetValueExW failed for HKCU\\{subkey} (error {})",
                set_status.0
            )));
        }
    }
    Ok(())
}

fn delete_hkcu_tree(subkey: &str) {
    let h_subkey = HSTRING::from(subkey);
    unsafe {
        let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(h_subkey.as_ptr()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_windows_lnk_shortcut_in_tempdir() {
        let tmp = tempfile::tempdir().unwrap();
        let spec = ShortcutSpec {
            name: "Safe-Test-Agent".to_string(),
            target_exe: PathBuf::from(r"C:\Windows\System32\cmd.exe"),
            arguments: "/c echo hello".to_string(),
            working_dir: tmp.path().to_path_buf(),
            description: "AzezDefender test shortcut".to_string(),
            icon_path: None,
            output_dir: tmp.path().to_path_buf(),
        };
        let path = create_windows_shortcut(&spec).unwrap();
        assert!(path.exists());
        assert_eq!(path.extension().and_then(|e| e.to_str()), Some("lnk"));
    }
}
