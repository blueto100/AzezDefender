//! Native Windows 11 DWM color-coded window borders (`DwmSetWindowAttribute` / `DWMWA_BORDER_COLOR`).
//! Draws a crisp 1px glowing border unique to each sandbox instance with 0% FPS overhead.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::mem::size_of;
use windows::core::{HSTRING, PCWSTR, PROPVARIANT};
use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_BORDER_COLOR};
use windows::Win32::UI::Shell::PropertiesSystem::{
    IPropertyStore, SHGetPropertyStoreForWindow, PROPERTYKEY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible, SetWindowTextW,
};

/// `PKEY_AppUserModel_ID` = `{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}`, pid `5`.
/// Assigning a unique AppUserModelID per sandbox instance forces Windows 10 & 11
/// to display each instance as its own separate, unmerged taskbar icon.
const PKEY_APP_USER_MODEL_ID: PROPERTYKEY = PROPERTYKEY {
    fmtid: windows::core::GUID::from_u128(0x9f4c2855_9f79_4b39_a8d0_e1d42de1d5f3),
    pid: 5,
};

/// Color-coded Windows 11 DWM border presets (stored as Win32 `COLORREF` `0x00BBGGRR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BorderColor {
    Cyan,
    Purple,
    Emerald,
    Amber,
    Crimson,
    Custom(u32),
}

impl BorderColor {
    /// Returns Win32 `COLORREF` (`0x00BBGGRR`).
    pub fn to_colorref(self) -> u32 {
        match self {
            // #38BDF8 -> RGB(56, 189, 248) -> BGR 0x00F8BD38
            Self::Cyan => 0x00F8_BD38,
            // #A855F7 -> RGB(168, 85, 247) -> BGR 0x00F755A8
            Self::Purple => 0x00F7_55A8,
            // #10B981 -> RGB(16, 185, 129) -> BGR 0x0081B910
            Self::Emerald => 0x0081_B910,
            // #F59E0B -> RGB(245, 158, 11) -> BGR 0x000B9EF5
            Self::Amber => 0x000B_9EF5,
            // #EF4444 -> RGB(239, 68, 68) -> BGR 0x004444EF
            Self::Crimson => 0x0044_44EF,
            Self::Custom(bgr) => bgr & 0x00FF_FFFF,
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "cyan" | "blue" => Some(Self::Cyan),
            "purple" | "violet" | "magenta" => Some(Self::Purple),
            "emerald" | "green" => Some(Self::Emerald),
            "amber" | "orange" | "yellow" => Some(Self::Amber),
            "crimson" | "red" => Some(Self::Crimson),
            other => {
                let hex = other.strip_prefix('#').unwrap_or(other);
                if hex.len() == 6 {
                    let r = u32::from_str_radix(&hex[0..2], 16).ok()?;
                    let g = u32::from_str_radix(&hex[2..4], 16).ok()?;
                    let b = u32::from_str_radix(&hex[4..6], 16).ok()?;
                    Some(Self::Custom((b << 16) | (g << 8) | r))
                } else {
                    None
                }
            }
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Cyan => "Cyan",
            Self::Purple => "Purple",
            Self::Emerald => "Emerald",
            Self::Amber => "Amber",
            Self::Crimson => "Crimson",
            Self::Custom(_) => "Custom",
        }
    }

    pub fn presets() -> &'static [Self] {
        &[
            Self::Cyan,
            Self::Purple,
            Self::Emerald,
            Self::Amber,
            Self::Crimson,
        ]
    }
}

struct EnumContext {
    pids: HashSet<u32>,
    colorref: Option<u32>,
    app_user_model_id: Option<String>,
    frame_title: bool,
    applied: usize,
}

/// Applies a Windows 11 DWM border color to all visible top-level windows owned by `pids`.
/// Safely no-ops on Windows 10 builds that don't support `DWMWA_BORDER_COLOR`.
pub fn apply_border_color_to_pids(pids: &[u32], color: BorderColor) -> usize {
    decorate_sandbox_windows(pids, Some(color), None, false)
}

/// Applies full sandbox window identity to all visible top-level windows owned by `pids`:
/// 1. Windows 11 DWM color-coded border (`DWMWA_BORDER_COLOR`)
/// 2. Separate unmerged Windows Taskbar icon via unique per-instance `PKEY_AppUserModel_ID`
/// 3. Visual sandbox title framing: wraps the window title as `| <Title> |` (idempotently).
pub fn decorate_sandbox_windows(
    pids: &[u32],
    color: Option<BorderColor>,
    instance_id: Option<&str>,
    frame_title: bool,
) -> usize {
    if pids.is_empty() {
        return 0;
    }
    let mut ctx = EnumContext {
        pids: pids.iter().copied().collect(),
        colorref: color.map(BorderColor::to_colorref),
        app_user_model_id: instance_id.map(|id| format!("AzezDefender.Instance.{id}")),
        frame_title,
        applied: 0,
    };
    // SAFETY: `ctx` lives for the entire synchronous `EnumWindows` invocation.
    unsafe {
        let _ = EnumWindows(
            Some(enum_window_proc),
            LPARAM((&mut ctx as *mut EnumContext) as isize),
        );
    }
    ctx.applied
}

unsafe extern "system" fn enum_window_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam.0 as *mut EnumContext);
    if !IsWindowVisible(hwnd).as_bool() {
        return BOOL(1);
    }
    let mut pid: u32 = 0;
    let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
    if ctx.pids.contains(&pid) {
        if let Some(color) = ctx.colorref {
            if DwmSetWindowAttribute(
                hwnd,
                DWMWA_BORDER_COLOR,
                (&color as *const u32).cast(),
                size_of::<u32>() as u32,
            )
            .is_ok()
            {
                ctx.applied += 1;
            }
        }

        // Assign unique AppUserModelID so Windows Taskbar keeps this instance as its own separate icon
        if let Some(ref aumid) = ctx.app_user_model_id {
            if let Ok(store) = SHGetPropertyStoreForWindow::<_, IPropertyStore>(hwnd) {
                let pv = PROPVARIANT::from(aumid.as_str());
                let _ = store.SetValue(&PKEY_APP_USER_MODEL_ID, &pv);
                let _ = store.Commit();
            }
        }

        // Frame window title with `| ... |` so the user has unmistakable visual proof it is sandboxed
        if ctx.frame_title {
            let mut buf = [0u16; 512];
            let len = GetWindowTextW(hwnd, &mut buf);
            if len > 0 {
                let current = String::from_utf16_lossy(&buf[..len as usize]);
                let trimmed = current.trim();
                let already_framed = trimmed.starts_with("| ") && trimmed.ends_with(" |");
                if !trimmed.is_empty() && !already_framed {
                    let framed = format!("| {trimmed} |");
                    let h_framed = HSTRING::from(&framed);
                    let _ = SetWindowTextW(hwnd, PCWSTR(h_framed.as_ptr()));
                }
            }
        }
    }
    BOOL(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_border_colors_and_hex() {
        assert_eq!(BorderColor::from_name("purple"), Some(BorderColor::Purple));
        assert_eq!(
            BorderColor::from_name("crimson"),
            Some(BorderColor::Crimson)
        );
        assert_eq!(
            BorderColor::from_name("#10B981"),
            Some(BorderColor::Custom(0x0081_B910))
        );
        assert_eq!(BorderColor::Emerald.to_colorref(), 0x0081_B910);
    }
}
