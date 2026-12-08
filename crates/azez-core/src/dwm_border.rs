//! Native Windows 11 DWM color-coded window borders (`DwmSetWindowAttribute` / `DWMWA_BORDER_COLOR`).
//! Draws a crisp 1px glowing border unique to each sandbox instance with 0% FPS overhead.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::mem::size_of;
use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_BORDER_COLOR};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible,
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
    colorref: u32,
    applied: usize,
}

/// Applies a Windows 11 DWM border color to all visible top-level windows owned by `pids`.
/// Safely no-ops on Windows 10 builds that don't support `DWMWA_BORDER_COLOR`.
pub fn apply_border_color_to_pids(pids: &[u32], color: BorderColor) -> usize {
    if pids.is_empty() {
        return 0;
    }
    let mut ctx = EnumContext {
        pids: pids.iter().copied().collect(),
        colorref: color.to_colorref(),
        applied: 0,
    };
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
        let color = ctx.colorref;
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
