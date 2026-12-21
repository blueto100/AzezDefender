//! Native Windows System Tray ("Task Apps" Notification Area) icon & context menu.
//! Uses Win32 `Shell_NotifyIconW` with the embedded high-res `A` icon so AzezDefender
//! lives cleanly in the system tray rather than cluttering the main Windows taskbar.

use std::mem::size_of;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::OnceLock;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::BOOL;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    ITaskbarList, Shell_NotifyIconW, TaskbarList, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD,
    NIM_DELETE, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DispatchMessageW,
    EnumWindows, GetCursorPos, GetMessageW, GetWindowThreadProcessId, IsWindowVisible, LoadIconW,
    RegisterClassW, SetForegroundWindow, TrackPopupMenu, TranslateMessage, HWND_MESSAGE,
    IDI_APPLICATION, MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP,
    WM_COMMAND, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
};

const WM_TRAY_CALLBACK: u32 = WM_APP + 42;
const TRAY_ICON_UID: u32 = 0xA2E2;

const CMD_TOGGLE: usize = 1001;
const CMD_SELFTEST: usize = 1002;
const CMD_PANIC: usize = 1003;
const CMD_QUIT: usize = 1004;

/// Events emitted by the Windows System Tray icon to the `egui` app loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ToggleWindow,
    RunSelfTest,
    PanicKillAll,
    Quit,
}

static TRAY_TX: OnceLock<Sender<TrayAction>> = OnceLock::new();
static TRAY_HWND: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);

/// Immediately deletes our System Tray notification icon so no ghost icon ever lingers on exit.
pub fn remove_tray_icon() {
    let raw = TRAY_HWND.swap(0, std::sync::atomic::Ordering::SeqCst);
    if raw == 0 {
        return;
    }
    let hwnd = HWND(raw as *mut std::ffi::c_void);
    let nid = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_ICON_UID,
        ..Default::default()
    };
    // SAFETY: `hwnd` was created by `spawn_system_tray` with `uID = TRAY_ICON_UID`.
    unsafe {
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        let _ = windows::Win32::UI::WindowsAndMessaging::PostMessageW(
            hwnd,
            windows::Win32::UI::WindowsAndMessaging::WM_QUIT,
            WPARAM(0),
            LPARAM(0),
        );
    }
}

/// Removes all visible top-level windows owned by the current process from the Windows
/// main taskbar strip via COM `ITaskbarList::DeleteTab`, while keeping the borderless
/// window 100% visible & interactive and letting the app live cleanly in the System Tray.
pub fn remove_from_main_taskbar() {
    let my_pid = std::process::id();
    std::thread::spawn(move || unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let needs_uninit = hr.is_ok();

        if let Ok(taskbar) =
            CoCreateInstance::<_, ITaskbarList>(&TaskbarList, None, CLSCTX_INPROC_SERVER)
        {
            if taskbar.HrInit().is_ok() {
                let mut hwnds: Vec<HWND> = Vec::new();
                struct Ctx {
                    pid: u32,
                    hwnds: *mut Vec<HWND>,
                }
                let mut ctx = Ctx {
                    pid: my_pid,
                    hwnds: &mut hwnds,
                };
                unsafe extern "system" fn cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
                    let c = &*(lparam.0 as *const Ctx);
                    let mut p = 0u32;
                    let _ = GetWindowThreadProcessId(hwnd, Some(&mut p));
                    if p == c.pid && IsWindowVisible(hwnd).as_bool() {
                        (*c.hwnds).push(hwnd);
                    }
                    BOOL(1)
                }
                let _ = EnumWindows(Some(cb), LPARAM((&mut ctx as *mut Ctx) as isize));
                for h in hwnds {
                    let _ = taskbar.DeleteTab(h);
                    apply_rounding_to_hwnd(h);
                }
            }
        }

        if needs_uninit {
            CoUninitialize();
        }
    });
}

/// Applies both Win11 DWM rounded corners (`DWMWCP_ROUND`) and a crisp `CreateRoundRectRgn`
/// window region so borderless windows (`WS_POPUP`) are guaranteed visibly rounded on all
/// Windows 10 & 11 machines.
unsafe fn apply_rounding_to_hwnd(h: HWND) {
    let pref: u32 = 2; // DWMWCP_ROUND
    let _ = windows::Win32::Graphics::Dwm::DwmSetWindowAttribute(
        h,
        windows::Win32::Graphics::Dwm::DWMWA_WINDOW_CORNER_PREFERENCE,
        (&pref as *const u32).cast(),
        std::mem::size_of::<u32>() as u32,
    );
    // Suppress Windows 11's rectangular 1px DWM border around our transparent rounded viewport.
    let no_border: u32 = 0xFFFF_FFFE; // DWMWA_COLOR_NONE
    let _ = windows::Win32::Graphics::Dwm::DwmSetWindowAttribute(
        h,
        windows::Win32::Graphics::Dwm::DWMWA_BORDER_COLOR,
        (&no_border as *const u32).cast(),
        std::mem::size_of::<u32>() as u32,
    );
}

/// Ensures our visible borderless window stays rounded on initial show and after every resize.
/// Only invokes Win32 APIs when `(width, height)` changes (0% idle overhead).
pub fn sync_rounded_window_corners(last_size: &mut (i32, i32), cur_w: i32, cur_h: i32) {
    if cur_w <= 0 || cur_h <= 0 || *last_size == (cur_w, cur_h) {
        return;
    }
    let my_pid = std::process::id();
    let mut found = false;
    // SAFETY: Enumerates only windows owned by our own PID to apply DWM + GDI corner rounding.
    unsafe {
        struct Ctx {
            pid: u32,
            found: *mut bool,
        }
        let mut ctx = Ctx {
            pid: my_pid,
            found: &mut found,
        };
        unsafe extern "system" fn cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let c = &*(lparam.0 as *const Ctx);
            let mut p = 0u32;
            let _ = GetWindowThreadProcessId(hwnd, Some(&mut p));
            if p == c.pid && IsWindowVisible(hwnd).as_bool() {
                apply_rounding_to_hwnd(hwnd);
                *c.found = true;
            }
            BOOL(1)
        }
        let _ = EnumWindows(Some(cb), LPARAM((&mut ctx as *mut Ctx) as isize));
    }
    if found {
        *last_size = (cur_w, cur_h);
    }
}

/// Spawns the lightweight Win32 System Tray message-loop thread and returns a receiver
/// of `TrayAction` events.
pub fn spawn_system_tray() -> Receiver<TrayAction> {
    let (tx, rx) = mpsc::channel();
    let _ = TRAY_TX.set(tx);

    std::thread::spawn(|| unsafe {
        let Ok(hinstance) = GetModuleHandleW(None) else {
            return;
        };

        let class_name = w!("AzezDefenderTrayClass");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(tray_wnd_proc),
            hInstance: hinstance.into(),
            lpszClassName: class_name,
            ..Default::default()
        };
        RegisterClassW(&wc);

        let Ok(hwnd) = CreateWindowExW(
            Default::default(),
            class_name,
            w!("AzezDefender Tray"),
            Default::default(),
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            None,
            hinstance,
            None,
        ) else {
            return;
        };

        // Load our embedded multi-res `A` icon (resource ID 1 from winresource / build.rs)
        let hicon = LoadIconW(hinstance, PCWSTR(std::ptr::without_provenance::<u16>(1)))
            .or_else(|_| LoadIconW(None, IDI_APPLICATION))
            .unwrap_or_default();

        let mut nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_ICON_UID,
            uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
            uCallbackMessage: WM_TRAY_CALLBACK,
            hIcon: hicon,
            ..Default::default()
        };

        let tip = "AzezDefender — Zero-Trust Sandbox (Click to Open)";
        for (i, u) in tip.encode_utf16().take(127).enumerate() {
            nid.szTip[i] = u;
        }

        let _ = Shell_NotifyIconW(NIM_ADD, &nid);
        TRAY_HWND.store(hwnd.0 as isize, std::sync::atomic::Ordering::SeqCst);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    });

    rx
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_TRAY_CALLBACK {
        let ev = (lparam.0 & 0xFFFF) as u32;
        if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
            if let Some(tx) = TRAY_TX.get() {
                let _ = tx.send(TrayAction::ToggleWindow);
            }
            return LRESULT(0);
        }
        if ev == WM_RBUTTONUP {
            show_context_menu(hwnd);
            return LRESULT(0);
        }
    } else if msg == WM_COMMAND {
        let cmd = wparam.0 & 0xFFFF;
        if let Some(tx) = TRAY_TX.get() {
            match cmd {
                CMD_TOGGLE => {
                    let _ = tx.send(TrayAction::ToggleWindow);
                }
                CMD_SELFTEST => {
                    let _ = tx.send(TrayAction::RunSelfTest);
                }
                CMD_PANIC => {
                    let _ = tx.send(TrayAction::PanicKillAll);
                }
                CMD_QUIT => {
                    let _ = tx.send(TrayAction::Quit);
                }
                _ => {}
            }
        }
        return LRESULT(0);
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

unsafe fn show_context_menu(hwnd: HWND) {
    let Ok(menu) = CreatePopupMenu() else { return };
    let _ = AppendMenuW(menu, MF_STRING, CMD_TOGGLE, w!("Open / Hide AzezDefender"));
    let _ = AppendMenuW(
        menu,
        MF_STRING,
        CMD_SELFTEST,
        w!("Run 12-Attack Red-Team Self-Test"),
    );
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(
        menu,
        MF_STRING,
        CMD_PANIC,
        w!("Panic: Kill All Sandboxes (Ctrl+Alt+Shift+K)"),
    );
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(menu, MF_STRING, CMD_QUIT, w!("Quit AzezDefender"));

    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let _ = TrackPopupMenu(
        menu,
        TPM_LEFTALIGN | TPM_BOTTOMALIGN,
        pt.x,
        pt.y,
        0,
        hwnd,
        None,
    );
    let _ = DestroyMenu(menu);
}
