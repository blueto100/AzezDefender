//! Multi-Device Per-Window Input Router (Controllers, Keyboards & Mice).
//!
//! Routes input from individual physical devices (XInput Controllers 1–4, specific USB
//! Keyboards, and specific USB Mice via Win32 Raw Input `RIDEV_INPUTSINK`) directly into
//! independent target windows (`PostMessageW`) without stealing focus from other windows —
//! enabling local split-screen / multi-instance gaming (e.g. 2x Minecraft, 2x Trackmania,
//! or two different games side-by-side with separate controllers).
//!
//! Zero kernel drivers (`.sys`), zero global hooks — 100% documented Win32 Raw Input + XInput.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use windows::core::{s, w, PCWSTR};
use windows::Win32::Foundation::{BOOL, HANDLE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::UI::Input::KeyboardAndMouse::{MapVirtualKeyW, MAPVK_VK_TO_VSC};
use windows::Win32::UI::Input::{
    GetRawInputData, GetRawInputDeviceInfoW, GetRawInputDeviceList, RegisterRawInputDevices,
    HRAWINPUT, RAWINPUT, RAWINPUTDEVICE, RAWINPUTDEVICELIST, RAWINPUTHEADER, RIDEV_INPUTSINK,
    RIDI_DEVICENAME, RID_INPUT, RIM_TYPEKEYBOARD, RIM_TYPEMOUSE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, EnumWindows, GetClientRect,
    GetMessageW, GetWindowTextLengthW, GetWindowTextW, IsWindow, IsWindowVisible, PostMessageW,
    RegisterClassW, TranslateMessage, HWND_MESSAGE, MSG, RI_KEY_BREAK, RI_KEY_E0,
    RI_MOUSE_LEFT_BUTTON_DOWN, RI_MOUSE_LEFT_BUTTON_UP, RI_MOUSE_MIDDLE_BUTTON_DOWN,
    RI_MOUSE_MIDDLE_BUTTON_UP, RI_MOUSE_RIGHT_BUTTON_DOWN, RI_MOUSE_RIGHT_BUTTON_UP,
    RI_MOUSE_WHEEL, WM_APP, WM_INPUT, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_LBUTTONUP,
    WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_QUIT, WM_RBUTTONDOWN,
    WM_RBUTTONUP, WNDCLASSW,
};

const WM_STOP_ROUTER: u32 = WM_APP + 77;
const XINPUT_STICK_DEADZONE: i16 = 9000;
const XINPUT_TRIGGER_THRESHOLD: u8 = 45;

// XInput button bitmasks (documented in `Xinput.h`)
const XINPUT_GAMEPAD_DPAD_UP: u16 = 0x0001;
const XINPUT_GAMEPAD_DPAD_DOWN: u16 = 0x0002;
const XINPUT_GAMEPAD_DPAD_LEFT: u16 = 0x0004;
const XINPUT_GAMEPAD_DPAD_RIGHT: u16 = 0x0008;
const XINPUT_GAMEPAD_START: u16 = 0x0010;
const XINPUT_GAMEPAD_BACK: u16 = 0x0020;
const XINPUT_GAMEPAD_LEFT_THUMB: u16 = 0x0040;
const XINPUT_GAMEPAD_LEFT_SHOULDER: u16 = 0x0100;
const XINPUT_GAMEPAD_RIGHT_SHOULDER: u16 = 0x0200;
const XINPUT_GAMEPAD_A: u16 = 0x1000;
const XINPUT_GAMEPAD_B: u16 = 0x2000;
const XINPUT_GAMEPAD_X: u16 = 0x4000;
const XINPUT_GAMEPAD_Y: u16 = 0x8000;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct XInputGamepad {
    w_buttons: u16,
    b_left_trigger: u8,
    b_right_trigger: u8,
    s_thumb_lx: i16,
    s_thumb_ly: i16,
    s_thumb_rx: i16,
    s_thumb_ry: i16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct XInputState {
    dw_packet_number: u32,
    gamepad: XInputGamepad,
}

type XInputGetStateFn = unsafe extern "system" fn(u32, *mut XInputState) -> u32;

fn load_xinput_get_state() -> Option<XInputGetStateFn> {
    static CACHED: OnceLock<Option<usize>> = OnceLock::new();
    let ptr = *CACHED.get_or_init(|| {
        // SAFETY: Standard Win32 `LoadLibraryW` + `GetProcAddress` for official XInput DLLs.
        unsafe {
            for dll in [
                w!("xinput1_4.dll"),
                w!("xinput1_3.dll"),
                w!("xinput9_1_0.dll"),
            ] {
                if let Ok(h) = LoadLibraryW(dll) {
                    if let Some(sym) = GetProcAddress(h, s!("XInputGetState")) {
                        return Some(sym as usize);
                    }
                }
            }
            None
        }
    });
    // SAFETY: `ptr` was returned by `GetProcAddress("XInputGetState")` matching `XInputGetStateFn`.
    ptr.map(|p| unsafe { std::mem::transmute::<usize, XInputGetStateFn>(p) })
}

fn poll_xinput_slot(slot: u32) -> Option<XInputGamepad> {
    let f = load_xinput_get_state()?;
    let mut state = XInputState::default();
    // SAFETY: `state` is a valid mutable `XInputState` struct for XInput slot `0..4`.
    let rc = unsafe { f(slot, &mut state) };
    if rc == 0 {
        Some(state.gamepad)
    } else {
        None
    }
}

/// Physical input device category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InputDeviceKind {
    Gamepad,
    Keyboard,
    Mouse,
}

impl InputDeviceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Gamepad => "Controller",
            Self::Keyboard => "Keyboard",
            Self::Mouse => "Mouse",
        }
    }
}

/// Unique runtime identifier for a physical controller, keyboard, or mouse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InputDeviceId {
    Gamepad(u32),
    Keyboard(isize),
    Mouse(isize),
}

impl InputDeviceId {
    pub fn kind(self) -> InputDeviceKind {
        match self {
            Self::Gamepad(_) => InputDeviceKind::Gamepad,
            Self::Keyboard(_) => InputDeviceKind::Keyboard,
            Self::Mouse(_) => InputDeviceKind::Mouse,
        }
    }
}

/// A detected input device available to bind to a specific window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedInputDevice {
    pub id: InputDeviceId,
    pub kind: InputDeviceKind,
    pub label: String,
    pub device_path: String,
    pub connected: bool,
}

/// Controller-to-Window mapping preset for background multi-game routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum GamepadPreset {
    #[default]
    TrackmaniaRacing,
    MinecraftFps,
    ArcadeArrows,
}

impl GamepadPreset {
    pub const ALL: &'static [GamepadPreset] = &[
        GamepadPreset::TrackmaniaRacing,
        GamepadPreset::MinecraftFps,
        GamepadPreset::ArcadeArrows,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::TrackmaniaRacing => "Trackmania / Racing (RT=Gas, LT=Brake, Stick=Steer)",
            Self::MinecraftFps => "Minecraft / FPS (L-Stick=WASD, R-Stick=Look, A=Jump)",
            Self::ArcadeArrows => "2D / Arcade (Stick/D-Pad=Arrows, A=Z, B=X, X=C)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::TrackmaniaRacing => "Trackmania / Racing",
            Self::MinecraftFps => "Minecraft / FPS",
            Self::ArcadeArrows => "2D / Arcade",
        }
    }
}

/// A live route binding one specific physical input device to one specific window (`HWND`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InputRouteBinding {
    pub device_id: InputDeviceId,
    pub device_label: String,
    pub target_hwnd: isize,
    pub target_label: String,
    pub preset: GamepadPreset,
    pub enabled: bool,
}

/// Live telemetry snapshot exposed to the GUI.
#[derive(Debug, Clone, Default)]
pub struct InputRouterSnapshot {
    pub routing_active: bool,
    pub events_routed: u64,
    pub last_active_device: Option<InputDeviceId>,
    pub last_active_label: Option<String>,
}

/// Enumerates all XInput Controllers (slots 1–4) plus all physically attached Win32 Raw Input
/// Keyboards and Mice.
pub fn enumerate_input_devices() -> Vec<DetectedInputDevice> {
    let mut devices = Vec::new();

    // 1. XInput Controllers (Slots 0..4)
    for slot in 0..4u32 {
        let connected = poll_xinput_slot(slot).is_some();
        devices.push(DetectedInputDevice {
            id: InputDeviceId::Gamepad(slot),
            kind: InputDeviceKind::Gamepad,
            label: if connected {
                format!("Controller {} (Connected · Xbox/XInput)", slot + 1)
            } else {
                format!("Controller {} (Not Connected)", slot + 1)
            },
            device_path: format!("xinput://slot/{slot}"),
            connected,
        });
    }

    // 2. Win32 Raw Input Keyboards & Mice
    let mut count: u32 = 0;
    // SAFETY: Querying required device count with `None` buffer is documented Win32.
    let _ =
        unsafe { GetRawInputDeviceList(None, &mut count, size_of::<RAWINPUTDEVICELIST>() as u32) };
    if count > 0 {
        let mut list = vec![RAWINPUTDEVICELIST::default(); count as usize];
        // SAFETY: `list` has room for `count` `RAWINPUTDEVICELIST` entries.
        let got = unsafe {
            GetRawInputDeviceList(
                Some(list.as_mut_ptr()),
                &mut count,
                size_of::<RAWINPUTDEVICELIST>() as u32,
            )
        };
        if got != u32::MAX {
            let mut kb_idx = 0usize;
            let mut mouse_idx = 0usize;
            for entry in list.into_iter().take(got as usize) {
                let path = query_raw_device_name(entry.hDevice);
                // Skip virtual RDP / terminal / root enumerator ghosts with empty names
                if path.is_empty() {
                    continue;
                }
                let vid_pid = parse_vid_pid(&path);
                if entry.dwType == RIM_TYPEKEYBOARD {
                    kb_idx += 1;
                    let suffix = vid_pid.map(|vp| format!(" ({vp})")).unwrap_or_default();
                    devices.push(DetectedInputDevice {
                        id: InputDeviceId::Keyboard(entry.hDevice.0 as isize),
                        kind: InputDeviceKind::Keyboard,
                        label: format!("Keyboard #{kb_idx}{suffix}"),
                        device_path: path,
                        connected: true,
                    });
                } else if entry.dwType == RIM_TYPEMOUSE {
                    mouse_idx += 1;
                    let suffix = vid_pid.map(|vp| format!(" ({vp})")).unwrap_or_default();
                    devices.push(DetectedInputDevice {
                        id: InputDeviceId::Mouse(entry.hDevice.0 as isize),
                        kind: InputDeviceKind::Mouse,
                        label: format!("Mouse #{mouse_idx}{suffix}"),
                        device_path: path,
                        connected: true,
                    });
                }
            }
        }
    }

    devices
}

fn query_raw_device_name(h_device: HANDLE) -> String {
    let mut len: u32 = 0;
    // SAFETY: First call queries UTF-16 character count for `RIDI_DEVICENAME`.
    let _ = unsafe { GetRawInputDeviceInfoW(h_device, RIDI_DEVICENAME, None, &mut len) };
    if len == 0 || len > 1024 {
        return String::new();
    }
    let mut buf = vec![0u16; len as usize];
    // SAFETY: `buf` has space for `len` UTF-16 units.
    let rc = unsafe {
        GetRawInputDeviceInfoW(
            h_device,
            RIDI_DEVICENAME,
            Some(buf.as_mut_ptr().cast()),
            &mut len,
        )
    };
    if rc == u32::MAX {
        return String::new();
    }
    let trimmed_len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..trimmed_len])
}

fn parse_vid_pid(path: &str) -> Option<String> {
    let upper = path.to_ascii_uppercase();
    let vid_pos = upper.find("VID_")?;
    let vid = upper.get(vid_pos + 4..vid_pos + 8)?;
    let pid = upper.find("PID_").and_then(|p| upper.get(p + 4..p + 8));
    Some(match pid {
        Some(p) => format!("VID:{vid} PID:{p}"),
        None => format!("VID:{vid}"),
    })
}

/// Lists all visible top-level desktop windows (`(hwnd, title)`) so the user can route input
/// to any Azez Cloner window OR any open game window (Minecraft, Trackmania, etc.).
pub fn list_routable_windows() -> Vec<(isize, String)> {
    struct Ctx {
        out: Vec<(isize, String)>,
    }
    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if !IsWindowVisible(hwnd).as_bool() {
            return BOOL(1);
        }
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return BOOL(1);
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        let got = GetWindowTextW(hwnd, &mut buf);
        if got > 0 {
            let title = String::from_utf16_lossy(&buf[..got as usize])
                .trim()
                .to_string();
            if !title.is_empty()
                && title != "Program Manager"
                && title != "Windows Input Experience"
                && !title.starts_with("AzezDefender")
            {
                let ctx = &mut *(lparam.0 as *mut Ctx);
                ctx.out.push((hwnd.0 as isize, title));
            }
        }
        BOOL(1)
    }

    let mut ctx = Ctx { out: Vec::new() };
    // SAFETY: `ctx` lives on the stack for the synchronous duration of `EnumWindows`.
    unsafe {
        let _ = EnumWindows(Some(enum_proc), LPARAM((&mut ctx as *mut Ctx) as isize));
    }
    ctx.out
}

/// Shared state accessed by both the Raw Input message-loop thread and the XInput polling thread.
struct SharedRouterState {
    routing_active: AtomicBool,
    stop_flag: AtomicBool,
    events_routed: AtomicU64,
    bindings: Mutex<Vec<InputRouteBinding>>,
    last_active: Mutex<Option<(InputDeviceId, String)>>,
    mouse_cursors: Mutex<HashMap<isize, (i32, i32)>>,
}

static GLOBAL_RAW_STATE: OnceLock<Arc<SharedRouterState>> = OnceLock::new();

/// Handle managing the background Raw Input + 120Hz XInput router threads.
pub struct InputRouterHandle {
    state: Arc<SharedRouterState>,
    raw_hwnd: Arc<Mutex<isize>>,
    raw_thread: Option<JoinHandle<()>>,
    xinput_thread: Option<JoinHandle<()>>,
}

impl InputRouterHandle {
    /// Spawns the background Raw Input listener (for live device identification + keyboard/mouse
    /// routing) and 120Hz XInput controller router. Starts in paused mode until `set_active(true)`.
    pub fn spawn() -> Self {
        let state = GLOBAL_RAW_STATE
            .get_or_init(|| {
                Arc::new(SharedRouterState {
                    routing_active: AtomicBool::new(false),
                    stop_flag: AtomicBool::new(false),
                    events_routed: AtomicU64::new(0),
                    bindings: Mutex::new(Vec::new()),
                    last_active: Mutex::new(None),
                    mouse_cursors: Mutex::new(HashMap::new()),
                })
            })
            .clone();
        state.stop_flag.store(false, Ordering::SeqCst);

        let raw_hwnd = Arc::new(Mutex::new(0isize));
        let raw_hwnd_clone = Arc::clone(&raw_hwnd);
        let state_raw = Arc::clone(&state);
        let raw_thread = thread::Builder::new()
            .name("azez-raw-input".to_string())
            .spawn(move || run_raw_input_loop(state_raw, raw_hwnd_clone))
            .ok();

        let state_xinput = Arc::clone(&state);
        let xinput_thread = thread::Builder::new()
            .name("azez-xinput-router".to_string())
            .spawn(move || run_xinput_loop(state_xinput))
            .ok();

        Self {
            state,
            raw_hwnd,
            raw_thread,
            xinput_thread,
        }
    }

    pub fn set_bindings(&self, bindings: Vec<InputRouteBinding>) {
        if let Ok(mut guard) = self.state.bindings.lock() {
            *guard = bindings;
        }
    }

    pub fn set_active(&self, active: bool) {
        self.state.routing_active.store(active, Ordering::SeqCst);
    }

    pub fn is_active(&self) -> bool {
        self.state.routing_active.load(Ordering::SeqCst)
    }

    pub fn snapshot(&self) -> InputRouterSnapshot {
        let last = self.state.last_active.lock().ok().and_then(|g| g.clone());
        InputRouterSnapshot {
            routing_active: self.state.routing_active.load(Ordering::Relaxed),
            events_routed: self.state.events_routed.load(Ordering::Relaxed),
            last_active_device: last.as_ref().map(|(id, _)| *id),
            last_active_label: last.map(|(_, lbl)| lbl),
        }
    }
}

impl Drop for InputRouterHandle {
    fn drop(&mut self) {
        self.state.routing_active.store(false, Ordering::SeqCst);
        self.state.stop_flag.store(true, Ordering::SeqCst);
        if let Ok(h) = self.raw_hwnd.lock() {
            if *h != 0 {
                // SAFETY: Posting `WM_STOP_ROUTER` to our own message-only window exits its loop.
                unsafe {
                    let _ = PostMessageW(
                        HWND(*h as *mut c_void),
                        WM_STOP_ROUTER,
                        WPARAM(0),
                        LPARAM(0),
                    );
                }
            }
        }
        if let Some(t) = self.raw_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.xinput_thread.take() {
            let _ = t.join();
        }
    }
}

fn run_raw_input_loop(state: Arc<SharedRouterState>, hwnd_out: Arc<Mutex<isize>>) {
    // SAFETY: Standard Win32 hidden `HWND_MESSAGE` window + `RegisterRawInputDevices(RIDEV_INPUTSINK)`.
    unsafe {
        let hinst = GetModuleHandleW(None).unwrap_or_default();
        let class_name = w!("AzezInputRouterMsgWnd");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(raw_input_wnd_proc),
            hInstance: hinst.into(),
            lpszClassName: class_name,
            ..Default::default()
        };
        let _ = RegisterClassW(&wc);

        let Ok(hwnd) = CreateWindowExW(
            Default::default(),
            class_name,
            PCWSTR::null(),
            Default::default(),
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            None,
            hinst,
            None,
        ) else {
            return;
        };

        if let Ok(mut g) = hwnd_out.lock() {
            *g = hwnd.0 as isize;
        }

        let devices = [
            // Generic Desktop: Keyboard (0x01, 0x06)
            RAWINPUTDEVICE {
                usUsagePage: 0x01,
                usUsage: 0x06,
                dwFlags: RIDEV_INPUTSINK,
                hwndTarget: hwnd,
            },
            // Generic Desktop: Mouse (0x01, 0x02)
            RAWINPUTDEVICE {
                usUsagePage: 0x01,
                usUsage: 0x02,
                dwFlags: RIDEV_INPUTSINK,
                hwndTarget: hwnd,
            },
        ];
        let _ = RegisterRawInputDevices(&devices, size_of::<RAWINPUTDEVICE>() as u32);

        let mut msg = MSG::default();
        while !state.stop_flag.load(Ordering::Relaxed) {
            let r = GetMessageW(&mut msg, hwnd, 0, 0).0;
            if r <= 0 || msg.message == WM_QUIT || msg.message == WM_STOP_ROUTER {
                break;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let _ = DestroyWindow(hwnd);
        if let Ok(mut g) = hwnd_out.lock() {
            *g = 0;
        }
    }
}

unsafe extern "system" fn raw_input_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_INPUT {
        if let Some(state) = GLOBAL_RAW_STATE.get() {
            process_wm_input(HRAWINPUT(lparam.0 as *mut c_void), state);
        }
        return LRESULT(0);
    }
    if msg == WM_STOP_ROUTER {
        return LRESULT(0);
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

unsafe fn process_wm_input(h_raw: HRAWINPUT, state: &SharedRouterState) {
    let mut size: u32 = 0;
    let header_sz = size_of::<RAWINPUTHEADER>() as u32;
    let _ = GetRawInputData(h_raw, RID_INPUT, None, &mut size, header_sz);
    if size == 0 || size > 4096 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    let got = GetRawInputData(
        h_raw,
        RID_INPUT,
        Some(buf.as_mut_ptr().cast()),
        &mut size,
        header_sz,
    );
    if got == u32::MAX || (got as usize) < size_of::<RAWINPUTHEADER>() {
        return;
    }

    let raw = &*(buf.as_ptr().cast::<RAWINPUT>());
    let h_dev = raw.header.hDevice.0 as isize;
    if h_dev == 0 {
        return;
    }

    if raw.header.dwType == RIM_TYPEKEYBOARD.0 {
        let kb = raw.data.keyboard;
        let dev_id = InputDeviceId::Keyboard(h_dev);
        let is_up = (kb.Flags as u32 & RI_KEY_BREAK) != 0;
        if !is_up {
            if let Ok(mut g) = state.last_active.lock() {
                *g = Some((dev_id, format!("Keyboard (VK 0x{:02X})", kb.VKey)));
            }
        }
        if !state.routing_active.load(Ordering::Relaxed) {
            return;
        }
        let target_hwnd = lookup_bound_hwnd(state, dev_id);
        if let Some(target) = target_hwnd {
            let extended = (kb.Flags as u32 & RI_KEY_E0) != 0;
            post_key_event(target, kb.VKey as u32, kb.MakeCode as u32, extended, is_up);
            state.events_routed.fetch_add(1, Ordering::Relaxed);
        }
    } else if raw.header.dwType == RIM_TYPEMOUSE.0 {
        let ms = raw.data.mouse;
        let dev_id = InputDeviceId::Mouse(h_dev);
        let btn_flags = ms.Anonymous.Anonymous.usButtonFlags as u32;
        if (btn_flags
            & (RI_MOUSE_LEFT_BUTTON_DOWN
                | RI_MOUSE_RIGHT_BUTTON_DOWN
                | RI_MOUSE_MIDDLE_BUTTON_DOWN))
            != 0
        {
            if let Ok(mut g) = state.last_active.lock() {
                *g = Some((dev_id, "Mouse (Click detected)".to_string()));
            }
        }
        if !state.routing_active.load(Ordering::Relaxed) {
            return;
        }
        let target_hwnd = lookup_bound_hwnd(state, dev_id);
        if let Some(target) = target_hwnd {
            route_mouse_raw(
                state,
                target,
                ms.lLastX,
                ms.lLastY,
                btn_flags,
                ms.Anonymous.Anonymous.usButtonData as i16,
            );
            state.events_routed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn lookup_bound_hwnd(state: &SharedRouterState, dev_id: InputDeviceId) -> Option<HWND> {
    let bindings = state.bindings.lock().ok()?;
    let b = bindings
        .iter()
        .find(|b| b.enabled && b.device_id == dev_id && b.target_hwnd != 0)?;
    let hwnd = HWND(b.target_hwnd as *mut c_void);
    // SAFETY: `IsWindow` safely validates any HWND value.
    if unsafe { IsWindow(hwnd).as_bool() } {
        Some(hwnd)
    } else {
        None
    }
}

fn post_key_event(hwnd: HWND, vk: u32, scan_code: u32, extended: bool, is_up: bool) {
    let sc = if scan_code != 0 {
        scan_code
    } else {
        // SAFETY: `MapVirtualKeyW` is a stateless Win32 keycode lookup.
        unsafe { MapVirtualKeyW(vk, MAPVK_VK_TO_VSC) }
    };
    let mut lparam: isize = 1 | (((sc & 0xFF) as isize) << 16);
    if extended {
        lparam |= 1 << 24;
    }
    let msg = if is_up {
        lparam |= (1 << 30) | (1 << 31);
        WM_KEYUP
    } else {
        WM_KEYDOWN
    };
    // SAFETY: `PostMessageW` safely posts a non-blocking message to `hwnd`.
    unsafe {
        let _ = PostMessageW(hwnd, msg, WPARAM(vk as usize), LPARAM(lparam));
    }
}

fn route_mouse_raw(
    state: &SharedRouterState,
    hwnd: HWND,
    dx: i32,
    dy: i32,
    btn_flags: u32,
    wheel_delta: i16,
) {
    let mut rect = RECT::default();
    // SAFETY: `GetClientRect` writes client bounds of `hwnd`.
    let _ = unsafe { GetClientRect(hwnd, &mut rect) };
    let w = (rect.right - rect.left).max(1);
    let h = (rect.bottom - rect.top).max(1);

    let (cx, cy) = if let Ok(mut map) = state.mouse_cursors.lock() {
        let entry = map.entry(hwnd.0 as isize).or_insert((w / 2, h / 2));
        entry.0 = (entry.0 + dx).clamp(0, w - 1);
        entry.1 = (entry.1 + dy).clamp(0, h - 1);
        *entry
    } else {
        (w / 2, h / 2)
    };

    let lparam = LPARAM((((cy as u32) & 0xFFFF) << 16 | ((cx as u32) & 0xFFFF)) as isize);

    // SAFETY: All `PostMessageW` calls target a validated `hwnd`.
    unsafe {
        if dx != 0 || dy != 0 {
            let _ = PostMessageW(hwnd, WM_MOUSEMOVE, WPARAM(0), lparam);
        }
        if (btn_flags & RI_MOUSE_LEFT_BUTTON_DOWN) != 0 {
            let _ = PostMessageW(hwnd, WM_LBUTTONDOWN, WPARAM(0x0001), lparam);
        }
        if (btn_flags & RI_MOUSE_LEFT_BUTTON_UP) != 0 {
            let _ = PostMessageW(hwnd, WM_LBUTTONUP, WPARAM(0), lparam);
        }
        if (btn_flags & RI_MOUSE_RIGHT_BUTTON_DOWN) != 0 {
            let _ = PostMessageW(hwnd, WM_RBUTTONDOWN, WPARAM(0x0002), lparam);
        }
        if (btn_flags & RI_MOUSE_RIGHT_BUTTON_UP) != 0 {
            let _ = PostMessageW(hwnd, WM_RBUTTONUP, WPARAM(0), lparam);
        }
        if (btn_flags & RI_MOUSE_MIDDLE_BUTTON_DOWN) != 0 {
            let _ = PostMessageW(hwnd, WM_MBUTTONDOWN, WPARAM(0x0010), lparam);
        }
        if (btn_flags & RI_MOUSE_MIDDLE_BUTTON_UP) != 0 {
            let _ = PostMessageW(hwnd, WM_MBUTTONUP, WPARAM(0), lparam);
        }
        if (btn_flags & RI_MOUSE_WHEEL) != 0 && wheel_delta != 0 {
            let wp = WPARAM(((wheel_delta as u16) as usize) << 16);
            let _ = PostMessageW(hwnd, WM_MOUSEWHEEL, wp, lparam);
        }
    }
}

/// Evaluates an XInput gamepad state under `preset` into the set of virtual keys + mouse buttons
/// currently held, plus right-stick camera look delta `(dx, dy)`.
fn evaluate_gamepad_preset(
    gp: &XInputGamepad,
    preset: GamepadPreset,
) -> (HashSet<u32>, bool, bool, i32, i32) {
    let mut keys = HashSet::new();
    let mut lmb = false;
    let mut rmb = false;
    let mut look_dx = 0i32;
    let mut look_dy = 0i32;

    let b = gp.w_buttons;
    let up = (b & XINPUT_GAMEPAD_DPAD_UP) != 0 || gp.s_thumb_ly > XINPUT_STICK_DEADZONE;
    let down = (b & XINPUT_GAMEPAD_DPAD_DOWN) != 0 || gp.s_thumb_ly < -XINPUT_STICK_DEADZONE;
    let left = (b & XINPUT_GAMEPAD_DPAD_LEFT) != 0 || gp.s_thumb_lx < -XINPUT_STICK_DEADZONE;
    let right = (b & XINPUT_GAMEPAD_DPAD_RIGHT) != 0 || gp.s_thumb_lx > XINPUT_STICK_DEADZONE;
    let rt = gp.b_right_trigger > XINPUT_TRIGGER_THRESHOLD;
    let lt = gp.b_left_trigger > XINPUT_TRIGGER_THRESHOLD;

    match preset {
        GamepadPreset::TrackmaniaRacing => {
            // Gas = Up Arrow (0x26) + W (0x57), Brake = Down Arrow (0x28) + S (0x53)
            if rt || up {
                keys.insert(0x26); // VK_UP
                keys.insert(0x57); // 'W'
            }
            if lt || down {
                keys.insert(0x28); // VK_DOWN
                keys.insert(0x53); // 'S'
            }
            if left {
                keys.insert(0x25); // VK_LEFT
                keys.insert(0x41); // 'A'
            }
            if right {
                keys.insert(0x27); // VK_RIGHT
                keys.insert(0x44); // 'D'
            }
            if (b & XINPUT_GAMEPAD_B) != 0 {
                keys.insert(0x08); // VK_BACK (Respawn at checkpoint)
            }
            if (b & XINPUT_GAMEPAD_Y) != 0 {
                keys.insert(0x2E); // VK_DELETE (Give up / Restart)
            }
            if (b & XINPUT_GAMEPAD_A) != 0 {
                keys.insert(0x43); // 'C' (Switch camera)
            }
            if (b & XINPUT_GAMEPAD_X) != 0 {
                keys.insert(0x20); // VK_SPACE (Horn / Action)
            }
            if (b & XINPUT_GAMEPAD_START) != 0 {
                keys.insert(0x1B); // VK_ESCAPE
            }
        }
        GamepadPreset::MinecraftFps => {
            if up {
                keys.insert(0x57); // 'W'
            }
            if down {
                keys.insert(0x53); // 'S'
            }
            if left {
                keys.insert(0x41); // 'A'
            }
            if right {
                keys.insert(0x44); // 'D'
            }
            if (b & XINPUT_GAMEPAD_A) != 0 {
                keys.insert(0x20); // VK_SPACE (Jump)
            }
            if (b & XINPUT_GAMEPAD_B) != 0 {
                keys.insert(0x10); // VK_SHIFT (Sneak)
            }
            if (b & XINPUT_GAMEPAD_LEFT_THUMB) != 0 {
                keys.insert(0x11); // VK_CONTROL (Sprint)
            }
            if (b & XINPUT_GAMEPAD_X) != 0 {
                keys.insert(0x45); // 'E' (Inventory)
            }
            if (b & XINPUT_GAMEPAD_Y) != 0 {
                keys.insert(0x51); // 'Q' (Drop)
            }
            if (b & XINPUT_GAMEPAD_START) != 0 {
                keys.insert(0x1B); // VK_ESCAPE
            }
            if (b & XINPUT_GAMEPAD_LEFT_SHOULDER) != 0 {
                keys.insert(0x31); // '1'
            }
            if (b & XINPUT_GAMEPAD_RIGHT_SHOULDER) != 0 {
                keys.insert(0x32); // '2'
            }
            if rt {
                lmb = true;
            }
            if lt {
                rmb = true;
            }
            if gp.s_thumb_rx.abs() > XINPUT_STICK_DEADZONE {
                look_dx = (gp.s_thumb_rx as i32) / 2200;
            }
            if gp.s_thumb_ry.abs() > XINPUT_STICK_DEADZONE {
                look_dy = -(gp.s_thumb_ry as i32) / 2200;
            }
        }
        GamepadPreset::ArcadeArrows => {
            if up {
                keys.insert(0x26); // VK_UP
            }
            if down {
                keys.insert(0x28); // VK_DOWN
            }
            if left {
                keys.insert(0x25); // VK_LEFT
            }
            if right {
                keys.insert(0x27); // VK_RIGHT
            }
            if (b & XINPUT_GAMEPAD_A) != 0 {
                keys.insert(0x5A); // 'Z'
            }
            if (b & XINPUT_GAMEPAD_B) != 0 {
                keys.insert(0x58); // 'X'
            }
            if (b & XINPUT_GAMEPAD_X) != 0 {
                keys.insert(0x43); // 'C'
            }
            if (b & XINPUT_GAMEPAD_Y) != 0 {
                keys.insert(0x56); // 'V'
            }
            if (b & XINPUT_GAMEPAD_START) != 0 {
                keys.insert(0x0D); // VK_RETURN
            }
            if (b & XINPUT_GAMEPAD_BACK) != 0 {
                keys.insert(0x1B); // VK_ESCAPE
            }
        }
    }

    (keys, lmb, rmb, look_dx, look_dy)
}

fn run_xinput_loop(state: Arc<SharedRouterState>) {
    // Track held virtual keys & mouse buttons per controller slot so we always send clean KEYUPs
    let mut held_keys: [HashSet<u32>; 4] = Default::default();
    let mut held_lmb = [false; 4];
    let mut held_rmb = [false; 4];
    let mut last_hwnds = [0isize; 4];

    while !state.stop_flag.load(Ordering::Relaxed) {
        let active = state.routing_active.load(Ordering::Relaxed);
        let bindings_snapshot: Vec<InputRouteBinding> =
            state.bindings.lock().map(|g| g.clone()).unwrap_or_default();

        for slot in 0..4usize {
            let Some(gp) = poll_xinput_slot(slot as u32) else {
                continue;
            };

            let any_activity = gp.w_buttons != 0
                || gp.b_left_trigger > XINPUT_TRIGGER_THRESHOLD
                || gp.b_right_trigger > XINPUT_TRIGGER_THRESHOLD
                || gp.s_thumb_lx.abs() > XINPUT_STICK_DEADZONE
                || gp.s_thumb_ly.abs() > XINPUT_STICK_DEADZONE
                || gp.s_thumb_rx.abs() > XINPUT_STICK_DEADZONE
                || gp.s_thumb_ry.abs() > XINPUT_STICK_DEADZONE;

            if any_activity {
                if let Ok(mut g) = state.last_active.lock() {
                    *g = Some((
                        InputDeviceId::Gamepad(slot as u32),
                        format!("Controller {} (Active)", slot + 1),
                    ));
                }
            }

            let binding = if active {
                bindings_snapshot.iter().find(|b| {
                    b.enabled
                        && b.device_id == InputDeviceId::Gamepad(slot as u32)
                        && b.target_hwnd != 0
                })
            } else {
                None
            };

            let Some(binding) = binding else {
                // Release any previously held keys if paused or unbound
                if last_hwnds[slot] != 0 && !held_keys[slot].is_empty() {
                    let h = HWND(last_hwnds[slot] as *mut c_void);
                    for vk in held_keys[slot].drain() {
                        post_key_event(h, vk, 0, is_extended_vk(vk), true);
                    }
                }
                held_lmb[slot] = false;
                held_rmb[slot] = false;
                continue;
            };

            let hwnd = HWND(binding.target_hwnd as *mut c_void);
            // SAFETY: `IsWindow` safely validates any HWND value.
            if !unsafe { IsWindow(hwnd).as_bool() } {
                continue;
            }
            last_hwnds[slot] = binding.target_hwnd;

            let (desired_keys, lmb, rmb, look_dx, look_dy) =
                evaluate_gamepad_preset(&gp, binding.preset);

            // Key releases
            let to_release: Vec<u32> = held_keys[slot].difference(&desired_keys).copied().collect();
            for vk in to_release {
                post_key_event(hwnd, vk, 0, is_extended_vk(vk), true);
                held_keys[slot].remove(&vk);
                state.events_routed.fetch_add(1, Ordering::Relaxed);
            }

            // Key presses
            let to_press: Vec<u32> = desired_keys.difference(&held_keys[slot]).copied().collect();
            for vk in to_press {
                post_key_event(hwnd, vk, 0, is_extended_vk(vk), false);
                held_keys[slot].insert(vk);
                state.events_routed.fetch_add(1, Ordering::Relaxed);
            }

            // Mouse click / look edges
            let mut btn_flags = 0u32;
            if lmb && !held_lmb[slot] {
                btn_flags |= RI_MOUSE_LEFT_BUTTON_DOWN;
            } else if !lmb && held_lmb[slot] {
                btn_flags |= RI_MOUSE_LEFT_BUTTON_UP;
            }
            if rmb && !held_rmb[slot] {
                btn_flags |= RI_MOUSE_RIGHT_BUTTON_DOWN;
            } else if !rmb && held_rmb[slot] {
                btn_flags |= RI_MOUSE_RIGHT_BUTTON_UP;
            }
            held_lmb[slot] = lmb;
            held_rmb[slot] = rmb;

            if btn_flags != 0 || look_dx != 0 || look_dy != 0 {
                route_mouse_raw(&state, hwnd, look_dx, look_dy, btn_flags, 0);
                state.events_routed.fetch_add(1, Ordering::Relaxed);
            }
        }

        thread::sleep(Duration::from_millis(8)); // ~120 Hz polling
    }
}

fn is_extended_vk(vk: u32) -> bool {
    matches!(vk, 0x25 | 0x26 | 0x27 | 0x28 | 0x2E)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vid_pid_from_raw_input_device_path() {
        let p =
            r"\\?\HID#VID_046D&PID_C539&MI_01&Col01#7&12345#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}";
        assert_eq!(parse_vid_pid(p).as_deref(), Some("VID:046D PID:C539"));
    }

    #[test]
    fn evaluates_trackmania_and_minecraft_gamepad_presets() {
        let gp = XInputGamepad {
            w_buttons: XINPUT_GAMEPAD_A | XINPUT_GAMEPAD_B,
            b_right_trigger: 200,
            s_thumb_lx: -20000,
            ..Default::default()
        };
        let (tm_keys, _, _, _, _) = evaluate_gamepad_preset(&gp, GamepadPreset::TrackmaniaRacing);
        assert!(tm_keys.contains(&0x26)); // Up (Gas)
        assert!(tm_keys.contains(&0x25)); // Left (Steer)
        assert!(tm_keys.contains(&0x08)); // Backspace (Respawn)

        let (mc_keys, lmb, rmb, _, _) = evaluate_gamepad_preset(&gp, GamepadPreset::MinecraftFps);
        assert!(mc_keys.contains(&0x41)); // 'A' strafe left
        assert!(mc_keys.contains(&0x20)); // Space jump
        assert!(lmb);
        assert!(!rmb);
    }

    #[test]
    fn enumerates_four_xinput_slots_cleanly() {
        let devs = enumerate_input_devices();
        let pads: Vec<_> = devs
            .iter()
            .filter(|d| d.kind == InputDeviceKind::Gamepad)
            .collect();
        assert_eq!(pads.len(), 4);
    }
}
