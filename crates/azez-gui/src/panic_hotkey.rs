//! Global Win32 Panic Hotkey (`Ctrl + Alt + Shift + K`) via `RegisterHotKey`.
//! Pressing `Ctrl + Alt + Shift + K` from ANY window on Windows immediately signals
//! AzezDefender to kill every active sandboxed Job Object on the machine.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT,
    MOD_SHIFT,
};
use windows::Win32::UI::WindowsAndMessaging::{GetMessageW, MSG, WM_HOTKEY};

const PANIC_HOTKEY_ID: i32 = 0xA2E2;
const VK_K: u32 = 0x4B;

/// Spawns a tiny Win32 message-loop thread that registers `Ctrl + Alt + Shift + K`.
/// Returns an `Arc<AtomicBool>` that flips to `true` whenever the user hits the panic hotkey.
pub fn spawn_global_panic_hotkey() -> Arc<AtomicBool> {
    let triggered = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&triggered);

    std::thread::spawn(move || unsafe {
        let mods = HOT_KEY_MODIFIERS(MOD_CONTROL.0 | MOD_ALT.0 | MOD_SHIFT.0 | MOD_NOREPEAT.0);
        if RegisterHotKey(None, PANIC_HOTKEY_ID, mods, VK_K).is_err() {
            return;
        }
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if msg.message == WM_HOTKEY && msg.wParam.0 as i32 == PANIC_HOTKEY_ID {
                flag.store(true, Ordering::SeqCst);
            }
        }
        let _ = UnregisterHotKey(None, PANIC_HOTKEY_ID);
    });

    triggered
}
