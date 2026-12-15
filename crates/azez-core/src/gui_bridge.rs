//! Native Host -> Sandboxed GUI Window & Electron CDP Bridge.
//!
//! Security model:
//! - Strictly one-way **Host (Medium IL) -> Sandboxed Instance (Low/AppContainer IL)**.
//! - Sandboxed processes still cannot access host windows, clipboard, or files (UIPI preserved).
//! - For Electron/Chromium apps (`Freebuff.exe`, VS Code, Cursor, Chrome, Edge, Discord),
//!   uses the per-instance ephemeral localhost CDP port (`--remote-debugging-port=<port>`) to read
//!   rendered UI text and inject prompts in the background without stealing mouse/keyboard focus.
//! - For arbitrary native Win32 GUI apps, falls back to documented Win32 `EnumWindows` /
//!   `EnumChildWindows` / `PostMessageW` window-targeted control.

use crate::error::{AzezError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;
use windows::Win32::Foundation::{BOOL, HWND, LPARAM, RECT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetWindowRect, GetWindowTextLengthW, GetWindowTextW,
    GetWindowThreadProcessId, IsWindowVisible, PostMessageW, SetWindowPos, SWP_NOACTIVATE,
    SWP_NOZORDER, WM_CHAR, WM_KEYDOWN, WM_KEYUP,
};

/// Saved screen position and dimensions for an instance window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// Reads the current on-screen bounding rectangle of `hwnd`.
pub fn get_window_rect(hwnd: isize) -> Option<WindowRect> {
    let h = HWND(hwnd as *mut core::ffi::c_void);
    let mut r = RECT::default();
    // SAFETY: `GetWindowRect` safely validates `h` and writes into stack-allocated `RECT`.
    let ok = unsafe { GetWindowRect(h, &mut r).is_ok() };
    if !ok {
        return None;
    }
    let width = r.right - r.left;
    let height = r.bottom - r.top;
    // Ignore minimized / offscreen sentinel rects (e.g. -32000,-32000 on Windows)
    if width < 100 || height < 80 || r.left <= -16000 || r.top <= -16000 {
        return None;
    }
    Some(WindowRect {
        x: r.left,
        y: r.top,
        width,
        height,
    })
}

/// Moves and resizes `hwnd` to `rect` without stealing z-order or focus.
pub fn set_window_rect(hwnd: isize, rect: WindowRect) -> bool {
    if rect.width < 100 || rect.height < 80 {
        return false;
    }
    let h = HWND(hwnd as *mut core::ffi::c_void);
    // SAFETY: `SetWindowPos` safely validates `h` and repositions the window on screen.
    unsafe {
        SetWindowPos(
            h,
            HWND::default(),
            rect.x,
            rect.y,
            rect.width,
            rect.height,
            SWP_NOZORDER | SWP_NOACTIVATE,
        )
        .is_ok()
    }
}

/// Persists an `@instance`'s last known screen position/size to its vault directory.
pub fn save_instance_window_rect(instance_name: &str, rect: WindowRect) {
    let dir = crate::instance::named_instance_dir(instance_name);
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(json) = serde_json::to_string_pretty(&rect) {
        let _ = std::fs::write(dir.join("window_rect.json"), json);
    }
}

/// Loads an `@instance`'s previously saved screen position/size, if any.
pub fn load_instance_window_rect(instance_name: &str) -> Option<WindowRect> {
    let p = crate::instance::named_instance_dir(instance_name).join("window_rect.json");
    let raw = std::fs::read_to_string(p).ok()?;
    serde_json::from_str(&raw).ok()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiSnapshot {
    pub transport: String,
    pub window_title: String,
    pub url: Option<String>,
    pub visible_text: String,
}

/// Allocates a free ephemeral TCP port on `127.0.0.1` for an Electron/Chromium CDP bridge.
pub fn pick_free_localhost_port() -> Option<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").ok()?;
    Some(listener.local_addr().ok()?.port())
}

struct WindowSearchCtx {
    pids: Vec<u32>,
    found: Option<(isize, String)>,
}

/// Finds the primary visible top-level `HWND` and title owned by any PID in `pids`.
pub fn find_window_for_pids(pids: &[u32]) -> Option<(isize, String)> {
    if pids.is_empty() {
        return None;
    }
    let mut ctx = WindowSearchCtx {
        pids: pids.to_vec(),
        found: None,
    };
    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: `lparam` points to our stack-allocated `WindowSearchCtx` for the duration of `EnumWindows`.
        let ctx = unsafe { &mut *(lparam.0 as *mut WindowSearchCtx) };
        let visible = unsafe { IsWindowVisible(hwnd).as_bool() };
        if !visible {
            return BOOL(1);
        }
        let mut pid: u32 = 0;
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
        }
        if !ctx.pids.contains(&pid) {
            return BOOL(1);
        }
        let title = read_hwnd_text(hwnd);
        if title.trim().is_empty() {
            return BOOL(1);
        }
        ctx.found = Some((hwnd.0 as isize, title));
        BOOL(0)
    }

    // SAFETY: `enum_proc` only accesses `ctx` synchronously inside `EnumWindows`.
    unsafe {
        let _ = EnumWindows(Some(enum_proc), LPARAM(&mut ctx as *mut _ as isize));
    }
    ctx.found
}

fn read_hwnd_text(hwnd: HWND) -> String {
    // SAFETY: `GetWindowTextLengthW` and `GetWindowTextW` accept any valid or stale HWND safely.
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        let written = GetWindowTextW(hwnd, &mut buf);
        String::from_utf16_lossy(&buf[..written as usize])
    }
}

/// Walks the Windows UI Automation tree of `raw_hwnd` (works on Electron/Chromium apps
/// like Freebuff even when `--remote-debugging-port` is disabled by Electron fuses).
fn read_hwnd_uia_text(raw_hwnd: isize) -> Option<String> {
    let script = format!(
        "Add-Type -AssemblyName WindowsBase,UIAutomationClient,UIAutomationTypes; \
         $el = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]({raw_hwnd})); \
         if ($null -eq $el) {{ exit 0 }}; \
         $all = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
# Electron/Chromium lazily initializes its renderer accessibility tree on the first UIA query;
# if only the outer chrome frame was returned, wait briefly and re-query once.
if ($all.Count -lt 15) {{
  Start-Sleep -Milliseconds 400
  $all = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
}}; \
         $out = New-Object System.Collections.Generic.List[string]; \
         for ($i = 0; $i -lt $all.Count -and $out.Count -lt 250; $i++) {{ \
           $n = $all[$i].Current.Name; \
           if (-not [string]::IsNullOrWhiteSpace($n)) {{ $out.Add($n.Trim()) }} \
         }}; \
         $out -join \"`n\""
    );
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Reads visible UI text from an open sandboxed GUI instance.
/// Prefers background CDP DOM inspection for Electron/Chromium apps (`Freebuff.exe`, etc.),
/// falling back to Win32 `EnumChildWindows` + `GetWindowTextW`.
pub fn read_gui_instance_text(hwnd: Option<isize>, cdp_port: Option<u16>) -> Result<GuiSnapshot> {
    if let Some(port) = cdp_port {
        if let Ok(snap) = cdp_read_page_text(port) {
            return Ok(snap);
        }
    }

    if let Some(raw_hwnd) = hwnd {
        let h = HWND(raw_hwnd as *mut core::ffi::c_void);
        let title = read_hwnd_text(h);
        // First try Windows UI Automation (works natively on hardened Electron apps like Freebuff.exe
        // even when `--remote-debugging-port` is disabled by Electron fuses).
        if let Some(uia_text) = read_hwnd_uia_text(raw_hwnd) {
            if !uia_text.trim().is_empty() {
                return Ok(GuiSnapshot {
                    transport: "win32_uia".to_string(),
                    window_title: title,
                    url: None,
                    visible_text: uia_text,
                });
            }
        }

        let mut texts: Vec<String> = Vec::new();
        unsafe extern "system" fn child_proc(child: HWND, lparam: LPARAM) -> BOOL {
            // SAFETY: `lparam` points to our `Vec<String>` during synchronous `EnumChildWindows`.
            let out = unsafe { &mut *(lparam.0 as *mut Vec<String>) };
            let t = read_hwnd_text(child);
            if !t.trim().is_empty() && out.len() < 200 {
                out.push(t);
            }
            BOOL(1)
        }
        // SAFETY: `child_proc` runs synchronously inside `EnumChildWindows`.
        unsafe {
            let _ = EnumChildWindows(h, Some(child_proc), LPARAM(&mut texts as *mut _ as isize));
        }
        return Ok(GuiSnapshot {
            transport: "win32_hwnd".to_string(),
            window_title: title,
            url: None,
            visible_text: texts.join("\n"),
        });
    }

    Err(AzezError::Config(
        "No active GUI window (HWND) or Electron CDP port found for this instance.".to_string(),
    ))
}

/// Sends a prompt/message directly into an open sandboxed GUI instance.
/// Uses background CDP DOM injection for Electron/Chromium apps (zero focus steal!),
/// falling back to Win32 `PostMessageW(WM_CHAR)` + `VK_RETURN` for native Win32 windows.
pub fn send_text_to_gui_instance(
    hwnd: Option<isize>,
    cdp_port: Option<u16>,
    message: &str,
    submit: bool,
) -> Result<String> {
    if let Some(port) = cdp_port {
        match cdp_send_prompt(port, message, submit) {
            Ok(detail) => return Ok(detail),
            Err(cdp_err) => {
                if hwnd.is_none() {
                    return Err(cdp_err);
                }
            }
        }
    }

    if let Some(raw_hwnd) = hwnd {
        // On the interactive desktop, use UI Automation + clipboard paste + Enter so
        // hardened Electron apps (like Freebuff.exe) receive the prompt reliably in their composer.
        if let Ok(detail) = send_hwnd_uia_prompt(raw_hwnd, message, submit) {
            return Ok(detail);
        }

        let h = HWND(raw_hwnd as *mut core::ffi::c_void);
        // SAFETY: `PostMessageW` posts input messages asynchronously to the target window handle.
        unsafe {
            for ch in message.encode_utf16() {
                let _ = PostMessageW(h, WM_CHAR, WPARAM(ch as usize), LPARAM(0));
            }
            if submit {
                const VK_RETURN: usize = 0x0D;
                let _ = PostMessageW(h, WM_KEYDOWN, WPARAM(VK_RETURN), LPARAM(0));
                let _ = PostMessageW(h, WM_KEYUP, WPARAM(VK_RETURN), LPARAM(0));
            }
        }
        return Ok(format!(
            "Delivered {} chars via Win32 PostMessageW to HWND 0x{:X} (submit={submit}).",
            message.len(),
            raw_hwnd
        ));
    }

    Err(AzezError::Config(
        "No active GUI window (HWND) or Electron CDP port found for this instance.".to_string(),
    ))
}

fn send_hwnd_uia_prompt(raw_hwnd: isize, message: &str, submit: bool) -> Result<String> {
    let b64_msg = {
        // Encode UTF-8 message as hex so PowerShell never trips on quotes or special characters.
        message
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let submit_ps = if submit { "$true" } else { "$false" };
    let script = format!(
        r#"
Add-Type -AssemblyName WindowsBase,UIAutomationClient,UIAutomationTypes
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class AzezBgInput {{
  [StructLayout(LayoutKind.Sequential)] public struct POINT {{ public int X; public int Y; }}
  [DllImport("user32.dll")] public static extern bool ScreenToClient(IntPtr hWnd, ref POINT lpPoint);
  [DllImport("user32.dll")] public static extern IntPtr ChildWindowFromPointEx(IntPtr hwndParent, POINT pt, uint uFlags);
  [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);
  [DllImport("user32.dll")] public static extern uint MapVirtualKeyW(uint uCode, uint uMapType);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowExW(IntPtr parent, IntPtr childAfter, string cls, string win);
}}
"@

$h = [IntPtr]({raw_hwnd})
$el = [System.Windows.Automation.AutomationElement]::FromHandle($h)
if ($null -eq $el) {{ Write-Error "HWND not reachable"; exit 1 }}

$hex = "{b64_msg}"
$bytes = New-Object byte[] ($hex.Length / 2)
for ($i = 0; $i -lt $bytes.Length; $i++) {{ $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }}
$msg = [System.Text.Encoding]::UTF8.GetString($bytes)

# Locate the chat composer purely in the background (ZERO SetForegroundWindow, ZERO mouse move, ZERO clipboard)
$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
function Get-ValidRect($node) {{
  $cur = $node
  for ($step = 0; $step -lt 4 -and $null -ne $cur; $step++) {{
    try {{
      $rr = $cur.Current.BoundingRectangle
      if ($null -ne $rr -and -not $rr.IsEmpty -and $rr.Width -gt 20 -and $rr.Height -gt 10) {{ return $rr }}
    }} catch {{}}
    try {{ $cur = $walker.GetParent($cur) }} catch {{ break }}
  }}
  return $null
}}

$all = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
# Electron/Chromium lazily initializes its renderer accessibility tree on the first UIA query;
# if only the outer chrome frame was returned, wait briefly and re-query once.
if ($all.Count -lt 15) {{
  Start-Sleep -Milliseconds 400
  $all = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
}}
$best = $null
$bestRect = $null
$bestScore = -999999.0
for ($i = 0; $i -lt $all.Count; $i++) {{
  $e = $all[$i]
  $ct = $e.Current.ControlType.Id
  $nm = $e.Current.Name
  $isEdit = ($ct -eq [System.Windows.Automation.ControlType]::Edit.Id)
  $isMsgName = ($nm -and ($nm -like "Message*" -or $nm -like "*Ask*" -or $nm -like "*Type a message*"))
  if (-not $isEdit -and -not $isMsgName) {{ continue }}
  $r = Get-ValidRect $e
  $score = if ($null -ne $r) {{ [double]$r.Top }} else {{ [double]$i }}
  if ($isEdit) {{ $score += 10000.0 }}
  if ($isMsgName) {{ $score += 20000.0 }}
  if ($score -gt $bestScore) {{
    $best = $e
    $bestRect = $r
    $bestScore = $score
  }}
}}

$mode = "bg_postmsg"
$matchedName = ""
$usedValuePattern = $false
if ($null -ne $best) {{
  $matchedName = $best.Current.Name
  $pat = $null
  if ($best.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$pat)) {{
    try {{
      $pat.SetValue($msg)
      $usedValuePattern = $true
      $mode = "bg_uia_valuepattern"
    }} catch {{}}
  }}
}}

# Tier 4: Pure background message-queue click + WM_CHAR + real scan-code WM_KEYDOWN(VK_RETURN)
$target = $h
$renderChild = [AzezBgInput]::FindWindowExW($h, [IntPtr]::Zero, "Chrome_RenderWidgetHostHWND", $null)
if ($renderChild -ne [IntPtr]::Zero) {{
  $target = $renderChild
}} elseif ($null -ne $bestRect) {{
  $pt = New-Object AzezBgInput+POINT
  $pt.X = [int]($bestRect.Left + ($bestRect.Width / 2.0))
  $pt.Y = [int]($bestRect.Top + ($bestRect.Height / 2.0))
  [AzezBgInput]::ScreenToClient($h, [ref]$pt) | Out-Null
  $child = [AzezBgInput]::ChildWindowFromPointEx($h, $pt, 3)
  if ($child -ne [IntPtr]::Zero) {{ $target = $child }}
}}

$clickInfo = "none"
if (-not $usedValuePattern) {{
  [AzezBgInput]::PostMessageW($h, 0x0006, [IntPtr]1, [IntPtr]::Zero) | Out-Null
  [AzezBgInput]::PostMessageW($target, 0x0007, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null

  if ($null -ne $bestRect) {{
    $cpt = New-Object AzezBgInput+POINT
    $cpt.X = [int]($bestRect.Left + ($bestRect.Width / 2.0))
    $cpt.Y = [int]($bestRect.Top + ($bestRect.Height / 2.0))
    [AzezBgInput]::ScreenToClient($target, [ref]$cpt) | Out-Null
    $clickInfo = "$($cpt.X),$($cpt.Y)"
    $lpClick = [IntPtr]((([int]$cpt.Y -band 0xFFFF) -shl 16) -bor ([int]$cpt.X -band 0xFFFF))
    [AzezBgInput]::PostMessageW($target, 0x0201, [IntPtr]1, $lpClick) | Out-Null
    Start-Sleep -Milliseconds 30
    [AzezBgInput]::PostMessageW($target, 0x0202, [IntPtr]::Zero, $lpClick) | Out-Null
    Start-Sleep -Milliseconds 60
  }}

  foreach ($ch in $msg.ToCharArray()) {{
    $code = [int]$ch
    [AzezBgInput]::PostMessageW($target, 0x0102, [IntPtr]$code, [IntPtr]1) | Out-Null
    Start-Sleep -Milliseconds 8
  }}
}}

$invokedSend = $false
if ({submit_ps}) {{
  # Nudge React/Electron input state if SetValue didn't immediately reveal the Send button
  Start-Sleep -Milliseconds 200
  $btnCond = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
    [System.Windows.Automation.ControlType]::Button
  )
  for ($attempt = 0; $attempt -lt 2 -and -not $invokedSend; $attempt++) {{
    $btns = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
    for ($i = $btns.Count - 1; $i -ge 0; $i--) {{
      $b = $btns[$i]
      $bn = $b.Current.Name
      if ($bn -and ($bn -like "Send*" -or $bn -like "Submit*")) {{
        $inv = $null
        if ($b.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$inv)) {{
          $inv.Invoke()
          $invokedSend = $true
          break
        }}
      }}
    }}
    if (-not $invokedSend -and $attempt -eq 0) {{
      # Trigger a silent background space+backspace+Enter on Chrome_RenderWidgetHostHWND to wake React onChange
      [AzezBgInput]::PostMessageW($h, 0x0006, [IntPtr]1, [IntPtr]::Zero) | Out-Null
      [AzezBgInput]::PostMessageW($target, 0x0007, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
      if (-not $bestRect -or $null -ne $bestRect) {{
        if ($null -ne $bestRect) {{
          $cpt = New-Object AzezBgInput+POINT
          $cpt.X = [int]($bestRect.Left + ($bestRect.Width / 2.0))
          $cpt.Y = [int]($bestRect.Top + ($bestRect.Height / 2.0))
          [AzezBgInput]::ScreenToClient($target, [ref]$cpt) | Out-Null
          $lpClick = [IntPtr]((([int]$cpt.Y -band 0xFFFF) -shl 16) -bor ([int]$cpt.X -band 0xFFFF))
          [AzezBgInput]::PostMessageW($target, 0x0201, [IntPtr]1, $lpClick) | Out-Null
          [AzezBgInput]::PostMessageW($target, 0x0202, [IntPtr]::Zero, $lpClick) | Out-Null
        }}
      }}
      [AzezBgInput]::PostMessageW($target, 0x0102, [IntPtr]0x20, [IntPtr]1) | Out-Null
      Start-Sleep -Milliseconds 40
      [AzezBgInput]::PostMessageW($target, 0x0100, [IntPtr]0x08, [IntPtr]((0x0E -shl 16) -bor 1)) | Out-Null
      [AzezBgInput]::PostMessageW($target, 0x0101, [IntPtr]0x08, [IntPtr](-1072824319)) | Out-Null
      Start-Sleep -Milliseconds 180
    }}
  }}
  if (-not $invokedSend) {{
    $lpDown = [IntPtr]((0x1C -shl 16) -bor 1)
    $lpUp   = [IntPtr](-1071906815)
    [AzezBgInput]::PostMessageW($target, 0x0100, [IntPtr]0x0D, $lpDown) | Out-Null
    Start-Sleep -Milliseconds 30
    [AzezBgInput]::PostMessageW($target, 0x0101, [IntPtr]0x0D, $lpUp) | Out-Null
  }}
}}
Write-Output "OK mode=$mode target_hwnd=$target matched=$matchedName click=$clickInfo sent_btn=$invokedSend"
"#
    );

    let encoded = encode_ps_utf16le_base64(&script);
    let out = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-STA",
            "-NonInteractive",
            "-EncodedCommand",
            &encoded,
        ])
        .output()?;
    let stdout_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() && stdout_str.contains("OK") {
        Ok(format!(
            "Delivered {} chars via Interactive UIA + Paste to HWND 0x{:X} (submit={submit}, {stdout_str}).",
            message.len(),
            raw_hwnd
        ))
    } else {
        Err(AzezError::Config(format!(
            "UIA prompt delivery failed: {} | stderr={}",
            stdout_str,
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

fn encode_ps_utf16le_base64(script: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for u in script.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency localhost CDP HTTP + RFC 6455 WebSocket client
// ---------------------------------------------------------------------------

fn http_get_local(port: u16, path: &str) -> Result<String> {
    let mut stream = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(1200),
    )?;
    stream.set_read_timeout(Some(Duration::from_millis(2000)))?;
    stream.set_write_timeout(Some(Duration::from_millis(1500)))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).to_string();
    let Some((_, body)) = text.split_once("\r\n\r\n") else {
        return Err(AzezError::Config(format!(
            "Invalid HTTP response from CDP port {port}"
        )));
    };
    Ok(body.to_string())
}

fn find_cdp_page_ws_path(port: u16) -> Result<String> {
    let body = http_get_local(port, "/json")?;
    let targets: Value = serde_json::from_str(&body)
        .map_err(|e| AzezError::Config(format!("Invalid CDP /json payload: {e}")))?;
    let arr = targets
        .as_array()
        .ok_or_else(|| AzezError::Config("CDP /json did not return an array".to_string()))?;

    // Prefer a visible `"page"` target (not DevTools itself)
    let target = arr
        .iter()
        .find(|t| {
            t.get("type").and_then(Value::as_str) == Some("page")
                && !t
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .starts_with("devtools://")
        })
        .or_else(|| arr.first())
        .ok_or_else(|| AzezError::Config(format!("No CDP page targets on port {port}")))?;

    let ws_url = target
        .get("webSocketDebuggerUrl")
        .and_then(Value::as_str)
        .ok_or_else(|| AzezError::Config("CDP target missing webSocketDebuggerUrl".to_string()))?;

    let path = ws_url
        .split_once(&format!(":{port}"))
        .map(|(_, p)| p.to_string())
        .unwrap_or_else(|| "/devtools/page/1".to_string());
    Ok(path)
}

fn cdp_eval(port: u16, expression: &str) -> Result<Value> {
    let ws_path = find_cdp_page_ws_path(port)?;
    let mut stream = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(1500),
    )?;
    stream.set_read_timeout(Some(Duration::from_millis(4000)))?;
    stream.set_write_timeout(Some(Duration::from_millis(2000)))?;

    // Standard RFC 6455 client upgrade handshake
    let handshake = format!(
        "GET {ws_path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(handshake.as_bytes())?;

    // Read HTTP 101 response headers
    let mut hdr_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !hdr_buf.ends_with(b"\r\n\r\n") && hdr_buf.len() < 4096 {
        stream.read_exact(&mut byte)?;
        hdr_buf.push(byte[0]);
    }
    let hdr_str = String::from_utf8_lossy(&hdr_buf);
    if !hdr_str.contains("101") {
        return Err(AzezError::Config(format!(
            "CDP WebSocket upgrade failed on port {port}: {}",
            hdr_str.lines().next().unwrap_or("")
        )));
    }

    let payload = serde_json::json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": {
            "expression": expression,
            "returnByValue": true,
            "awaitPromise": true
        }
    })
    .to_string();

    ws_write_text_frame(&mut stream, payload.as_bytes())?;

    // Read frames until we see `"id": 1`
    for _ in 0..32 {
        let msg = ws_read_text_frame(&mut stream)?;
        if let Ok(val) = serde_json::from_str::<Value>(&msg) {
            if val.get("id").and_then(Value::as_u64) == Some(1) {
                return Ok(val);
            }
        }
    }

    Err(AzezError::Config(
        "Timed out waiting for CDP Runtime.evaluate response".to_string(),
    ))
}

fn ws_write_text_frame(stream: &mut TcpStream, data: &[u8]) -> Result<()> {
    let mut frame = Vec::with_capacity(data.len() + 14);
    frame.push(0x81); // FIN + Text frame
    let len = data.len();
    if len <= 125 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask = [0x37u8, 0xFA, 0x21, 0x3D];
    frame.extend_from_slice(&mask);
    for (i, b) in data.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }
    stream.write_all(&frame)?;
    stream.flush()?;
    Ok(())
}

fn ws_read_text_frame(stream: &mut TcpStream) -> Result<String> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr)?;
    let masked = (hdr[1] & 0x80) != 0;
    let mut len = (hdr[1] & 0x7F) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext)?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext)?;
        len = u64::from_be_bytes(ext) as usize;
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask)?;
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Ok(String::from_utf8_lossy(&payload).to_string())
}

fn cdp_read_page_text(port: u16) -> Result<GuiSnapshot> {
    let expr = r#"JSON.stringify({
        title: document.title || '',
        url: location.href || '',
        text: (document.body ? document.body.innerText : '').slice(-8000)
    })"#;
    let resp = cdp_eval(port, expr)?;
    let raw = resp
        .pointer("/result/result/value")
        .and_then(Value::as_str)
        .unwrap_or("{}");
    let parsed: Value = serde_json::from_str(raw).unwrap_or_else(|_| serde_json::json!({}));
    Ok(GuiSnapshot {
        transport: format!("electron_cdp:{port}"),
        window_title: parsed
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        url: parsed.get("url").and_then(Value::as_str).map(String::from),
        visible_text: parsed
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    })
}

fn cdp_send_prompt(port: u16, message: &str, submit: bool) -> Result<String> {
    let msg_json = serde_json::to_string(message).unwrap_or_else(|_| "\"\"".to_string());
    let expr = format!(
        r#"(() => {{
            const msg = {msg_json};
            const doSubmit = {submit};
            const candidates = Array.from(document.querySelectorAll(
                'textarea:not([disabled]), [contenteditable="true"], [role="textbox"], input[type="text"]:not([disabled])'
            )).filter(el => {{
                const r = el.getBoundingClientRect();
                return r.width > 40 && r.height > 16;
            }});
            if (candidates.length === 0) return 'ERR: No visible text input/composer found in page DOM';
            candidates.sort((a, b) => b.getBoundingClientRect().top - a.getBoundingClientRect().top);
            const el = candidates[0];
            el.focus();
            if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {{
                const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
                const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
                if (setter) setter.call(el, msg); else el.value = msg;
                el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                el.dispatchEvent(new Event('change', {{ bubbles: true }}));
            }} else {{
                document.execCommand('selectAll', false, null);
                document.execCommand('insertText', false, msg);
                el.dispatchEvent(new InputEvent('input', {{ bubbles: true, data: msg }}));
            }}
            if (doSubmit) {{
                el.dispatchEvent(new KeyboardEvent('keydown', {{ key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, cancelable: true }}));
                el.dispatchEvent(new KeyboardEvent('keypress', {{ key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, cancelable: true }}));
                el.dispatchEvent(new KeyboardEvent('keyup', {{ key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, cancelable: true }}));
            }}
            return 'OK: Injected ' + msg.length + ' chars into ' + el.tagName + ' via background CDP (port {port}, submit=' + doSubmit + ')';
        }})()"#
    );
    let resp = cdp_eval(port, &expr)?;
    let out = resp
        .pointer("/result/result/value")
        .and_then(Value::as_str)
        .unwrap_or("OK: CDP evaluated")
        .to_string();
    if out.starts_with("ERR:") {
        return Err(AzezError::Config(out));
    }
    Ok(out)
}
