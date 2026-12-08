//! Windows 11 Top-Level File Explorer Context Menu COM Shell Extension (`azez_shellext.dll`).
//!
//! Implements a zero-bloat in-proc COM server (`DllGetClassObject`, `DllCanUnloadNow`,
//! `IClassFactory`) exposing `IExplorerCommand` under fixed deterministic CLSID
//! `{A2E2D3F1-4B8C-4D9E-8F1A-2B3C4D5E6F70}` so **"Open Isolated in AzezDefender"** appears
//! directly on the FIRST top-level Windows 11 right-click menu via a Sparse MSIX package.

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use windows::core::{implement, Error, Interface, Result, GUID, HRESULT, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, BOOL, CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOTIMPL,
    E_POINTER, HMODULE, S_FALSE, S_OK,
};
use windows::Win32::System::Com::{
    CoTaskMemAlloc, CoTaskMemFree, IBindCtx, IClassFactory, IClassFactory_Impl,
};
use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::System::Threading::{
    CreateProcessW, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTUPINFOW,
};
use windows::Win32::UI::Shell::{
    IEnumExplorerCommand, IExplorerCommand, IExplorerCommand_Impl, IShellItemArray, ECF_DEFAULT,
    ECS_ENABLED, SIGDN_FILESYSPATH,
};

/// Deterministic COM CLSID for `AzezExplorerCommand`: `{A2E2D3F1-4B8C-4D9E-8F1A-2B3C4D5E6F70}`.
pub const CLSID_AZEZ_EXPLORER_COMMAND: GUID =
    GUID::from_u128(0xa2e2d3f1_4b8c_4d9e_8f1a_2b3c4d5e6f70);

static DLL_HMODULE: AtomicIsize = AtomicIsize::new(0);
static ACTIVE_LOCKS: AtomicU32 = AtomicU32::new(0);

/// Standard Windows DLL entry point.
///
/// # Safety
/// Invoked directly by the Windows loader with a valid `HMODULE`.
#[no_mangle]
pub unsafe extern "system" fn DllMain(hinst: HMODULE, reason: u32, _reserved: *mut c_void) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        DLL_HMODULE.store(hinst.0 as isize, Ordering::SeqCst);
    }
    BOOL(1)
}

#[implement(IExplorerCommand)]
struct AzezExplorerCommand;

impl IExplorerCommand_Impl for AzezExplorerCommand_Impl {
    fn GetTitle(&self, _psiitemarray: Option<&IShellItemArray>) -> Result<PWSTR> {
        alloc_co_task_wstr("Open Isolated in AzezDefender")
    }

    fn GetIcon(&self, _psiitemarray: Option<&IShellItemArray>) -> Result<PWSTR> {
        let icon = sibling_ui_exe()
            .map(|p| format!("{},0", p.display()))
            .unwrap_or_else(|| "azez-ui.exe,0".to_string());
        alloc_co_task_wstr(&icon)
    }

    fn GetToolTip(&self, _psiitemarray: Option<&IShellItemArray>) -> Result<PWSTR> {
        Err(Error::from(E_NOTIMPL))
    }

    fn GetCanonicalName(&self) -> Result<GUID> {
        Ok(CLSID_AZEZ_EXPLORER_COMMAND)
    }

    fn GetState(&self, _psiitemarray: Option<&IShellItemArray>, _foktobeslow: BOOL) -> Result<u32> {
        // Instant return with zero disk I/O so File Explorer stays responsive.
        Ok(ECS_ENABLED.0 as u32)
    }

    fn Invoke(
        &self,
        psiitemarray: Option<&IShellItemArray>,
        _pbc: Option<&IBindCtx>,
    ) -> Result<()> {
        let target_path = extract_first_path(psiitemarray);
        let ui_exe = sibling_ui_exe().unwrap_or_else(|| PathBuf::from("azez-ui.exe"));

        let cmdline = match target_path {
            Some(path) => format!(r#""{}" --target "{}""#, ui_exe.display(), path),
            None => format!(r#""{}""#, ui_exe.display()),
        };

        spawn_detached_process(&ui_exe, &cmdline)
    }

    fn GetFlags(&self) -> Result<u32> {
        Ok(ECF_DEFAULT.0 as u32)
    }

    fn EnumSubCommands(&self) -> Result<IEnumExplorerCommand> {
        Err(Error::from(E_NOTIMPL))
    }
}

#[implement(IClassFactory)]
struct AzezClassFactory;

impl IClassFactory_Impl for AzezClassFactory_Impl {
    fn CreateInstance(
        &self,
        punkouter: Option<&windows::core::IUnknown>,
        riid: *const GUID,
        ppvobject: *mut *mut c_void,
    ) -> Result<()> {
        if punkouter.is_some() {
            return Err(Error::from(CLASS_E_NOAGGREGATION));
        }
        if riid.is_null() || ppvobject.is_null() {
            return Err(Error::from(E_POINTER));
        }
        let cmd: IExplorerCommand = AzezExplorerCommand.into();
        // SAFETY: `riid` and `ppvobject` were checked non-null above.
        unsafe { cmd.query(riid, ppvobject).ok() }
    }

    fn LockServer(&self, flock: BOOL) -> Result<()> {
        if flock.as_bool() {
            ACTIVE_LOCKS.fetch_add(1, Ordering::SeqCst);
        } else {
            let _ = ACTIVE_LOCKS.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                Some(v.saturating_sub(1))
            });
        }
        Ok(())
    }
}

/// COM in-proc server factory export.
///
/// # Safety
/// Caller must pass valid readable pointers `rclsid` and `riid`, and a valid writable `ppv`.
#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if rclsid.is_null() || riid.is_null() || ppv.is_null() {
        return E_INVALIDARG;
    }
    *ppv = std::ptr::null_mut();

    if *rclsid != CLSID_AZEZ_EXPLORER_COMMAND {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    let factory: IClassFactory = AzezClassFactory.into();
    factory.query(riid, ppv)
}

/// COM unload eligibility export.
///
/// # Safety
/// Called by the COM runtime on any thread.
#[no_mangle]
pub unsafe extern "system" fn DllCanUnloadNow() -> HRESULT {
    if ACTIVE_LOCKS.load(Ordering::SeqCst) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}

/// Allocates a null-terminated UTF-16 string using `CoTaskMemAlloc` for COM out-parameters.
fn alloc_co_task_wstr(s: &str) -> Result<PWSTR> {
    let wide: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = wide.len() * std::mem::size_of::<u16>();
    // SAFETY: `CoTaskMemAlloc` returns a valid pointer or null; we copy `wide` into it.
    unsafe {
        let ptr = CoTaskMemAlloc(bytes) as *mut u16;
        if ptr.is_null() {
            return Err(Error::from(E_POINTER));
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        Ok(PWSTR(ptr))
    }
}

/// Resolves `azez-ui.exe` located in the same directory as `azez_shellext.dll`.
fn sibling_ui_exe() -> Option<PathBuf> {
    let raw = DLL_HMODULE.load(Ordering::SeqCst);
    if raw == 0 {
        return None;
    }
    let hmod = HMODULE(raw as *mut c_void);
    let mut buf = [0u16; 1024];
    // SAFETY: `hmod` is our own loaded DLL handle; `buf` is valid writable UTF-16 memory.
    let len = unsafe { GetModuleFileNameW(hmod, &mut buf) } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    let dll_path = PathBuf::from(String::from_utf16_lossy(&buf[..len]));
    Some(dll_path.with_file_name("azez-ui.exe"))
}

/// Extracts the filesystem path of the first selected item from `IShellItemArray`.
fn extract_first_path(items: Option<&IShellItemArray>) -> Option<String> {
    let array = items?;
    // SAFETY: COM calls on a valid `IShellItemArray`; `CoTaskMemFree` releases the display name.
    unsafe {
        if array.GetCount().ok()? == 0 {
            return None;
        }
        let item = array.GetItemAt(0).ok()?;
        let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        let text = pwstr.to_string().ok();
        CoTaskMemFree(Some(pwstr.0.cast()));
        text
    }
}

/// Spawns `azez-ui.exe` via `CreateProcessW` and immediately closes the returned handles.
fn spawn_detached_process(exe: &Path, cmdline: &str) -> Result<()> {
    let app_w: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut cmd_w: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: `app_w` and `cmd_w` are null-terminated UTF-16 buffers valid for `CreateProcessW`.
    unsafe {
        CreateProcessW(
            PCWSTR(app_w.as_ptr()),
            PWSTR(cmd_w.as_mut_ptr()),
            None,
            None,
            false,
            PROCESS_CREATION_FLAGS(0),
            None,
            PCWSTR::null(),
            &si,
            &mut pi,
        )?;
        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
    }
    Ok(())
}
