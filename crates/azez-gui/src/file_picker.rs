//! Native Win32 COM File & Folder Picker (`IFileOpenDialog`).
//! Runs on an isolated STA thread with custom dialog titles and never panics.

use std::path::PathBuf;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::UI::Shell::{
    FileOpenDialog, IFileOpenDialog, FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS,
    SIGDN_FILESYSPATH,
};

/// Opens a native Windows file picker dialog with a custom title.
pub fn pick_file_with_title(title: &str) -> Option<PathBuf> {
    let title = title.to_string();
    std::thread::spawn(move || run_dialog(false, &title))
        .join()
        .ok()
        .flatten()
}

/// Opens a native Windows file picker dialog.
pub fn pick_file() -> Option<PathBuf> {
    pick_file_with_title("AzezDefender — Select File")
}

/// Opens a native Windows folder picker dialog.
pub fn pick_folder() -> Option<PathBuf> {
    std::thread::spawn(|| run_dialog(true, "AzezDefender — Select Workspace Folder"))
        .join()
        .ok()
        .flatten()
}

fn run_dialog(pick_folder: bool, title: &str) -> Option<PathBuf> {
    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let needs_uninit = hr.is_ok();

        let result = (|| -> Option<PathBuf> {
            let dialog: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
            let mut opts = dialog.GetOptions().ok()?;
            opts |= FOS_FORCEFILESYSTEM;
            if pick_folder {
                opts |= FOS_PICKFOLDERS;
            } else {
                opts |= FOS_FILEMUSTEXIST;
            }
            dialog.SetOptions(opts).ok()?;
            let h_title = HSTRING::from(title);
            let _ = dialog.SetTitle(PCWSTR(h_title.as_ptr()));
            dialog.Show(None).ok()?;
            let item = dialog.GetResult().ok()?;
            let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
            let path_str = pwstr.to_string().ok();
            CoTaskMemFree(Some(pwstr.0.cast()));
            path_str.map(PathBuf::from)
        })();

        if needs_uninit {
            CoUninitialize();
        }
        result
    }
}
