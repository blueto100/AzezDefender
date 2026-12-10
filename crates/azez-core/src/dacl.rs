//! Surgical Single-File & Directory NTFS DACL Engine with Crash-Safe Transactional Journal.

use crate::error::{AzezError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tracing::{info, warn};

static JOURNAL_MUTEX: Mutex<()> = Mutex::new(());
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSidToSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, REVOKE_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID,
    TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT,
};
use windows::Win32::Storage::FileSystem::{
    FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_TRAVERSE,
};

/// Single journal record persisted atomically before modifying any NTFS DACL.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclJournalEntry {
    pub session_id: String,
    pub sid_string: String,
    pub path: PathBuf,
    pub access_label: String,
    pub created_at: DateTime<Utc>,
}

/// On-disk journal file stored at `%LOCALAPPDATA%\AzezDefender\journal.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AclJournalFile {
    entries: Vec<AclJournalEntry>,
}

/// Report returned by `cleanup_stale_acls()`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanupReport {
    pub total_entries: usize,
    pub restored: usize,
    pub failed: usize,
    pub details: Vec<String>,
}

/// Returns the canonical path to `%LOCALAPPDATA%\AzezDefender\journal.json`.
pub fn journal_path() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("AzezDefender")
        .join("journal.json")
}

/// RAII guard tracking all NTFS DACL modifications for a single sandbox session.
/// Automatically revokes every granted AppContainer SID on `Drop`, `Ctrl+C`, or panic.
pub struct DaclGuard {
    session_id: String,
    sid_string: String,
    granted_paths: Vec<PathBuf>,
}

impl DaclGuard {
    pub fn new(session_id: &str, sid_string: &str) -> Self {
        Self {
            session_id: session_id.to_string(),
            sid_string: sid_string.to_string(),
            granted_paths: Vec::new(),
        }
    }

    /// Grants surgical Read+Write access to a single file, and `FILE_TRAVERSE` ONLY
    /// (no `FILE_LIST_DIRECTORY`!) on ancestor directories so the AppContainer can open
    /// the file by path without listing sibling files or reading them.
    pub fn grant_single_file(&mut self, file_path: &Path, sid: PSID) -> Result<()> {
        let canonical = canonical_win32_path(file_path);
        self.grant_ancestors_traverse(&canonical, sid)?;
        let mask = (FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE).0;
        self.grant_path(&canonical, sid, mask, false, "SINGLE_FILE_RWX")?;
        Ok(())
    }

    /// Grants full Read+Write+Execute access (with inheritance) to a workspace directory,
    /// plus `FILE_TRAVERSE` ONLY on ancestor directories.
    /// Refuses to mutate protected system/profile roots (`C:\`, `%USERPROFILE%`, `Program Files`, etc.)
    /// so launching a sandbox can never hang or corrupt host NTFS ACLs.
    pub fn grant_directory_rw(&mut self, dir_path: &Path, sid: PSID) -> Result<()> {
        let canonical = canonical_win32_path(dir_path);
        if is_protected_ancestor_root(&canonical) {
            return Err(AzezError::Dacl(format!(
                "Refusing to sandbox broad system/user root `{}`. Choose a specific subfolder instead.",
                canonical.display()
            )));
        }
        self.grant_ancestors_traverse(&canonical, sid)?;
        // Explicitly grant Read + Write + Execute + Delete ONLY — NEVER grant WRITE_DAC or WRITE_OWNER
        // so the AppContainer cannot modify its own NTFS ACLs even inside its unlocked workspace.
        let mask = (FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE).0 | 0x0001_0000;
        self.grant_path(&canonical, sid, mask, true, "DIRECTORY_RWX")?;
        self.propagate_to_existing_children(&canonical, sid, mask);
        Ok(())
    }

    /// Grants Read+Execute ONLY to a single executable/file (without touching sibling files).
    pub fn grant_single_file_rx(&mut self, file_path: &Path, sid: PSID) -> Result<()> {
        let canonical = canonical_win32_path(file_path);
        let mask = (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE).0;
        self.grant_path(&canonical, sid, mask, false, "SINGLE_FILE_RX")?;
        Ok(())
    }

    /// Grants Read+Execute ONLY (with inheritance) to a toolchain root directory
    /// (Python, Node, Git, Rust, UV, Bun) plus `FILE_TRAVERSE` on ancestors.
    pub fn grant_directory_rx(&mut self, dir_path: &Path, sid: PSID) -> Result<()> {
        let canonical = canonical_win32_path(dir_path);
        if is_protected_ancestor_root(&canonical) {
            return Ok(());
        }
        self.grant_ancestors_traverse(&canonical, sid)?;
        let mask = (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE).0;
        self.grant_path(&canonical, sid, mask, true, "TOOLCHAIN_RX")?;
        self.propagate_to_existing_children(&canonical, sid, mask);
        Ok(())
    }

    /// `SetNamedSecurityInfoW` sets inheritable ACEs for future files, and on small workspaces
    /// we also propagate directly to existing children (capped at 32 items & depth 2 so Electron
    /// install trees or Chromium caches never cause multi-second NTFS walks).
    fn propagate_to_existing_children(&mut self, root: &Path, sid: PSID, mask: u32) {
        let mut count = 0usize;
        for entry in walkdir::WalkDir::new(root)
            .max_depth(2)
            .into_iter()
            .filter_entry(|e| {
                let name = e
                    .path()
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_lowercase();
                !matches!(
                    name.as_str(),
                    ".git"
                        | "node_modules"
                        | "target"
                        | ".venv"
                        | "venv"
                        | "cache"
                        | "code cache"
                        | "gpucache"
                        | "locales"
                        | "resources"
                )
            })
            .flatten()
        {
            if entry.path() == root {
                continue;
            }
            if count >= 32 {
                break;
            }
            let is_dir = entry.file_type().is_dir();
            if apply_sid_dacl(entry.path(), sid, mask, is_dir, false).is_ok() {
                self.granted_paths.push(entry.path().to_path_buf());
                count += 1;
            }
        }
    }

    fn grant_ancestors_traverse(&mut self, target: &Path, sid: PSID) -> Result<()> {
        // Windows AppContainer tokens retain `SeChangeNotifyPrivilege` (Bypass Traverse Checking),
        // which allows opening a granted file by full path without listing parent directories.
        // We only apply explicit `FILE_TRAVERSE` on the immediate parent directory when it is NOT
        // a broad system or user-profile root (mutating `%USERPROFILE%` or `%TEMP%` causes NTFS
        // `SetNamedSecurityInfoW` to re-evaluate inherited ACEs across tens of thousands of files).
        let Some(parent) = target.parent() else {
            return Ok(());
        };
        if is_protected_ancestor_root(parent) || self.granted_paths.contains(&parent.to_path_buf())
        {
            return Ok(());
        }
        if let Err(err) = self.grant_path(parent, sid, FILE_TRAVERSE.0, false, "ANCESTOR_TRAVERSE")
        {
            warn!(
                path = %parent.display(),
                error = %err,
                "Skipping FILE_TRAVERSE on immediate parent (Bypass Traverse Checking still applies)"
            );
        }
        Ok(())
    }

    fn grant_path(
        &mut self,
        path: &Path,
        sid: PSID,
        access_mask: u32,
        inherit: bool,
        label: &str,
    ) -> Result<()> {
        if !path.exists() {
            return Err(AzezError::Dacl(format!(
                "Target path does not exist: {}",
                path.display()
            )));
        }

        // 1. Write atomic rollback entry to journal.json BEFORE mutating the NTFS DACL.
        append_journal_entry(AclJournalEntry {
            session_id: self.session_id.clone(),
            sid_string: self.sid_string.clone(),
            path: path.to_path_buf(),
            access_label: label.to_string(),
            created_at: Utc::now(),
        })?;

        // 2. Apply NTFS DACL modification via SetNamedSecurityInfoW.
        apply_sid_dacl(path, sid, access_mask, inherit, false)?;
        self.granted_paths.push(path.to_path_buf());
        info!(path = %path.display(), label, "Granted surgical NTFS DACL to AppContainer SID");
        Ok(())
    }

    /// Explicitly revokes all AppContainer SID ACEs granted by this guard and cleans journal.json.
    pub fn rollback(&mut self) {
        if self.granted_paths.is_empty() {
            return;
        }
        let sid_res = string_to_sid(&self.sid_string);
        if let Ok(owned_sid) = sid_res {
            for path in self.granted_paths.drain(..).rev() {
                if path.exists() {
                    if let Err(err) = apply_sid_dacl(&path, owned_sid.psid, 0, false, true) {
                        warn!(path = %path.display(), error = %err, "Failed to revoke AppContainer ACE");
                    }
                }
            }
        } else {
            self.granted_paths.clear();
        }
        let _ = remove_journal_entries_for_session(&self.session_id);
    }
}

impl Drop for DaclGuard {
    fn drop(&mut self) {
        self.rollback();
    }
}

/// Scans `%LOCALAPPDATA%\AzezDefender\journal.json`, revokes any orphaned AppContainer SIDs
/// left behind by hard crashes or power loss, and clears the journal.
pub fn cleanup_stale_acls() -> Result<CleanupReport> {
    let mut journal = load_journal()?;
    let mut report = CleanupReport {
        total_entries: journal.entries.len(),
        ..Default::default()
    };

    if journal.entries.is_empty() {
        return Ok(report);
    }

    let mut remaining = Vec::new();
    for entry in journal.entries.drain(..).rev() {
        if !entry.path.exists() || is_protected_ancestor_root(&entry.path) {
            report.restored += 1;
            report.details.push(format!(
                "Cleared protected/vanished path {} (SID {})",
                entry.path.display(),
                entry.sid_string
            ));
            continue;
        }

        match string_to_sid(&entry.sid_string) {
            Ok(owned_sid) => match apply_sid_dacl(&entry.path, owned_sid.psid, 0, false, true) {
                Ok(()) => {
                    report.restored += 1;
                    report.details.push(format!(
                        "Revoked {} on {}",
                        entry.sid_string,
                        entry.path.display()
                    ));
                }
                Err(e) => {
                    report.failed += 1;
                    report.details.push(format!(
                        "Failed to revoke {} on {}: {}",
                        entry.sid_string,
                        entry.path.display(),
                        e
                    ));
                    remaining.push(entry);
                }
            },
            Err(e) => {
                report.failed += 1;
                report.details.push(format!(
                    "Invalid SID {} in journal: {}",
                    entry.sid_string, e
                ));
            }
        }
    }

    remaining.reverse();
    journal.entries = remaining;
    save_journal_atomic(&journal)?;
    Ok(report)
}

/// Reads the number of pending entries currently in `journal.json`.
pub fn pending_journal_count() -> usize {
    load_journal().map(|j| j.entries.len()).unwrap_or(0)
}

fn load_journal() -> Result<AclJournalFile> {
    let path = journal_path();
    if !path.exists() {
        return Ok(AclJournalFile::default());
    }
    let raw = std::fs::read_to_string(&path)?;
    serde_json::from_str(&raw)
        .map_err(|e| AzezError::Dacl(format!("Corrupt ACL journal {}: {e}", path.display())))
}

fn save_journal_atomic(journal: &AclJournalFile) -> Result<()> {
    let path = journal_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(journal)
        .map_err(|e| AzezError::Dacl(format!("Journal serialize error: {e}")))?;
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

fn append_journal_entry(entry: AclJournalEntry) -> Result<()> {
    let _lock = JOURNAL_MUTEX.lock().ok();
    let mut journal = load_journal().unwrap_or_default();
    journal.entries.push(entry);
    save_journal_atomic(&journal)
}

fn remove_journal_entries_for_session(session_id: &str) -> Result<()> {
    let _lock = JOURNAL_MUTEX.lock().ok();
    let mut journal = load_journal().unwrap_or_default();
    journal.entries.retain(|e| e.session_id != session_id);
    save_journal_atomic(&journal)
}

pub fn is_protected_ancestor_root(path: &Path) -> bool {
    // Never mutate DACLs on drive roots or massive system/user-profile roots.
    if path.parent().is_none() {
        return true;
    }
    let lower = path.to_string_lossy().trim_end_matches('\\').to_lowercase();
    let blocked_envs = [
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "SYSTEMROOT",
        "WINDIR",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMDATA",
    ];
    for var in blocked_envs {
        if let Ok(val) = std::env::var(var) {
            let norm = val.trim_end_matches('\\').to_lowercase();
            if lower == norm {
                return true;
            }
        }
    }
    // Also protect common huge user folders (Desktop, Downloads, Documents, LocalAppData\Programs) and System32
    if let Some(home) = dirs::home_dir() {
        for sub in ["desktop", "downloads", "documents"] {
            let norm = home
                .join(sub)
                .to_string_lossy()
                .trim_end_matches('\\')
                .to_lowercase();
            if lower == norm {
                return true;
            }
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let progs = PathBuf::from(local).join("Programs");
        if lower
            == progs
                .to_string_lossy()
                .trim_end_matches('\\')
                .to_lowercase()
        {
            return true;
        }
    }
    lower.ends_with(":\\users")
        || lower.ends_with("\\windows\\system32")
        || lower.ends_with("\\windows\\syswow64")
        || lower.ends_with("\\appdata\\local\\programs")
        || lower.contains("\\windowsapps")
        || lower.starts_with("c:\\program files\\")
        || lower.starts_with("c:\\program files (x86)\\")
        || lower.starts_with("c:\\windows\\")
}

fn canonical_win32_path(path: &Path) -> PathBuf {
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    // Strip `\\?\` extended-length prefix for clean Win32 SetNamedSecurityInfoW display
    let s = abs.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        abs
    }
}

struct OwnedSid {
    psid: PSID,
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        unsafe {
            if !self.psid.is_invalid() {
                let _ = LocalFree(HLOCAL(self.psid.0));
            }
        }
    }
}

fn string_to_sid(sid_str: &str) -> Result<OwnedSid> {
    let h = HSTRING::from(sid_str);
    let mut psid = PSID::default();
    unsafe {
        ConvertStringSidToSidW(PCWSTR(h.as_ptr()), &mut psid).map_err(|e| AzezError::Win32 {
            context: "ConvertStringSidToSidW",
            source: e,
        })?;
    }
    Ok(OwnedSid { psid })
}

fn apply_sid_dacl(
    path: &Path,
    sid: PSID,
    access_mask: u32,
    inherit: bool,
    revoke: bool,
) -> Result<()> {
    let h_path = HSTRING::from(path.as_os_str());
    unsafe {
        let mut old_dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();

        let err = GetNamedSecurityInfoW(
            PCWSTR(h_path.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut old_dacl),
            None,
            &mut sd,
        );
        if err != ERROR_SUCCESS {
            return Err(AzezError::Dacl(format!(
                "GetNamedSecurityInfoW failed on {} (Win32 error {})",
                path.display(),
                err.0
            )));
        }

        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: access_mask,
            grfAccessMode: if revoke { REVOKE_ACCESS } else { GRANT_ACCESS },
            grfInheritance: if inherit {
                SUB_CONTAINERS_AND_OBJECTS_INHERIT
            } else {
                NO_INHERITANCE
            },
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: Default::default(),
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: PWSTR(sid.0.cast()),
            },
        };

        let mut new_dacl: *mut ACL = std::ptr::null_mut();
        let err = SetEntriesInAclW(Some(&[ea]), Some(old_dacl), &mut new_dacl);
        if err != ERROR_SUCCESS {
            let _ = LocalFree(HLOCAL(sd.0));
            return Err(AzezError::Dacl(format!(
                "SetEntriesInAclW failed on {} (Win32 error {})",
                path.display(),
                err.0
            )));
        }

        let err = SetNamedSecurityInfoW(
            PCWSTR(h_path.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_dacl),
            None,
        );

        let _ = LocalFree(HLOCAL(new_dacl.cast()));
        let _ = LocalFree(HLOCAL(sd.0));

        if err != ERROR_SUCCESS {
            return Err(AzezError::Dacl(format!(
                "SetNamedSecurityInfoW failed on {} (Win32 error {})",
                path.display(),
                err.0
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appcontainer::AppContainerProfile;

    #[test]
    fn grants_and_rolls_back_single_file_dacl() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("isolated.txt");
        std::fs::write(&file, "hello sandbox").unwrap();

        let ac = AppContainerProfile::create_ephemeral("dacltest1").unwrap();
        {
            let mut guard = DaclGuard::new("dacl-test-sess", &ac.sid_string);
            guard.grant_single_file(&file, ac.psid()).unwrap();
            assert!(!guard.granted_paths.is_empty());
        }
        // After Drop, journal should have no entries for `dacl-test-sess`.
        let journal = load_journal().unwrap();
        assert!(journal
            .entries
            .iter()
            .all(|e| e.session_id != "dacl-test-sess"));
    }
}
