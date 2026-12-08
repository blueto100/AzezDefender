//! Copy-on-Write (CoW) Staging & 1-Click Rollback ("Time Machine for Agents").

use crate::config::TargetScope;
use crate::error::{AzezError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Summary of filesystem changes made inside a Shadow CoW staging session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CowDiff {
    pub created: Vec<PathBuf>,
    pub modified: Vec<PathBuf>,
    pub deleted: Vec<PathBuf>,
}

impl CowDiff {
    pub fn is_empty(&self) -> bool {
        self.created.is_empty() && self.modified.is_empty() && self.deleted.is_empty()
    }

    pub fn total_changes(&self) -> usize {
        self.created.len() + self.modified.len() + self.deleted.len()
    }
}

/// Summary returned after accepting and merging CoW changes back to the original workspace.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MergeSummary {
    pub files_copied: usize,
    pub files_deleted: usize,
}

/// Maximum files and total bytes allowed in a Shadow CoW snapshot to prevent freezing the PC
/// if a user accidentally selects a huge directory (e.g. C:\ or a multi-GB repo).
const MAX_COW_FILES: usize = 2_500;
const MAX_COW_BYTES: u64 = 256 * 1024 * 1024; // 256 MB

/// Manages a Copy-on-Write snapshot in `.azez/staging/<session_id>/`.
#[derive(Debug, Clone)]
pub struct CowStage {
    pub session_id: String,
    pub original_scope: TargetScope,
    pub staging_root: PathBuf,
    pub staged_target: PathBuf,
    /// Relative path -> SHA-256 hex digest captured before the agent ran.
    baseline_hashes: BTreeMap<PathBuf, String>,
}

impl CowStage {
    /// Creates a CoW snapshot of `target` under `<anchor>/.azez/staging/<session_id>/`.
    pub fn create(target: &TargetScope, session_id: &str) -> Result<Self> {
        let anchor = match target {
            TargetScope::SingleFile(p) => p
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(".")),
            TargetScope::Directory(p) => p.clone(),
        };

        let staging_root = anchor.join(".azez").join("staging").join(session_id);
        std::fs::create_dir_all(&staging_root)?;

        let mut baseline_hashes = BTreeMap::new();

        let staged_target = match target {
            TargetScope::SingleFile(file_path) => {
                let file_name = file_path.file_name().ok_or_else(|| {
                    AzezError::CowStaging(format!("Invalid file path: {}", file_path.display()))
                })?;
                let dest = staging_root.join(file_name);
                if file_path.exists() {
                    std::fs::copy(file_path, &dest)?;
                    let hash = sha256_file(&dest)?;
                    baseline_hashes.insert(PathBuf::from(file_name), hash);
                }
                dest
            }
            TargetScope::Directory(dir_path) => {
                let mut copied_files: usize = 0;
                let mut copied_bytes: u64 = 0;
                for entry in WalkDir::new(dir_path)
                    .into_iter()
                    .filter_entry(|e| !is_skipped_cow_dir(e.path()))
                {
                    let entry = entry.map_err(|e| AzezError::CowStaging(e.to_string()))?;
                    let rel = entry
                        .path()
                        .strip_prefix(dir_path)
                        .map_err(|e| AzezError::CowStaging(e.to_string()))?;
                    if rel.as_os_str().is_empty() {
                        continue;
                    }
                    let dest = staging_root.join(rel);
                    if entry.file_type().is_dir() {
                        std::fs::create_dir_all(&dest)?;
                    } else if entry.file_type().is_file() {
                        copied_files += 1;
                        let fsize = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        copied_bytes = copied_bytes.saturating_add(fsize);
                        if copied_files > MAX_COW_FILES || copied_bytes > MAX_COW_BYTES {
                            let _ = std::fs::remove_dir_all(&staging_root);
                            return Err(AzezError::CowStaging(format!(
                                "Folder is too large for Safe Preview Copy (> {MAX_COW_FILES} files or > 256 MB). \
                                 Turn off 'Safe Preview Copy' or pick a smaller project folder."
                            )));
                        }
                        if let Some(parent) = dest.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        std::fs::copy(entry.path(), &dest)?;
                        let hash = sha256_file(&dest)?;
                        baseline_hashes.insert(rel.to_path_buf(), hash);
                    }
                }
                staging_root.clone()
            }
        };

        Ok(Self {
            session_id: session_id.to_string(),
            original_scope: target.clone(),
            staging_root,
            staged_target,
            baseline_hashes,
        })
    }

    /// Returns the `TargetScope` pointing inside the CoW staging directory.
    pub fn staged_scope(&self) -> TargetScope {
        match &self.original_scope {
            TargetScope::SingleFile(_) => TargetScope::SingleFile(self.staged_target.clone()),
            TargetScope::Directory(_) => TargetScope::Directory(self.staged_target.clone()),
        }
    }

    /// Computes Created / Modified / Deleted files compared against the pre-run baseline.
    pub fn compute_diff(&self) -> Result<CowDiff> {
        let mut current_hashes = BTreeMap::new();

        match &self.original_scope {
            TargetScope::SingleFile(_) => {
                if self.staged_target.exists() {
                    if let Some(name) = self.staged_target.file_name() {
                        current_hashes
                            .insert(PathBuf::from(name), sha256_file(&self.staged_target)?);
                    }
                }
            }
            TargetScope::Directory(_) => {
                if self.staging_root.exists() {
                    for entry in WalkDir::new(&self.staging_root)
                        .into_iter()
                        .filter_entry(|e| !is_azez_internal(e.path()))
                    {
                        let entry = entry.map_err(|e| AzezError::CowStaging(e.to_string()))?;
                        if !entry.file_type().is_file() {
                            continue;
                        }
                        let rel = entry
                            .path()
                            .strip_prefix(&self.staging_root)
                            .map_err(|e| AzezError::CowStaging(e.to_string()))?;
                        current_hashes.insert(rel.to_path_buf(), sha256_file(entry.path())?);
                    }
                }
            }
        }

        let mut diff = CowDiff::default();
        for (rel, cur_hash) in &current_hashes {
            match self.baseline_hashes.get(rel) {
                None => diff.created.push(rel.clone()),
                Some(old_hash) if old_hash != cur_hash => diff.modified.push(rel.clone()),
                _ => {}
            }
        }
        for rel in self.baseline_hashes.keys() {
            if !current_hashes.contains_key(rel) {
                diff.deleted.push(rel.clone());
            }
        }

        Ok(diff)
    }

    /// Applies staged changes back to the original workspace and removes the staging directory.
    pub fn accept_and_merge(&self) -> Result<MergeSummary> {
        let diff = self.compute_diff()?;
        let mut summary = MergeSummary::default();

        match &self.original_scope {
            TargetScope::SingleFile(orig) => {
                if self.staged_target.exists() {
                    if let Some(parent) = orig.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::copy(&self.staged_target, orig)?;
                    summary.files_copied += 1;
                } else if orig.exists() {
                    std::fs::remove_file(orig)?;
                    summary.files_deleted += 1;
                }
            }
            TargetScope::Directory(orig_dir) => {
                for rel in diff.created.iter().chain(diff.modified.iter()) {
                    let src = self.staging_root.join(rel);
                    let dst = orig_dir.join(rel);
                    if let Some(parent) = dst.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::copy(&src, &dst)?;
                    summary.files_copied += 1;
                }
                for rel in &diff.deleted {
                    let dst = orig_dir.join(rel);
                    if dst.exists() {
                        std::fs::remove_file(&dst)?;
                        summary.files_deleted += 1;
                    }
                }
            }
        }

        self.discard_and_rollback()?;
        Ok(summary)
    }

    /// Discards all staged changes and deletes `.azez/staging/<session_id>/`.
    pub fn discard_and_rollback(&self) -> Result<()> {
        if self.staging_root.exists() {
            std::fs::remove_dir_all(&self.staging_root)?;
        }
        Ok(())
    }
}

fn is_skipped_cow_dir(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    matches!(
        name.to_lowercase().as_str(),
        ".azez" | ".git" | "node_modules" | "target" | ".venv" | "venv" | "__pycache__" | ".next"
    )
}

fn is_azez_internal(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case(".azez"))
        .unwrap_or(false)
}

fn sha256_file(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cow_tracks_create_modify_delete_and_merges() {
        let tmp = tempfile::tempdir().unwrap();
        let orig_a = tmp.path().join("a.txt");
        let orig_b = tmp.path().join("b.txt");
        std::fs::write(&orig_a, "hello").unwrap();
        std::fs::write(&orig_b, "remove-me").unwrap();

        let scope = TargetScope::Directory(tmp.path().to_path_buf());
        let stage = CowStage::create(&scope, "test-cow-1").unwrap();

        // Simulate agent editing a.txt, deleting b.txt, creating c.txt
        std::fs::write(stage.staging_root.join("a.txt"), "hello-modified").unwrap();
        std::fs::remove_file(stage.staging_root.join("b.txt")).unwrap();
        std::fs::write(stage.staging_root.join("c.txt"), "new-file").unwrap();

        let diff = stage.compute_diff().unwrap();
        assert_eq!(diff.created, vec![PathBuf::from("c.txt")]);
        assert_eq!(diff.modified, vec![PathBuf::from("a.txt")]);
        assert_eq!(diff.deleted, vec![PathBuf::from("b.txt")]);

        // Original is untouched before merge!
        assert_eq!(std::fs::read_to_string(&orig_a).unwrap(), "hello");
        assert!(orig_b.exists());

        let summary = stage.accept_and_merge().unwrap();
        assert_eq!(summary.files_copied, 2);
        assert_eq!(summary.files_deleted, 1);
        assert_eq!(std::fs::read_to_string(&orig_a).unwrap(), "hello-modified");
        assert!(!orig_b.exists());
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("c.txt")).unwrap(),
            "new-file"
        );
    }

    #[test]
    fn cow_discard_leaves_original_intact() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("secret.py");
        std::fs::write(&file, "print('safe')").unwrap();

        let scope = TargetScope::SingleFile(file.clone());
        let stage = CowStage::create(&scope, "test-cow-2").unwrap();
        std::fs::write(&stage.staged_target, "CORRUPTED").unwrap();

        stage.discard_and_rollback().unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "print('safe')");
        assert!(!stage.staging_root.exists());
    }
}
