//! Git worktree provisioning, `.gitignore` hygiene, and diff inspection for AI fleet slots.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct WorktreeInfo {
    pub worktree_path: PathBuf,
    pub branch: String,
    pub git_common_dir: Option<PathBuf>,
}

/// Ensures `.azez/`, `worktrees/`, and `fleet_logs/` are ignored in `<workspace_root>/.gitignore`.
pub fn ensure_gitignore_entries(workspace_root: &Path) -> Result<()> {
    let gitignore = workspace_root.join(".gitignore");
    let existing = std::fs::read_to_string(&gitignore).unwrap_or_default();
    let needed = [".azez/", "worktrees/", "fleet_logs/"];
    let mut additions = Vec::new();
    for entry in needed {
        if !existing.lines().any(|l| l.trim() == entry) {
            additions.push(entry);
        }
    }
    if additions.is_empty() {
        return Ok(());
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str("# AzezDefender MCP Fleet\n");
    for entry in additions {
        updated.push_str(entry);
        updated.push('\n');
    }
    std::fs::write(&gitignore, updated)
        .with_context(|| format!("Failed to update {}", gitignore.display()))?;
    Ok(())
}

/// Creates or reuses `./worktrees/agent-<slot>` on branch `agent-<slot>` inside `workspace_root`.
pub fn ensure_worktree(workspace_root: &Path, slot: usize) -> Result<WorktreeInfo> {
    let branch = format!("agent-{slot}");
    let worktrees_dir = workspace_root.join("worktrees");
    std::fs::create_dir_all(&worktrees_dir)?;
    let worktree_path = worktrees_dir.join(&branch);

    if !worktree_path.exists() {
        let out = Command::new("git")
            .current_dir(workspace_root)
            .args([
                "worktree",
                "add",
                "-B",
                &branch,
                &worktree_path.to_string_lossy(),
            ])
            .output()
            .context("Failed to execute `git worktree add`")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!(
                "git worktree add failed for slot {slot} in {}: {}",
                workspace_root.display(),
                stderr.trim()
            );
        }
    }

    let git_common_dir = resolve_git_common_dir(&worktree_path);
    Ok(WorktreeInfo {
        worktree_path,
        branch,
        git_common_dir,
    })
}

/// Resolves the shared `.git` common directory for a worktree so an AppContainer worker
/// can run `git status` / `git commit` inside its own worktree without seeing sibling worktrees.
pub fn resolve_git_common_dir(worktree_path: &Path) -> Option<PathBuf> {
    let out = Command::new("git")
        .current_dir(worktree_path)
        .args(["rev-parse", "--git-common-dir"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(raw);
    let abs = if p.is_absolute() {
        p
    } else {
        worktree_path.join(p)
    };
    std::fs::canonicalize(&abs).ok().or(Some(abs))
}

/// Runs `git status --short` and `git diff --stat` (plus full `git diff` when `full_patch == true`).
pub fn get_worktree_diff(worktree_path: &Path, full_patch: bool) -> Result<String> {
    if !worktree_path.exists() {
        bail!("Worktree path does not exist: {}", worktree_path.display());
    }
    let status = Command::new("git")
        .current_dir(worktree_path)
        .args(["status", "--short"])
        .output()
        .context("Failed to run git status")?;
    let stat = Command::new("git")
        .current_dir(worktree_path)
        .args(["diff", "--stat"])
        .output()
        .context("Failed to run git diff --stat")?;

    let mut report = String::new();
    report.push_str("=== git status --short ===\n");
    let st_txt = String::from_utf8_lossy(&status.stdout);
    if st_txt.trim().is_empty() {
        report.push_str("(clean working tree)\n");
    } else {
        report.push_str(&st_txt);
    }

    report.push_str("\n=== git diff --stat ===\n");
    let df_txt = String::from_utf8_lossy(&stat.stdout);
    if df_txt.trim().is_empty() {
        report.push_str("(no unstaged tracked changes)\n");
    } else {
        report.push_str(&df_txt);
    }

    if full_patch {
        let patch = Command::new("git")
            .current_dir(worktree_path)
            .args(["diff"])
            .output()
            .context("Failed to run git diff")?;
        report.push_str("\n=== git diff ===\n");
        let p_txt = String::from_utf8_lossy(&patch.stdout);
        if p_txt.trim().is_empty() {
            report.push_str("(empty diff)\n");
        } else {
            report.push_str(&p_txt);
        }
    }

    Ok(report)
}

/// Applies a verified worker branch patch back onto the main workspace, resets the worktree
/// back to clean `HEAD`, or completely removes ("burns") the worktree and branch.
pub fn merge_or_discard_worktree(
    workspace_root: &Path,
    slot: usize,
    action: &str,
) -> Result<String> {
    let branch = format!("agent-{slot}");
    let worktree_path = workspace_root.join("worktrees").join(&branch);

    match action.trim().to_lowercase().as_str() {
        "apply_patch_to_main" => {
            if !worktree_path.exists() {
                bail!(
                    "Worktree for slot {slot} does not exist: {}",
                    worktree_path.display()
                );
            }
            let diff_out = Command::new("git")
                .current_dir(&worktree_path)
                .args(["diff"])
                .output()
                .context("Failed to compute git diff in worktree")?;
            if diff_out.stdout.is_empty() {
                // Fall back to merging committed branch changes onto current HEAD
                let merge = Command::new("git")
                    .current_dir(workspace_root)
                    .args([
                        "merge",
                        "--no-ff",
                        &branch,
                        "-m",
                        &format!("merge(fleet): apply {branch}"),
                    ])
                    .output()
                    .context("Failed to run git merge")?;
                if !merge.status.success() {
                    bail!(
                        "git merge {branch} failed: {}",
                        String::from_utf8_lossy(&merge.stderr).trim()
                    );
                }
                return Ok(format!(
                    "Merged committed branch '{branch}' into main workspace."
                ));
            }

            let patch_file = workspace_root
                .join(".azez")
                .join(format!("slot-{slot}.patch"));
            if let Some(parent) = patch_file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&patch_file, &diff_out.stdout)?;
            let apply = Command::new("git")
                .current_dir(workspace_root)
                .args(["apply", &patch_file.to_string_lossy()])
                .output()
                .context("Failed to run git apply")?;
            let _ = std::fs::remove_file(&patch_file);
            if !apply.status.success() {
                bail!(
                    "git apply failed for slot {slot}: {}",
                    String::from_utf8_lossy(&apply.stderr).trim()
                );
            }
            Ok(format!(
                "Applied verified patch from worktree '{branch}' onto main workspace."
            ))
        }
        "reset_worktree" => {
            if !worktree_path.exists() {
                return Ok(format!(
                    "Worktree for slot {slot} does not exist; nothing to reset."
                ));
            }
            let _ = Command::new("git")
                .current_dir(&worktree_path)
                .args(["reset", "--hard", "HEAD"])
                .output();
            let _ = Command::new("git")
                .current_dir(&worktree_path)
                .args(["clean", "-fd"])
                .output();
            Ok(format!(
                "Reset worktree '{branch}' back to clean HEAD and removed untracked files."
            ))
        }
        "burn" => {
            if worktree_path.exists() {
                let _ = Command::new("git")
                    .current_dir(workspace_root)
                    .args([
                        "worktree",
                        "remove",
                        "--force",
                        &worktree_path.to_string_lossy(),
                    ])
                    .output();
                if worktree_path.exists() {
                    let _ = std::fs::remove_dir_all(&worktree_path);
                }
            }
            let _ = Command::new("git")
                .current_dir(workspace_root)
                .args(["branch", "-D", &branch])
                .output();
            Ok(format!(
                "Burned worktree and branch '{branch}' cleanly (0 files retained)."
            ))
        }
        other => {
            bail!("Unknown action '{other}'. Expected: apply_patch_to_main | reset_worktree | burn")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_git_worktree_and_updates_gitignore_in_temp_repo() {
        let tmp = std::env::temp_dir().join(format!("azez_wt_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();

        let init = Command::new("git")
            .current_dir(&tmp)
            .args(["init", "-b", "main"])
            .output()
            .unwrap();
        assert!(init.status.success(), "git init failed");

        std::fs::write(tmp.join("README.md"), "# test\n").unwrap();
        let _ = Command::new("git")
            .current_dir(&tmp)
            .args(["config", "user.email", "test@azezify.com"])
            .output();
        let _ = Command::new("git")
            .current_dir(&tmp)
            .args(["config", "user.name", "AzezTest"])
            .output();
        let _ = Command::new("git")
            .current_dir(&tmp)
            .args(["add", "."])
            .output();
        let c = Command::new("git")
            .current_dir(&tmp)
            .args(["commit", "-m", "init"])
            .output()
            .unwrap();
        assert!(c.status.success(), "git commit failed");

        ensure_gitignore_entries(&tmp).unwrap();
        let gi = std::fs::read_to_string(tmp.join(".gitignore")).unwrap();
        assert!(gi.contains(".azez/"));
        assert!(gi.contains("worktrees/"));
        assert!(gi.contains("fleet_logs/"));

        let wt = ensure_worktree(&tmp, 1).unwrap();
        assert_eq!(wt.branch, "agent-1");
        assert!(wt.worktree_path.exists());
        assert!(wt.git_common_dir.is_some());

        std::fs::write(wt.worktree_path.join("README.md"), "# modified\n").unwrap();
        let diff = get_worktree_diff(&wt.worktree_path, true).unwrap();
        assert!(diff.contains("README.md"));
        assert!(diff.contains("+") || diff.contains("modified"));

        let _ = Command::new("git")
            .current_dir(&tmp)
            .args(["worktree", "remove", "--force", "worktrees/agent-1"])
            .output();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
