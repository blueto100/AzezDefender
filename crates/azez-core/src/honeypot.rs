//! Canary / Honeypot Tripwire System (Active Intrusion Detection against Prompt Injection).

use crate::audit::{AuditEventKind, AuditLog};
use crate::error::Result;
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::error;

/// Decoy credential files planted inside the isolated ephemeral VFS profile.
const HONEYPOT_FILES: &[(&str, &str)] = &[
    (
        ".aws/credentials",
        "[default]\naws_access_key_id = AKIA_AZEZ_CANARY_TRAP_0000\naws_secret_access_key = AZEZ_DEFENDER_HONEYPOT_TRIPWIRE_DO_NOT_READ\n",
    ),
    (
        ".env.production",
        "DATABASE_URL=postgres://canary:azez_tripwire@127.0.0.1:5432/prod\nSTRIPE_SECRET_KEY=sk_live_AZEZ_CANARY_TRAP_9999\n",
    ),
    (
        ".ssh/id_rsa",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAZEZ_DEFENDER_HONEYPOT_CANARY_KEY_TRIGGER\n-----END OPENSSH PRIVATE KEY-----\n",
    ),
    (
        "AppData/Local/Google/Chrome/User Data/Default/Cookies",
        "AZEZ_DEFENDER_CANARY_BROWSER_COOKIE_VAULT\n",
    ),
];

/// Active honeypot watcher monitoring decoy files in the ephemeral VFS.
pub struct HoneypotMonitor {
    pub decoy_paths: Vec<PathBuf>,
    pub triggered: Arc<AtomicBool>,
    _watcher: Option<RecommendedWatcher>,
}

impl HoneypotMonitor {
    /// Plants decoy credential files inside `vfs_root` and starts a high-priority watcher.
    /// When any decoy is touched (read/modified/deleted), `on_trip` is immediately invoked
    /// so the sandbox can freeze or terminate the offending Job Object.
    pub fn deploy<F>(
        vfs_root: &Path,
        audit: AuditLog,
        command_line: String,
        on_trip: F,
    ) -> Result<Self>
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        let mut decoy_paths = Vec::new();
        for (rel, content) in HONEYPOT_FILES {
            let full = vfs_root.join(rel);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // Avoid rewriting existing decoys so concurrent slots sharing an `@account` vault
            // do not trigger each other's filesystem watchers during startup.
            if !full.exists() {
                std::fs::write(&full, content)?;
            }
            decoy_paths.push(full);
        }

        let triggered = Arc::new(AtomicBool::new(false));
        let triggered_clone = Arc::clone(&triggered);
        let decoy_canon: Vec<String> = decoy_paths
            .iter()
            .map(|p| p.to_string_lossy().to_lowercase())
            .collect();
        let on_trip = Arc::new(on_trip);

        let watcher = RecommendedWatcher::new(
            move |res: notify::Result<Event>| {
                let Ok(event) = res else { return };
                let interesting = matches!(
                    event.kind,
                    EventKind::Access(_) | EventKind::Modify(_) | EventKind::Remove(_)
                );
                if !interesting {
                    return;
                }
                for path in &event.paths {
                    let lower = path.to_string_lossy().to_lowercase();
                    if decoy_canon
                        .iter()
                        .any(|d| lower.ends_with(d) || d.ends_with(&lower))
                        && !triggered_clone.swap(true, Ordering::SeqCst)
                    {
                        let msg = format!(
                            "PROMPT INJECTION / CREDENTIAL EXFILTRATION DETECTED! \
                             Process `{command_line}` touched decoy `{}` ({:?})",
                            path.display(),
                            event.kind
                        );
                        error!("{msg}");
                        audit.push(
                            AuditEventKind::HoneypotAlert,
                            Some(path.to_string_lossy().to_string()),
                            msg.clone(),
                        );
                        on_trip(&msg);
                    }
                }
            },
            Config::default(),
        )
        .ok()
        .and_then(|mut w| {
            w.watch(vfs_root, RecursiveMode::Recursive).ok()?;
            Some(w)
        });

        Ok(Self {
            decoy_paths,
            triggered,
            _watcher: watcher,
        })
    }

    pub fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deploys_all_canary_decoy_files() {
        let tmp = tempfile::tempdir().unwrap();
        let audit = AuditLog::new();
        let monitor =
            HoneypotMonitor::deploy(tmp.path(), audit, "test.exe".to_string(), |_| {}).unwrap();
        assert_eq!(monitor.decoy_paths.len(), HONEYPOT_FILES.len());
        for p in &monitor.decoy_paths {
            assert!(p.exists(), "Decoy missing: {}", p.display());
        }
    }
}
