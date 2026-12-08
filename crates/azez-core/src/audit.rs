//! Real-time Audit & Tripwire Feed with JSON and Markdown report export.

use chrono::{DateTime, Utc};
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Severity / category of an audit feed event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditEventKind {
    Read,
    Write,
    Create,
    Delete,
    Blocked,
    HoneypotAlert,
    ProcessStart,
    ProcessExit,
    Network,
    System,
}

impl AuditEventKind {
    pub fn badge(self) -> &'static str {
        match self {
            Self::Read => "READ",
            Self::Write => "WRITE",
            Self::Create => "CREATE",
            Self::Delete => "DELETE",
            Self::Blocked => "BLOCKED",
            Self::HoneypotAlert => "HONEYPOT_ALERT",
            Self::ProcessStart => "PROC_START",
            Self::ProcessExit => "PROC_EXIT",
            Self::Network => "NETWORK",
            Self::System => "SYSTEM",
        }
    }
}

/// A single timestamped audit event captured during a sandbox session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: DateTime<Utc>,
    pub kind: AuditEventKind,
    pub path: Option<String>,
    pub detail: String,
}

/// Thread-safe audit event log shared between core, watchers, CLI, and GUI.
#[derive(Debug, Clone, Default)]
pub struct AuditLog {
    events: Arc<Mutex<Vec<AuditEvent>>>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, kind: AuditEventKind, path: Option<String>, detail: impl Into<String>) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(AuditEvent {
                timestamp: Utc::now(),
                kind,
                path,
                detail: detail.into(),
            });
        }
    }

    pub fn snapshot(&self) -> Vec<AuditEvent> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn has_honeypot_alert(&self) -> bool {
        self.events
            .lock()
            .map(|g| g.iter().any(|e| e.kind == AuditEventKind::HoneypotAlert))
            .unwrap_or(false)
    }

    /// Exports the audit log to pretty-printed JSON.
    pub fn export_json(&self) -> String {
        serde_json::to_string_pretty(&self.snapshot()).unwrap_or_else(|_| "[]".to_string())
    }

    /// Exports the audit log as a clean Markdown security report.
    pub fn export_markdown(&self, session_id: &str) -> String {
        let events = self.snapshot();
        let mut md = format!(
            "# AzezDefender Audit Report\n\n- **Session ID:** `{session_id}`\n- **Total Events:** {}\n- **Honeypot Alerts:** {}\n\n| Timestamp (UTC) | Event | Path | Detail |\n|---|---|---|---|\n",
            events.len(),
            events.iter().filter(|e| e.kind == AuditEventKind::HoneypotAlert).count()
        );
        for ev in events {
            let ts = ev.timestamp.format("%H:%M:%S%.3f");
            let p = ev.path.unwrap_or_else(|| "-".to_string());
            let detail = ev.detail.replace('|', "\\|");
            md.push_str(&format!(
                "| `{ts}` | **{}** | `{p}` | {detail} |\n",
                ev.kind.badge()
            ));
        }
        md
    }
}

/// Live filesystem watcher that records file creates, writes, and deletes in the target workspace.
pub struct WorkspaceAuditWatcher {
    _watcher: RecommendedWatcher,
}

impl WorkspaceAuditWatcher {
    pub fn start(watch_path: &Path, log: AuditLog) -> Option<Self> {
        let log_clone = log.clone();
        let mut watcher = RecommendedWatcher::new(
            move |res: notify::Result<Event>| {
                if let Ok(event) = res {
                    let kind = match event.kind {
                        EventKind::Create(_) => AuditEventKind::Create,
                        EventKind::Modify(_) => AuditEventKind::Write,
                        EventKind::Remove(_) => AuditEventKind::Delete,
                        EventKind::Access(_) => AuditEventKind::Read,
                        _ => return,
                    };
                    for path in event.paths {
                        let s = path.to_string_lossy().to_string();
                        if s.contains("\\.azez\\") || s.contains("/.azez/") {
                            continue;
                        }
                        log_clone.push(
                            kind,
                            Some(s),
                            format!("Workspace filesystem {:?}", event.kind),
                        );
                    }
                }
            },
            Config::default(),
        )
        .ok()?;

        let mode = if watch_path.is_dir() {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };
        let target = if watch_path.is_file() {
            watch_path.parent().unwrap_or(watch_path)
        } else {
            watch_path
        };
        watcher.watch(target, mode).ok()?;
        Some(Self { _watcher: watcher })
    }
}
