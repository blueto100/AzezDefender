//! `azez-firewall` — AppContainer-SID-scoped network policy and real-time TCP connection monitor.

pub mod rules;
pub mod tcp_monitor;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use rules::{FirewallGuard, FirewallStatus, DEFAULT_AI_ALLOWLIST};
pub use tcp_monitor::{list_tcp_connections_for_pids, TcpConnectionInfo, TcpState};

/// Network isolation mode for a sandboxed AI agent session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    /// Air-Gapped: strips `INTERNET_CLIENT` AppContainer capability SID completely.
    /// The kernel denies all outbound/inbound sockets with WSAEACCES.
    #[default]
    None,
    /// AI API Allowlist: grants `INTERNET_CLIENT` capability, resolves trusted AI/dev
    /// endpoints, and manages temporary AppContainer-SID-scoped Windows Firewall rules.
    Allowlist,
    /// Full Internet (Monitored): grants `INTERNET_CLIENT` capability and streams
    /// active TCP endpoints mapped to sandbox PIDs via `GetExtendedTcpTable`.
    FullMonitored,
}

impl NetworkMode {
    /// Whether this mode requires the Win32 `WinCapabilityInternetClientSid` capability.
    pub fn needs_internet_capability(self) -> bool {
        matches!(self, Self::Allowlist | Self::FullMonitored)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::None => "Air-Gapped (Zero Network)",
            Self::Allowlist => "AI API Allowlist",
            Self::FullMonitored => "Full Internet (Monitored)",
        }
    }
}

impl std::fmt::Display for NetworkMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.label())
    }
}

#[derive(Debug, Error)]
pub enum FirewallError {
    #[error("Failed to execute netsh advfirewall: {0}")]
    CommandFailed(String),
    #[error("Failed to query Win32 TCP table: {0}")]
    TcpTableError(String),
}
