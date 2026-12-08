//! Real-time PID-mapped TCP endpoint telemetry using Win32 `GetExtendedTcpTable`.

use crate::FirewallError;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::Ipv4Addr;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::AF_INET;

/// Human-readable TCP connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    Unknown(u32),
}

impl From<u32> for TcpState {
    fn from(v: u32) -> Self {
        match v {
            1 => Self::Closed,
            2 => Self::Listen,
            3 => Self::SynSent,
            4 => Self::SynReceived,
            5 => Self::Established,
            6 => Self::FinWait1,
            7 => Self::FinWait2,
            8 => Self::CloseWait,
            9 => Self::Closing,
            10 => Self::LastAck,
            11 => Self::TimeWait,
            12 => Self::DeleteTcb,
            other => Self::Unknown(other),
        }
    }
}

impl std::fmt::Display for TcpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => write!(f, "CLOSED"),
            Self::Listen => write!(f, "LISTEN"),
            Self::SynSent => write!(f, "SYN_SENT"),
            Self::SynReceived => write!(f, "SYN_RCVD"),
            Self::Established => write!(f, "ESTABLISHED"),
            Self::FinWait1 => write!(f, "FIN_WAIT1"),
            Self::FinWait2 => write!(f, "FIN_WAIT2"),
            Self::CloseWait => write!(f, "CLOSE_WAIT"),
            Self::Closing => write!(f, "CLOSING"),
            Self::LastAck => write!(f, "LAST_ACK"),
            Self::TimeWait => write!(f, "TIME_WAIT"),
            Self::DeleteTcb => write!(f, "DELETE_TCB"),
            Self::Unknown(n) => write!(f, "STATE({n})"),
        }
    }
}

/// Active TCP socket owned by a sandboxed process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpConnectionInfo {
    pub pid: u32,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: TcpState,
}

/// Queries the Windows kernel TCP table via `GetExtendedTcpTable` and filters rows
/// belonging to any PID in `pids`. If `pids` is empty, returns an empty vector.
pub fn list_tcp_connections_for_pids(
    pids: &[u32],
) -> Result<Vec<TcpConnectionInfo>, FirewallError> {
    if pids.is_empty() {
        return Ok(Vec::new());
    }
    let pid_set: HashSet<u32> = pids.iter().copied().collect();

    let mut buf_size: u32 = 0;
    // First call to determine required buffer size.
    let status = unsafe {
        GetExtendedTcpTable(
            None,
            &mut buf_size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };

    if status != ERROR_INSUFFICIENT_BUFFER.0 && status != NO_ERROR.0 {
        return Err(FirewallError::TcpTableError(format!(
            "GetExtendedTcpTable sizing call failed with Win32 error {status}"
        )));
    }

    if buf_size == 0 {
        return Ok(Vec::new());
    }

    let mut buffer = vec![0u8; buf_size as usize];
    let status = unsafe {
        GetExtendedTcpTable(
            Some(buffer.as_mut_ptr().cast()),
            &mut buf_size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };

    if status != NO_ERROR.0 {
        return Err(FirewallError::TcpTableError(format!(
            "GetExtendedTcpTable data call failed with Win32 error {status}"
        )));
    }

    let mut results = Vec::new();
    unsafe {
        let table = &*(buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>());
        let count = table.dwNumEntries as usize;
        let first_row = table.table.as_ptr();
        let rows: &[MIB_TCPROW_OWNER_PID] = std::slice::from_raw_parts(first_row, count);

        for row in rows {
            if !pid_set.contains(&row.dwOwningPid) {
                continue;
            }
            let local_ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
            let remote_ip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
            let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);

            results.push(TcpConnectionInfo {
                pid: row.dwOwningPid,
                local_addr: local_ip.to_string(),
                local_port,
                remote_addr: remote_ip.to_string(),
                remote_port,
                state: TcpState::from(row.dwState),
            });
        }
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_pids_returns_empty() {
        let conns = list_tcp_connections_for_pids(&[]).expect("query should succeed");
        assert!(conns.is_empty());
    }

    #[test]
    fn current_pid_query_succeeds() {
        let pid = std::process::id();
        let conns = list_tcp_connections_for_pids(&[pid]).expect("query should succeed");
        // Current test runner process may have 0 or more sockets, just verify no error.
        let _ = conns.len();
    }
}
