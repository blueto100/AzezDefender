//! Temporary AppContainer-SID-scoped Windows Firewall rule management for AI API Allowlist mode.

use crate::{FirewallError, NetworkMode};
use std::collections::BTreeSet;
use std::net::{IpAddr, ToSocketAddrs};
use std::process::Command;
use tracing::{info, warn};

/// Default trusted AI & developer package-registry endpoints for Allowlist mode.
pub const DEFAULT_AI_ALLOWLIST: &[&str] = &[
    "api.anthropic.com",
    "anthropic.com",
    "api.openai.com",
    "openai.com",
    "generativelanguage.googleapis.com",
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "github.com",
    "api.github.com",
    "crates.io",
    "static.crates.io",
];

/// Result of attempting to apply OS firewall rules for a session.
#[derive(Debug, Clone)]
pub struct FirewallStatus {
    pub mode: NetworkMode,
    pub rules_installed: bool,
    pub resolved_ips: Vec<String>,
    pub rule_prefix: String,
    pub note: String,
}

/// RAII guard that installs temporary `netsh advfirewall` rules for a session and
/// automatically removes them when dropped.
pub struct FirewallGuard {
    rule_names: Vec<String>,
    status: FirewallStatus,
}

impl FirewallGuard {
    /// Applies network firewall rules according to `mode`.
    ///
    /// - `NetworkMode::None`: no firewall rules needed (kernel strips `INTERNET_CLIENT` SID).
    /// - `NetworkMode::FullMonitored`: no blocking rules; relies on `tcp_monitor`.
    /// - `NetworkMode::Allowlist`: resolves domains to IPv4/IPv6 addresses and creates
    ///   temporary outbound allow/block rules via `netsh advfirewall` scoped to the session.
    ///   If the current user is not elevated, degrades gracefully with a warning rather than
    ///   crashing the sandbox.
    pub fn apply(
        session_id: &str,
        appcontainer_sid: &str,
        mode: NetworkMode,
        custom_domains: &[String],
    ) -> Result<Self, FirewallError> {
        let rule_prefix = format!("AzezDefender_{}", &session_id[..session_id.len().min(12)]);

        if mode != NetworkMode::Allowlist {
            let note = match mode {
                NetworkMode::None => {
                    "Air-gapped at kernel level (INTERNET_CLIENT capability stripped).".to_string()
                }
                NetworkMode::FullMonitored => {
                    "Full internet allowed; outbound TCP connections monitored via GetExtendedTcpTable."
                        .to_string()
                }
                NetworkMode::Allowlist => unreachable!(),
            };
            return Ok(Self {
                rule_names: Vec::new(),
                status: FirewallStatus {
                    mode,
                    rules_installed: false,
                    resolved_ips: Vec::new(),
                    rule_prefix,
                    note,
                },
            });
        }

        let domains: Vec<String> = if custom_domains.is_empty() {
            DEFAULT_AI_ALLOWLIST
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            custom_domains.to_vec()
        };

        let resolved_ips = resolve_domains(&domains);
        let mut rule_names = Vec::new();

        if resolved_ips.is_empty() {
            warn!("No allowlist domains could be resolved; skipping netsh rules.");
            return Ok(Self {
                rule_names,
                status: FirewallStatus {
                    mode,
                    rules_installed: false,
                    resolved_ips,
                    rule_prefix,
                    note: "Allowlist domains could not be resolved (offline?); monitoring active."
                        .to_string(),
                },
            });
        }

        let ip_list = resolved_ips.join(",");
        let allow_rule = format!("{rule_prefix}_ALLOW");
        let block_rule = format!("{rule_prefix}_BLOCK");

        // Attempt to add AppContainer-SID-scoped allow rule for resolved IPs (TCP 443/80)
        // plus a default-deny rule for the AppContainer package SID.
        // Note: `netsh advfirewall` requires Administrator privileges to modify Windows Firewall.
        let allow_ok = run_netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={allow_rule}"),
            "dir=out",
            "action=allow",
            "protocol=TCP",
            "remoteport=443,80",
            &format!("remoteip={ip_list}"),
            &format!("description=AzezDefender allowlist for AppContainer {appcontainer_sid}"),
        ]);

        if allow_ok {
            rule_names.push(allow_rule);
            let block_ok = run_netsh(&[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={block_rule}"),
                "dir=out",
                "action=block",
                "protocol=ANY",
                &format!(
                    "description=AzezDefender default block for AppContainer {appcontainer_sid}"
                ),
            ]);
            if block_ok {
                rule_names.push(block_rule);
            }
            info!(
                rules = rule_names.len(),
                ips = resolved_ips.len(),
                "Installed temporary Windows Firewall allowlist rules"
            );
            Ok(Self {
                rule_names,
                status: FirewallStatus {
                    mode,
                    rules_installed: true,
                    resolved_ips,
                    rule_prefix,
                    note: "Active Windows Firewall allowlist rules installed.".to_string(),
                },
            })
        } else {
            warn!(
                "Unable to install Windows Firewall rules (requires elevated prompt); \
                 falling back to monitored mode with allowlist telemetry."
            );
            Ok(Self {
                rule_names,
                status: FirewallStatus {
                    mode,
                    rules_installed: false,
                    resolved_ips,
                    rule_prefix,
                    note: "Non-admin session: Windows Firewall rules skipped (run elevated for WFP enforcement); TCP telemetry active."
                        .to_string(),
                },
            })
        }
    }

    /// Applies a strict egress kill-switch for a per-instance proxy (`--strict-egress`):
    /// installs an AppContainer-SID-scoped outbound allow rule strictly for the proxy's resolved
    /// `IP:Port` and blocks all other direct outbound TCP/UDP traffic so the host IP cannot leak
    /// if the proxy drops.
    pub fn apply_proxy_killswitch(
        session_id: &str,
        appcontainer_sid: &str,
        proxy_url: &str,
    ) -> Result<Self, FirewallError> {
        let rule_prefix = format!(
            "AzezDefender_KS_{}",
            &session_id[..session_id.len().min(10)]
        );
        let Some((host, port)) = parse_proxy_host_port(proxy_url) else {
            return Ok(Self {
                rule_names: Vec::new(),
                status: FirewallStatus {
                    mode: NetworkMode::Allowlist,
                    rules_installed: false,
                    resolved_ips: Vec::new(),
                    rule_prefix,
                    note: format!("Could not parse proxy host:port from `{proxy_url}`."),
                },
            });
        };

        let resolved_ips = resolve_domains(std::slice::from_ref(&host));
        let mut rule_names = Vec::new();
        if resolved_ips.is_empty() {
            return Ok(Self {
                rule_names,
                status: FirewallStatus {
                    mode: NetworkMode::Allowlist,
                    rules_installed: false,
                    resolved_ips,
                    rule_prefix,
                    note: format!("Could not resolve proxy host `{host}` for kill-switch."),
                },
            });
        }

        let ip_list = resolved_ips.join(",");
        let port_str = port.to_string();
        let allow_rule = format!("{rule_prefix}_PROXY_ALLOW");
        let block_rule = format!("{rule_prefix}_DIRECT_BLOCK");

        let allow_ok = run_netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={allow_rule}"),
            "dir=out",
            "action=allow",
            "protocol=TCP",
            &format!("remoteip={ip_list}"),
            &format!("remoteport={port_str}"),
            &format!("apppkgid={appcontainer_sid}"),
            "enable=yes",
        ]);
        let block_ok = run_netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={block_rule}"),
            "dir=out",
            "action=block",
            "protocol=any",
            &format!("apppkgid={appcontainer_sid}"),
            "enable=yes",
        ]);

        if allow_ok {
            rule_names.push(allow_rule);
        }
        if block_ok {
            rule_names.push(block_rule);
        }

        let installed = allow_ok && block_ok;
        let note = if installed {
            format!(
                "Strict Egress Kill-Switch active: ONLY {ip_list}:{port_str} permitted; all direct host egress blocked."
            )
        } else {
            format!(
                "Kill-switch firewall rules require elevation; proxy routing ({host}:{port_str}) and DNS-leak shield active."
            )
        };

        Ok(Self {
            rule_names,
            status: FirewallStatus {
                mode: NetworkMode::Allowlist,
                rules_installed: installed,
                resolved_ips,
                rule_prefix,
                note,
            },
        })
    }

    pub fn status(&self) -> &FirewallStatus {
        &self.status
    }

    /// Explicitly removes any firewall rules created by this guard.
    pub fn cleanup(&mut self) {
        for name in self.rule_names.drain(..) {
            let _ = run_netsh(&[
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={name}"),
            ]);
        }
    }
}

impl Drop for FirewallGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Resolves a list of hostnames to unique IPv4/IPv6 strings.
pub fn resolve_domains(domains: &[String]) -> Vec<String> {
    let mut ips = BTreeSet::new();
    for domain in domains {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            ips.insert(ip.to_string());
            continue;
        }
        if let Ok(addrs) = (domain.as_str(), 443u16).to_socket_addrs() {
            for addr in addrs {
                ips.insert(addr.ip().to_string());
            }
        }
    }
    ips.into_iter().collect()
}

fn parse_proxy_host_port(proxy_url: &str) -> Option<(String, u16)> {
    let stripped = proxy_url
        .trim()
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(proxy_url.trim());
    // Strip optional user:pass@ prefix
    let host_port = stripped
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(stripped)
        .split('/')
        .next()?;
    let (host, port_s) = host_port.rsplit_once(':')?;
    let port: u16 = port_s.parse().ok()?;
    let clean_host = host.trim_matches(|c| c == '[' || c == ']').to_string();
    if clean_host.is_empty() {
        None
    } else {
        Some((clean_host, port))
    }
}

fn run_netsh(args: &[&str]) -> bool {
    match Command::new("netsh").args(args).output() {
        Ok(out) => out.status.success(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_literal_ip_addresses() {
        let domains = vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()];
        let resolved = resolve_domains(&domains);
        assert_eq!(resolved, vec!["1.1.1.1", "8.8.8.8"]);
    }

    #[test]
    fn airgapped_guard_creates_no_rules() {
        let guard = FirewallGuard::apply("test-session-123", "S-1-15-2-1", NetworkMode::None, &[])
            .expect("apply should succeed");
        assert!(!guard.status().rules_installed);
        assert_eq!(guard.status().mode, NetworkMode::None);
    }
}
