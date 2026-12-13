//! Per-Instance Device Persona, Geo/Proxy Identity Masking, and Dynamic Resource Auto-Splitter.
//!
//! Gives each cloned/sandboxed instance a distinct virtual device identity (hostname, username,
//! locally-administered virtual MAC, machine GUID, timezone/locale, and optional per-instance
//! SOCKS5/HTTP proxy for distinct egress IPs) plus a real-time Host Reserve & Auto-Split
//! resource allocator across all active instances.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::mem::size_of;
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

/// Isolation tier selectable per cloned instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CloneIsolationMode {
    /// Lightweight GUI/Electron/DirectX-compatible mode: isolated VFS profile, separate
    /// cookies/storage, Job Object CPU/RAM/GPU quotas, and Device Persona masking.
    #[default]
    HardwareMaskingOnly,
    /// Full Win32 AppContainer SID + UIPI clipboard/display shield + NTFS DACL jail +
    /// isolated VFS + Device Persona masking.
    FullSandbox,
}

impl CloneIsolationMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::HardwareMaskingOnly => "Identity & Hardware Masking",
            Self::FullSandbox => "Full Kernel Sandbox",
        }
    }

    pub fn short_badge(self) -> &'static str {
        match self {
            Self::HardwareMaskingOnly => "MASKED",
            Self::FullSandbox => "FULL SANDBOX",
        }
    }
}

/// World region preset aligning timezone (`TZ`), locale (`LANG` / `--lang`), and label.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub enum GeoRegion {
    #[default]
    AutoRandom,
    UsTexas,
    UsEast,
    UsWest,
    UsChicago,
    UsMiami,
    UkLondon,
    DeFrankfurt,
    NlAmsterdam,
    JpTokyo,
    SgSingapore,
    CaToronto,
}

impl GeoRegion {
    pub const ALL: &'static [GeoRegion] = &[
        GeoRegion::AutoRandom,
        GeoRegion::UsTexas,
        GeoRegion::UsEast,
        GeoRegion::UsWest,
        GeoRegion::UsChicago,
        GeoRegion::UsMiami,
        GeoRegion::UkLondon,
        GeoRegion::DeFrankfurt,
        GeoRegion::NlAmsterdam,
        GeoRegion::JpTokyo,
        GeoRegion::SgSingapore,
        GeoRegion::CaToronto,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::AutoRandom => "Auto (Unique per Instance)",
            Self::UsTexas => "US — Texas (Dallas / Austin / Houston)",
            Self::UsEast => "US East (New York)",
            Self::UsWest => "US West (Los Angeles)",
            Self::UsChicago => "US Central (Chicago)",
            Self::UsMiami => "US South (Miami)",
            Self::UkLondon => "UK (London)",
            Self::DeFrankfurt => "Germany (Frankfurt)",
            Self::NlAmsterdam => "Netherlands (Amsterdam)",
            Self::JpTokyo => "Japan (Tokyo)",
            Self::SgSingapore => "Singapore",
            Self::CaToronto => "Canada (Toronto)",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::AutoRandom => "auto",
            Self::UsTexas => "us-tx",
            Self::UsEast => "us-east",
            Self::UsWest => "us-west",
            Self::UsChicago => "us-central",
            Self::UsMiami => "us-miami",
            Self::UkLondon => "uk-london",
            Self::DeFrankfurt => "de-frankfurt",
            Self::NlAmsterdam => "nl-amsterdam",
            Self::JpTokyo => "jp-tokyo",
            Self::SgSingapore => "sg-singapore",
            Self::CaToronto => "ca-toronto",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "auto" | "random" => Some(Self::AutoRandom),
            "tx" | "texas" | "us-tx" | "dallas" | "austin" | "houston" | "plano" => {
                Some(Self::UsTexas)
            }
            "us" | "us-east" | "ny" | "newyork" => Some(Self::UsEast),
            "us-west" | "la" => Some(Self::UsWest),
            "us-central" | "chicago" | "il" => Some(Self::UsChicago),
            "us-miami" | "miami" | "fl" | "florida" => Some(Self::UsMiami),
            "uk" | "london" | "gb" => Some(Self::UkLondon),
            "de" | "germany" | "frankfurt" => Some(Self::DeFrankfurt),
            "nl" | "amsterdam" | "netherlands" => Some(Self::NlAmsterdam),
            "jp" | "tokyo" | "japan" => Some(Self::JpTokyo),
            "sg" | "singapore" => Some(Self::SgSingapore),
            "ca" | "canada" | "toronto" => Some(Self::CaToronto),
            _ => None,
        }
    }

    pub fn timezone(self) -> &'static str {
        match self {
            Self::AutoRandom | Self::UsEast | Self::UsMiami => "America/New_York",
            Self::UsTexas | Self::UsChicago => "America/Chicago",
            Self::UsWest => "America/Los_Angeles",
            Self::UkLondon => "Europe/London",
            Self::DeFrankfurt => "Europe/Berlin",
            Self::NlAmsterdam => "Europe/Amsterdam",
            Self::JpTokyo => "Asia/Tokyo",
            Self::SgSingapore => "Asia/Singapore",
            Self::CaToronto => "America/Toronto",
        }
    }

    pub fn locale(self) -> &'static str {
        match self {
            Self::AutoRandom
            | Self::UsTexas
            | Self::UsEast
            | Self::UsWest
            | Self::UsChicago
            | Self::UsMiami => "en-US",
            Self::UkLondon => "en-GB",
            Self::DeFrankfurt => "de-DE",
            Self::NlAmsterdam => "nl-NL",
            Self::JpTokyo => "ja-JP",
            Self::SgSingapore => "en-SG",
            Self::CaToronto => "en-CA",
        }
    }

    fn resolve_concrete(self, seed_byte: u8) -> Self {
        if self != Self::AutoRandom {
            return self;
        }
        let concrete = [
            Self::UsTexas,
            Self::UsEast,
            Self::UsWest,
            Self::UsChicago,
            Self::UsMiami,
            Self::UkLondon,
            Self::DeFrankfurt,
            Self::NlAmsterdam,
            Self::JpTokyo,
            Self::SgSingapore,
            Self::CaToronto,
        ];
        concrete[(seed_byte as usize) % concrete.len()]
    }
}

/// Distinct virtual device persona assigned to a single isolated instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePersona {
    pub hostname: String,
    pub username: String,
    /// Locally-administered unicast virtual MAC (e.g. `02:4A:9C:1B:7E:30`).
    pub virtual_mac: String,
    pub machine_guid: String,
    pub region: GeoRegion,
    /// Optional per-instance SOCKS5 or HTTP proxy URL (`socks5://...` / `http://...`)
    /// so each instance exits from a distinct real IP address in its chosen region.
    pub proxy_url: Option<String>,
    /// GPU allocation budget (0..=100; 0 disables hardware GPU acceleration for Chromium/Electron).
    pub gpu_budget_percent: u32,
}

impl DevicePersona {
    /// Deterministically derives a unique, unlinkable device persona from `seed`
    /// (e.g., `"app:instance"` or a random UUID for fresh personas).
    pub fn from_seed(
        seed: &str,
        region: GeoRegion,
        proxy_url: Option<String>,
        gpu_budget_percent: u32,
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(seed.as_bytes());
        let hash = hasher.finalize();

        // Locally-administered unicast MAC: bit 1 = 1 (LAA), bit 0 = 0 (unicast)
        let b0 = (hash[0] | 0x02) & 0xFE;
        let virtual_mac = format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            b0, hash[1], hash[2], hash[3], hash[4], hash[5]
        );

        let alpha = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let host_suffix: String = hash[6..13]
            .iter()
            .map(|&b| alpha[(b as usize) % alpha.len()] as char)
            .collect();
        let hostname = format!("DESKTOP-{host_suffix}");

        let username = format!("usr_{:02x}{:02x}{:02x}", hash[13], hash[14], hash[15]);

        let machine_guid = format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            hash[16], hash[17], hash[18], hash[19],
            hash[20], hash[21],
            hash[22] & 0x0F, hash[23],
            (hash[24] & 0x3F) | 0x80, hash[25],
            hash[26], hash[27], hash[28], hash[29], hash[30], hash[31]
        );

        let resolved_region = region.resolve_concrete(hash[0]);

        Self {
            hostname,
            username,
            virtual_mac,
            machine_guid,
            region: resolved_region,
            proxy_url: proxy_url.and_then(|p| {
                let t = p.trim().to_string();
                if t.is_empty() {
                    None
                } else {
                    Some(t)
                }
            }),
            gpu_budget_percent: gpu_budget_percent.min(100),
        }
    }

    /// Generates a brand-new randomized device persona.
    pub fn generate_random(
        region: GeoRegion,
        proxy_url: Option<String>,
        gpu_budget_percent: u32,
    ) -> Self {
        let seed = format!("azez-persona-{}", uuid::Uuid::new_v4());
        Self::from_seed(&seed, region, proxy_url, gpu_budget_percent)
    }

    /// Injects device identity, locale/timezone, GPU budget, and proxy routing into the
    /// child process environment and Chromium/Electron CLI arguments.
    pub fn apply_to_env_and_args(
        &self,
        is_chromium: bool,
        env: &mut BTreeMap<String, String>,
        args: &mut Vec<String>,
    ) {
        env.insert("COMPUTERNAME".to_string(), self.hostname.clone());
        env.insert("USERNAME".to_string(), self.username.clone());
        env.insert("AZEZ_VIRTUAL_MAC".to_string(), self.virtual_mac.clone());
        env.insert("AZEZ_MACHINE_GUID".to_string(), self.machine_guid.clone());
        env.insert("AZEZ_REGION".to_string(), self.region.label().to_string());
        env.insert("TZ".to_string(), self.region.timezone().to_string());
        env.insert("LANG".to_string(), self.region.locale().to_string());

        if let Some(ref proxy) = self.proxy_url {
            env.insert("HTTP_PROXY".to_string(), proxy.clone());
            env.insert("HTTPS_PROXY".to_string(), proxy.clone());
            env.insert("ALL_PROXY".to_string(), proxy.clone());
            if is_chromium && !args.iter().any(|a| a.starts_with("--proxy-server")) {
                args.push(format!("--proxy-server={proxy}"));
                // Prevent local DNS leaks by routing DNS resolution strictly through the proxy
                if !args.iter().any(|a| a.starts_with("--host-resolver-rules")) {
                    args.push(
                        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost".to_string(),
                    );
                }
            }
        }

        if is_chromium {
            if !args.iter().any(|a| a.starts_with("--lang=")) {
                args.push(format!("--lang={}", self.region.locale()));
            }
            if self.gpu_budget_percent == 0 && !args.iter().any(|a| a == "--disable-gpu") {
                args.push("--disable-gpu".to_string());
            }
        }
    }
}

/// Result of probing an instance's egress IP / geolocation through its configured proxy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressProbeResult {
    pub ok: bool,
    pub ip: String,
    pub location: String,
    pub summary: String,
}

/// Probes the detected public egress IP and city/country through `proxy_url` (or direct if `None`)
/// without modifying any host OS network settings.
pub fn verify_egress_ip(proxy_url: Option<&str>) -> EgressProbeResult {
    let mut cmd = std::process::Command::new("curl.exe");
    cmd.args(["--silent", "--show-error", "--max-time", "6"]);
    if let Some(p) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.args(["--proxy", p]);
    }
    cmd.arg("https://ipinfo.io/json");

    match cmd.output() {
        Ok(out) if out.status.success() => {
            let body = String::from_utf8_lossy(&out.stdout);
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                let ip = v
                    .get("ip")
                    .and_then(|x| x.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let city = v.get("city").and_then(|x| x.as_str()).unwrap_or("");
                let country = v.get("country").and_then(|x| x.as_str()).unwrap_or("");
                let location = match (city.is_empty(), country.is_empty()) {
                    (false, false) => format!("{city}, {country}"),
                    (true, false) => country.to_string(),
                    (false, true) => city.to_string(),
                    (true, true) => "Unknown".to_string(),
                };
                let summary = format!("Egress: {ip} ({location})");
                return EgressProbeResult {
                    ok: true,
                    ip,
                    location,
                    summary,
                };
            }
            EgressProbeResult {
                ok: false,
                ip: String::new(),
                location: String::new(),
                summary: "Egress probe returned non-JSON response.".to_string(),
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            EgressProbeResult {
                ok: false,
                ip: String::new(),
                location: String::new(),
                summary: format!("Egress probe failed: {err}"),
            }
        }
        Err(e) => EgressProbeResult {
            ok: false,
            ip: String::new(),
            location: String::new(),
            summary: format!("Could not run curl.exe: {e}"),
        },
    }
}

/// Queries total physical system RAM on this Windows PC in megabytes via `GlobalMemoryStatusEx`.
pub fn total_system_ram_mb() -> u64 {
    let mut mem = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: `dwLength` is initialized to `size_of::<MEMORYSTATUSEX>()`.
    if unsafe { GlobalMemoryStatusEx(&mut mem).is_ok() } && mem.ullTotalPhys > 0 {
        mem.ullTotalPhys / (1024 * 1024)
    } else {
        16_384
    }
}

/// Computes the per-instance `(cpu_pct, ram_mb, gpu_pct)` budget when evenly dividing
/// the remaining capacity not reserved by the host PC across `instance_count` open instances.
pub fn compute_auto_split(
    host_reserve_cpu: u32,
    host_reserve_ram_mb: u64,
    host_reserve_gpu: u32,
    total_ram_mb: u64,
    instance_count: usize,
) -> (u32, u64, u32) {
    let count = instance_count.max(1) as u64;
    let avail_cpu = 100u32.saturating_sub(host_reserve_cpu.min(90));
    let avail_ram = total_ram_mb.saturating_sub(host_reserve_ram_mb.min(total_ram_mb));
    let avail_gpu = 100u32.saturating_sub(host_reserve_gpu.min(100));

    let per_cpu = (avail_cpu as u64 / count).clamp(5, 100) as u32;
    let per_ram = (avail_ram / count).max(256);
    let per_gpu = (avail_gpu as u64 / count).min(100) as u32;
    (per_cpu, per_ram, per_gpu)
}

/// Persistent per-region IP/proxy pool so multiple instances in the same general location
/// (e.g., `US — Texas`) automatically receive distinct, non-colliding egress IPs.
///
/// Supports both:
/// - **Multi-proxy lists** (1 SOCKS5/HTTP proxy URL per line): picks the next unused endpoint
///   not currently held by another running instance.
/// - **Sticky-session templates** containing `{session}` (e.g.,
///   `http://user-country-us-state-tx-session-{session}:pass@gate.provider.com:7777`):
///   automatically expands `{session}` into a unique deterministic session ID per instance.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegionalProxyPool {
    /// Map of `GeoRegion::key()` -> list of proxy URLs or `{session}` templates.
    #[serde(default)]
    pub pools: BTreeMap<String, Vec<String>>,
    /// Round-robin cursor per region key.
    #[serde(default)]
    cursors: BTreeMap<String, usize>,
}

impl RegionalProxyPool {
    fn storage_path() -> std::path::PathBuf {
        dirs::data_local_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join("AzezDefender")
            .join("proxy_pools.json")
    }

    pub fn load() -> Self {
        std::fs::read_to_string(Self::storage_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let path = Self::storage_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, json);
        }
    }

    /// Returns the multiline text representation of proxies configured for `region`.
    pub fn pool_text(&self, region: GeoRegion) -> String {
        self.pools
            .get(region.key())
            .map(|v| v.join("\n"))
            .unwrap_or_default()
    }

    /// Parses newline-separated proxy entries for `region` (ignoring blank lines and `#` comments).
    pub fn set_pool_text(&mut self, region: GeoRegion, text: &str) {
        let entries: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(String::from)
            .collect();
        self.pools.insert(region.key().to_string(), entries);
    }

    pub fn count_for(&self, region: GeoRegion) -> usize {
        self.pools.get(region.key()).map_or(0, Vec::len)
    }

    pub fn has_session_template(&self, region: GeoRegion) -> bool {
        self.pools
            .get(region.key())
            .is_some_and(|v| v.iter().any(|u| u.contains("{session}")))
    }

    /// Assigns a unique proxy URL for `instance_name` within `region`, avoiding any proxy
    /// already used by `active_proxies` whenever an unused entry is available.
    pub fn assign_for_instance(
        &mut self,
        region: GeoRegion,
        instance_name: &str,
        active_proxies: &[String],
    ) -> Option<String> {
        let key = region.key().to_string();
        let list = self.pools.get(&key)?;
        if list.is_empty() {
            return None;
        }

        // Compute deterministic short session token for `{session}` sticky-session gateways
        let mut hasher = Sha256::new();
        hasher.update(format!("{}:{}", key, instance_name.trim().to_lowercase()).as_bytes());
        let h = hasher.finalize();
        let session_id = format!("azez{:02x}{:02x}{:02x}{:02x}", h[0], h[1], h[2], h[3]);

        // 1. Prefer an unused concrete endpoint or a `{session}` template
        let start = *self.cursors.get(&key).unwrap_or(&0) % list.len();
        for offset in 0..list.len() {
            let idx = (start + offset) % list.len();
            let raw = &list[idx];
            let candidate = if raw.contains("{session}") {
                raw.replace("{session}", &session_id)
            } else {
                raw.clone()
            };
            if !active_proxies
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&candidate))
            {
                self.cursors.insert(key, (idx + 1) % list.len());
                return Some(candidate);
            }
        }

        // 2. If all endpoints are already in use, round-robin cleanly
        let raw = &list[start];
        self.cursors.insert(key, (start + 1) % list.len());
        Some(if raw.contains("{session}") {
            raw.replace("{session}", &session_id)
        } else {
            raw.clone()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_unlinkable_personas_with_valid_laa_mac() {
        let p1 = DevicePersona::from_seed("discord:main", GeoRegion::UsEast, None, 50);
        let p2 = DevicePersona::from_seed(
            "discord:alt",
            GeoRegion::JpTokyo,
            Some("socks5://127.0.0.1:1080".into()),
            0,
        );

        assert_ne!(p1.hostname, p2.hostname);
        assert_ne!(p1.virtual_mac, p2.virtual_mac);
        assert_ne!(p1.machine_guid, p2.machine_guid);
        assert_eq!(p1.region, GeoRegion::UsEast);
        assert_eq!(p2.region, GeoRegion::JpTokyo);

        // Verify locally-administered unicast bit pattern on byte 0
        let first_byte = u8::from_str_radix(&p1.virtual_mac[..2], 16).unwrap();
        assert_eq!(first_byte & 0x02, 0x02, "LAA bit must be set");
        assert_eq!(first_byte & 0x01, 0x00, "Multicast bit must be clear");

        // Verify Chromium proxy + GPU-off injection
        let mut env = BTreeMap::new();
        let mut args = Vec::new();
        p2.apply_to_env_and_args(true, &mut env, &mut args);
        assert_eq!(env.get("TZ").map(String::as_str), Some("Asia/Tokyo"));
        assert_eq!(
            env.get("HTTPS_PROXY").map(String::as_str),
            Some("socks5://127.0.0.1:1080")
        );
        assert!(args
            .iter()
            .any(|a| a == "--proxy-server=socks5://127.0.0.1:1080"));
        assert!(args.iter().any(|a| a == "--disable-gpu"));
    }

    #[test]
    fn auto_split_divides_remaining_host_budget_evenly() {
        // Host reserves 30% CPU, 4096 MB of 16384 MB RAM, 20% GPU -> 70% CPU, 12288 MB RAM, 80% GPU left
        // Across 2 instances -> 35% CPU, 6144 MB RAM, 40% GPU each
        let (cpu, ram, gpu) = compute_auto_split(30, 4096, 20, 16384, 2);
        assert_eq!(cpu, 35);
        assert_eq!(ram, 6144);
        assert_eq!(gpu, 40);

        // Across 4 instances -> 17% CPU, 3072 MB RAM, 20% GPU each
        let (cpu4, ram4, gpu4) = compute_auto_split(30, 4096, 20, 16384, 4);
        assert_eq!(cpu4, 17);
        assert_eq!(ram4, 3072);
        assert_eq!(gpu4, 20);
    }

    #[test]
    fn texas_region_and_same_region_multi_ip_pool_assigns_unique_ips() {
        assert_eq!(GeoRegion::from_name("texas"), Some(GeoRegion::UsTexas));
        assert_eq!(GeoRegion::from_name("dallas"), Some(GeoRegion::UsTexas));
        assert_eq!(GeoRegion::UsTexas.timezone(), "America/Chicago");

        // 1. Multi-proxy list avoids active collisions in the same region
        let mut pool = RegionalProxyPool::default();
        pool.set_pool_text(
            GeoRegion::UsTexas,
            "# Dallas & Austin endpoints\nsocks5://127.0.0.1:1081\nsocks5://127.0.0.1:1082\nsocks5://127.0.0.1:1083\n",
        );
        assert_eq!(pool.count_for(GeoRegion::UsTexas), 3);

        let ip1 = pool
            .assign_for_instance(GeoRegion::UsTexas, "acct1", &[])
            .unwrap();
        let ip2 = pool
            .assign_for_instance(GeoRegion::UsTexas, "acct2", std::slice::from_ref(&ip1))
            .unwrap();
        let ip3 = pool
            .assign_for_instance(GeoRegion::UsTexas, "acct3", &[ip1.clone(), ip2.clone()])
            .unwrap();
        assert_ne!(ip1, ip2);
        assert_ne!(ip2, ip3);
        assert_ne!(ip1, ip3);

        // 2. Sticky-session `{session}` template produces distinct Texas sessions per instance
        let mut tmpl_pool = RegionalProxyPool::default();
        tmpl_pool.set_pool_text(
            GeoRegion::UsTexas,
            "http://user-state-tx-session-{session}:pass@gate.example.com:7777",
        );
        assert!(tmpl_pool.has_session_template(GeoRegion::UsTexas));
        let s1 = tmpl_pool
            .assign_for_instance(GeoRegion::UsTexas, "acct1", &[])
            .unwrap();
        let s2 = tmpl_pool
            .assign_for_instance(GeoRegion::UsTexas, "acct2", std::slice::from_ref(&s1))
            .unwrap();
        assert_ne!(s1, s2);
        assert!(!s1.contains("{session}"));
        assert!(!s2.contains("{session}"));
    }
}
