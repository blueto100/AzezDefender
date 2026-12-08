//! Pre-Execution SHA-256 Hash, Win32 Authenticode Signature Triage (`WinVerifyTrust`),
//! VirusTotal Hash-Only Lookup URL, and STIX 2.1 Behavioral IOC Export.

use crate::detonate::DetonationReport;
use crate::error::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::mem::size_of;
use std::path::Path;
use uuid::Uuid;
use windows::core::{GUID, HSTRING, PCWSTR};
use windows::Win32::Foundation::HWND;
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

/// `WINTRUST_ACTION_GENERIC_VERIFY_V2` GUID (`{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}`).
const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID = GUID::from_values(
    0x00aa_c56b,
    0xcd44,
    0x11d0,
    [0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
);

/// Result of Win32 Authenticode verification via `WinVerifyTrust`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureStatus {
    SignedTrusted,
    Unsigned,
    UntrustedOrInvalid(i32),
}

impl SignatureStatus {
    pub fn label(&self) -> String {
        match self {
            Self::SignedTrusted => "VALID Authenticode Signature (Trusted)".to_string(),
            Self::Unsigned => "UNSIGNED Binary (No Authenticode Signature)".to_string(),
            Self::UntrustedOrInvalid(code) => {
                format!("INVALID / UNTRUSTED Signature (0x{:08X})", *code as u32)
            }
        }
    }
}

/// Pre-execution static triage result for an untrusted binary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreExecutionTriage {
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub signature: SignatureStatus,
    /// Privacy-preserving hash-only VirusTotal lookup URL (never uploads private files).
    pub virustotal_url: String,
}

/// Computes SHA-256, verifies Authenticode signature via Win32 `WinVerifyTrust`,
/// and builds a hash-only VirusTotal lookup link without uploading any file bytes.
pub fn triage_binary(path: &Path) -> Result<PreExecutionTriage> {
    let bytes = std::fs::read(path)?;
    let size_bytes = bytes.len() as u64;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let signature = verify_authenticode_signature(path);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();
    let virustotal_url = format!("https://www.virustotal.com/gui/file/{sha256}");

    Ok(PreExecutionTriage {
        file_name,
        size_bytes,
        sha256,
        signature,
        virustotal_url,
    })
}

/// Calls Win32 `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`) on `path`.
pub fn verify_authenticode_signature(path: &Path) -> SignatureStatus {
    let h_path = HSTRING::from(path.as_os_str());
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(h_path.as_ptr()),
        hFile: Default::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut trust_data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..Default::default()
    };

    let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            HWND(-1isize as *mut _), // INVALID_HANDLE_VALUE
            &mut action_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        )
    };

    // Release WinVerifyTrust state handle
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND(-1isize as *mut _),
            &mut action_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        );
    }

    const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100u32 as i32;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003u32 as i32;
    match status {
        0 => SignatureStatus::SignedTrusted,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN => SignatureStatus::Unsigned,
        other => SignatureStatus::UntrustedOrInvalid(other),
    }
}

/// Exports a `DetonationReport` as a standards-compliant **STIX 2.1 JSON** IOC bundle
/// (file SHA-256 indicator, dropped payload indicators, and blocked network endpoints).
pub fn export_stix_2_1_bundle(report: &DetonationReport) -> String {
    let now = Utc::now().to_rfc3339();
    let mut objects = Vec::new();

    objects.push(serde_json::json!({
        "type": "indicator",
        "spec_version": "2.1",
        "id": format!("indicator--{}", Uuid::new_v4()),
        "created": now,
        "modified": now,
        "name": format!("Detonated sample: {}", report.sample_name),
        "pattern_type": "stix",
        "pattern": format!("[file:hashes.'SHA-256' = '{}']", report.sample_sha256),
        "valid_from": now,
        "labels": ["malicious-activity", "azez-threat-box"]
    }));

    for dropped in &report.dropped_files {
        objects.push(serde_json::json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": format!("indicator--{}", Uuid::new_v4()),
            "created": now,
            "modified": now,
            "name": format!("Dropped file: {}", dropped.relative_path.display()),
            "pattern_type": "stix",
            "pattern": format!("[file:hashes.'SHA-256' = '{}']", dropped.sha256),
            "valid_from": now,
            "labels": ["dropped-payload"]
        }));
    }

    for ep in &report.blocked_outbound_endpoints {
        let ip = ep.split(':').next().unwrap_or(ep);
        objects.push(serde_json::json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": format!("indicator--{}", Uuid::new_v4()),
            "created": now,
            "modified": now,
            "name": format!("Blocked outbound endpoint: {ep}"),
            "pattern_type": "stix",
            "pattern": format!("[ipv4-addr:value = '{ip}']"),
            "valid_from": now,
            "labels": ["c2-attempt", "blocked-outbound"]
        }));
    }

    let bundle = serde_json::json!({
        "type": "bundle",
        "id": format!("bundle--{}", Uuid::new_v4()),
        "spec_version": "2.1",
        "objects": objects
    });

    serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triages_unsigned_temp_file_and_computes_sha256() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("sample.bin");
        std::fs::write(&f, b"azez-triage-test").unwrap();
        let res = triage_binary(&f).unwrap();
        assert_eq!(res.size_bytes, 16);
        assert_eq!(res.sha256.len(), 64);
        assert!(res.virustotal_url.contains(&res.sha256));
        assert_eq!(res.signature, SignatureStatus::Unsigned);
    }

    #[test]
    fn exports_valid_stix_2_1_bundle() {
        let rep = DetonationReport {
            session_id: "s1".to_string(),
            timestamp: Utc::now(),
            sample_name: "bad.exe".to_string(),
            sample_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            sample_size_bytes: 512,
            appcontainer_sid: "S-1-15-2-1".to_string(),
            exit_code: Some(0),
            duration_secs: 0.5,
            process_tree: vec![],
            dropped_files: vec![],
            honeypot_alerts: vec![],
            blocked_outbound_endpoints: vec!["203.0.113.5:443 (SYN_SENT)".to_string()],
            burned: true,
        };
        let stix = export_stix_2_1_bundle(&rep);
        assert!(stix.contains("\"spec_version\": \"2.1\""));
        assert!(stix.contains("203.0.113.5"));
    }
}
