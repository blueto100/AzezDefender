//! Windows AppContainer profile & SID management.

use crate::error::{AzezError, Result};
use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS, HLOCAL};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows::Win32::Security::{
    CopySid, CreateWellKnownSid, DeriveCapabilitySidsFromName, FreeSid, GetLengthSid,
    WinCapabilityInternetClientSid, PSID,
};

/// RAII wrapper around a Windows AppContainer profile and its kernel SID.
pub struct AppContainerProfile {
    pub profile_name: String,
    pub sid: PSID,
    pub sid_string: String,
    delete_on_drop: bool,
}

// Safety: `PSID` points to heap-allocated SID memory owned exclusively by this struct
// and freed only once in `Drop`.
unsafe impl Send for AppContainerProfile {}
unsafe impl Sync for AppContainerProfile {}

impl AppContainerProfile {
    /// Creates (or opens if already existing) an ephemeral AppContainer profile deleted on drop.
    pub fn create_ephemeral(session_id: &str) -> Result<Self> {
        let short_id: String = session_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(16)
            .collect();
        let profile_name = format!("AzezDefender.Session.{short_id}");
        let display_name = format!("AzezDefender Sandbox ({short_id})");
        Self::open_or_create_inner(
            &profile_name,
            &display_name,
            "Ephemeral Zero-Trust AI Agent AppContainer created by AzezDefender",
            true,
        )
    }

    /// Creates or opens a persistent named AppContainer profile (NOT deleted on drop).
    /// Used by Blind Multi-Instance Cloning so each account instance retains its own
    /// deterministic SID, `\AppContainerNamedObjects\{SID}` namespace, and Registry hive.
    pub fn open_or_create_persistent(profile_name: &str, display_name: &str) -> Result<Self> {
        Self::open_or_create_inner(
            profile_name,
            display_name,
            "Persistent Blind Multi-Instance AppContainer created by AzezDefender",
            false,
        )
    }

    fn open_or_create_inner(
        profile_name: &str,
        display_name: &str,
        description: &str,
        delete_on_drop: bool,
    ) -> Result<Self> {
        let h_profile = HSTRING::from(profile_name);
        let h_display = HSTRING::from(display_name);
        let h_desc = HSTRING::from(description);

        let sid = unsafe {
            match CreateAppContainerProfile(&h_profile, &h_display, &h_desc, None) {
                Ok(sid) => sid,
                Err(err) if err.code() == ERROR_ALREADY_EXISTS.to_hresult() => {
                    DeriveAppContainerSidFromAppContainerName(&h_profile).map_err(|e| {
                        AzezError::Win32 {
                            context: "DeriveAppContainerSidFromAppContainerName",
                            source: e,
                        }
                    })?
                }
                Err(err) => {
                    return Err(AzezError::Win32 {
                        context: "CreateAppContainerProfile",
                        source: err,
                    });
                }
            }
        };

        let sid_string = sid_to_string(sid)?;

        Ok(Self {
            profile_name: profile_name.to_string(),
            sid,
            sid_string,
            delete_on_drop,
        })
    }

    pub fn psid(&self) -> PSID {
        self.sid
    }
}

impl Drop for AppContainerProfile {
    fn drop(&mut self) {
        unsafe {
            if !self.sid.is_invalid() {
                FreeSid(self.sid);
                self.sid = PSID::default();
            }
            if self.delete_on_drop {
                let h_name = HSTRING::from(&self.profile_name);
                let _ = DeleteAppContainerProfile(&h_name);
            }
        }
    }
}

/// Converts a Win32 `PSID` into its canonical string form (e.g. `S-1-15-2-...`).
pub fn sid_to_string(sid: PSID) -> Result<String> {
    unsafe {
        let mut raw = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut raw).map_err(|e| AzezError::Win32 {
            context: "ConvertSidToStringSidW",
            source: e,
        })?;
        let s = raw
            .to_string()
            .map_err(|e| AzezError::AppContainer(format!("Invalid UTF-16 SID string: {e}")))?;
        let _ = LocalFree(HLOCAL(raw.0.cast()));
        Ok(s)
    }
}

/// Allocates a well-known `INTERNET_CLIENT` capability SID buffer (`WinCapabilityInternetClientSid`).
pub fn create_internet_client_capability_sid() -> Result<Vec<u8>> {
    let mut size: u32 = 68; // SECURITY_MAX_SID_SIZE
    let mut buf = vec![0u8; size as usize];
    unsafe {
        CreateWellKnownSid(
            WinCapabilityInternetClientSid,
            None,
            PSID(buf.as_mut_ptr().cast()),
            &mut size,
        )
        .map_err(|e| AzezError::Win32 {
            context: "CreateWellKnownSid(WinCapabilityInternetClientSid)",
            source: e,
        })?;
    }
    buf.truncate(size as usize);
    Ok(buf)
}

/// Derives a named Windows AppContainer device capability SID (e.g. `"webcam"`,
/// `"microphone"`, `"location"`) via `DeriveCapabilitySidsFromName`.
/// By default AzezDefender strips ALL of these so rogue AI agents cannot silently access
/// the camera, microphone, or GPS hardware.
pub fn derive_device_capability_sid(capability_name: &str) -> Result<Vec<u8>> {
    let h_cap = HSTRING::from(capability_name);
    let mut cap_group_sids: *mut PSID = std::ptr::null_mut();
    let mut cap_group_count: u32 = 0;
    let mut cap_sids: *mut PSID = std::ptr::null_mut();
    let mut cap_count: u32 = 0;

    unsafe {
        DeriveCapabilitySidsFromName(
            windows::core::PCWSTR(h_cap.as_ptr()),
            &mut cap_group_sids,
            &mut cap_group_count,
            &mut cap_sids,
            &mut cap_count,
        )
        .map_err(|e| AzezError::Win32 {
            context: "DeriveCapabilitySidsFromName",
            source: e,
        })?;

        let result = if cap_count > 0 && !cap_sids.is_null() {
            let sid = *cap_sids;
            let len = GetLengthSid(sid) as usize;
            let mut out = vec![0u8; len];
            CopySid(len as u32, PSID(out.as_mut_ptr().cast()), sid).map_err(|e| {
                AzezError::Win32 {
                    context: "CopySid(DeviceCapability)",
                    source: e,
                }
            })?;
            Ok(out)
        } else {
            Err(AzezError::AppContainer(format!(
                "No capability SID derived for '{capability_name}'"
            )))
        };

        if !cap_group_sids.is_null() {
            for i in 0..cap_group_count as usize {
                let _ = LocalFree(HLOCAL((*cap_group_sids.add(i)).0));
            }
            let _ = LocalFree(HLOCAL(cap_group_sids.cast()));
        }
        if !cap_sids.is_null() {
            for i in 0..cap_count as usize {
                let _ = LocalFree(HLOCAL((*cap_sids.add(i)).0));
            }
            let _ = LocalFree(HLOCAL(cap_sids.cast()));
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_and_cleans_up_ephemeral_appcontainer() {
        let profile = AppContainerProfile::create_ephemeral("unittest1234").unwrap();
        assert!(
            profile.sid_string.starts_with("S-1-15-2-"),
            "Expected AppContainer SID prefix S-1-15-2-, got {}",
            profile.sid_string
        );
        drop(profile);
    }

    #[test]
    fn creates_internet_client_capability_sid() {
        let buf = create_internet_client_capability_sid().unwrap();
        assert!(!buf.is_empty());
        let s = sid_to_string(PSID(buf.as_ptr() as *mut _)).unwrap();
        assert_eq!(s, "S-1-15-3-1");
    }
}
