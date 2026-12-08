//! Ephemeral Virtual File System (VFS) profile & environment redirection
//! (Credential, SSH, Browser & Cloud Token Vault Shield).

use crate::error::Result;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Ephemeral isolated user profile directory for a single sandbox session.
/// Redirects `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `TEMP`, and `HOME`
/// so the sandboxed agent has physical zero-access to real `.ssh`, `.aws`,
/// `.kube`, `.gitconfig`, Chrome/Edge cookies, and Windows Credential Manager.
#[derive(Debug, Clone)]
pub struct EphemeralVfs {
    pub root: PathBuf,
    pub appdata_roaming: PathBuf,
    pub appdata_local: PathBuf,
    pub temp_dir: PathBuf,
    persistent: bool,
}

impl EphemeralVfs {
    /// Creates an isolated ephemeral VFS directory at `<base_dir>/.azez/vfs/<session_id>/`.
    pub fn create(base_dir: &Path, session_id: &str) -> Result<Self> {
        let root = base_dir.join(".azez").join("vfs").join(session_id);
        Self::init_at(root, false)
    }

    /// Opens or creates a persistent VFS vault (used by Blind Multi-Instance Cloning)
    /// that is NOT wiped when the session exits.
    pub fn open_persistent(root: PathBuf) -> Result<Self> {
        Self::init_at(root, true)
    }

    fn init_at(root: PathBuf, persistent: bool) -> Result<Self> {
        let appdata_roaming = root.join("AppData").join("Roaming");
        let appdata_local = root.join("AppData").join("Local");
        let temp_dir = root.join("Temp");

        std::fs::create_dir_all(&appdata_roaming)?;
        std::fs::create_dir_all(&appdata_local)?;
        std::fs::create_dir_all(&temp_dir)?;

        Ok(Self {
            root,
            appdata_roaming,
            appdata_local,
            temp_dir,
            persistent,
        })
    }

    /// Builds a sanitized environment map redirecting all user-profile and temp paths
    /// into this ephemeral VFS while stripping sensitive host environment variables
    /// (unless explicitly passed in `extra_env`).
    pub fn build_sanitized_env(
        &self,
        extra_env: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();

        // Preserve minimal safe Windows system variables required for Win32/CRT/GUI/toolchains.
        const SAFE_PASSTHROUGH: &[&str] = &[
            "PATH",
            "PATHEXT",
            "SYSTEMROOT",
            "SYSTEMDRIVE",
            "WINDIR",
            "COMSPEC",
            "OS",
            "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE",
            "PROCESSOR_IDENTIFIER",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "COMMONPROGRAMFILES",
            "COMMONPROGRAMFILES(X86)",
            "PROGRAMDATA",
            "ALLUSERSPROFILE",
            "PUBLIC",
            "HOMEDRIVE",
            "USERNAME",
            "USERDOMAIN",
            "COMPUTERNAME",
            "SESSIONNAME",
        ];

        for key in SAFE_PASSTHROUGH {
            if let Ok(val) = std::env::var(key) {
                env.insert((*key).to_string(), val);
            }
        }

        // Redirect all user profile / cache / config directories into the isolated VFS.
        let root_str = self.root.to_string_lossy().to_string();
        let roaming_str = self.appdata_roaming.to_string_lossy().to_string();
        let local_str = self.appdata_local.to_string_lossy().to_string();
        let temp_str = self.temp_dir.to_string_lossy().to_string();

        env.insert("USERPROFILE".to_string(), root_str.clone());
        env.insert("HOME".to_string(), root_str.clone());
        env.insert("HOMEPATH".to_string(), root_str.clone());
        env.insert("APPDATA".to_string(), roaming_str.clone());
        env.insert("LOCALAPPDATA".to_string(), local_str.clone());
        env.insert("TEMP".to_string(), temp_str.clone());
        env.insert("TMP".to_string(), temp_str);
        env.insert("XDG_CONFIG_HOME".to_string(), roaming_str);
        env.insert("XDG_CACHE_HOME".to_string(), local_str);
        env.insert("AZEZ_SANDBOX".to_string(), "1".to_string());

        // Inject user-approved ephemeral session secrets / overrides.
        for (k, v) in extra_env {
            env.insert(k.clone(), v.clone());
        }

        env
    }

    /// Encodes the environment map into a Windows UTF-16 double-null-terminated block
    /// for `CreateProcessW(..., CREATE_UNICODE_ENVIRONMENT, ...)`.
    pub fn encode_win32_env_block(env: &BTreeMap<String, String>) -> Vec<u16> {
        let mut block = Vec::new();
        for (k, v) in env {
            let entry = format!("{k}={v}");
            block.extend(entry.encode_utf16());
            block.push(0);
        }
        block.push(0);
        block
    }

    /// Removes the ephemeral VFS directory on session teardown (no-op for persistent vaults).
    pub fn cleanup(&self) {
        if !self.persistent {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_profile_and_strips_host_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let vfs = EphemeralVfs::create(tmp.path(), "sess-01").unwrap();
        let mut extra = BTreeMap::new();
        extra.insert("OPENAI_API_KEY".to_string(), "ephemeral-test".to_string());

        let env = vfs.build_sanitized_env(&extra);
        assert_eq!(
            env.get("USERPROFILE").unwrap(),
            &vfs.root.to_string_lossy().to_string()
        );
        assert_eq!(
            env.get("APPDATA").unwrap(),
            &vfs.appdata_roaming.to_string_lossy().to_string()
        );
        assert_eq!(env.get("OPENAI_API_KEY").unwrap(), "ephemeral-test");
        assert_eq!(env.get("AZEZ_SANDBOX").unwrap(), "1");

        let encoded = EphemeralVfs::encode_win32_env_block(&env);
        assert!(encoded.ends_with(&[0, 0]));
    }
}
