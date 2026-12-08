//! Error types for `azez-core`.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AzezError {
    #[error("Win32 API error in {context}: {source}")]
    Win32 {
        context: &'static str,
        #[source]
        source: windows::core::Error,
    },

    #[error("AppContainer error: {0}")]
    AppContainer(String),

    #[error("DACL / ACL journal error: {0}")]
    Dacl(String),

    #[error("Job Object error: {0}")]
    JobObject(String),

    #[error("Copy-on-Write staging error: {0}")]
    CowStaging(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("OS integration error: {0}")]
    Integration(String),

    #[error("Firewall error: {0}")]
    Firewall(#[from] azez_firewall::FirewallError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, AzezError>;
