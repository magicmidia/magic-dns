//! Shared client code for `magic-dns-cli` and `magic-dns-tui`: local admin connection (Unix socket or
//! loopback TCP) and the remote Control Plane API client (docs/08).

pub mod local;
pub mod remote;

/// Exit codes (docs/04 §2.1).
pub mod exit {
    pub const OK: i32 = 0;
    pub const GENERIC: i32 = 1;
    pub const VALIDATION: i32 = 2;
    pub const CONNECTIVITY: i32 = 3;
    pub const SYNC: i32 = 4;
}

/// An error carrying the process exit code it maps to.
#[derive(Debug)]
pub struct CliError {
    pub code: i32,
    pub message: String,
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

impl CliError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
