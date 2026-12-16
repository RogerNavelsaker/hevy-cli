//! `hevy mcp`: serve the Hevy API to MCP clients (stdio or Streamable HTTP) from one credential.

pub mod budget;
pub mod http;
pub mod server;
pub mod stdio;
pub mod tokens;
pub mod tools;
pub mod upstream;

use clap::{Args, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Subcommand, Clone)]
pub enum McpAction {
    /// Run the MCP server (stdio by default; Streamable HTTP with --listen)
    Serve(ServeArgs),
    /// Manage client tokens for the HTTP transport
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
}

#[derive(Subcommand, Clone)]
pub enum TokenAction {
    /// Create a client token (printed once; only its SHA-256 is stored)
    Create {
        name: String,
        /// `read`, `all`, or comma-separated operation ids
        #[arg(long, default_value = "read")]
        tools: String,
        /// Lifetime such as 30d, 12h, 45m (default: never expires)
        #[arg(long)]
        expires: Option<String>,
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// List tokens (names, grants, dates; never the token itself)
    List {
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// Revoke a token by name
    Revoke {
        name: String,
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
}

#[derive(Args, Clone)]
pub struct ServeArgs {
    /// Serve Streamable HTTP on this address instead of stdio (default bind policy: loopback only)
    #[arg(long)]
    pub listen: Option<SocketAddr>,
    #[arg(long, requires = "tls_key")]
    pub tls_cert: Option<PathBuf>,
    #[arg(long, requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,
    /// Allow a non-loopback bind without TLS (only behind a trusted TLS proxy / tailnet)
    #[arg(long)]
    pub insecure_allow_plaintext: bool,
    /// Maximum concurrent MCP sessions
    #[arg(long, default_value_t = 16)]
    pub max_clients: usize,
    /// Browser Origin to accept (repeatable); others are rejected
    #[arg(long = "allow-origin")]
    pub allow_origin: Vec<String>,
    /// Extra Host name to accept (repeatable), e.g. the name a reverse proxy forwards
    #[arg(long = "allow-host")]
    pub allow_host: Vec<String>,
    /// Expose only read operations (the default)
    #[arg(long, conflicts_with = "allow_write")]
    pub read_only: bool,
    /// Also expose write operations to clients whose token grants them
    #[arg(long)]
    pub allow_write: bool,
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// Also append audit JSON lines to this file (mode 0600)
    #[arg(long)]
    pub audit_file: Option<PathBuf>,
    /// Maximum request body in bytes
    #[arg(long, default_value_t = 1 << 20)]
    pub max_body: usize,
    /// Idle seconds before an MCP session expires
    #[arg(long, default_value_t = 900)]
    pub session_idle: u64,
    /// Shared upstream requests allowed per window
    #[arg(long, default_value_t = 100)]
    pub rate_window_limit: u64,
    /// Length of that window in seconds
    #[arg(long, default_value_t = 900)]
    pub rate_window_secs: u64,
    /// Shared upstream requests allowed per day
    #[arg(long, default_value_t = 1000)]
    pub rate_daily_limit: u64,
    /// Seconds an identical GET is served from cache (0 disables)
    #[arg(long, default_value_t = 5)]
    pub cache_ttl: u64,
}

impl ServeArgs {
    pub fn limits(&self) -> budget::Limits {
        budget::Limits {
            per_window: self.rate_window_limit,
            window_secs: self.rate_window_secs.max(1),
            per_day: self.rate_daily_limit,
            cache_ttl_secs: self.cache_ttl,
        }
    }
}

pub static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// SIGINT/SIGTERM request a graceful shutdown.
pub fn install_signal_handlers() {
    let h = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler only performs an atomic store, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGINT, h);
        libc::signal(libc::SIGTERM, h);
    }
}

#[cfg(test)]
mod tests {
    use super::{on_signal, STOP};
    use std::sync::atomic::Ordering;

    #[test]
    fn signal_callback_requests_shutdown() {
        STOP.store(false, Ordering::SeqCst);
        on_signal(libc::SIGTERM);
        assert!(STOP.load(Ordering::SeqCst));
        STOP.store(false, Ordering::SeqCst);
    }
}
