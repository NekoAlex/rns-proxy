use std::collections::HashSet;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use rns_net::IdentityHash;

fn read_allowed_identities(path: &str) -> Result<HashSet<IdentityHash>, String> {
    let contents = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut allowed = HashSet::new();
    for (index, line) in contents.lines().enumerate() {
        let value = line.split('#').next().unwrap_or_default().trim();
        if value.is_empty() {
            continue;
        }
        let mut hash = [0; 16];
        hex::decode_to_slice(value, &mut hash).map_err(|_| {
            format!(
                "{path}:{}: expected a 32-digit hex Identity hash",
                index + 1
            )
        })?;
        allowed.insert(IdentityHash(hash));
    }
    if allowed.is_empty() {
        return Err(format!("{path}: no allowed identities"));
    }
    Ok(allowed)
}

#[derive(Parser)]
#[command(name = "rns-proxy")]
#[command(about = "SOCKS5 proxy over Reticulum Network Stack")]
#[command(version)]
pub struct Cli {
    /// Enable debug logging
    #[arg(long, global = true)]
    pub debug: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Run the SOCKS5 proxy server (exit node)
    Server {
        /// Path to the identity file for persistent server address.
        /// Defaults to ~/.reticulum/rns_proxy_identity
        #[arg(long, value_name = "PATH")]
        identity_file: Option<String>,

        /// Client Identity hashes, one per line. Comments start with #. Restart to reload.
        #[arg(long, value_name = "FILE", value_parser = read_allowed_identities)]
        allowed_identities: HashSet<IdentityHash>,
    },

    /// Run the SOCKS5 proxy client (local proxy)
    Client {
        /// RNS destination hash (hex)
        #[arg(short, long)]
        destination: String,

        /// Local SOCKS5 listen address
        #[arg(short, long, default_value = "127.0.0.1:1080")]
        listen: String,

        /// Persistent client key (default: ~/.reticulum/rns_proxy_client_identity).
        #[arg(long, value_name = "PATH")]
        identity_file: Option<PathBuf>,
    },

    /// Create or load the client key and print its public Identity hash without connecting.
    ClientIdentity {
        /// Persistent client key (default: ~/.reticulum/rns_proxy_client_identity).
        #[arg(long, value_name = "PATH")]
        identity_file: Option<PathBuf>,
    },
}
