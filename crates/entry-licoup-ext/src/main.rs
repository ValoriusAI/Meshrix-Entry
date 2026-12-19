//! Thin-shell LicoUp extension (`licoup-ext-meshrix-entry`) speaking
//! `C14 (host-bridge)` and `C13 (declarative-ui)` over stdio JSON-RPC 2.0,
//! plus deterministic `.licopkg` packaging (`pack --output <file.licopkg>`).

mod bridge;
mod pack;
mod page;
#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::{Parser, Subcommand};
use meshrix_entry_core::managed::config::{default_data_dir, select_managed_custody};
use tokio::io::BufReader;

#[derive(Parser)]
#[command(
    name = "licoup-ext-meshrix-entry",
    version,
    about = "Meshrix Entry thin-shell LicoUp extension (C14 host-bridge + .licopkg packager)"
)]
struct Cli {
    /// Data directory for managed config, coordination state, and mailbox.
    #[arg(long, global = true, env = "MESHRIX_ENTRY_DATA_DIR")]
    data_dir: Option<PathBuf>,
    /// Custody backend: auto | file (`file` requires --custody-secret).
    #[arg(long, global = true, env = "MESHRIX_CUSTODY", default_value = "auto")]
    custody: String,
    /// 64-hex wrap secret for `file` custody.
    #[arg(long, global = true, env = "MESHRIX_CUSTODY_SECRET")]
    custody_secret: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the C14 (host-bridge) JSON-RPC 2.0 protocol over stdio (default).
    Serve,
    /// Build a deterministic `.licopkg` extension archive.
    Pack {
        /// Output `.licopkg` file path.
        #[arg(long)]
        output: PathBuf,
        /// Optional path to the compiled `licoup-ext-meshrix-entry` executable
        /// (defaults to the currently running executable).
        #[arg(long)]
        bin: Option<PathBuf>,
    },
}

fn resolve_data_dir(cli: &Cli) -> anyhow::Result<PathBuf> {
    cli.data_dir
        .clone()
        .or_else(default_data_dir)
        .context("no per-user data directory could be resolved; pass --data-dir explicitly")
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    match &cli.command {
        Some(Command::Pack { output, bin }) => {
            let bin_path = match bin {
                Some(p) => p.clone(),
                None => std::env::current_exe().context("failed resolving current executable")?,
            };
            let report = pack::package_licopkg(&bin_path, output, env!("CARGO_PKG_VERSION"))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "output": report.output_path,
                    "compressedBytes": report.compressed_bytes,
                    "expandedBytes": report.expanded_bytes,
                    "entries": report.entries,
                    "sha256": report.sha256_digest,
                }))?
            );
            Ok(())
        }
        None | Some(Command::Serve) => {
            let data_dir = resolve_data_dir(&cli)?;
            let wrap_secret = if cli.custody == "file" {
                let secret = cli
                    .custody_secret
                    .as_deref()
                    .context("--custody-secret is required when --custody=file")?;
                let bytes = hex_decode(secret).context("custody secret must be 64 hex chars")?;
                Some(
                    <[u8; 32]>::try_from(bytes.as_slice())
                        .map_err(|_| anyhow::anyhow!("custody secret must be 32 bytes"))?,
                )
            } else {
                None
            };
            let custody = Arc::from(select_managed_custody(&data_dir, wrap_secret)?);
            let stdin = BufReader::new(tokio::io::stdin());
            let stdout = tokio::io::stdout();
            bridge::serve_host_bridge(data_dir, custody, stdin, stdout).await
        }
    }
}
