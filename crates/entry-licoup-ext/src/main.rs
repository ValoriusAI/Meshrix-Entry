//! Thin-shell LicoUp extension (`licoup-ext-meshrix-entry`) speaking
//! `C14 (host-bridge)` and `C13 (declarative-ui)` over stdio JSON-RPC 2.0,
//! plus deterministic `.licopkg` packaging (`pack --output <file.licopkg>`).

mod bridge;
mod cloud;
mod pack;
mod page;
#[cfg(test)]
mod tests;

use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};

use tokio::io::BufReader;

#[derive(Parser)]
#[command(
    name = "licoup-ext-meshrix-entry",
    version,
    about = "Meshrix Plugin for Lico (C14 host-bridge + .licopkg packager)"
)]
struct Cli {
    /// Private plugin storage supplied by Lico.
    #[arg(long, global = true)]
    write_root: Option<PathBuf>,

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

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_target(false)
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
            let root = cli
                .write_root
                .or_else(|| std::env::var_os("LICOUP_EXTENSION_WRITE_ROOT").map(PathBuf::from));
            bridge::serve(
                root,
                BufReader::new(tokio::io::stdin()),
                tokio::io::stdout(),
            )
            .await
        }
    }
}
