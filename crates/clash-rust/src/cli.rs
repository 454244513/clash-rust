use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "clash-rust",
    version,
    about = "Clash Rust Phase 1: a local rule-based SOCKS5 and HTTP CONNECT proxy"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Validate a YAML configuration, including all rules
    Check {
        /// Path to the YAML configuration file
        #[arg(short = 'f', long, value_name = "FILE")]
        config: PathBuf,
    },
    /// Run the local SOCKS5 and HTTP CONNECT listeners
    Run {
        /// Path to the YAML configuration file
        #[arg(short = 'f', long, value_name = "FILE")]
        config: PathBuf,
    },
}
