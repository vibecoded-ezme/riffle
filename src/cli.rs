use std::path::PathBuf;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "riffle",
    version,
    about = "Download files in parallel byte ranges with per-domain split rules",
    after_help = "The config file defaults to $XDG_CONFIG_HOME/riffle/config.toml\n\
                  (usually ~/.config/riffle/config.toml). Override it with\n\
                  --config PATH or the RIFFLE_CONFIG environment variable."
)]
pub struct Cli {
    /// URLs to download (http or https)
    #[arg(value_name = "URL", required_unless_present = "show_config")]
    pub urls: Vec<String>,

    /// Number of parallel connections / chunks (overrides the config)
    #[arg(short = 'n', long, value_name = "N")]
    pub connections: Option<usize>,

    /// Output file, or an existing/trailing-slash directory
    #[arg(short, long, value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Config file to use instead of the default location
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Ignore the config file and use built-in defaults
    #[arg(long)]
    pub no_config: bool,

    /// Extra request header, e.g. -H 'Referer: https://example.com/'
    #[arg(short = 'H', long = "header", value_name = "HEADER")]
    pub headers: Vec<String>,

    /// Suppress progress output and informational messages
    #[arg(short, long)]
    pub quiet: bool,

    /// Show a progress bar for every chunk, plus retry messages
    #[arg(short, long)]
    pub verbose: bool,

    /// Do not reuse or write *.riffle.json resume state
    #[arg(long)]
    pub no_resume: bool,

    /// Accept invalid TLS certificates
    #[arg(long)]
    pub insecure: bool,

    /// Print the loaded config and the effective settings per URL, then exit
    #[arg(long)]
    pub show_config: bool,
}
