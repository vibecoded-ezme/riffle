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

    /// Overwrite an existing output file instead of refusing
    #[arg(short = 'f', long)]
    pub force: bool,

    /// Expected SHA-256 of the finished file (64 hex characters)
    #[arg(long, value_name = "HEX")]
    pub sha256: Option<String>,

    /// Refuse files larger than this many bytes (0 = unlimited)
    #[arg(long, value_name = "BYTES")]
    pub max_size: Option<u64>,

    /// Free space to leave on the output filesystem
    #[arg(long, value_name = "BYTES")]
    pub min_free_space: Option<u64>,

    /// Accept-Encoding value (use "identity" to disable compression)
    #[arg(long, value_name = "VALUE")]
    pub accept_encoding: Option<String>,

    /// HTTP version: auto, 1.1, 2 or 3
    #[arg(long, value_name = "VERSION")]
    pub http_version: Option<String>,

    /// Maximum decoded/encoded size ratio (0 = unlimited)
    #[arg(long, value_name = "RATIO")]
    pub max_decompression_ratio: Option<u64>,

    /// Abort the whole download after this many seconds (0 = unlimited)
    #[arg(long, value_name = "SECONDS")]
    pub max_download_secs: Option<u64>,

    /// Allow loopback/private addresses and redirects
    #[arg(long)]
    pub allow_private: bool,

    /// Print the loaded config and the effective settings per URL, then exit
    #[arg(long)]
    pub show_config: bool,
}
