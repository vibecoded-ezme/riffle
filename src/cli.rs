use std::path::PathBuf;

use clap::{ArgAction, Parser};

#[derive(Debug, Parser)]
#[command(
    name = "riffle",
    version,
    about = "Download files in parallel byte ranges with per-domain split rules",
    disable_help_flag = true
)]
pub struct Cli {
    /// URLs to download (http or https)
    #[arg(
        value_name = "URL",
        required_unless_present_any = ["show_config", "help", "help2"]
    )]
    pub urls: Vec<String>,

    /// Number of parallel connections / chunks (overrides the config)
    #[arg(short = 'n', long, value_name = "N")]
    pub connections: Option<usize>,

    /// Output file, or directory (existing, trailing slash, or multiple URLs)
    #[arg(short, long, value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Config file to use instead of the default location
    #[arg(
        short,
        long,
        value_name = "FILE",
        value_parser = clap::builder::OsStringValueParser::new()
    )]
    pub config: Option<std::ffi::OsString>,

    /// Ignore the config file and use built-in defaults
    #[arg(long)]
    pub no_config: bool,

    /// Extra request header, e.g. -H 'Referer: https://example.com/'
    #[arg(short = 'H', long = "header", value_name = "HEADER")]
    pub headers: Vec<String>,

    /// Suppress progress output, notes and non-fatal warnings
    #[arg(short, long)]
    pub quiet: bool,

    /// Show a progress bar for each chunk (when split) and the negotiated HTTP version
    #[arg(short, long)]
    pub verbose: bool,

    /// Do not read, write or delete *.riffle.json resume state
    #[arg(long)]
    pub no_resume: bool,

    /// Accept invalid TLS certificates
    #[arg(long)]
    pub insecure: bool,

    /// Overwrite the output, discard resume state, and start from byte 0
    #[arg(short = 'f', long)]
    pub force: bool,

    /// Expected checksum, inferred by length or crc32:/md5:/sha1:/sha256: prefix (sha-1:/sha-256: also accepted)
    #[arg(long, value_name = "HEX")]
    pub hash: Option<String>,

    /// Expected SHA-256 of the finished file (64 hex chars, optional sha256:/sha-256: prefix)
    #[arg(long, value_name = "HEX")]
    pub sha256: Option<String>,

    /// Expected SHA-1 of the finished file (40 hex chars, optional sha1:/sha-1: prefix)
    #[arg(long, value_name = "HEX")]
    pub sha1: Option<String>,

    /// Expected MD5 of the finished file (32 hex chars, optional md5: prefix)
    #[arg(long, value_name = "HEX")]
    pub md5: Option<String>,

    /// Expected CRC32 of the finished file (8 hex chars, optional crc32: prefix)
    #[arg(long, value_name = "HEX")]
    pub crc32: Option<String>,

    /// Refuse final files larger than this many bytes (0 = unlimited)
    #[arg(long, value_name = "BYTES")]
    pub max_size: Option<u64>,

    /// Free space to leave on the output filesystem (0 = no reserve)
    #[arg(long, value_name = "BYTES")]
    pub min_free_space: Option<u64>,

    /// Override Accept-Encoding (identity requests no compression)
    #[arg(long, value_name = "VALUE")]
    pub accept_encoding: Option<String>,

    /// HTTP version: auto, 1.1, 2 or 3 (3 needs https and the http3 feature)
    #[arg(long, value_name = "VERSION")]
    pub http_version: Option<String>,

    /// Maximum decoded/encoded size ratio (0 = unlimited)
    #[arg(long, value_name = "RATIO")]
    pub max_decompression_ratio: Option<u64>,

    /// Abort this URL's download after this many seconds (0 = unlimited)
    #[arg(long, value_name = "SECONDS")]
    pub max_download_secs: Option<u64>,

    /// Allow loopback/private/reserved addresses and redirects
    #[arg(long)]
    pub allow_private: bool,

    /// Print the loaded config and the effective settings per URL, then exit
    #[arg(long)]
    pub show_config: bool,

    /// Print this help
    #[arg(short = 'h', long = "help", action = ArgAction::SetTrue)]
    pub help: bool,

    /// Print extended help
    #[arg(long = "help2", action = ArgAction::SetTrue)]
    pub help2: bool,
}

/// Parses CLI arguments, translating `-h2` (alone or at the end of a short-option
/// cluster) to `--help2`.
pub fn parse_args() -> Cli {
    Cli::parse_from(translate_args(std::env::args_os()))
}

fn translate_args<I>(args: I) -> Vec<std::ffi::OsString>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let mut translated = Vec::new();
    let mut after_separator = false;
    for arg in args {
        if after_separator {
            translated.push(arg);
        } else if arg == "--" {
            after_separator = true;
            translated.push(arg);
        } else if let Some(text) = arg
            .to_str()
            .filter(|text| text.starts_with('-') && !text.starts_with("--"))
        {
            if text == "-h2" {
                translated.push(std::ffi::OsString::from("--help2"));
            } else if let Some(prefix) = text
                .strip_prefix('-')
                .and_then(|cluster| cluster.strip_suffix("h2"))
                .filter(|prefix| {
                    !prefix.is_empty() && prefix.chars().all(|c| c.is_ascii_alphabetic())
                })
            {
                translated.push(std::ffi::OsString::from(format!("-{prefix}")));
                translated.push(std::ffi::OsString::from("--help2"));
            } else {
                translated.push(arg);
            }
        } else {
            translated.push(arg);
        }
    }
    translated
}

/// Help text for `-h`/`--help`, showing the common options.
pub fn help_text() -> String {
    format!(
        r#"Riffle {version} - Download files in parallel byte ranges with per-domain split rules

Usage: riffle [OPTIONS] [URL]...

Arguments:
  [URL]...  URLs to download (http or https)

Options:
  -n, --connections <N>
          Number of parallel connections / chunks (overrides the config)
  -o, --output <PATH>
          Output file, or directory (existing, trailing slash, or multiple URLs)
  -q, --quiet
          Suppress progress output, notes and non-fatal warnings
  -v, --verbose
          Show a progress bar for each chunk (when split) and the negotiated HTTP version
      --no-resume
          Do not read, write or delete *.riffle.json resume state
  -f, --force
          Overwrite the output, discard resume state, and start from byte 0
      --hash <HEX>
          Expected checksum, inferred by length or crc32:/md5:/sha1:/sha256: prefix
          (sha-1:/sha-256: also accepted)
  -c, --config <FILE>
          Config file to use instead of the default location
      --no-config
          Ignore the config file and use built-in defaults
      --show-config
          Print the loaded config and the effective settings per URL, then exit
  -h, --help
          Print this help
  -h2, --help2
          Print extended help
  -V, --version
          Print version
"#,
        version = env!("CARGO_PKG_VERSION")
    )
}

/// Help text for `-h2`/`--help2`, showing the remaining options and config path.
pub fn extended_help_text() -> String {
    format!(
        r#"Riffle {version} - Download files in parallel byte ranges with per-domain split rules

Usage: riffle [OPTIONS] [URL]...

Arguments:
  [URL]...  URLs to download (http or https)

Extra Options:
  -H, --header <HEADER>
          Extra request header, e.g. -H 'Referer: https://example.com/'
      --insecure
          Accept invalid TLS certificates
      --sha256 <HEX>
          Expected SHA-256 of the finished file (64 hex chars, optional sha256:/sha-256: prefix)
      --sha1 <HEX>
          Expected SHA-1 of the finished file (40 hex chars, optional sha1:/sha-1: prefix)
      --md5 <HEX>
          Expected MD5 of the finished file (32 hex chars, optional md5: prefix)
      --crc32 <HEX>
          Expected CRC32 of the finished file (8 hex chars, optional crc32: prefix)
      --max-size <BYTES>
          Refuse final files larger than this many bytes (0 = unlimited)
      --min-free-space <BYTES>
          Free space to leave on the output filesystem (0 = no reserve)
      --accept-encoding <VALUE>
          Override Accept-Encoding (identity requests no compression)
      --http-version <VERSION>
          HTTP version: auto, 1.1, 2 or 3 (3 needs https and the http3 feature)
      --max-decompression-ratio <RATIO>
          Maximum decoded/encoded size ratio (0 = unlimited)
      --max-download-secs <SECONDS>
          Abort this URL's download after this many seconds (0 = unlimited)
      --allow-private
          Allow loopback/private/reserved addresses and redirects
  -h, --help
          Print regular help
  -h2, --help2
          Print this help

The config file defaults to $XDG_CONFIG_HOME/riffle/config.toml
(usually ~/.config/riffle/config.toml) on Linux,
~/Library/Application Support/riffle/config.toml on macOS, and
%APPDATA%\riffle\config.toml on Windows. Override it with
--config PATH or the RIFFLE_CONFIG environment variable.
"#,
        version = env!("CARGO_PKG_VERSION")
    )
}
