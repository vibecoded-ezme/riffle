macro_rules! out {
    ($($arg:tt)*) => {
        $crate::output::stdout_fragment(format_args!($($arg)*))
    };
}

macro_rules! outln {
    ($($arg:tt)*) => {
        $crate::output::stdout_line(format_args!($($arg)*))
    };
}

macro_rules! errln {
    ($($arg:tt)*) => {
        $crate::output::stderr_line(format_args!($($arg)*))
    };
}

mod cli;
mod config;
mod download;
mod output;
mod platform;
mod progress;
mod security;
mod state;

#[cfg(not(target_pointer_width = "64"))]
compile_error!("riffle only supports 64-bit targets");

use std::path::Path;

use anyhow::{bail, Context, Result};
use url::Url;

use crate::cli::{extended_help_text, help_text, parse_args, Cli};
use crate::config::{validate_http_version, Config, Settings};
use crate::download::{download, Options, Target};
use crate::security::{
    redact_header_value, redact_url_text, redacted_url, Checksum, ChecksumAlgorithm,
};

fn main() {
    let cli = parse_args();
    if let Err(error) = run(cli) {
        errln!("error: {error:#}");
        if download::is_interrupted(&error) {
            std::process::exit(130);
        }
        std::process::exit(1);
    }
}

#[tokio::main]
async fn run(cli: Cli) -> Result<()> {
    if cli.help {
        out!("{}", help_text());
        return Ok(());
    }
    if cli.help2 {
        out!("{}", extended_help_text());
        return Ok(());
    }
    if cli.connections == Some(0) {
        bail!("--connections must be at least 1");
    }
    if let Some(value) = &cli.http_version {
        validate_http_version(value)?;
    }

    if cli.no_config && cli.config.is_some() && !cli.quiet {
        errln!("warning: --no-config overrides --config; ignoring the specified config file");
    }
    let (config, config_path) = Config::load(
        cli.config.as_deref().map(Path::new),
        cli.no_config,
        cli.quiet,
    )?;

    let expected_checksum = parse_checksum_options(&cli)?;
    if cli.show_config {
        show_config(&cli, &config, config_path.as_deref())?;
        return Ok(());
    }
    if cli.urls.is_empty() {
        bail!("at least one URL is required (or use --show-config)");
    }
    let targets = make_targets(&cli)?;

    let mut warned_http = false;
    let mut warned_insecure = false;
    for (index, raw_url) in cli.urls.iter().enumerate() {
        let url = Url::parse(raw_url)
            .with_context(|| format!("invalid URL `{}`", redact_url_text(raw_url)))?;
        match url.scheme() {
            "http" | "https" => {}
            other => bail!("unsupported URL scheme `{other}` (only http and https)"),
        }
        if url.scheme() == "http" && !cli.quiet && !warned_http {
            errln!(
                "warning: downloading over plain HTTP; content and credentials are not protected"
            );
            warned_http = true;
        }
        if cli.insecure && !cli.quiet && !warned_insecure {
            errln!("warning: TLS certificate validation is disabled by --insecure");
            warned_insecure = true;
        }
        let mut settings =
            config.resolve(url.host_str(), cli.connections, &cli.headers, cli.quiet)?;
        apply_cli_overrides(&mut settings, &cli)?;
        if settings.http_version == "3" && url.scheme() != "https" {
            bail!("HTTP/3 requires an https URL");
        }
        let options = Options {
            resume: !cli.no_resume,
            insecure: cli.insecure,
            verbose: cli.verbose,
            quiet: cli.quiet,
            force: cli.force,
            expected_checksum,
            allow_private: cli.allow_private,
        };
        download(url, targets[index].clone(), settings, options).await?;
    }
    Ok(())
}

fn parse_checksum_options(cli: &Cli) -> Result<Option<Checksum>> {
    let checksum_options = [
        ("--hash", None, cli.hash.as_deref()),
        (
            "--sha256",
            Some(ChecksumAlgorithm::Sha256),
            cli.sha256.as_deref(),
        ),
        ("--sha1", Some(ChecksumAlgorithm::Sha1), cli.sha1.as_deref()),
        ("--md5", Some(ChecksumAlgorithm::Md5), cli.md5.as_deref()),
        (
            "--crc32",
            Some(ChecksumAlgorithm::Crc32),
            cli.crc32.as_deref(),
        ),
    ];
    let mut expected_checksum: Option<Checksum> = None;
    let mut selected_checksum_flag: Option<&str> = None;
    for (flag, algorithm, value) in checksum_options {
        let Some(value) = value else {
            continue;
        };
        if let Some(previous) = selected_checksum_flag {
            bail!("{flag} cannot be combined with {previous}; specify only one checksum option");
        }
        expected_checksum = Some(match algorithm {
            Some(algorithm) => Checksum::parse(algorithm, value)?,
            None => Checksum::parse_inferred(value)?,
        });
        selected_checksum_flag = Some(flag);
    }
    if expected_checksum.is_some() && cli.urls.len() > 1 {
        bail!("checksum options can only be used with a single URL");
    }
    Ok(expected_checksum)
}

fn apply_cli_overrides(settings: &mut Settings, cli: &Cli) -> Result<()> {
    if let Some(max_size) = cli.max_size {
        settings.max_file_size = max_size;
    }
    if let Some(min_free_space) = cli.min_free_space {
        settings.min_free_space = min_free_space;
    }
    if let Some(accept_encoding) = &cli.accept_encoding {
        if accept_encoding.trim().is_empty() {
            bail!("--accept-encoding must not be empty");
        }
        reqwest::header::HeaderValue::from_str(accept_encoding)
            .context("--accept-encoding is not a valid HTTP header value")?;
        settings.accept_encoding = accept_encoding.clone();
    }
    if let Some(http_version) = &cli.http_version {
        settings.http_version = http_version.clone();
    }
    if let Some(ratio) = cli.max_decompression_ratio {
        settings.max_decompression_ratio = ratio;
    }
    if let Some(secs) = cli.max_download_secs {
        settings.max_download_secs = secs;
    }
    Ok(())
}

fn make_targets(cli: &Cli) -> Result<Vec<Target>> {
    let count = cli.urls.len();
    let Some(output) = &cli.output else {
        return Ok(vec![Target::Auto; count]);
    };

    let text = output.as_os_str().to_string_lossy();
    let trailing_sep = text.ends_with('/') || (cfg!(windows) && text.ends_with('\\'));
    let metadata = std::fs::metadata(output).ok();
    let is_dir = metadata.as_ref().is_some_and(|metadata| metadata.is_dir());
    let wants_directory = is_dir || trailing_sep || count > 1;
    if wants_directory {
        if metadata.is_some() && !is_dir {
            bail!(
                "-o {} is not a directory, but a directory is required here",
                output.display()
            );
        }
        std::fs::create_dir_all(output)
            .with_context(|| format!("creating directory {}", output.display()))?;
        Ok(vec![Target::Dir(output.clone()); count])
    } else {
        Ok(vec![Target::File(output.clone()); count])
    }
}

fn show_config(cli: &Cli, config: &Config, path: Option<&Path>) -> Result<()> {
    let config_label = if cli.no_config {
        "(disabled by --no-config)".to_string()
    } else {
        path.map(|path| path.display().to_string())
            .unwrap_or_else(|| "(not found; built-in defaults)".to_string())
    };
    outln!("# config: {config_label}");
    outln!("default_connections = {}", config.default_connections);
    outln!("max_connections = {}", config.max_connections);
    outln!("min_chunk_size = {}", config.min_chunk_size);
    outln!("max_retries = {}", config.max_retries);
    outln!("connect_timeout_secs = {}", config.connect_timeout_secs);
    outln!("read_timeout_secs = {}", config.read_timeout_secs);
    outln!("max_file_size = {}", config.max_file_size);
    outln!("min_free_space = {}", config.min_free_space);
    outln!("accept_encoding = {:?}", config.accept_encoding);
    outln!("http_version = {:?}", config.http_version);
    outln!(
        "max_decompression_ratio = {}",
        config.max_decompression_ratio
    );
    outln!("max_download_secs = {}", config.max_download_secs);
    outln!("user_agent = {:?}", config.user_agent);

    if config.domains.is_empty() {
        outln!("\n# no domain rules configured");
    } else {
        for (pattern, rule) in &config.domains {
            out!("domain {pattern:?}:");
            if let Some(connections) = rule.connections {
                out!(" connections={connections}");
            }
            if let Some(max) = rule.max_connections {
                out!(" max_connections={max}");
            }
            if let Some(user_agent) = &rule.user_agent {
                out!(" user_agent={user_agent:?}");
            }
            if !rule.headers.is_empty() {
                let headers: Vec<_> = rule
                    .headers
                    .iter()
                    .map(|(name, value)| (name, redact_header_value(name, value)))
                    .collect();
                out!(" headers={headers:?}");
            }
            outln!("");
        }
    }

    for raw_url in &cli.urls {
        let parsed = Url::parse(raw_url).ok();
        let host = parsed
            .as_ref()
            .and_then(|url| url.host_str().map(str::to_string));
        let display_url = parsed
            .as_ref()
            .map(redacted_url)
            .unwrap_or_else(|| redact_url_text(raw_url));
        let mut settings =
            config.resolve(host.as_deref(), cli.connections, &cli.headers, cli.quiet)?;
        apply_cli_overrides(&mut settings, cli)?;
        outln!("\n# effective settings for {display_url}");
        outln!("host = {host:?}");
        outln!("connections = {}", settings.connections);
        outln!("max_connections = {}", settings.max_connections);
        outln!("min_chunk_size = {}", settings.min_chunk_size);
        outln!("max_retries = {}", settings.max_retries);
        outln!("max_file_size = {}", settings.max_file_size);
        outln!("min_free_space = {}", settings.min_free_space);
        outln!("accept_encoding = {:?}", settings.accept_encoding);
        outln!("http_version = {:?}", settings.http_version);
        outln!(
            "max_decompression_ratio = {}",
            settings.max_decompression_ratio
        );
        outln!("max_download_secs = {}", settings.max_download_secs);
        outln!("matched_domain = {:?}", settings.matched_domain);
        outln!("user_agent = {:?}", settings.user_agent);
        if !settings.headers.is_empty() {
            let headers: Vec<_> = settings
                .headers
                .iter()
                .map(|(name, value)| {
                    (
                        name.as_str(),
                        redact_header_value(name.as_str(), value.to_str().unwrap_or("<binary>")),
                    )
                })
                .collect();
            outln!("headers = {headers:?}");
        }
    }
    Ok(())
}
