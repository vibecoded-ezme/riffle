mod cli;
mod config;
mod download;
mod progress;
mod security;
mod state;

#[cfg(not(target_pointer_width = "64"))]
compile_error!("riffle only supports 64-bit targets");

use std::path::Path;

use anyhow::{bail, Context, Result};
use clap::Parser;
use url::Url;

use crate::cli::Cli;
use crate::config::{validate_http_version, Config};
use crate::download::{download, Options, Target};
use crate::security::{parse_sha256_hex, redact_header_value, redact_url_text, redacted_url};

fn main() {
    let cli = Cli::parse();
    if let Err(error) = run(cli) {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

#[tokio::main]
async fn run(cli: Cli) -> Result<()> {
    if cli.connections == Some(0) {
        bail!("--connections must be at least 1");
    }
    if let Some(value) = &cli.http_version {
        validate_http_version(value)?;
    }

    let (config, config_path) = Config::load(cli.config.as_deref(), cli.no_config)?;

    if cli.show_config {
        show_config(&cli, &config, config_path.as_deref())?;
        return Ok(());
    }
    if cli.urls.is_empty() {
        bail!("at least one URL is required (or use --show-config)");
    }

    let targets = make_targets(&cli)?;
    let expected_sha256 = cli.sha256.as_deref().map(parse_sha256_hex).transpose()?;
    if expected_sha256.is_some() && cli.urls.len() > 1 {
        bail!("--sha256 can only be used with a single URL");
    }

    for (index, raw_url) in cli.urls.iter().enumerate() {
        let url = Url::parse(raw_url)
            .with_context(|| format!("invalid URL `{}`", redact_url_text(raw_url)))?;
        match url.scheme() {
            "http" | "https" => {}
            other => bail!("unsupported URL scheme `{other}` (only http and https)"),
        }
        if url.scheme() == "http" && !cli.quiet {
            eprintln!(
                "warning: downloading over plain HTTP; content and credentials are not protected"
            );
        }
        if cli.insecure && !cli.quiet {
            eprintln!("warning: TLS certificate validation is disabled by --insecure");
        }
        let mut settings =
            config.resolve(url.host_str(), cli.connections, &cli.headers, cli.quiet)?;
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
        if settings.http_version == "3" && url.scheme() != "https" {
            bail!("HTTP/3 requires an https URL");
        }
        let options = Options {
            resume: !cli.no_resume,
            insecure: cli.insecure,
            verbose: cli.verbose,
            quiet: cli.quiet,
            force: cli.force,
            expected_sha256,
            allow_private: cli.allow_private,
        };
        download(url, targets[index].clone(), settings, options).await?;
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
    let wants_directory = output.is_dir() || trailing_sep || count > 1;
    if wants_directory {
        if output.exists() && !output.is_dir() {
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
    println!(
        "# config: {}",
        path.map(|path| path.display().to_string())
            .unwrap_or_else(|| "(not found; built-in defaults)".to_string())
    );
    println!("default_connections = {}", config.default_connections);
    println!("max_connections = {}", config.max_connections);
    println!("min_chunk_size = {}", config.min_chunk_size);
    println!("max_retries = {}", config.max_retries);
    println!("connect_timeout_secs = {}", config.connect_timeout_secs);
    println!("read_timeout_secs = {}", config.read_timeout_secs);
    println!("max_file_size = {}", config.max_file_size);
    println!("min_free_space = {}", config.min_free_space);
    println!("accept_encoding = {:?}", config.accept_encoding);
    println!("http_version = {:?}", config.http_version);
    println!(
        "max_decompression_ratio = {}",
        config.max_decompression_ratio
    );
    println!("max_download_secs = {}", config.max_download_secs);
    println!("user_agent = {:?}", config.user_agent);

    if config.domains.is_empty() {
        println!("\n# no domain rules configured");
    } else {
        let mut patterns: Vec<_> = config.domains.iter().collect();
        patterns.sort_by(|left, right| left.0.cmp(right.0));
        for (pattern, rule) in patterns {
            print!("domain {pattern:?}:");
            if let Some(connections) = rule.connections {
                print!(" connections={connections}");
            }
            if let Some(max) = rule.max_connections {
                print!(" max_connections={max}");
            }
            if let Some(user_agent) = &rule.user_agent {
                print!(" user_agent={user_agent:?}");
            }
            if !rule.headers.is_empty() {
                let headers: Vec<_> = rule
                    .headers
                    .iter()
                    .map(|(name, value)| (name, redact_header_value(name, value)))
                    .collect();
                print!(" headers={headers:?}");
            }
            println!();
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
        let mut settings = config.resolve(host.as_deref(), cli.connections, &cli.headers, false)?;
        if let Some(max_size) = cli.max_size {
            settings.max_file_size = max_size;
        }
        if let Some(min_free_space) = cli.min_free_space {
            settings.min_free_space = min_free_space;
        }
        if let Some(accept_encoding) = &cli.accept_encoding {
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
        println!("\n# effective settings for {display_url}");
        println!("host = {host:?}");
        println!("connections = {}", settings.connections);
        println!("max_connections = {}", settings.max_connections);
        println!("min_chunk_size = {}", settings.min_chunk_size);
        println!("max_retries = {}", settings.max_retries);
        println!("max_file_size = {}", settings.max_file_size);
        println!("min_free_space = {}", settings.min_free_space);
        println!("accept_encoding = {:?}", settings.accept_encoding);
        println!("http_version = {:?}", settings.http_version);
        println!(
            "max_decompression_ratio = {}",
            settings.max_decompression_ratio
        );
        println!("max_download_secs = {}", settings.max_download_secs);
        println!("matched_domain = {:?}", settings.matched_domain);
        println!("user_agent = {:?}", settings.user_agent);
        if !settings.headers.is_empty() {
            let headers: Vec<_> = settings
                .headers
                .iter()
                .map(|(name, value)| (name.as_str(), redact_header_value(name, value)))
                .collect();
            println!("headers = {headers:?}");
        }
    }
    Ok(())
}
