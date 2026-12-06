mod cli;
mod config;
mod download;
mod progress;
mod state;

use std::path::Path;

use anyhow::{bail, Context, Result};
use clap::Parser;
use url::Url;

use crate::cli::Cli;
use crate::config::Config;
use crate::download::{download, Options, Target};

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

    let (config, config_path) = Config::load(cli.config.as_deref(), cli.no_config)?;

    if cli.show_config {
        show_config(&cli, &config, config_path.as_deref())?;
        return Ok(());
    }
    if cli.urls.is_empty() {
        bail!("at least one URL is required (or use --show-config)");
    }

    let targets = make_targets(&cli)?;
    for (index, raw_url) in cli.urls.iter().enumerate() {
        let url = Url::parse(raw_url).with_context(|| format!("invalid URL `{raw_url}`"))?;
        match url.scheme() {
            "http" | "https" => {}
            other => bail!("unsupported URL scheme `{other}` (only http and https)"),
        }
        let settings = config.resolve(url.host_str(), cli.connections, &cli.headers, cli.quiet)?;
        let options = Options {
            resume: !cli.no_resume,
            insecure: cli.insecure,
            verbose: cli.verbose,
            quiet: cli.quiet,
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
    let wants_directory =
        output.is_dir() || text.ends_with('/') || text.ends_with('\\') || count > 1;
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
                print!(" headers={:?}", rule.headers);
            }
            println!();
        }
    }

    for raw_url in &cli.urls {
        let host = Url::parse(raw_url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_string));
        let settings = config.resolve(host.as_deref(), cli.connections, &cli.headers, false)?;
        println!("\n# effective settings for {raw_url}");
        println!("host = {host:?}");
        println!("connections = {}", settings.connections);
        println!("max_connections = {}", settings.max_connections);
        println!("min_chunk_size = {}", settings.min_chunk_size);
        println!("max_retries = {}", settings.max_retries);
        println!("matched_domain = {:?}", settings.matched_domain);
        println!("user_agent = {:?}", settings.user_agent);
        if !settings.headers.is_empty() {
            println!("headers = {:?}", settings.headers);
        }
    }
    Ok(())
}
