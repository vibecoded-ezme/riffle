use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

fn default_connections() -> usize {
    4
}
fn default_max_connections() -> usize {
    16
}
fn default_min_chunk_size() -> u64 {
    1024 * 1024
}
fn default_max_retries() -> u32 {
    5
}
fn default_connect_timeout() -> u64 {
    15
}
fn default_read_timeout() -> u64 {
    60
}
fn default_user_agent() -> String {
    concat!("riffle/", env!("CARGO_PKG_VERSION")).to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub default_connections: usize,
    pub max_connections: usize,
    pub min_chunk_size: u64,
    pub max_retries: u32,
    pub connect_timeout_secs: u64,
    pub read_timeout_secs: u64,
    pub user_agent: String,
    pub domains: HashMap<String, DomainRule>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_connections: default_connections(),
            max_connections: default_max_connections(),
            min_chunk_size: default_min_chunk_size(),
            max_retries: default_max_retries(),
            connect_timeout_secs: default_connect_timeout(),
            read_timeout_secs: default_read_timeout(),
            user_agent: default_user_agent(),
            domains: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DomainRule {
    pub connections: Option<usize>,
    pub max_connections: Option<usize>,
    pub user_agent: Option<String>,
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub connections: usize,
    pub max_connections: usize,
    pub min_chunk_size: u64,
    pub max_retries: u32,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub user_agent: String,
    pub headers: Vec<(String, String)>,
    pub matched_domain: Option<String>,
}

impl Config {
    pub fn load(explicit: Option<&Path>, disabled: bool) -> Result<(Self, Option<PathBuf>)> {
        if disabled {
            return Ok((Self::default(), None));
        }
        let from_env = std::env::var_os("RIFFLE_CONFIG").map(PathBuf::from);
        let has_explicit_source = explicit.is_some() || from_env.is_some();
        let path = explicit
            .map(Path::to_path_buf)
            .or(from_env)
            .or_else(default_config_path);
        let Some(path) = path else {
            return Ok((Self::default(), None));
        };
        match fs::read_to_string(&path) {
            Ok(text) => {
                let mut config: Self = toml::from_str(&text)
                    .with_context(|| format!("parsing config {}", path.display()))?;
                config.validate()?;
                Ok((config, Some(path)))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if has_explicit_source {
                    Err(anyhow::anyhow!(
                        "config file {} does not exist",
                        path.display()
                    ))
                } else {
                    Ok((Self::default(), None))
                }
            }
            Err(error) => Err(error).with_context(|| format!("reading config {}", path.display())),
        }
    }

    fn validate(&mut self) -> Result<()> {
        if self.default_connections == 0 {
            bail!("default_connections must be at least 1");
        }
        if self.max_connections == 0 {
            bail!("max_connections must be at least 1");
        }
        if self.user_agent.trim().is_empty() {
            bail!("user_agent must not be empty");
        }
        for (pattern, rule) in &self.domains {
            if rule.connections == Some(0) {
                bail!("domains[\"{pattern}\"].connections must be at least 1");
            }
            if rule.max_connections == Some(0) {
                bail!("domains[\"{pattern}\"].max_connections must be at least 1");
            }
        }
        Ok(())
    }

    pub fn resolve(
        &self,
        host: Option<&str>,
        cli_connections: Option<usize>,
        cli_headers: &[String],
        quiet: bool,
    ) -> Result<Settings> {
        let host_name = host.map(|value| value.trim_end_matches('.').to_ascii_lowercase());
        let rule = host_name
            .as_deref()
            .and_then(|value| self.match_rule(value));

        let requested = cli_connections
            .or_else(|| rule.and_then(|(_, rule)| rule.connections))
            .unwrap_or(self.default_connections)
            .max(1);
        let max = rule
            .and_then(|(_, rule)| rule.max_connections)
            .unwrap_or(self.max_connections)
            .max(1);
        let connections = requested.min(max);
        if connections < requested && !quiet {
            let reason = rule
                .map(|(pattern, _)| format!(" (domain rule \"{pattern}\")"))
                .unwrap_or_default();
            eprintln!(
                "note: limiting connections for {} to {}{}",
                host.unwrap_or("this host"),
                connections,
                reason
            );
        }

        let mut headers = Vec::new();
        if let Some((_, rule)) = rule {
            headers.extend(rule.headers.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        for raw in cli_headers {
            let (name, value) = parse_header_arg(raw)?;
            headers.retain(|(existing, _)| !existing.eq_ignore_ascii_case(&name));
            headers.push((name, value));
        }

        let user_agent = rule
            .and_then(|(_, rule)| rule.user_agent.clone())
            .unwrap_or_else(|| self.user_agent.clone());

        Ok(Settings {
            connections,
            max_connections: max,
            min_chunk_size: self.min_chunk_size,
            max_retries: self.max_retries,
            connect_timeout: Duration::from_secs(self.connect_timeout_secs.max(1)),
            read_timeout: Duration::from_secs(self.read_timeout_secs.max(1)),
            user_agent,
            headers,
            matched_domain: rule.map(|(pattern, _)| pattern.to_string()),
        })
    }

    fn match_rule(&self, host: &str) -> Option<(&str, &DomainRule)> {
        self.domains
            .iter()
            .filter(|(pattern, _)| glob_match(pattern, host))
            .max_by_key(|(pattern, _)| specificity(pattern))
            .map(|(pattern, rule)| (pattern.as_str(), rule))
    }
}

fn parse_header_arg(raw: &str) -> Result<(String, String)> {
    let (name, value) = raw
        .split_once(':')
        .with_context(|| format!("invalid header `{raw}` (expected \"Name: value\")"))?;
    let name = name.trim();
    let value = value.trim();
    if name.is_empty() {
        bail!("invalid header `{raw}`: empty name");
    }
    if value.contains(['\r', '\n']) {
        bail!("invalid header `{raw}`: line breaks are not allowed");
    }
    Ok((name.to_string(), value.to_string()))
}

pub fn default_config_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("riffle").join("config.toml"))
}

fn specificity(pattern: &str) -> (u8, usize, usize) {
    let wildcards = pattern.chars().filter(|c| matches!(c, '*' | '?')).count();
    let literal = pattern.chars().count().saturating_sub(wildcards);
    (u8::from(wildcards == 0), literal, pattern.len())
}

/// Case-insensitive glob matching supporting `*` and `?`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let text = text.to_ascii_lowercase();
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();

    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_match = 0usize;

    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star = Some(pi);
            pi += 1;
            star_match = ti;
        } else if let Some(star_pos) = star {
            pi = star_pos + 1;
            star_match += 1;
            ti = star_match;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::glob_match;

    #[test]
    fn globs() {
        assert!(glob_match("example.com", "example.com"));
        assert!(glob_match("*.example.com", "cdn.example.com"));
        assert!(!glob_match("*.example.com", "example.com"));
        assert!(glob_match("cdn?.example.*", "cdn1.example.org"));
        assert!(!glob_match("cdn?.example.*", "cdn10.example.org"));
        assert!(glob_match("*", "anything"));
    }
}
