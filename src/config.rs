use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

const HARD_MAX_CONNECTIONS: usize = 128;
const HARD_MAX_RETRIES: u32 = 100;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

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
fn default_max_file_size() -> u64 {
    100 * 1024 * 1024 * 1024
}
fn default_min_free_space() -> u64 {
    64 * 1024 * 1024
}
fn default_accept_encoding() -> String {
    "gzip, deflate, br, zstd".to_string()
}
fn default_http_version() -> String {
    "auto".to_string()
}
fn default_max_decompression_ratio() -> u64 {
    1000
}
fn default_max_download_secs() -> u64 {
    86400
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
    pub max_file_size: u64,
    pub min_free_space: u64,
    pub accept_encoding: String,
    pub http_version: String,
    pub max_decompression_ratio: u64,
    pub max_download_secs: u64,
    pub user_agent: String,
    pub domains: BTreeMap<String, DomainRule>,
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
            max_file_size: default_max_file_size(),
            min_free_space: default_min_free_space(),
            accept_encoding: default_accept_encoding(),
            http_version: default_http_version(),
            max_decompression_ratio: default_max_decompression_ratio(),
            max_download_secs: default_max_download_secs(),
            user_agent: default_user_agent(),
            domains: BTreeMap::new(),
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
    pub max_file_size: u64,
    pub min_free_space: u64,
    pub accept_encoding: String,
    pub http_version: String,
    pub max_decompression_ratio: u64,
    pub max_download_secs: u64,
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
            .or_else(default_config_path)
            .map(expand_tilde);
        let Some(path) = path else {
            return Ok((Self::default(), None));
        };
        let mut file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if has_explicit_source {
                    return Err(anyhow::anyhow!(
                        "config file {} does not exist",
                        path.display()
                    ));
                }
                return Ok((Self::default(), None));
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading config {}", path.display()));
            }
        };
        let metadata = file
            .metadata()
            .with_context(|| format!("reading config {}", path.display()))?;
        if !metadata.is_file() {
            bail!("config path {} is not a regular file", path.display());
        }
        if metadata.len() > MAX_CONFIG_BYTES {
            bail!("config file {} is too large", path.display());
        }
        let mut text = String::new();
        (&mut file)
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut text)
            .with_context(|| format!("reading config {}", path.display()))?;
        if text.len() as u64 > MAX_CONFIG_BYTES {
            bail!("config file {} is too large", path.display());
        }
        let mut config: Self =
            toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?;
        config.validate()?;
        warn_if_config_is_world_readable(&path, &config);
        Ok((config, Some(path)))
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
        reqwest::header::HeaderValue::from_str(&self.user_agent)
            .context("user_agent is not a valid HTTP header value")?;
        validate_http_version(&self.http_version)?;
        if self.accept_encoding.trim().is_empty() {
            bail!("accept_encoding must not be empty");
        }
        reqwest::header::HeaderValue::from_str(&self.accept_encoding)
            .context("accept_encoding is not a valid HTTP header value")?;
        for (pattern, rule) in &self.domains {
            if pattern.trim().is_empty() {
                bail!("domain patterns must not be empty");
            }
            if rule.connections == Some(0) {
                bail!("domains[\"{pattern}\"].connections must be at least 1");
            }
            if rule.max_connections == Some(0) {
                bail!("domains[\"{pattern}\"].max_connections must be at least 1");
            }
            if let Some(user_agent) = &rule.user_agent {
                if user_agent.trim().is_empty() {
                    bail!("domains[\"{pattern}\"].user_agent must not be empty");
                }
                reqwest::header::HeaderValue::from_str(user_agent).with_context(|| {
                    format!("domains[\"{pattern}\"].user_agent is not a valid HTTP header value")
                })?;
            }
            for (name, value) in &rule.headers {
                reqwest::header::HeaderName::from_bytes(name.as_bytes()).with_context(|| {
                    format!("domains[\"{pattern}\"].headers contains invalid header name `{name}`")
                })?;
                if crate::security::is_reserved_header(name) {
                    bail!(
                        "domains[\"{pattern}\"].headers contains `{name}`, which is managed by riffle"
                    );
                }
                if value.contains(['\r', '\n']) {
                    bail!("domains[\"{pattern}\"].headers[\"{name}\"] contains line breaks");
                }
                reqwest::header::HeaderValue::from_str(value).with_context(|| {
                    format!("domains[\"{pattern}\"].headers[\"{name}\"] is not a valid HTTP header value")
                })?;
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
            .clamp(1, HARD_MAX_CONNECTIONS);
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
        if let Some((pattern, rule)) = rule {
            for (name, value) in &rule.headers {
                if crate::security::is_reserved_header(name) {
                    bail!(
                        "domains[\"{pattern}\"].headers contains `{name}`, which is managed by riffle"
                    );
                }
                headers.push((name.clone(), value.clone()));
            }
        }
        for raw in cli_headers {
            let (name, value) = parse_header_arg(raw)?;
            if crate::security::is_reserved_header(&name) {
                bail!("header `{name}` is managed by riffle and cannot be overridden");
            }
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
            max_retries: self.max_retries.min(HARD_MAX_RETRIES),
            connect_timeout: Duration::from_secs(self.connect_timeout_secs.max(1)),
            read_timeout: Duration::from_secs(self.read_timeout_secs.max(1)),
            max_file_size: self.max_file_size,
            min_free_space: self.min_free_space,
            accept_encoding: self.accept_encoding.clone(),
            http_version: self.http_version.clone(),
            max_decompression_ratio: self.max_decompression_ratio,
            max_download_secs: self.max_download_secs,
            user_agent,
            headers,
            matched_domain: rule.map(|(pattern, _)| pattern.to_string()),
        })
    }

    fn match_rule(&self, host: &str) -> Option<(&str, &DomainRule)> {
        self.domains
            .iter()
            .filter(|(pattern, _)| glob_match(pattern, host))
            .max_by_key(|(pattern, _)| (specificity(pattern), pattern.as_str()))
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

pub fn validate_http_version(value: &str) -> Result<()> {
    match value {
        "auto" | "1.1" | "2" | "3" => Ok(()),
        other => bail!("http_version must be auto, 1.1, 2 or 3 (got `{other}`)"),
    }
}

pub fn default_config_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("riffle").join("config.toml"))
}

fn expand_tilde(path: PathBuf) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path;
    };
    if text == "~" {
        return dirs::home_dir().unwrap_or(path);
    }
    let rest = text.strip_prefix("~/").or_else(|| {
        if cfg!(windows) {
            text.strip_prefix("~\\")
        } else {
            None
        }
    });
    match rest {
        Some(rest) => dirs::home_dir().map(|home| home.join(rest)).unwrap_or(path),
        None => path,
    }
}

fn specificity(pattern: &str) -> (u8, usize, usize) {
    let wildcards = pattern.chars().filter(|c| matches!(c, '*' | '?')).count();
    let literal = pattern.chars().count().saturating_sub(wildcards);
    (u8::from(wildcards == 0), literal, pattern.len())
}

/// Case-insensitive glob matching supporting `*` and `?`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        let pattern = pattern.as_bytes();
        let text = text.as_bytes();
        let (mut pi, mut ti) = (0usize, 0usize);
        let mut star: Option<usize> = None;
        let mut star_match = 0usize;
        while ti < text.len() {
            if pi < pattern.len()
                && (pattern[pi] == b'?' || pattern[pi].eq_ignore_ascii_case(&text[ti]))
            {
                pi += 1;
                ti += 1;
            } else if pi < pattern.len() && pattern[pi] == b'*' {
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
        while pi < pattern.len() && pattern[pi] == b'*' {
            pi += 1;
        }
        return pi == pattern.len();
    }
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

fn warn_if_config_is_world_readable(path: &Path, config: &Config) {
    let has_sensitive_headers = config.domains.values().any(|rule| {
        rule.headers
            .keys()
            .any(|name| crate::security::is_sensitive_header(name))
    });
    if !has_sensitive_headers {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = fs::metadata(path) {
            if metadata.permissions().mode() & 0o077 != 0 {
                eprintln!(
                    "warning: {} contains sensitive headers but is readable by other users; consider chmod 600",
                    path.display()
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{glob_match, validate_http_version, Config};

    #[test]
    fn http_versions_are_validated() {
        for value in ["auto", "1.1", "2", "3"] {
            assert!(validate_http_version(value).is_ok());
        }
        assert!(validate_http_version("4").is_err());
    }

    #[test]
    fn empty_domain_user_agent_is_rejected() {
        let mut config: Config =
            toml::from_str("[domains.\"example.com\"]\nuser_agent = \"  \"").unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn empty_domain_pattern_is_rejected() {
        let mut config: Config = toml::from_str("[domains.\"\"]\nconnections = 2").unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn invalid_or_reserved_domain_headers_are_rejected() {
        let mut bad_name: Config =
            toml::from_str("[domains.\"example.com\"]\nheaders = { \"bad name\" = \"x\" }")
                .unwrap();
        assert!(bad_name.validate().is_err());

        let mut reserved: Config =
            toml::from_str("[domains.\"example.com\"]\nheaders = { Host = \"evil\" }").unwrap();
        assert!(reserved.validate().is_err());

        let mut newline = Config::default();
        newline.domains.insert(
            "example.com".to_string(),
            toml::from_str("headers = { X-Test = \"a\\nb\" }").unwrap(),
        );
        assert!(newline.validate().is_err());
    }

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
