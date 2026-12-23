use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use reqwest::header::{HeaderName, HeaderValue};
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

#[derive(Debug, Deserialize)]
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

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DomainRule {
    pub connections: Option<usize>,
    pub max_connections: Option<usize>,
    pub user_agent: Option<String>,
    pub headers: BTreeMap<String, String>,
    /// Parsed headers cached by `validate`; skipped by serde.
    #[serde(skip)]
    parsed_headers: Vec<(HeaderName, HeaderValue)>,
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
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub matched_domain: Option<String>,
}

impl Config {
    pub fn load(
        explicit: Option<&Path>,
        disabled: bool,
        quiet: bool,
    ) -> Result<(Self, Option<PathBuf>)> {
        if disabled {
            return Ok((Self::default(), None));
        }
        let explicit_path = explicit
            .filter(|path| !path.as_os_str().is_empty())
            .map(Path::to_path_buf);
        let from_env = std::env::var_os("RIFFLE_CONFIG")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        let has_explicit_source = explicit_path.is_some() || from_env.is_some();
        let path = explicit_path
            .or(from_env)
            .or_else(default_config_path)
            .map(expand_tilde);
        let Some(path) = path else {
            return Ok((Self::default(), None));
        };
        match fs::metadata(&path) {
            Ok(metadata) if !metadata.is_file() => {
                bail!("config path {} is not a regular file", path.display());
            }
            Ok(_) => {}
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
        }
        let mut open_options = fs::OpenOptions::new();
        open_options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_options.custom_flags(libc::O_NONBLOCK);
        }
        let mut file = open_options
            .open(&path)
            .with_context(|| format!("reading config {}", path.display()))?;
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
        let mut config: Self = match toml::from_str(&text) {
            Ok(config) => config,
            Err(error) => {
                // Avoid echoing source lines from the file: TOML syntax errors
                // would otherwise print sensitive header values verbatim.
                let location = error
                    .span()
                    .map(|span| {
                        let start = span.start.min(text.len());
                        let start = (0..=start)
                            .rev()
                            .find(|&index| text.is_char_boundary(index))
                            .unwrap_or(0);
                        let prefix = &text[..start];
                        let line = prefix.bytes().filter(|&byte| byte == b'\n').count() + 1;
                        let column = prefix
                            .rsplit('\n')
                            .next()
                            .map_or(0, |line| line.chars().count())
                            + 1;
                        format!(" at line {line}, column {column}")
                    })
                    .unwrap_or_default();
                bail!(
                    "parsing config {}{location}: {}",
                    path.display(),
                    error.message()
                );
            }
        };
        config.validate()?;
        if !quiet {
            warn_if_config_is_world_readable(&path, &config);
        }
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
        HeaderValue::from_str(&self.user_agent)
            .context("user_agent is not a valid HTTP header value")?;
        validate_http_version(&self.http_version)?;
        if self.accept_encoding.trim().is_empty() {
            bail!("accept_encoding must not be empty");
        }
        HeaderValue::from_str(&self.accept_encoding)
            .context("accept_encoding is not a valid HTTP header value")?;
        for (pattern, rule) in &mut self.domains {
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
                HeaderValue::from_str(user_agent).with_context(|| {
                    format!("domains[\"{pattern}\"].user_agent is not a valid HTTP header value")
                })?;
            }
            let parsed_headers = parse_domain_headers(pattern, rule)?;
            rule.parsed_headers = parsed_headers;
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
            errln!(
                "note: limiting connections for {} to {}{}",
                host.unwrap_or("this host"),
                connections,
                reason
            );
        }

        let mut headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
        if let Some((pattern, rule)) = rule {
            if rule.parsed_headers.len() == rule.headers.len() {
                headers.extend(rule.parsed_headers.iter().cloned());
            } else {
                // Configs constructed programmatically may not be validated yet.
                headers.extend(parse_domain_headers(pattern, rule)?);
            }
        }
        for raw in cli_headers {
            let (name, value) = parse_header_arg(raw)?;
            let display_name = escape_for_error(&name);
            if crate::security::is_reserved_header(&name) {
                bail!("header `{display_name}` is managed by riffle and cannot be overridden");
            }
            let header_name = HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("invalid header name `{display_name}`"))?;
            let header_value = HeaderValue::from_str(&value)
                .with_context(|| format!("invalid value for header `{display_name}`"))?;
            headers.retain(|(existing, _)| existing.as_str() != header_name.as_str());
            headers.push((header_name, header_value));
        }

        let user_agent = rule
            .and_then(|(_, rule)| rule.user_agent.clone())
            .unwrap_or_else(|| self.user_agent.clone());

        Ok(Settings {
            connections,
            max_connections: max,
            min_chunk_size: self.min_chunk_size,
            max_retries: self.max_retries.min(HARD_MAX_RETRIES),
            connect_timeout: Duration::from_secs(self.connect_timeout_secs),
            read_timeout: Duration::from_secs(self.read_timeout_secs),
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
        let mut best: Option<(String, &str, &DomainRule)> = None;
        for (pattern, rule) in &self.domains {
            let canonical = canonical_domain_pattern(pattern);
            if !glob_match(&canonical, host) {
                continue;
            }
            let better = match &best {
                Some((best_canonical, best_pattern, _)) => {
                    (
                        specificity(&canonical),
                        canonical.as_str(),
                        pattern.as_str(),
                    ) > (
                        specificity(best_canonical),
                        best_canonical.as_str(),
                        *best_pattern,
                    )
                }
                None => true,
            };
            if better {
                best = Some((canonical, pattern.as_str(), rule));
            }
        }
        best.map(|(_, pattern, rule)| (pattern, rule))
    }
}

/// Canonicalizes a domain pattern for matching: trims whitespace and trailing
/// dots, lowercases ASCII, and IDNA-encodes non-ASCII dot-separated labels
/// without wildcards so patterns match the punycode host names produced by
/// `Url`.
fn canonical_domain_pattern(pattern: &str) -> String {
    let pattern = pattern.trim().trim_end_matches('.');
    let mut canonical = Vec::new();
    for label in pattern.split('.') {
        if label.is_empty() {
            canonical.push(String::new());
            continue;
        }
        if label.bytes().any(|byte| !byte.is_ascii()) {
            if label.contains(['*', '?']) {
                canonical.push(label.to_lowercase());
            } else {
                let encoded = match url::Host::parse(label) {
                    Ok(url::Host::Domain(domain)) => domain,
                    _ => label.to_lowercase(),
                };
                canonical.push(encoded);
            }
        } else {
            canonical.push(label.to_ascii_lowercase());
        }
    }
    canonical.join(".")
}

fn parse_domain_headers(
    pattern: &str,
    rule: &DomainRule,
) -> Result<Vec<(HeaderName, HeaderValue)>> {
    let mut parsed = Vec::with_capacity(rule.headers.len());
    for (name, value) in &rule.headers {
        let display_name = escape_for_error(name);
        let header_name = HeaderName::from_bytes(name.as_bytes()).with_context(|| {
            format!("domains[\"{pattern}\"].headers contains invalid header name `{display_name}`")
        })?;
        if crate::security::is_reserved_header(name) {
            bail!(
                "domains[\"{pattern}\"].headers contains `{display_name}`, which is managed by riffle"
            );
        }
        if value.contains(['\r', '\n']) {
            bail!("domains[\"{pattern}\"].headers[\"{display_name}\"] contains line breaks");
        }
        if parsed
            .iter()
            .any(|(existing, _): &(HeaderName, HeaderValue)| existing == header_name)
        {
            bail!(
                "domains[\"{pattern}\"].headers contains duplicate header `{display_name}` (header names are case-insensitive)"
            );
        }
        let header_value = HeaderValue::from_str(value).with_context(|| {
            format!(
                "domains[\"{pattern}\"].headers[\"{display_name}\"] is not a valid HTTP header value"
            )
        })?;
        parsed.push((header_name, header_value));
    }
    Ok(parsed)
}

fn escape_for_error(text: &str) -> String {
    text.chars().flat_map(char::escape_default).collect()
}

fn parse_header_arg(raw: &str) -> Result<(String, String)> {
    let Some((name, value)) = raw.split_once(':') else {
        bail!("invalid header (expected \"Name: value\" with a colon)");
    };
    let name = name.trim();
    let value = value.trim();
    if name.is_empty() {
        bail!("invalid header: empty name");
    }
    if value.contains(['\r', '\n']) {
        bail!(
            "invalid header `{}`: line breaks are not allowed",
            escape_for_error(name)
        );
    }
    Ok((name.to_string(), value.to_string()))
}

pub fn validate_http_version(value: &str) -> Result<()> {
    match value {
        "auto" | "1.1" | "2" | "3" => Ok(()),
        other => bail!("http_version must be auto, 1.1, 2 or 3 (got `{other}`)"),
    }
}

fn default_config_path() -> Option<PathBuf> {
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
fn glob_match(pattern: &str, text: &str) -> bool {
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
    let pattern = pattern.to_lowercase();
    let text = text.to_lowercase();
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
                errln!(
                    "warning: {} contains sensitive headers but is readable by other users; consider chmod 600",
                    path.display()
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::{glob_match, parse_header_arg, validate_http_version, Config};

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

        let mut user_agent: Config =
            toml::from_str("[domains.\"example.com\"]\nheaders = { User-Agent = \"evil\" }")
                .unwrap();
        assert!(user_agent.validate().is_err());

        let mut duplicate: Config = toml::from_str(
            "[domains.\"example.com\"]\nheaders = { Authorization = \"a\", authorization = \"b\" }",
        )
        .unwrap();
        assert!(duplicate.validate().is_err());

        let mut newline = Config::default();
        newline.domains.insert(
            "example.com".to_string(),
            toml::from_str("headers = { X-Test = \"a\\nb\" }").unwrap(),
        );
        assert!(newline.validate().is_err());
    }

    #[test]
    fn zero_timeouts_disable_limits() {
        let config = Config {
            connect_timeout_secs: 0,
            read_timeout_secs: 0,
            ..Config::default()
        };
        let settings = config.resolve(None, None, &[], true).unwrap();
        assert!(settings.connect_timeout.is_zero());
        assert!(settings.read_timeout.is_zero());
    }

    #[test]
    fn domain_patterns_match_idn_and_trailing_dots() {
        let mut config: Config = toml::from_str(
            r#"[domains."пример.рф"]
connections = 2
[domains."Example.COM."]
connections = 3
[domains."*.пример.рф"]
connections = 1"#,
        )
        .unwrap();
        config.validate().unwrap();

        let settings = config
            .resolve(Some("xn--e1afmkfd.xn--p1ai"), None, &[], true)
            .unwrap();
        assert_eq!(settings.connections, 2);
        assert_eq!(settings.matched_domain.as_deref(), Some("пример.рф"));

        let settings = config
            .resolve(Some("cdn.xn--e1afmkfd.xn--p1ai"), None, &[], true)
            .unwrap();
        assert_eq!(settings.connections, 1);
        assert_eq!(settings.matched_domain.as_deref(), Some("*.пример.рф"));

        let settings = config
            .resolve(Some("example.com"), None, &[], true)
            .unwrap();
        assert_eq!(settings.connections, 3);
        assert_eq!(settings.matched_domain.as_deref(), Some("Example.COM."));
    }

    #[test]
    fn invalid_header_errors_do_not_echo_values() {
        let error = parse_header_arg("Authorization Bearer supersecret").unwrap_err();
        assert!(!format!("{error:#}").contains("supersecret"));
        let error = parse_header_arg("Authorization: Bearer\r\nInjected: x").unwrap_err();
        let rendered = format!("{error:#}");
        assert!(!rendered.contains("Bearer"));
        assert!(!rendered.contains('\n'));
    }

    #[test]
    fn globs() {
        assert!(glob_match("example.com", "example.com"));
        assert!(glob_match("*.example.com", "cdn.example.com"));
        assert!(!glob_match("*.example.com", "example.com"));
        assert!(glob_match("cdn?.example.*", "cdn1.example.org"));
        assert!(!glob_match("cdn?.example.*", "cdn10.example.org"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("*.пример.рф", "CDN.ПРИМЕР.РФ"));
    }
}
