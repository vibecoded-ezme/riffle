use anyhow::{bail, Context, Result};
use url::Url;

const SENSITIVE_MARKERS: &[&str] = &[
    "auth",
    "token",
    "secret",
    "password",
    "credential",
    "api-key",
    "apikey",
    "signature",
    "session",
    "jwt",
    "key",
    "pwd",
    "passwd",
];

pub fn is_reserved_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "host"
            | "range"
            | "if-range"
            | "accept-encoding"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "upgrade"
            | "proxy-connection"
            | "expect"
    )
}

pub fn is_sensitive_header(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    matches!(
        name.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
    ) || SENSITIVE_MARKERS.iter().any(|marker| name.contains(marker))
}

pub fn redact_header_value<'a>(name: &str, value: &'a str) -> &'a str {
    if is_sensitive_header(name) {
        "***REDACTED***"
    } else {
        value
    }
}

pub fn redact_url_text(input: &str) -> String {
    if let Ok(url) = Url::parse(input) {
        return redacted_url(&url);
    }
    let mut output = input.to_string();
    if let Some(scheme_end) = output.find("://") {
        let authority_start = scheme_end + 3;
        if let Some(at) = output[authority_start..].find('@') {
            let at = authority_start + at;
            output.replace_range(authority_start..at, "REDACTED");
        }
    }
    if let Some(query) = output.find('?') {
        output.truncate(query);
        output.push_str("?REDACTED");
    } else if let Some(fragment) = output.find('#') {
        output.truncate(fragment);
        output.push_str("#REDACTED");
    }
    output
}

pub fn redacted_url(url: &Url) -> String {
    let mut redacted = url.clone();
    if !redacted.username().is_empty() {
        let _ = redacted.set_username("REDACTED");
    }
    if redacted.password().is_some() {
        let _ = redacted.set_password(Some("REDACTED"));
    }
    redacted.set_query(None);
    redacted.set_fragment(None);
    if redacted.path() != "/" {
        redacted.set_path("/REDACTED");
    }
    redacted.to_string()
}

pub fn random_suffix() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::getrandom(&mut bytes).is_err() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        bytes[..8].copy_from_slice(&(std::process::id() as u64).to_le_bytes());
        bytes[8..].copy_from_slice(&nanos.to_le_bytes()[..8]);
    }
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    let digest: [u8; 32] = hasher.finalize().into();
    sha256_hex(&digest)[..32].to_string()
}

pub fn parse_sha256_hex(value: &str) -> Result<[u8; 32]> {
    let value = value.trim();
    let value = value
        .strip_prefix("sha256:")
        .or_else(|| value.strip_prefix("SHA256:"))
        .unwrap_or(value);
    if value.len() != 64 {
        bail!("SHA-256 must be exactly 64 hexadecimal characters");
    }
    if !value.is_ascii() {
        bail!("SHA-256 must contain only ASCII hexadecimal characters");
    }
    let mut digest = [0u8; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        let start = index * 2;
        *byte = u8::from_str_radix(&value[start..start + 2], 16)
            .with_context(|| format!("invalid SHA-256 hex at byte {index}"))?;
    }
    Ok(digest)
}

pub fn sha256_hex(digest: &[u8; 32]) -> String {
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::{parse_sha256_hex, redact_url_text, redacted_url, sha256_hex};
    use url::Url;

    #[test]
    fn hashes_round_trip() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let parsed = parse_sha256_hex(hex).expect("valid hash");
        assert_eq!(sha256_hex(&parsed), hex);
        assert!(parse_sha256_hex("not-a-hash").is_err());
        assert!(parse_sha256_hex(&"é".repeat(32)).is_err());
    }

    #[test]
    fn url_secrets_are_redacted() {
        let url = Url::parse("https://user:pass@example.com/file?token=abc&x=1").unwrap();
        let redacted = redacted_url(&url);
        assert!(!redacted.contains("pass"));
        assert!(!redacted.contains("abc"));
        assert!(redacted.contains("REDACTED"));
        assert!(!redacted.contains("x=1"));
        assert!(!redacted.contains("/file"));
        let invalid = redact_url_text("http://user:pass@bad host?token=abc");
        assert!(!invalid.contains("pass"));
        assert!(!invalid.contains("abc"));
    }
}
