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
            | "user-agent"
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
    // Fallback for strings that are not valid URLs: redact userinfo when an
    // authority is present, plus path (with a scheme), query and fragment.
    let (cut, suffix) = match (input.find('?'), input.find('#')) {
        (Some(query), Some(fragment)) if query < fragment => (query, "?REDACTED"),
        (Some(_), Some(fragment)) => (fragment, "#REDACTED"),
        (Some(query), None) => (query, "?REDACTED"),
        (None, Some(fragment)) => (fragment, "#REDACTED"),
        (None, None) => (input.len(), ""),
    };
    let before = &input[..cut];
    let mut output = String::new();
    if let Some(scheme_end) = before.find("://") {
        let authority_start = scheme_end + 3;
        output.push_str(&before[..authority_start]);
        let rest = &before[authority_start..];
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let authority_tail = match authority.rfind('@') {
            Some(at) => {
                output.push_str("REDACTED");
                &authority[at..]
            }
            None => authority,
        };
        output.push_str(authority_tail);
        let path = &rest[authority_end..];
        if path.is_empty() || path == "/" {
            output.push_str(path);
        } else {
            output.push_str("/REDACTED");
        }
    } else {
        output.push_str(before);
    }
    output.push_str(suffix);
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
    if getrandom::fill(&mut bytes).is_err() {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumAlgorithm {
    Crc32,
    Md5,
    Sha1,
    Sha256,
}

impl ChecksumAlgorithm {
    pub fn label(self) -> &'static str {
        match self {
            Self::Crc32 => "CRC32",
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "crc32" => Some(Self::Crc32),
            "md5" => Some(Self::Md5),
            "sha1" | "sha-1" => Some(Self::Sha1),
            "sha256" | "sha-256" => Some(Self::Sha256),
            _ => None,
        }
    }

    fn digest_len(self) -> usize {
        match self {
            Self::Crc32 => 4,
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checksum {
    algorithm: ChecksumAlgorithm,
    digest: [u8; 32],
}

impl Checksum {
    pub fn parse(algorithm: ChecksumAlgorithm, value: &str) -> Result<Self> {
        let value = value.trim();
        let value = match value.split_once(':') {
            Some((prefix, rest)) => match ChecksumAlgorithm::from_name(prefix) {
                Some(found) if found == algorithm => rest.trim(),
                Some(found) => bail!(
                    "{} checksum has a {} prefix",
                    algorithm.label(),
                    found.label()
                ),
                None => value,
            },
            None => value,
        };
        Self::parse_hex(algorithm, value)
    }

    /// Parses a checksum whose algorithm is given by an optional prefix or
    /// inferred from the hex string length.
    pub fn parse_inferred(value: &str) -> Result<Self> {
        let value = value.trim();
        if let Some((prefix, rest)) = value.split_once(':') {
            let Some(algorithm) = ChecksumAlgorithm::from_name(prefix) else {
                bail!(
                    "unknown checksum algorithm `{}` (expected crc32, md5, sha1 or sha256)",
                    prefix.trim()
                );
            };
            return Self::parse(algorithm, rest.trim());
        }
        let algorithm = match value.len() {
            8 => ChecksumAlgorithm::Crc32,
            32 => ChecksumAlgorithm::Md5,
            40 => ChecksumAlgorithm::Sha1,
            64 => ChecksumAlgorithm::Sha256,
            len => bail!(
                "cannot infer checksum algorithm from a {len}-character value; use a crc32, md5, sha1 or sha256 prefix"
            ),
        };
        Self::parse_hex(algorithm, value)
    }

    fn parse_hex(algorithm: ChecksumAlgorithm, value: &str) -> Result<Self> {
        let hex_len = algorithm.digest_len() * 2;
        if value.len() != hex_len {
            bail!(
                "{} must be exactly {hex_len} hexadecimal characters",
                algorithm.label()
            );
        }
        if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!(
                "{} must contain only hexadecimal characters",
                algorithm.label()
            );
        }
        let mut digest = [0u8; 32];
        for (index, byte) in digest[..algorithm.digest_len()].iter_mut().enumerate() {
            let start = index * 2;
            *byte = u8::from_str_radix(&value[start..start + 2], 16)
                .with_context(|| format!("invalid {} hex at byte {index}", algorithm.label()))?;
        }
        Ok(Self { algorithm, digest })
    }

    pub fn algorithm(self) -> ChecksumAlgorithm {
        self.algorithm
    }

    fn digest(&self) -> &[u8] {
        &self.digest[..self.algorithm.digest_len()]
    }

    pub fn matches(&self, actual: &[u8]) -> bool {
        actual == self.digest()
    }

    pub fn hex(&self) -> String {
        hex_encode(self.digest())
    }
}

pub enum ChecksumHasher {
    Crc32(crc32fast::Hasher),
    Md5(md5::Md5),
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
}

impl ChecksumHasher {
    pub fn new(algorithm: ChecksumAlgorithm) -> Self {
        use sha2::Digest as _;
        match algorithm {
            ChecksumAlgorithm::Crc32 => Self::Crc32(crc32fast::Hasher::new()),
            ChecksumAlgorithm::Md5 => Self::Md5(md5::Md5::new()),
            ChecksumAlgorithm::Sha1 => Self::Sha1(sha1::Sha1::new()),
            ChecksumAlgorithm::Sha256 => Self::Sha256(sha2::Sha256::new()),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        use sha2::Digest as _;
        match self {
            Self::Crc32(hasher) => hasher.update(data),
            Self::Md5(hasher) => hasher.update(data),
            Self::Sha1(hasher) => hasher.update(data),
            Self::Sha256(hasher) => hasher.update(data),
        }
    }

    pub fn finalize(self) -> Vec<u8> {
        use sha2::Digest as _;
        match self {
            Self::Crc32(hasher) => hasher.finalize().to_be_bytes().to_vec(),
            Self::Md5(hasher) => hasher.finalize().to_vec(),
            Self::Sha1(hasher) => hasher.finalize().to_vec(),
            Self::Sha256(hasher) => hasher.finalize().to_vec(),
        }
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

pub fn sha256_hex(digest: &[u8; 32]) -> String {
    hex_encode(digest)
}

#[cfg(test)]
mod tests {
    use super::{redact_url_text, redacted_url, Checksum, ChecksumAlgorithm, ChecksumHasher};
    use url::Url;

    #[test]
    fn hashes_round_trip() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let parsed = Checksum::parse(ChecksumAlgorithm::Sha256, hex).expect("valid hash");
        assert_eq!(parsed.hex(), hex);
        assert!(Checksum::parse(ChecksumAlgorithm::Sha256, "not-a-hash").is_err());
        assert!(Checksum::parse(ChecksumAlgorithm::Sha256, &"é".repeat(32)).is_err());
        assert!(
            Checksum::parse(ChecksumAlgorithm::Sha256, &format!("+f{}", "0".repeat(62))).is_err()
        );
    }

    #[test]
    fn common_checksums_match_known_vectors() {
        let vectors = [
            (ChecksumAlgorithm::Crc32, "352441c2", "abc"),
            (
                ChecksumAlgorithm::Md5,
                "900150983cd24fb0d6963f7d28e17f72",
                "abc",
            ),
            (
                ChecksumAlgorithm::Sha1,
                "a9993e364706816aba3e25717850c26c9cd0d89d",
                "abc",
            ),
            (
                ChecksumAlgorithm::Sha256,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "abc",
            ),
        ];
        for (algorithm, hex, input) in vectors {
            let expected = Checksum::parse(algorithm, hex).expect("valid checksum");
            assert_eq!(expected.hex(), hex);
            assert_eq!(expected.algorithm(), algorithm);
            let mut hasher = ChecksumHasher::new(algorithm);
            hasher.update(&input.as_bytes()[..1]);
            hasher.update(&input.as_bytes()[1..]);
            let actual = hasher.finalize();
            assert!(expected.matches(&actual), "{:?} mismatch", algorithm);
        }
    }

    #[test]
    fn inferred_checksums_use_length_or_prefix() {
        let vectors = [
            ("352441c2", ChecksumAlgorithm::Crc32),
            ("900150983cd24fb0d6963f7d28e17f72", ChecksumAlgorithm::Md5),
            (
                "a9993e364706816aba3e25717850c26c9cd0d89d",
                ChecksumAlgorithm::Sha1,
            ),
            (
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                ChecksumAlgorithm::Sha256,
            ),
        ];
        for (hex, algorithm) in vectors {
            let parsed = Checksum::parse_inferred(hex).expect("inferred checksum");
            assert_eq!(parsed.algorithm(), algorithm);
            assert_eq!(parsed.hex(), hex);
        }

        let prefixed = Checksum::parse_inferred(
            "  SHA-256:BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD  ",
        )
        .expect("prefixed inferred checksum");
        assert_eq!(prefixed.algorithm(), ChecksumAlgorithm::Sha256);
        assert_eq!(
            prefixed.hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        assert!(Checksum::parse_inferred("md5:352441c2").is_err());
        assert!(Checksum::parse_inferred("foo:352441c2").is_err());
        assert!(Checksum::parse_inferred("1234").is_err());
        assert!(Checksum::parse(
            ChecksumAlgorithm::Sha1,
            "sha-1:a9993e364706816aba3e25717850c26c9cd0d89d"
        )
        .is_ok());
        assert!(Checksum::parse(
            ChecksumAlgorithm::Md5,
            "sha1:900150983cd24fb0d6963f7d28e17f72"
        )
        .is_err());
    }

    #[test]
    fn checksum_prefixes_and_validation() {
        let sha1 = Checksum::parse(
            ChecksumAlgorithm::Sha1,
            "  SHA1:a9993e364706816aba3e25717850c26c9cd0d89d  ",
        )
        .expect("prefixed sha1");
        assert_eq!(sha1.hex(), "a9993e364706816aba3e25717850c26c9cd0d89d");
        let md5 = Checksum::parse(ChecksumAlgorithm::Md5, "900150983CD24FB0D6963F7D28E17F72")
            .expect("uppercase md5");
        assert_eq!(md5.hex(), "900150983cd24fb0d6963f7d28e17f72");
        assert!(Checksum::parse(ChecksumAlgorithm::Crc32, "352441c2").is_ok());
        assert!(Checksum::parse(ChecksumAlgorithm::Crc32, "352441c").is_err());
        assert!(Checksum::parse(ChecksumAlgorithm::Crc32, "352441cg").is_err());
        assert!(Checksum::parse(ChecksumAlgorithm::Crc32, "md5:352441c2").is_err());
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
        let multi = redact_url_text("http://user:p@ss@bad host/file?token=abc#frag");
        assert!(!multi.contains("p@ss"));
        assert!(!multi.contains("ss@bad"));
        assert!(!multi.contains("abc"));
        assert!(!multi.contains("frag"));
        assert!(!multi.contains("file"));
    }
}
