use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

const STATE_VERSION: u32 = 3;
const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_STATE_CHUNKS: usize = 4096;
const STATE_SUFFIX: &str = ".riffle.json";
/// Common filename limit used to decide when the normal state name is too long.
const MAX_FILENAME_BYTES: usize = 255;

#[derive(Debug)]
pub struct Chunk {
    pub start: u64,
    pub end: u64,
    pub downloaded: AtomicU64,
}

impl Chunk {
    pub fn new(start: u64, end: u64, downloaded: u64) -> Self {
        Self {
            start,
            end,
            downloaded: AtomicU64::new(downloaded),
        }
    }

    pub fn len(&self) -> u64 {
        self.end - self.start + 1
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedChunk {
    pub start: u64,
    pub end: u64,
    pub downloaded: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SavedState {
    pub version: u32,
    pub url_hash: String,
    pub total_size: u64,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub content_encoding: Option<String>,
    pub chunks: Vec<SavedChunk>,
}

impl SavedState {
    pub fn is_compatible(
        &self,
        url_hash: &str,
        total: u64,
        etag: Option<&str>,
        last_modified: Option<&str>,
        content_encoding: Option<&str>,
    ) -> bool {
        if self.version != STATE_VERSION
            || self.url_hash != url_hash
            || self.total_size != total
            || self.content_encoding.as_deref() != content_encoding
        {
            return false;
        }
        let compare = |a: Option<&str>, b: Option<&str>| -> Option<bool> {
            match (a, b) {
                (Some(left), Some(right)) => Some(left == right),
                _ => None,
            }
        };
        if let Some(equal) = compare(self.etag.as_deref(), etag) {
            return equal;
        }
        if let Some(equal) = compare(self.last_modified.as_deref(), last_modified) {
            return equal;
        }
        self.etag.is_none()
            && self.last_modified.is_none()
            && etag.is_none()
            && last_modified.is_none()
    }

    pub fn chunks_valid(&self, total: u64) -> bool {
        if self.chunks.len() > MAX_STATE_CHUNKS {
            return false;
        }
        if self.chunks.is_empty() {
            return total == 0;
        }
        let mut expected = 0u64;
        for chunk in &self.chunks {
            if chunk.start != expected || chunk.end < chunk.start {
                return false;
            }
            let Some(next) = chunk.end.checked_add(1) else {
                return false;
            };
            let len = chunk.end - chunk.start + 1;
            if chunk.downloaded > len {
                return false;
            }
            expected = next;
        }
        expected == total
    }

    pub fn to_chunks(&self) -> Vec<Chunk> {
        self.chunks
            .iter()
            .map(|chunk| Chunk::new(chunk.start, chunk.end, chunk.downloaded))
            .collect()
    }
}

pub fn state_path_for(output: &Path) -> PathBuf {
    if let Some(name) = output.file_name() {
        if name.len().saturating_add(STATE_SUFFIX.len()) > MAX_FILENAME_BYTES {
            // Appending `.riffle.json` would exceed the filename limit. Use a
            // short deterministic name in the same directory instead.
            let mut hasher = Sha256::new();
            hasher.update(name.as_encoded_bytes());
            let digest: [u8; 32] = hasher.finalize().into();
            let short = format!(
                ".riffle-{}.riffle.json",
                &crate::security::sha256_hex(&digest)[..32]
            );
            return output.with_file_name(short);
        }
    }
    let mut path = output.as_os_str().to_os_string();
    path.push(STATE_SUFFIX);
    PathBuf::from(path)
}

pub fn load_state(path: &Path) -> Option<SavedState> {
    let link_metadata = fs::symlink_metadata(path).ok()?;
    if !link_metadata.file_type().is_file() {
        return None;
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).ok()?;
    let metadata = crate::platform::verify_private_file(&file).ok()?;
    if metadata.len() > MAX_STATE_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0
            || metadata.dev() != link_metadata.dev()
            || metadata.ino() != link_metadata.ino()
        {
            return None;
        }
    }
    let mut data = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_STATE_BYTES + 1).read_to_end(&mut data).ok()?;
    if data.len() as u64 > MAX_STATE_BYTES {
        return None;
    }
    let state: SavedState = serde_json::from_slice(&data).ok()?;
    (state.version == STATE_VERSION).then_some(state)
}

pub struct StateSaver {
    path: PathBuf,
    url_hash: String,
    total: u64,
    etag: Option<String>,
    last_modified: Option<String>,
    content_encoding: Option<String>,
    chunks: Arc<Vec<Chunk>>,
    file: fs::File,
}

impl StateSaver {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        path: PathBuf,
        url_hash: String,
        total: u64,
        etag: Option<String>,
        last_modified: Option<String>,
        content_encoding: Option<String>,
        chunks: Arc<Vec<Chunk>>,
        file: fs::File,
    ) -> Self {
        Self {
            path,
            url_hash,
            total,
            etag,
            last_modified,
            content_encoding,
            chunks,
            file,
        }
    }

    pub fn progress_counts(&self) -> Vec<u64> {
        self.chunks
            .iter()
            .map(|chunk| chunk.downloaded.load(Ordering::Relaxed))
            .collect()
    }

    fn snapshot(&self) -> SavedState {
        SavedState {
            version: STATE_VERSION,
            url_hash: self.url_hash.clone(),
            total_size: self.total,
            etag: self.etag.clone(),
            last_modified: self.last_modified.clone(),
            content_encoding: self.content_encoding.clone(),
            chunks: self
                .chunks
                .iter()
                .map(|chunk| SavedChunk {
                    start: chunk.start,
                    end: chunk.end,
                    downloaded: chunk.downloaded.load(Ordering::Relaxed),
                })
                .collect(),
        }
    }

    pub fn save(&self) -> Result<()> {
        let snapshot = self.snapshot();
        self.file
            .sync_data()
            .context("syncing downloaded data before saving resume state")?;
        let data = serde_json::to_vec(&snapshot).context("serializing resume state")?;
        let parent = self
            .path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp = parent.join(format!(
            ".riffle-state.{}.{}.tmp",
            std::process::id(),
            crate::security::random_suffix()
        ));

        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&tmp) {
            Ok(file) => file,
            Err(error) => {
                return Err(error).with_context(|| format!("creating {}", tmp.display()));
            }
        };
        if let Err(error) = file.write_all(&data) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(error).with_context(|| format!("writing {}", tmp.display()));
        }
        if let Err(error) = file.sync_all() {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(error).with_context(|| format!("syncing {}", tmp.display()));
        }
        drop(file);

        if let Err(error) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(error)
                .with_context(|| format!("renaming {} to {}", tmp.display(), self.path.display()));
        }
        crate::platform::sync_parent(&self.path);
        Ok(())
    }
}

pub(crate) fn url_hash(url: &Url) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical_url(url).as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    crate::security::sha256_hex(&digest)
}

/// Serializes a URL with the fragment removed and percent escapes normalized
/// (uppercase hex, unreserved characters decoded) so equivalent URLs share a
/// resume key.
fn canonical_url(url: &Url) -> String {
    let mut url = url.clone();
    url.set_fragment(None);
    let raw = url.as_str();
    let bytes = raw.as_bytes();
    let mut canonical = String::with_capacity(raw.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_digit(bytes[index + 1]), hex_digit(bytes[index + 2]))
            {
                let value = (high << 4) | low;
                if value.is_ascii_alphanumeric() || matches!(value, b'-' | b'.' | b'_' | b'~') {
                    canonical.push(value as char);
                } else {
                    canonical.push('%');
                    canonical.push(bytes[index + 1].to_ascii_uppercase() as char);
                    canonical.push(bytes[index + 2].to_ascii_uppercase() as char);
                }
                index += 3;
                continue;
            }
        }
        let character = raw[index..].chars().next().expect("char boundary");
        canonical.push(character);
        index += character.len_utf8();
    }
    canonical
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use url::Url;

    use super::{
        state_path_for, url_hash, SavedChunk, SavedState, MAX_STATE_CHUNKS, STATE_VERSION,
    };

    fn state(chunks: Vec<SavedChunk>) -> SavedState {
        SavedState {
            version: STATE_VERSION,
            url_hash: String::new(),
            total_size: 1,
            etag: None,
            last_modified: None,
            content_encoding: None,
            chunks,
        }
    }

    #[test]
    fn state_validation_rejects_overflowing_and_excessive_chunks() {
        let overflowing = state(vec![SavedChunk {
            start: 0,
            end: u64::MAX,
            downloaded: 0,
        }]);
        assert!(!overflowing.chunks_valid(1));

        let excessive = state(vec![
            SavedChunk {
                start: 0,
                end: 0,
                downloaded: 0,
            };
            MAX_STATE_CHUNKS + 1
        ]);
        assert!(!excessive.chunks_valid(1));
    }

    #[test]
    fn state_validation_accepts_contiguous_chunks() {
        let valid = state(vec![
            SavedChunk {
                start: 0,
                end: 9,
                downloaded: 4,
            },
            SavedChunk {
                start: 10,
                end: 19,
                downloaded: 10,
            },
        ]);
        assert!(valid.chunks_valid(20));
    }

    #[test]
    fn long_output_names_use_short_state_paths() {
        assert_eq!(
            state_path_for(Path::new("dir/out.bin")),
            PathBuf::from("dir/out.bin.riffle.json")
        );
        let first = Path::new("dir").join("a".repeat(250));
        let second = Path::new("dir").join("b".repeat(250));
        let first_state = state_path_for(&first);
        let second_state = state_path_for(&second);
        assert_eq!(first_state.parent(), Some(Path::new("dir")));
        let name = first_state.file_name().unwrap().to_str().unwrap();
        assert!(name.len() <= 255);
        assert!(name.ends_with(".riffle.json"));
        assert_ne!(first_state, second_state);
    }

    #[test]
    fn url_hash_normalizes_equivalent_urls() {
        let lower = Url::parse("https://example.com/a%2fb#fragment").unwrap();
        let upper = Url::parse("https://example.com/a%2Fb").unwrap();
        assert_eq!(url_hash(&lower), url_hash(&upper));

        let escaped = Url::parse("https://example.com/%7Euser").unwrap();
        let plain = Url::parse("https://example.com/~user").unwrap();
        assert_eq!(url_hash(&escaped), url_hash(&plain));

        let first_query = Url::parse("https://example.com/a?x=1").unwrap();
        let second_query = Url::parse("https://example.com/a?x=2").unwrap();
        assert_ne!(url_hash(&first_query), url_hash(&second_query));
    }
}
