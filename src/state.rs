use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const STATE_VERSION: u32 = 3;
const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
        url: &str,
        total: u64,
        etag: Option<&str>,
        last_modified: Option<&str>,
        content_encoding: Option<&str>,
    ) -> bool {
        if self.version != STATE_VERSION
            || self.url_hash != url_hash(url)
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
        if self.chunks.is_empty() {
            return total == 0;
        }
        let mut expected = 0u64;
        for chunk in &self.chunks {
            if chunk.start != expected || chunk.end < chunk.start {
                return false;
            }
            let len = chunk.end - chunk.start + 1;
            if chunk.downloaded > len {
                return false;
            }
            let Some(next) = chunk.end.checked_add(1) else {
                return false;
            };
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
    let mut path = output.as_os_str().to_os_string();
    path.push(".riffle.json");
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
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_STATE_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let euid = unsafe { libc::geteuid() };
        if metadata.uid() != euid
            || metadata.permissions().mode() & 0o077 != 0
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
        url: String,
        total: u64,
        etag: Option<String>,
        last_modified: Option<String>,
        content_encoding: Option<String>,
        chunks: Arc<Vec<Chunk>>,
        file: fs::File,
    ) -> Self {
        Self {
            path,
            url_hash: url_hash(&url),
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
        let mut tmp = self.path.as_os_str().to_os_string();
        tmp.push(format!(
            ".{}.{}.tmp",
            std::process::id(),
            crate::security::random_suffix()
        ));
        let tmp = PathBuf::from(tmp);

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
            let _ = fs::remove_file(&tmp);
            return Err(error).with_context(|| format!("writing {}", tmp.display()));
        }
        if let Err(error) = file.sync_all() {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(error).with_context(|| format!("syncing {}", tmp.display()));
        }
        drop(file);

        if let Err(error) = replace_file(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(error)
                .with_context(|| format!("renaming {} to {}", tmp.display(), self.path.display()));
        }
        sync_parent(&self.path);
        Ok(())
    }
}

pub(crate) fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> {
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            let mut backup = to.as_os_str().to_os_string();
            backup.push(format!(
                ".riffle-backup.{}.{}",
                std::process::id(),
                crate::security::random_suffix()
            ));
            let backup = PathBuf::from(backup);
            fs::rename(to, &backup)?;
            match fs::rename(from, to) {
                Ok(()) => {
                    let _ = fs::remove_file(&backup);
                    Ok(())
                }
                Err(error) => {
                    let _ = fs::rename(&backup, to);
                    Err(error)
                }
            }
        }
        Err(error) => Err(error),
    }
}

fn url_hash(url: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    crate::security::sha256_hex(&digest)
}

pub(crate) fn sync_parent(path: &Path) {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent() {
            if let Ok(directory) = fs::File::open(parent) {
                let _ = directory.sync_all();
            }
        }
    }
}
