use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

const STATE_VERSION: u32 = 1;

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
    pub url: String,
    pub total_size: u64,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub chunks: Vec<SavedChunk>,
}

impl SavedState {
    pub fn is_compatible(
        &self,
        url: &str,
        total: u64,
        etag: Option<&str>,
        last_modified: Option<&str>,
    ) -> bool {
        if self.version != STATE_VERSION || self.url != url || self.total_size != total {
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
    let data = fs::read(path).ok()?;
    let state: SavedState = serde_json::from_slice(&data).ok()?;
    (state.version == STATE_VERSION).then_some(state)
}

pub struct StateSaver {
    path: PathBuf,
    url: String,
    total: u64,
    etag: Option<String>,
    last_modified: Option<String>,
    chunks: Arc<Vec<Chunk>>,
}

impl StateSaver {
    pub fn new(
        path: PathBuf,
        url: String,
        total: u64,
        etag: Option<String>,
        last_modified: Option<String>,
        chunks: Arc<Vec<Chunk>>,
    ) -> Self {
        Self {
            path,
            url,
            total,
            etag,
            last_modified,
            chunks,
        }
    }

    fn snapshot(&self) -> SavedState {
        SavedState {
            version: STATE_VERSION,
            url: self.url.clone(),
            total_size: self.total,
            etag: self.etag.clone(),
            last_modified: self.last_modified.clone(),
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
        let mut tmp = self.path.as_os_str().to_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let data = serde_json::to_vec(&self.snapshot()).context("serializing resume state")?;
        fs::write(&tmp, data).with_context(|| format!("writing {}", tmp.display()))?;
        if let Err(error) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(error)
                .with_context(|| format!("renaming {} to {}", tmp.display(), self.path.display()));
        }
        Ok(())
    }

    pub fn remove(&self) {
        let _ = fs::remove_file(&self.path);
    }
}
