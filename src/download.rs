use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use fs4::FileExt;
use futures_util::StreamExt;
use indicatif::HumanBytes;
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT_ENCODING, CONTENT_DISPOSITION, CONTENT_ENCODING,
    CONTENT_RANGE, CONTENT_TYPE, IF_RANGE, LOCATION, RANGE, RETRY_AFTER, USER_AGENT,
};
use reqwest::{Client, StatusCode, Url};
use same_file::Handle;
use tokio::io::{AsyncSeekExt, AsyncWriteExt, BufWriter};
use tokio::sync::watch;
use unicode_normalization::UnicodeNormalization;

use crate::config::Settings;
use crate::progress::Progress;
use crate::security::{
    hex_encode, is_sensitive_header, redacted_url, Checksum, ChecksumAlgorithm, ChecksumHasher,
};
use crate::state::{self, Chunk, StateSaver};

#[derive(Debug, Clone)]
pub enum Target {
    Auto,
    File(PathBuf),
    Dir(PathBuf),
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub resume: bool,
    pub insecure: bool,
    pub verbose: bool,
    pub quiet: bool,
    pub force: bool,
    pub expected_checksum: Option<Checksum>,
    pub allow_private: bool,
}

struct Probe {
    total: Option<u64>,
    ranges: bool,
    version: reqwest::Version,
    etag: Option<String>,
    last_modified: Option<String>,
    filename: Option<String>,
    content_encoding: Option<String>,
    initial_response: Option<reqwest::Response>,
}

enum ProbeAttempt {
    Ready(Box<Probe>, Url, HeaderMap),
    Retry {
        error: anyhow::Error,
        after: Option<Duration>,
    },
}

/// Signals that the remote representation changed and any partial data is
/// no longer valid. The caller re-probes and restarts once.
#[derive(Debug)]
struct ResourceChanged;

impl std::fmt::Display for ResourceChanged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the remote resource changed during the download")
    }
}

impl std::error::Error for ResourceChanged {}

#[derive(Debug)]
struct Interrupted;

impl std::fmt::Display for Interrupted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("download interrupted")
    }
}

impl std::error::Error for Interrupted {}

fn interrupted_error() -> anyhow::Error {
    anyhow::Error::new(Interrupted)
}

pub fn is_interrupted(error: &anyhow::Error) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error.as_ref());
    while let Some(error) = current {
        if error.is::<Interrupted>() {
            return true;
        }
        current = error.source();
    }
    false
}

#[derive(Debug)]
struct HttpPolicyError(String);

impl std::fmt::Display for HttpPolicyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for HttpPolicyError {}

#[derive(Debug)]
struct BlockedAddressError(String);

impl std::fmt::Display for BlockedAddressError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for BlockedAddressError {}

fn is_blocked_address_error(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(error) = current {
        if error.is::<BlockedAddressError>() {
            return true;
        }
        current = error.source();
    }
    false
}

#[derive(Debug)]
struct ChecksumMismatch;

impl std::fmt::Display for ChecksumMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("checksum mismatch")
    }
}

impl std::error::Error for ChecksumMismatch {}

fn checksum_mismatch(expected: Checksum, actual: &[u8]) -> anyhow::Error {
    anyhow::Error::new(ChecksumMismatch).context(format!(
        "{} mismatch: expected {}, got {}",
        expected.algorithm().label(),
        expected.hex(),
        hex_encode(actual)
    ))
}

const SPACE_CHECK_INTERVAL: u64 = 64 * 1024 * 1024;

fn policy_error(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(HttpPolicyError(message.into()))
}

struct TempCleanup {
    path: PathBuf,
    armed: bool,
}

impl TempCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

struct OutputGuard {
    file: File,
}

impl OutputGuard {
    fn lock_verified(file: File, path: &Path) -> Result<Self> {
        if let Err(error) = crate::platform::verify_private_file(&file) {
            bail!("refusing to use {}: {error}", path.display());
        }
        match FileExt::try_lock(&file) {
            Ok(()) => {}
            Err(fs4::TryLockError::WouldBlock) => {
                bail!(
                    "output file {} is already being written by another process",
                    path.display()
                );
            }
            Err(fs4::TryLockError::Error(error)) => {
                return Err(error).context("locking output file");
            }
        }
        Ok(Self { file })
    }

    fn open(path: &Path, force: bool, resumable: bool) -> Result<Self> {
        let create_new = !force && !resumable;
        // A resumable download must already have its partial output file.
        let create = !resumable;
        let file = match open_output_file(path, create_new, create) {
            Ok(file) => file,
            Err(error) if create_new && error.kind() == std::io::ErrorKind::AlreadyExists => {
                bail!(
                    "output file {} already exists; use --force to overwrite it",
                    path.display()
                );
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("opening {} for writing", path.display()));
            }
        };
        Self::lock_verified(file, path)
    }

    fn reopen(path: &Path) -> Result<Self> {
        let file = open_output_file(path, false, false)
            .with_context(|| format!("reopening {} after decompression", path.display()))?;
        Self::lock_verified(file, path)
    }

    fn set_len(&self, length: u64) -> Result<()> {
        self.file
            .set_len(length)
            .with_context(|| format!("resizing output to {length} bytes"))
    }

    fn ensure_len(&self, length: u64) -> Result<()> {
        let actual = self.file.metadata().context("statting output file")?.len();
        if actual != length {
            bail!("partial output has size {actual}, expected {length}; use --force to restart");
        }
        Ok(())
    }

    fn try_clone(&self) -> Result<File> {
        self.file.try_clone().context("duplicating output handle")
    }

    fn sync_all(&self) -> Result<()> {
        self.file.sync_all().context("syncing downloaded data")
    }

    fn verify_path(&self, path: &Path) -> Result<()> {
        let identity = Handle::from_file(self.try_clone()?).context("identifying output file")?;
        match Handle::from_path(path) {
            Ok(current) if current == identity => Ok(()),
            Ok(_) => bail!(
                "output file {} was replaced while downloading; refusing to report success",
                path.display()
            ),
            Err(error) => Err(error).with_context(|| format!("re-identifying {}", path.display())),
        }
    }
}

fn open_output_file(path: &Path, create_new: bool, create: bool) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    options.create_new(create_new).create(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path)
}

#[derive(Clone)]
struct HttpContext {
    base_headers: Arc<HeaderMap>,
    forced_version: Option<reqwest::Version>,
    allow_private: bool,
}

#[derive(Clone)]
struct ChunkContext {
    total: u64,
    etag: Option<String>,
    last_modified: Option<String>,
    content_encoding: Option<String>,
    accept_encoding: HeaderValue,
    if_range: Option<HeaderValue>,
    http: HttpContext,
    space: Arc<SpaceMonitor>,
    buffer_capacity: usize,
}

struct SpaceMonitor {
    parent: PathBuf,
    min_free_space: u64,
    written: AtomicU64,
    next_check: AtomicU64,
}

impl SpaceMonitor {
    fn new(parent: PathBuf, min_free_space: u64) -> Self {
        Self {
            parent,
            min_free_space,
            written: AtomicU64::new(0),
            next_check: AtomicU64::new(SPACE_CHECK_INTERVAL),
        }
    }

    async fn record(&self, bytes: u64) -> Result<()> {
        let total = self
            .written
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes);
        let mut next = self.next_check.load(Ordering::Relaxed);
        let mut should_check = false;
        loop {
            if total < next {
                break;
            }
            match self.next_check.compare_exchange_weak(
                next,
                next.saturating_add(SPACE_CHECK_INTERVAL),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    should_check = true;
                    break;
                }
                Err(actual) => next = actual,
            }
        }
        if should_check {
            let parent = self.parent.clone();
            let min_free_space = self.min_free_space;
            tokio::task::spawn_blocking(move || ensure_free_space(&parent, bytes, min_free_space))
                .await
                .context("checking free space")??;
        }
        Ok(())
    }
}

pub async fn download(
    url: Url,
    target: Target,
    settings: Settings,
    options: Options,
) -> Result<()> {
    let limit = settings.max_download_secs;
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let timeout_tx = cancel_tx.clone();
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = cancel_tx.send(true);
            // A second Ctrl-C terminates even if an uninterruptible blocking
            // operation keeps cleanup from finishing.
            if tokio::signal::ctrl_c().await.is_ok() {
                std::process::exit(130);
            }
        }
    });
    let _signal_guard = AbortOnDrop(signal_task.abort_handle());
    let mut inner = Box::pin(download_inner(url, target, settings, options, cancel_rx));
    if limit == 0 {
        return inner.await;
    }
    tokio::select! {
        result = &mut inner => result,
        _ = tokio::time::sleep(Duration::from_secs(limit)) => {
            let _ = timeout_tx.send(true);
            match inner.await {
                Err(error) if is_interrupted(&error) => {
                    Err(anyhow!("download timed out after {limit} seconds"))
                }
                Err(error) => {
                    Err(error.context(format!("download timed out after {limit} seconds")))
                }
                Ok(()) => Ok(()),
            }
        }
    }
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn download_inner(
    url: Url,
    target: Target,
    settings: Settings,
    options: Options,
    cancel_rx: watch::Receiver<bool>,
) -> Result<()> {
    let started = Instant::now();
    if !options.allow_private {
        if let Some(address) = ip_literal(&url) {
            if is_private_ip(address) {
                bail!("refusing to connect to a private, loopback or reserved address (use --allow-private)");
            }
        }
    }
    let client = build_client(&settings, options.insecure, options.allow_private)?;
    let http = HttpContext {
        base_headers: Arc::new(build_base_headers(&settings)?),
        forced_version: match settings.http_version.as_str() {
            "2" => Some(reqwest::Version::HTTP_2),
            "3" => Some(reqwest::Version::HTTP_3),
            _ => None,
        },
        allow_private: options.allow_private,
    };
    let mut cancel_rx = cancel_rx;
    let mut options = options;
    let mut output: Option<PathBuf> = None;
    let mut restarted = false;

    loop {
        let announce = output.is_none();
        let probe_cancel = cancel_rx.clone();
        let (mut probe, request_url, effective_headers) = tokio::select! {
            result = probe(
                &client,
                &url,
                &http,
                settings.max_retries,
                options.quiet,
                &probe_cancel,
            ) => result?,
            _ = wait_cancel(&mut cancel_rx) => return Err(interrupted_error()),
        };
        // The probe may have followed a cross-origin redirect that stripped
        // sensitive headers. Reuse the headers actually sent on the final hop
        // so follow-up chunk and retry requests cannot re-add them.
        let http = HttpContext {
            base_headers: Arc::new(effective_headers),
            forced_version: http.forced_version,
            allow_private: http.allow_private,
        };
        if announce && options.verbose && !options.quiet {
            outln!("HTTP version: {:?}", probe.version);
        }
        let output_path = match &output {
            Some(path) => path.clone(),
            None => {
                let path = resolve_output(&target, &url, probe.filename.as_deref())?;
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        tokio::fs::create_dir_all(parent)
                            .await
                            .with_context(|| format!("creating directory {}", parent.display()))?;
                    }
                }
                output = Some(path.clone());
                path
            }
        };
        let state_path = state::state_path_for(&output_path);
        let url_hash = probe.ranges.then(|| state::url_hash(&url));
        let resume_chunks: Option<Vec<Chunk>> = if let Some(url_hash) = url_hash.as_deref() {
            let url_hash = url_hash.to_string();
            let output_path = output_path.clone();
            let state_path = state_path.clone();
            let total = probe.total;
            let etag = probe.etag.clone();
            let last_modified = probe.last_modified.clone();
            let content_encoding = probe.content_encoding.clone();
            let options = options;
            tokio::task::spawn_blocking(move || {
                load_resume_chunks(
                    &url_hash,
                    &output_path,
                    &state_path,
                    total,
                    etag.as_deref(),
                    last_modified.as_deref(),
                    content_encoding.as_deref(),
                    &options,
                )
            })
            .await
            .context("checking resume state")?
        } else {
            None
        };
        if let Some(total) = probe.total {
            if probe.content_encoding.is_none() {
                check_size_limit(total, &output_path, &settings)?;
            }
            if resume_chunks.is_none() {
                let reserve = if probe.content_encoding.is_some() {
                    compressed_peak_reserve(total, &settings)
                } else {
                    0
                };
                check_free_space_async(total, reserve, &output_path, &settings).await?;
            }
        } else {
            check_free_space_async(0, 0, &output_path, &settings).await?;
        }
        let guard = {
            let output_path = output_path.clone();
            let force = options.force;
            let resumable = resume_chunks.is_some();
            tokio::task::spawn_blocking(move || OutputGuard::open(&output_path, force, resumable))
                .await
                .context("opening output file")??
        };
        if let Some(total) = probe.total {
            if resume_chunks.is_some() {
                guard.ensure_len(total)?;
            } else {
                guard.set_len(total)?;
            }
        }

        if probe.total == Some(0) {
            if probe.content_encoding.is_some() {
                bail!("server returned a zero-length compressed response");
            }
            guard.set_len(0)?;
            guard.sync_all()?;
            crate::platform::sync_parent(&output_path);
            guard.verify_path(&output_path)?;
            if let Some(expected) = options.expected_checksum {
                let actual =
                    checksum_file_handle(guard.try_clone()?, expected.algorithm(), &cancel_rx)
                        .await?;
                if !expected.matches(&actual) {
                    let mismatch = checksum_mismatch(expected, &actual);
                    discard_output(guard, &output_path);
                    remove_state(&state_path, options.resume)
                        .await
                        .with_context(|| mismatch.to_string())?;
                    return Err(mismatch);
                }
                if !options.quiet {
                    outln!(
                        "{} verified: {}",
                        expected.algorithm().label(),
                        hex_encode(&actual)
                    );
                }
            }
            remove_state(&state_path, options.resume).await?;
            if !options.quiet {
                outln!("Saved {} (empty file)", output_path.display());
            }
            return Ok(());
        }

        let result = match probe.total {
            Some(total) if probe.ranges => {
                let url_hash = url_hash
                    .as_deref()
                    .context("internal error: missing URL hash for range download")?;
                parallel_download(
                    &client,
                    &url,
                    &request_url,
                    &output_path,
                    &state_path,
                    url_hash,
                    total,
                    &probe,
                    &settings,
                    &options,
                    &guard,
                    resume_chunks,
                    &http,
                    &cancel_rx,
                    announce,
                )
                .await
            }
            _ => {
                remove_state(&state_path, options.resume).await?;
                let encoding = probe.content_encoding.clone();
                let initial_response = probe.initial_response.take();
                single_download(
                    &client,
                    &request_url,
                    &output_path,
                    probe.total,
                    encoding.as_deref(),
                    probe.etag.as_deref(),
                    probe.last_modified.as_deref(),
                    &settings,
                    &options,
                    &guard,
                    &http,
                    initial_response,
                    &cancel_rx,
                    announce,
                )
                .await
            }
        };

        let outcome: Result<Option<OutputGuard>> = match result {
            Err(error) if error.is::<ResourceChanged>() => {
                if restarted {
                    if !has_resumable_state(&options, &probe, &state_path) {
                        discard_output(guard, &output_path);
                    }
                    return Err(error.context(
                        "server stopped honoring byte ranges or the remote file keeps changing",
                    ));
                }
                restarted = true;
                options.force = true;
                remove_state(&state_path, options.resume).await?;
                if !options.quiet {
                    errln!(
                        "note: the remote file changed or range support was lost; restarting from scratch"
                    );
                }
                continue;
            }
            result => {
                async {
                    result?;
                    if let Some(encoding) = &probe.content_encoding {
                        if !options.quiet {
                            outln!(
                                "Decompressing {} ({encoding}, {} on the wire)",
                                output_path.display(),
                                HumanBytes(probe.total.unwrap_or_default())
                            );
                        }
                        decompress_file(
                            &output_path,
                            &state_path,
                            encoding,
                            guard.try_clone()?,
                            &settings,
                            options.quiet,
                            options.expected_checksum,
                            options.resume,
                            &cancel_rx,
                        )
                        .await?;
                        if let Some(expected) = options.expected_checksum {
                            if !options.quiet {
                                outln!(
                                    "{} verified: {}",
                                    expected.algorithm().label(),
                                    expected.hex()
                                );
                            }
                        }
                        let reopen = output_path.clone();
                        Ok(Some(
                            tokio::task::spawn_blocking(move || OutputGuard::reopen(&reopen))
                                .await
                                .context("reopening decoded output")??,
                        ))
                    } else {
                        guard.sync_all()?;
                        if let Some(expected) = options.expected_checksum {
                            let actual = checksum_file_handle(
                                guard.try_clone()?,
                                expected.algorithm(),
                                &cancel_rx,
                            )
                            .await?;
                            if !expected.matches(&actual) {
                                return Err(checksum_mismatch(expected, &actual));
                            }
                            if !options.quiet {
                                outln!(
                                    "{} verified: {}",
                                    expected.algorithm().label(),
                                    hex_encode(&actual)
                                );
                            }
                        }
                        guard.verify_path(&output_path)?;
                        Ok(None)
                    }
                }
                .await
            }
        };
        let final_guard = match outcome {
            Ok(final_guard) => final_guard,
            Err(error) => {
                if error.is::<ChecksumMismatch>() {
                    discard_output(guard, &output_path);
                    remove_state(&state_path, options.resume)
                        .await
                        .with_context(|| error.to_string())?;
                } else if !has_resumable_state(&options, &probe, &state_path) {
                    // Without usable resume state there is nothing to resume
                    // from, so remove the partial output instead of making a
                    // retry require --force.
                    discard_output(guard, &output_path);
                }
                return Err(error);
            }
        };
        crate::platform::sync_parent(&output_path);
        remove_state(&state_path, options.resume).await?;
        drop(final_guard);
        break;
    }

    let Some(output) = output else {
        bail!("internal error: output path was not resolved");
    };
    if !options.quiet {
        match tokio::fs::metadata(&output).await {
            Ok(metadata) => outln!(
                "Saved {} ({}) in {:.1}s",
                output.display(),
                HumanBytes(metadata.len()),
                started.elapsed().as_secs_f64()
            ),
            Err(_) => outln!(
                "Saved {} in {:.1}s",
                output.display(),
                started.elapsed().as_secs_f64()
            ),
        }
    }
    Ok(())
}

fn warn_once(progress: &Progress, last_warning: &mut Option<String>, message: String) {
    if last_warning.as_deref() == Some(message.as_str()) {
        return;
    }
    progress.log(&format!("warning: {message}"));
    *last_warning = Some(message);
}

fn has_resumable_state(options: &Options, probe: &Probe, state_path: &Path) -> bool {
    options.resume && probe.ranges && probe.total.is_some() && state_path.exists()
}

/// Removes a partial output only if the path still refers to our open file.
fn discard_output(guard: OutputGuard, path: &Path) {
    let path_is_ours = guard.verify_path(path).is_ok();
    drop(guard);
    if path_is_ours {
        let _ = std::fs::remove_file(path);
    }
}

#[allow(clippy::too_many_arguments)]
fn load_resume_chunks(
    url_hash: &str,
    output: &Path,
    state_path: &Path,
    total: Option<u64>,
    etag: Option<&str>,
    last_modified: Option<&str>,
    content_encoding: Option<&str>,
    options: &Options,
) -> Option<Vec<Chunk>> {
    let total = total?;
    if !options.resume || options.force {
        return None;
    }
    if std::fs::metadata(output).ok()?.len() != total {
        return None;
    }
    let saved = state::load_state(state_path)?;
    let compatible = saved.is_compatible(url_hash, total, etag, last_modified, content_encoding);
    (compatible && saved.chunks_valid(total)).then(|| saved.to_chunks())
}

fn check_size_limit(total: u64, output: &Path, settings: &Settings) -> Result<()> {
    if settings.max_file_size > 0 && total > settings.max_file_size {
        bail!(
            "declared size {} exceeds max_file_size {} for {}",
            HumanBytes(total),
            HumanBytes(settings.max_file_size),
            output.display()
        );
    }
    Ok(())
}

fn compressed_peak_reserve(total: u64, settings: &Settings) -> u64 {
    let mut decoded_bound = if settings.max_decompression_ratio > 0 {
        total.saturating_mul(settings.max_decompression_ratio)
    } else {
        u64::MAX
    };
    if settings.max_file_size > 0 {
        decoded_bound = decoded_bound.min(settings.max_file_size);
    }
    // The decoded temp file lives next to the encoded file, so peak usage is
    // encoded + decoded. Reserve the decoded bound up front, capped at the
    // encoded size; free space is checked again before every decoded write.
    decoded_bound.min(total)
}

fn output_parent(output: &Path) -> &Path {
    output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn ensure_free_space(parent: &Path, extra: u64, min_free_space: u64) -> Result<()> {
    let available = fs4::available_space(parent)
        .with_context(|| format!("checking free space in {}", parent.display()))?;
    let needed = extra.saturating_add(min_free_space);
    if needed > available {
        bail!(
            "not enough free space in {} (need {}, available {})",
            parent.display(),
            HumanBytes(needed),
            HumanBytes(available)
        );
    }
    Ok(())
}

fn ensure_min_free_space(parent: &Path, min_free_space: u64) -> Result<()> {
    ensure_free_space(parent, 0, min_free_space)
}

fn check_free_space(encoded: u64, reserve: u64, output: &Path, settings: &Settings) -> Result<()> {
    let parent = output_parent(output);
    let available = fs4::available_space(parent)
        .with_context(|| format!("checking free space in {}", parent.display()))?;
    // An existing output is overwritten in place; only space beyond its
    // current allocation is newly needed for the encoded data.
    let existing = crate::platform::allocated_size(output).unwrap_or(0);
    let needed = encoded
        .saturating_sub(existing)
        .saturating_add(reserve)
        .saturating_add(settings.min_free_space);
    if needed > available {
        bail!(
            "not enough free space for {} (need {}, available {})",
            output.display(),
            HumanBytes(needed),
            HumanBytes(available)
        );
    }
    Ok(())
}

async fn check_free_space_async(
    encoded: u64,
    reserve: u64,
    output: &Path,
    settings: &Settings,
) -> Result<()> {
    let output = output.to_path_buf();
    let settings = settings.clone();
    tokio::task::spawn_blocking(move || check_free_space(encoded, reserve, &output, &settings))
        .await
        .context("checking free space")?
}

async fn check_write_space_async(parent: PathBuf, extra: u64, min_free_space: u64) -> Result<()> {
    tokio::task::spawn_blocking(move || ensure_free_space(&parent, extra, min_free_space))
        .await
        .context("checking free space")?
}

async fn remove_state(state_path: &Path, resume: bool) -> Result<()> {
    if !resume {
        return Ok(());
    }
    match tokio::fs::remove_file(state_path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("removing resume state {}", state_path.display()))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn decompress_file(
    path: &Path,
    state_path: &Path,
    encoding: &str,
    input: File,
    settings: &Settings,
    quiet: bool,
    expected_checksum: Option<Checksum>,
    resume: bool,
    cancel: &watch::Receiver<bool>,
) -> Result<()> {
    let path = path.to_path_buf();
    let state_path = state_path.to_path_buf();
    let encoding = encoding.to_string();
    let settings = settings.clone();
    let cancel = cancel.clone();
    tokio::task::spawn_blocking(move || {
        decompress_blocking(
            &path,
            &state_path,
            &encoding,
            input,
            &settings,
            quiet,
            expected_checksum,
            resume,
            &cancel,
        )
    })
    .await
    .context("decompression task failed")?
}

#[allow(clippy::too_many_arguments)]
fn decompress_blocking(
    path: &Path,
    state_path: &Path,
    encoding: &str,
    mut input: File,
    settings: &Settings,
    quiet: bool,
    expected_checksum: Option<Checksum>,
    resume: bool,
    cancel: &watch::Receiver<bool>,
) -> Result<()> {
    if *cancel.borrow() {
        return Err(interrupted_error());
    }
    let metadata = input
        .metadata()
        .with_context(|| format!("statting encoded file {}", path.display()))?;
    let encoded_size = metadata.len();
    if encoded_size == 0 {
        bail!("server returned a zero-length compressed response");
    }
    let permissions = metadata.permissions();
    #[cfg(unix)]
    let permissions = {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = permissions;
        let mode = permissions.mode() & 0o777;
        permissions.set_mode(mode);
        permissions
    };
    let target_identity = Handle::from_file(
        input
            .try_clone()
            .with_context(|| format!("identifying {}", path.display()))?,
    )
    .with_context(|| format!("identifying {}", path.display()))?;
    let parent = output_parent(path);
    ensure_free_space(parent, encoded_size, settings.min_free_space)?;
    let tmp = parent.join(format!(
        ".riffle-decoded.{}.{}.tmp",
        std::process::id(),
        crate::security::random_suffix()
    ));
    let mut cleanup = TempCleanup::new(tmp.clone());
    let mut temp_options = OpenOptions::new();
    temp_options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        temp_options.mode(0o600);
    }
    let mut output = temp_options
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    if let Err(error) = crate::platform::verify_private_file(&output) {
        bail!(
            "refusing to use decoded temp file {}: {error}",
            tmp.display()
        );
    }

    let mut deflate_zlib = if encoding == "deflate" {
        input
            .seek(SeekFrom::Start(0))
            .with_context(|| format!("rewinding encoded file {}", path.display()))?;
        Some(detect_zlib_header(&mut input)?)
    } else {
        None
    };
    let mut retried_deflate = false;
    let progress = Progress::new(None, &[], false, quiet);
    let actual = loop {
        if *cancel.borrow() {
            return Err(interrupted_error());
        }
        input
            .seek(SeekFrom::Start(0))
            .with_context(|| format!("rewinding encoded file {}", path.display()))?;
        output
            .set_len(0)
            .with_context(|| format!("truncating {}", tmp.display()))?;
        output
            .seek(SeekFrom::Start(0))
            .with_context(|| format!("rewinding {}", tmp.display()))?;
        let handle = input
            .try_clone()
            .with_context(|| format!("duplicating encoded file {}", path.display()))?;
        let result = decompress_stream(
            handle,
            &mut output,
            encoding,
            parent,
            settings,
            &progress,
            encoded_size,
            expected_checksum,
            deflate_zlib,
            cancel,
        )
        .with_context(|| format!("decompressing {encoding} stream"));
        match result {
            Ok(actual) => break Ok(actual),
            Err(error) => {
                if *cancel.borrow() {
                    break Err(error);
                }
                if encoding == "deflate" && !retried_deflate {
                    retried_deflate = true;
                    deflate_zlib = Some(!deflate_zlib.unwrap_or(false));
                    continue;
                }
                break Err(error);
            }
        }
    };
    progress.finish();
    let actual = actual?;
    if *cancel.borrow() {
        return Err(interrupted_error());
    }
    output
        .flush()
        .with_context(|| format!("flushing {}", tmp.display()))?;
    if let (Some(expected), Some(actual)) = (expected_checksum, actual) {
        if !expected.matches(&actual) {
            return Err(checksum_mismatch(expected, &actual));
        }
    }
    output
        .set_permissions(permissions)
        .with_context(|| format!("setting permissions on {}", tmp.display()))?;
    output
        .sync_all()
        .with_context(|| format!("syncing {}", tmp.display()))?;
    let tmp_identity = Handle::from_file(
        output
            .try_clone()
            .with_context(|| format!("identifying {}", tmp.display()))?,
    )
    .with_context(|| format!("identifying {}", tmp.display()))?;
    drop(output);
    let current =
        Handle::from_path(&tmp).with_context(|| format!("re-identifying {}", tmp.display()))?;
    if current != tmp_identity {
        bail!("temporary decoded file {} was replaced", tmp.display());
    }
    match Handle::from_path(path) {
        Ok(current_target) if current_target == target_identity => {}
        Ok(_) => {
            bail!(
                "output path {} was replaced while decompressing",
                path.display()
            );
        }
        Err(error) => {
            return Err(error).with_context(|| format!("re-identifying {}", path.display()));
        }
    }
    if *cancel.borrow() {
        return Err(interrupted_error());
    }
    // When resume is enabled, move the resume state aside while replacing the
    // encoded file. This keeps a failed replace resumable, while a successful
    // replace cannot leave a decoded file next to stale resume state.
    let state_backup = if resume {
        let state_parent = output_parent(state_path);
        let backup = state_parent.join(format!(
            ".riffle-state-old.{}.{}.tmp",
            std::process::id(),
            crate::security::random_suffix()
        ));
        match std::fs::rename(state_path, &backup) {
            Ok(()) => Some(backup),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("moving resume state {} aside", state_path.display())
                });
            }
        }
    } else {
        None
    };
    if state_backup.is_some() {
        crate::platform::sync_parent(state_path);
    }
    if let Err(error) = replace_output_file(&tmp, path, quiet) {
        if let Some(backup) = &state_backup {
            let _ = std::fs::rename(backup, state_path);
            crate::platform::sync_parent(state_path);
        }
        return Err(error).with_context(|| {
            format!(
                "replacing {} with decoded {}",
                path.display(),
                tmp.display()
            )
        });
    }
    cleanup.disarm();
    if let Some(backup) = state_backup {
        if let Err(error) = std::fs::remove_file(&backup) {
            if error.kind() != std::io::ErrorKind::NotFound && !quiet {
                errln!(
                    "warning: failed to remove old resume state {}: {error}",
                    backup.display()
                );
            }
        }
        crate::platform::sync_parent(&backup);
    }
    crate::platform::sync_parent(path);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn decompress_stream(
    input: File,
    output: &mut File,
    encoding: &str,
    parent: &Path,
    settings: &Settings,
    progress: &Progress,
    encoded_size: u64,
    expected_checksum: Option<Checksum>,
    deflate_zlib: Option<bool>,
    cancel: &watch::Receiver<bool>,
) -> Result<Option<Vec<u8>>> {
    let mut reader = decoder_for(input, encoding, deflate_zlib)?;
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut hasher = expected_checksum.map(|checksum| ChecksumHasher::new(checksum.algorithm()));
    let mut written = 0u64;
    let ratio_limit = (settings.max_decompression_ratio > 0)
        .then(|| encoded_size.saturating_mul(settings.max_decompression_ratio));
    ensure_min_free_space(parent, settings.min_free_space)?;
    loop {
        if *cancel.borrow() {
            return Err(interrupted_error());
        }
        let read = reader.read(&mut buffer).context("decompressing response")?;
        if read == 0 {
            break;
        }
        if *cancel.borrow() {
            return Err(interrupted_error());
        }
        let next = written.saturating_add(read as u64);
        if settings.max_file_size > 0 && next > settings.max_file_size {
            bail!(
                "decompressed file exceeds max_file_size of {}",
                HumanBytes(settings.max_file_size)
            );
        }
        if let Some(ratio_limit) = ratio_limit {
            if next > ratio_limit {
                bail!(
                    "decompressed size exceeds max_decompression_ratio of {} (encoded {}, decoded {})",
                    settings.max_decompression_ratio,
                    HumanBytes(encoded_size),
                    HumanBytes(next)
                );
            }
        }
        ensure_free_space(parent, read as u64, settings.min_free_space)?;
        output
            .write_all(&buffer[..read])
            .context("writing decompressed output")?;
        if let Some(hasher) = hasher.as_mut() {
            hasher.update(&buffer[..read]);
        }
        written = next;
        progress.inc(0, read as u64);
    }
    Ok(hasher.map(|hasher| hasher.finalize()))
}

#[cfg(windows)]
fn replace_output_file(tmp: &Path, path: &Path, quiet: bool) -> std::io::Result<()> {
    match std::fs::rename(tmp, path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            // Replacing an open destination with MoveFileExW can fail with
            // access denied on Windows; move the old file aside first, then
            // rename the decoded file into place.
            let backup = output_parent(path).join(format!(
                ".riffle-old-output.{}.{}.tmp",
                std::process::id(),
                crate::security::random_suffix()
            ));
            std::fs::rename(path, &backup)?;
            match std::fs::rename(tmp, path) {
                Ok(()) => {
                    if let Err(error) = std::fs::remove_file(&backup) {
                        if error.kind() != std::io::ErrorKind::NotFound && !quiet {
                            errln!(
                                "warning: failed to remove old output {}: {error}",
                                backup.display()
                            );
                        }
                    }
                    crate::platform::sync_parent(&backup);
                    Ok(())
                }
                Err(error) => {
                    let _ = std::fs::rename(&backup, path);
                    crate::platform::sync_parent(path);
                    Err(error)
                }
            }
        }
        Err(error) => Err(error),
    }
}

#[cfg(not(windows))]
fn replace_output_file(tmp: &Path, path: &Path, _quiet: bool) -> std::io::Result<()> {
    std::fs::rename(tmp, path)
}

fn detect_zlib_header(input: &mut File) -> Result<bool> {
    let mut header = [0u8; 2];
    let read = input.read(&mut header).context("reading deflate header")?;
    Ok(read == 2
        && (header[0] & 0x0f) == 8
        && (header[0] >> 4) <= 7
        && (((u16::from(header[0]) << 8) | u16::from(header[1])) % 31 == 0))
}

fn decoder_for(input: File, encoding: &str, deflate_zlib: Option<bool>) -> Result<Box<dyn Read>> {
    match encoding {
        "gzip" => Ok(Box::new(MultiGzDecoder::new(input))),
        "deflate" => {
            if deflate_zlib.unwrap_or(false) {
                Ok(Box::new(ZlibDecoder::new(input)))
            } else {
                Ok(Box::new(DeflateDecoder::new(input)))
            }
        }
        "br" => Ok(Box::new(brotli::Decompressor::new(input, 64 * 1024))),
        "zstd" => Ok(Box::new(
            zstd::stream::read::Decoder::new(input).context("initializing zstd decoder")?,
        )),
        other => bail!("unsupported Content-Encoding `{other}`"),
    }
}

async fn checksum_file_handle(
    file: File,
    algorithm: ChecksumAlgorithm,
    cancel: &watch::Receiver<bool>,
) -> Result<Vec<u8>> {
    let cancel = cancel.clone();
    tokio::task::spawn_blocking(move || checksum_handle_blocking(file, algorithm, &cancel))
        .await
        .context("checksum task failed")?
}

fn checksum_handle_blocking(
    file: File,
    algorithm: ChecksumAlgorithm,
    cancel: &watch::Receiver<bool>,
) -> Result<Vec<u8>> {
    let mut file = file;
    file.seek(SeekFrom::Start(0))
        .context("rewinding file for hashing")?;
    let mut hasher = ChecksumHasher::new(algorithm);
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        if *cancel.borrow() {
            return Err(interrupted_error());
        }
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize())
}

struct FilteredResolver {
    allow_private: bool,
}

impl reqwest::dns::Resolve for FilteredResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_private = self.allow_private;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let lookup_host = host.clone();
            let addresses = tokio::task::spawn_blocking(move || {
                use std::net::ToSocketAddrs;
                (lookup_host.as_str(), 0u16).to_socket_addrs()
            })
            .await
            .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> { Box::new(error) })?
            .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> { Box::new(error) })?;
            let filtered: Vec<std::net::SocketAddr> = addresses
                .filter(|address| allow_private || !is_private_ip(address.ip()))
                .collect();
            if filtered.is_empty() {
                return Err(Box::new(BlockedAddressError(format!(
                    "host {host} resolved only to blocked private, loopback or reserved addresses (use --allow-private)"
                ))) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(filtered.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn build_client(settings: &Settings, insecure: bool, allow_private: bool) -> Result<Client> {
    // Ignore environment proxies so every outbound connection goes through the
    // filtering resolver and the destination can be checked.
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    if !settings.connect_timeout.is_zero() {
        builder = builder.connect_timeout(settings.connect_timeout);
    }
    if !settings.read_timeout.is_zero() {
        builder = builder.read_timeout(settings.read_timeout);
    }
    builder = builder.dns_resolver(Arc::new(FilteredResolver { allow_private }));
    builder = match settings.http_version.as_str() {
        "auto" => builder,
        "1.1" => builder.http1_only(),
        "2" => builder.http2_prior_knowledge(),
        "3" => {
            #[cfg(feature = "http3")]
            {
                builder.http3_prior_knowledge()
            }
            #[cfg(not(feature = "http3"))]
            {
                bail!("HTTP/3 support is not compiled in; rebuild with --features http3");
            }
        }
        other => bail!("unsupported HTTP version `{other}`"),
    };
    if insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }
    #[cfg(target_os = "android")]
    if !insecure {
        // rustls-platform-verifier requires a JVM context to be installed by
        // an Android app. Standalone CLI builds such as Termux do not have
        // one, so load the system CA bundle directly instead.
        builder = builder.tls_certs_only(android_root_certificates()?);
    }
    builder.build().context("building HTTP client")
}

#[cfg(target_os = "android")]
fn android_root_certificates() -> Result<Vec<reqwest::Certificate>> {
    let mut result = rustls_native_certs::load_native_certs();
    if result.certs.is_empty() {
        for directory in [
            "/system/etc/security/cacerts",
            "/apex/com.android.conscrypt/cacerts",
        ] {
            let system =
                rustls_native_certs::load_certs_from_paths(None, Some(Path::new(directory)));
            if !system.certs.is_empty() {
                result = system;
                break;
            }
        }
    }
    if result.certs.is_empty() {
        let detail = result
            .errors
            .first()
            .map(|error| format!(": {error}"))
            .unwrap_or_default();
        bail!(
            "no trusted CA certificates found{detail}; install ca-certificates or set SSL_CERT_FILE"
        );
    }
    result
        .certs
        .into_iter()
        .map(|certificate| {
            reqwest::Certificate::from_der(certificate.as_ref()).context("invalid CA certificate")
        })
        .collect()
}

fn build_base_headers(settings: &Settings) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(
        USER_AGENT,
        HeaderValue::from_str(&settings.user_agent).context("invalid user agent")?,
    );
    for (name, value) in &settings.headers {
        headers.insert(name.clone(), value.clone());
    }
    headers.insert(
        ACCEPT_ENCODING,
        HeaderValue::from_str(&settings.accept_encoding)
            .context("invalid accept_encoding value")?,
    );
    Ok(headers)
}

async fn send_with_redirects(
    client: &Client,
    url: &Url,
    http: &HttpContext,
    range: Option<&str>,
    if_range: Option<&HeaderValue>,
    accept_encoding: Option<&HeaderValue>,
) -> Result<(reqwest::Response, Url, HeaderMap)> {
    const MAX_REDIRECTS: usize = 10;

    let mut current = url.clone();
    let mut headers = (*http.base_headers).clone();
    let mut redirects = 0usize;

    loop {
        let mut request_headers = headers.clone();
        if let Some(accept_encoding) = accept_encoding {
            request_headers.insert(ACCEPT_ENCODING, accept_encoding.clone());
        }
        if let Some(range) = range {
            request_headers.insert(
                RANGE,
                HeaderValue::from_str(range).context("invalid Range header")?,
            );
        }
        if let Some(validator) = if_range {
            request_headers.insert(IF_RANGE, validator.clone());
        }

        let mut request = client.get(current.clone()).headers(request_headers);
        if let Some(version) = http.forced_version {
            request = request.version(version);
        }
        let response = match request.send().await {
            Ok(response) => response,
            Err(error) if is_blocked_address_error(&error) => {
                return Err(policy_error(format!(
                    "refusing to connect to {}: host resolved only to private, loopback or reserved addresses (use --allow-private)",
                    redacted_url(&current)
                )));
            }
            Err(error) => {
                return Err(error.without_url())
                    .with_context(|| format!("requesting {}", redacted_url(&current)));
            }
        };

        let status = response.status();
        let is_redirect = matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        );
        if !is_redirect {
            return Ok((response, current, headers));
        }
        if redirects >= MAX_REDIRECTS {
            return Err(policy_error(format!(
                "too many redirects while requesting {}",
                redacted_url(url)
            )));
        }
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
            .ok_or_else(|| {
                policy_error(format!(
                    "HTTP {status} redirect without a valid Location header"
                ))
            })?;
        let next = current.join(&location).map_err(|_| {
            policy_error(format!(
                "invalid redirect Location `{}`",
                crate::security::redact_url_text(&location)
            ))
        })?;
        discard_response(response).await;

        if !matches!(next.scheme(), "http" | "https") {
            return Err(policy_error(format!(
                "refusing redirect to unsupported scheme `{}`",
                next.scheme()
            )));
        }
        if current.scheme() == "https" && next.scheme() == "http" {
            return Err(policy_error(format!(
                "refusing HTTPS-to-HTTP redirect to {}",
                redacted_url(&next)
            )));
        }
        if !http.allow_private {
            if let Some(address) = ip_literal(&next) {
                if is_private_ip(address) {
                    return Err(policy_error(format!(
                        "refusing redirect to a private, loopback or reserved address {} (use --allow-private)",
                        redacted_url(&next)
                    )));
                }
            }
        }
        if !same_origin(&current, &next) {
            strip_sensitive_headers(&mut headers);
        }
        current = next;
        redirects += 1;
    }
}

fn same_origin(left: &Url, right: &Url) -> bool {
    let host_matches = match (left.host_str(), right.host_str()) {
        (Some(left_host), Some(right_host)) => left_host.eq_ignore_ascii_case(right_host),
        (None, None) => true,
        _ => false,
    };
    left.scheme() == right.scheme()
        && host_matches
        && left.port_or_known_default() == right.port_or_known_default()
}

fn strip_sensitive_headers(headers: &mut HeaderMap) {
    let sensitive: Vec<HeaderName> = headers
        .keys()
        .filter(|name| is_sensitive_header(name.as_str()))
        .cloned()
        .collect();
    for name in sensitive {
        headers.remove(name);
    }
}

fn ip_literal(url: &Url) -> Option<IpAddr> {
    match url.host()? {
        url::Host::Ipv4(address) => Some(IpAddr::V4(address)),
        url::Host::Ipv6(address) => Some(IpAddr::V6(address)),
        url::Host::Domain(_) => None,
    }
}

fn is_private_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let octets = address.octets();
            address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_multicast()
                || address.is_broadcast()
                || address.is_unspecified()
                || octets[0] == 0
                || octets[0] >= 240
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
                || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        }
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(mapped));
            }
            let segments = address.segments();
            // IPv4-compatible IPv6 (::/96, deprecated) embeds an IPv4 address.
            if segments[..6] == [0; 6] {
                let embedded = std::net::Ipv4Addr::new(
                    (segments[6] >> 8) as u8,
                    segments[6] as u8,
                    (segments[7] >> 8) as u8,
                    segments[7] as u8,
                );
                if is_private_ip(IpAddr::V4(embedded)) {
                    return true;
                }
            }
            // IPv4-translated (::ffff:0:0:0/96, SIIT) embeds an IPv4 address
            // in the last 32 bits.
            if segments[..6] == [0, 0, 0, 0, 0xffff, 0] {
                let embedded = std::net::Ipv4Addr::new(
                    (segments[6] >> 8) as u8,
                    segments[6] as u8,
                    (segments[7] >> 8) as u8,
                    segments[7] as u8,
                );
                if is_private_ip(IpAddr::V4(embedded)) {
                    return true;
                }
            }
            // 6to4 (2002::/16) embeds an IPv4 address in segments 1 and 2.
            if segments[0] == 0x2002 {
                let embedded = std::net::Ipv4Addr::new(
                    (segments[1] >> 8) as u8,
                    segments[1] as u8,
                    (segments[2] >> 8) as u8,
                    segments[2] as u8,
                );
                if is_private_ip(IpAddr::V4(embedded)) {
                    return true;
                }
            }
            // NAT64 well-known prefix (64:ff9b::/96) embeds an IPv4 address.
            if segments[0] == 0x0064
                && segments[1] == 0xff9b
                && segments[2] == 0
                && segments[3] == 0
                && segments[4] == 0
                && segments[5] == 0
            {
                let embedded = std::net::Ipv4Addr::new(
                    (segments[6] >> 8) as u8,
                    segments[6] as u8,
                    (segments[7] >> 8) as u8,
                    segments[7] as u8,
                );
                if is_private_ip(IpAddr::V4(embedded)) {
                    return true;
                }
            }
            // NAT64 local-use prefix (64:ff9b:1::/48) uses the RFC 6052 /48
            // embedding: the upper 16 bits are in segment 3, the lower 16
            // bits are split across the low byte of segment 4 and the high
            // byte of segment 5.
            if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001 {
                let upper = segments[3];
                let lower = ((segments[4] & 0x00ff) << 8) | (segments[5] >> 8);
                let embedded = std::net::Ipv4Addr::new(
                    (upper >> 8) as u8,
                    upper as u8,
                    (lower >> 8) as u8,
                    lower as u8,
                );
                if is_private_ip(IpAddr::V4(embedded)) {
                    return true;
                }
            }
            // Teredo (2001:0000::/32): the server IPv4 is in segments 2-3 and
            // the client IPv4 is stored bitwise-inverted in segments 6-7.
            if segments[0] == 0x2001 && segments[1] == 0x0000 {
                let server = std::net::Ipv4Addr::new(
                    (segments[2] >> 8) as u8,
                    segments[2] as u8,
                    (segments[3] >> 8) as u8,
                    segments[3] as u8,
                );
                if is_private_ip(IpAddr::V4(server)) {
                    return true;
                }
                let client = std::net::Ipv4Addr::new(
                    (!(segments[6] >> 8)) as u8,
                    (!segments[6]) as u8,
                    (!(segments[7] >> 8)) as u8,
                    (!segments[7]) as u8,
                );
                if is_private_ip(IpAddr::V4(client)) {
                    return true;
                }
            }
            address.is_loopback()
                || address.is_unspecified()
                || address.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] & 0xffc0) == 0xfec0
                || (segments[0] == 0x0100
                    && segments[1] == 0
                    && segments[2] == 0
                    && segments[3] == 0)
                || (segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0)
                || (segments[0] == 0x2001 && matches!(segments[1] & 0xfff0, 0x0010 | 0x0020))
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
                || (segments[0] == 0x3fff && (segments[1] & 0xf000) == 0)
        }
    }
}

async fn probe(
    client: &Client,
    url: &Url,
    http: &HttpContext,
    max_retries: u32,
    quiet: bool,
    cancel: &watch::Receiver<bool>,
) -> Result<(Probe, Url, HeaderMap)> {
    let mut attempt = 0u32;
    let mut cancel = cancel.clone();
    loop {
        match probe_once(client, url, http).await? {
            ProbeAttempt::Ready(probe, url, headers) => return Ok((*probe, url, headers)),
            ProbeAttempt::Retry { error, after } => {
                attempt += 1;
                if attempt > max_retries {
                    return Err(error)
                        .context(format!("range probe failed after {max_retries} retries"));
                }
                if !quiet {
                    errln!("note: probe attempt {attempt} failed: {error:#}; retrying");
                }
                if !sleep_cancellable(after.unwrap_or_else(|| retry_delay(attempt)), &mut cancel)
                    .await
                {
                    return Err(interrupted_error());
                }
            }
        }
    }
}

async fn probe_once(client: &Client, url: &Url, http: &HttpContext) -> Result<ProbeAttempt> {
    let (response, request_url, effective_headers) =
        match send_with_redirects(client, url, http, Some("bytes=0-0"), None, None).await {
            Ok(response) => response,
            Err(error) if error.is::<HttpPolicyError>() => return Err(error),
            Err(error) => return Ok(ProbeAttempt::Retry { error, after: None }),
        };
    let status = response.status();
    let version = response.version();
    let headers = response.headers().clone();
    let etag = header_string(&headers, "etag");
    let last_modified = header_string(&headers, "last-modified");
    let filename = headers
        .get(CONTENT_DISPOSITION)
        .and_then(|value| value.to_str().ok())
        .and_then(extract_filename);

    if status == StatusCode::PARTIAL_CONTENT {
        let content_encoding = parse_content_encoding(&headers)?;
        if !is_multipart(&headers) {
            if let Some(range) = headers
                .get(CONTENT_RANGE)
                .and_then(|value| value.to_str().ok())
                .and_then(parse_content_range)
            {
                if range.start == 0 && range.end == 0 && range.total != Some(0) {
                    discard_response(response).await;
                    return Ok(ProbeAttempt::Ready(
                        Box::new(Probe {
                            total: range.total,
                            ranges: true,
                            version,
                            etag,
                            last_modified,
                            filename,
                            content_encoding,
                            initial_response: None,
                        }),
                        request_url.clone(),
                        effective_headers.clone(),
                    ));
                }
            }
        }
        // A malformed 206 is not trustworthy for range planning. Retry as a
        // normal full-body GET instead.
        discard_response(response).await;
        return Ok(ProbeAttempt::Ready(
            Box::new(Probe {
                total: None,
                ranges: false,
                version,
                etag,
                last_modified,
                filename,
                content_encoding,
                initial_response: None,
            }),
            request_url.clone(),
            effective_headers.clone(),
        ));
    }

    if status == StatusCode::RANGE_NOT_SATISFIABLE {
        let total = headers
            .get(CONTENT_RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_unsatisfied_total);
        if total == Some(0) {
            discard_response(response).await;
            return Ok(ProbeAttempt::Ready(
                Box::new(Probe {
                    total,
                    ranges: true,
                    version,
                    etag,
                    last_modified,
                    filename,
                    content_encoding: None,
                    initial_response: None,
                }),
                request_url.clone(),
                effective_headers.clone(),
            ));
        }
        discard_response(response).await;
        bail!(
            "server refused the range probe (HTTP 416) for {}",
            redacted_url(url)
        );
    }

    if status.is_success() {
        let content_encoding = parse_content_encoding(&headers)?;
        let total = response
            .content_length()
            .or_else(|| header_string(&headers, "content-length").and_then(|v| v.parse().ok()));
        return Ok(ProbeAttempt::Ready(
            Box::new(Probe {
                total,
                ranges: false,
                version,
                etag,
                last_modified,
                filename,
                content_encoding,
                initial_response: Some(response),
            }),
            request_url.clone(),
            effective_headers,
        ));
    }

    if retryable_status(status) {
        let after = retry_after(&headers);
        discard_response(response).await;
        return Ok(ProbeAttempt::Retry {
            error: anyhow!("server returned HTTP {status} for {}", redacted_url(url)),
            after,
        });
    }

    let reason = status.canonical_reason().unwrap_or("unexpected status");
    drop(response);
    bail!(
        "server returned HTTP {status} ({reason}) for {}",
        redacted_url(url)
    );
}

#[allow(clippy::too_many_arguments)]
async fn parallel_download(
    client: &Client,
    url: &Url,
    request_url: &Url,
    output: &Path,
    state_path: &Path,
    url_hash: &str,
    total: u64,
    probe: &Probe,
    settings: &Settings,
    options: &Options,
    guard: &OutputGuard,
    resume_chunks: Option<Vec<Chunk>>,
    http: &HttpContext,
    cancel: &watch::Receiver<bool>,
    announce: bool,
) -> Result<()> {
    let (chunks, resumed) =
        prepare_chunks(state_path, total, settings, resume_chunks, options.resume).await?;
    let chunks = Arc::new(chunks);
    let stats: Vec<(u64, u64)> = chunks
        .iter()
        .map(|chunk| (chunk.len(), chunk.downloaded.load(Ordering::Relaxed)))
        .collect();
    let already: u64 = stats.iter().map(|(_, done)| done).sum();

    if !options.quiet && announce {
        if resumed {
            outln!(
                "Resuming {} ({} / {} already downloaded, {} chunk(s), {} connection(s))",
                output.display(),
                HumanBytes(already),
                HumanBytes(total),
                chunks.len(),
                settings.connections
            );
        } else {
            outln!(
                "Downloading {} -> {} ({} in {} chunk(s), {} connection(s))",
                redacted_url(url),
                output.display(),
                HumanBytes(total),
                chunks.len(),
                settings.connections
            );
        }
    }

    if already >= total {
        return Ok(());
    }

    let progress = Progress::new(
        Some(total),
        &stats,
        options.verbose && chunks.len() > 1,
        options.quiet,
    );

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let saver_task = if options.resume {
        let saver = Arc::new(StateSaver::new(
            state_path.to_path_buf(),
            url_hash.to_string(),
            total,
            probe.etag.clone(),
            probe.last_modified.clone(),
            probe.content_encoding.clone(),
            chunks.clone(),
            guard.try_clone()?,
        ));
        let saver_progress = progress.clone();
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_saved: Option<Vec<u64>> = None;
            let mut last_warning: Option<String> = None;
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let current = saver.progress_counts();
                        if last_saved.as_ref() != Some(&current) {
                            let saver = saver.clone();
                            match tokio::task::spawn_blocking(move || saver.save()).await {
                                Ok(Ok(())) => {
                                    last_saved = Some(current);
                                    last_warning = None;
                                }
                                Ok(Err(error)) => warn_once(
                                    &saver_progress,
                                    &mut last_warning,
                                    format!("failed to save resume state: {error:#}"),
                                ),
                                Err(error) => warn_once(
                                    &saver_progress,
                                    &mut last_warning,
                                    format!("resume state task failed: {error}"),
                                ),
                            }
                        }
                    }
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
            match tokio::task::spawn_blocking(move || saver.save()).await {
                Ok(Err(error)) => warn_once(
                    &saver_progress,
                    &mut last_warning,
                    format!("failed to save resume state: {error:#}"),
                ),
                Err(error) => warn_once(
                    &saver_progress,
                    &mut last_warning,
                    format!("resume state task failed: {error}"),
                ),
                Ok(Ok(())) => {}
            }
        }))
    } else {
        None
    };

    let if_range = if_range_validator(probe);
    if if_range.is_none() {
        progress.log(
            "note: server supplied no usable strong ETag or Last-Modified; If-Range is disabled and a mid-download change may go undetected",
        );
    }
    let space = Arc::new(SpaceMonitor::new(
        output_parent(output).to_path_buf(),
        settings.min_free_space,
    ));
    let accept_encoding =
        HeaderValue::from_str(probe.content_encoding.as_deref().unwrap_or("identity"))
            .context("invalid Accept-Encoding override")?;
    let context = ChunkContext {
        total,
        etag: probe.etag.clone(),
        last_modified: probe.last_modified.clone(),
        content_encoding: probe.content_encoding.clone(),
        accept_encoding,
        if_range,
        http: http.clone(),
        space,
        buffer_capacity: chunk_buffer_capacity(settings.connections),
    };
    let identity =
        Arc::new(Handle::from_file(guard.try_clone()?).context("identifying output file")?);
    let mut cancel_rx = cancel.clone();
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..chunks.len() {
        let (chunk_length, chunk_downloaded) = stats[index];
        if chunk_downloaded >= chunk_length {
            continue;
        }
        let client = client.clone();
        let request_url = request_url.clone();
        let path = output.to_path_buf();
        let settings = settings.clone();
        let progress = progress.clone();
        let chunks = chunks.clone();
        let context = context.clone();
        let identity = identity.clone();
        let chunk_cancel = cancel_rx.clone();
        tasks.spawn(async move {
            download_chunk(
                &client,
                &request_url,
                &path,
                &chunks[index],
                index,
                &context,
                &identity,
                &settings,
                &progress,
                chunk_cancel,
            )
            .await
        });
    }

    let mut first_error = None;
    let mut interrupted = false;
    loop {
        tokio::select! {
            biased;
            _ = wait_cancel(&mut cancel_rx) => {
                interrupted = true;
                break;
            }
            joined = tasks.join_next() => {
                let Some(joined) = joined else {
                    break;
                };
                match joined {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                        tasks.abort_all();
                    }
                    Err(error) => {
                        if error.is_cancelled() {
                            continue;
                        }
                        if first_error.is_none() {
                            first_error = Some(anyhow!("download task failed: {error}"));
                        }
                        tasks.abort_all();
                    }
                }
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}

    if let Some(saver_task) = saver_task {
        let _ = stop_tx.send(true);
        let _ = saver_task.await;
    }
    progress.finish();

    if interrupted {
        return Err(interrupted_error());
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    Ok(())
}

async fn prepare_chunks(
    state_path: &Path,
    total: u64,
    settings: &Settings,
    resume_chunks: Option<Vec<Chunk>>,
    resume: bool,
) -> Result<(Vec<Chunk>, bool)> {
    if let Some(chunks) = resume_chunks {
        return Ok((chunks, true));
    }

    remove_state(state_path, resume).await?;
    let chunk_count = effective_chunks(total, settings);
    let chunks = split_chunks(total, chunk_count);
    Ok((chunks, false))
}

fn effective_chunks(total: u64, settings: &Settings) -> usize {
    let mut count = settings.connections.max(1);
    if settings.min_chunk_size > 0 {
        let by_size = total
            .checked_div(settings.min_chunk_size)
            .unwrap_or(1)
            .max(1);
        count = count.min(by_size.min(usize::MAX as u64) as usize);
    }
    let by_bytes = total.min(usize::MAX as u64) as usize;
    count.min(by_bytes).max(1)
}

fn split_chunks(total: u64, count: usize) -> Vec<Chunk> {
    if total == 0 {
        return Vec::new();
    }
    let count = (count.max(1) as u64).min(total);
    let base = total / count;
    let remainder = total % count;
    let mut chunks = Vec::with_capacity(count as usize);
    let mut start = 0u64;
    for index in 0..count {
        let length = base + u64::from(index < remainder);
        let end = start + length - 1;
        chunks.push(Chunk::new(start, end, 0));
        start += length;
    }
    chunks
}

fn chunk_buffer_capacity(connections: usize) -> usize {
    if connections <= 16 {
        1024 * 1024
    } else if connections <= 64 {
        256 * 1024
    } else {
        64 * 1024
    }
}

async fn wait_cancel(cancel: &mut watch::Receiver<bool>) {
    if *cancel.borrow() {
        return;
    }
    while cancel.changed().await.is_ok() {
        if *cancel.borrow() {
            return;
        }
    }
}

async fn sleep_cancellable(duration: Duration, cancel: &mut watch::Receiver<bool>) -> bool {
    if *cancel.borrow() {
        return false;
    }
    tokio::select! {
        _ = tokio::time::sleep(duration) => true,
        _ = wait_cancel(cancel) => false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn download_chunk(
    client: &Client,
    url: &Url,
    path: &Path,
    chunk: &Chunk,
    index: usize,
    context: &ChunkContext,
    identity: &Arc<Handle>,
    settings: &Settings,
    progress: &Progress,
    mut cancel: watch::Receiver<bool>,
) -> Result<()> {
    let mut position = chunk.start + chunk.downloaded.load(Ordering::Relaxed);
    let end = chunk.end;
    let mut open_options = tokio::fs::OpenOptions::new();
    open_options.write(true);
    #[cfg(unix)]
    {
        open_options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        open_options
            .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let std_file = open_options
        .open(path)
        .await
        .with_context(|| format!("opening {} for chunk {index}", path.display()))?
        .into_std()
        .await;
    let opened = Handle::from_file(
        std_file
            .try_clone()
            .with_context(|| format!("duplicating handle for chunk {index}"))?,
    )
    .with_context(|| format!("identifying {} for chunk {index}", path.display()))?;
    if &opened != identity.as_ref() {
        bail!(
            "output file {} was replaced while downloading; refusing to write",
            path.display()
        );
    }
    let mut file = tokio::fs::File::from_std(std_file);
    let buffer_capacity = context.buffer_capacity;
    let mut buffer: Vec<u8> = Vec::with_capacity(buffer_capacity);
    let mut attempt = 0u32;

    while position <= end {
        if *cancel.borrow() {
            return Err(interrupted_error());
        }
        let range = format!("bytes={position}-{end}");
        let mut request_cancel = cancel.clone();
        let response_result = tokio::select! {
            biased;
            _ = wait_cancel(&mut request_cancel) => return Err(interrupted_error()),
            result = send_with_redirects(
                client,
                url,
                &context.http,
                Some(&range),
                context.if_range.as_ref(),
                Some(&context.accept_encoding),
            ) => result,
        };
        let (response, _request_url, _) = match response_result {
            Ok(response) => response,
            Err(error) if error.is::<HttpPolicyError>() => return Err(error),
            Err(error) => {
                attempt += 1;
                if attempt > settings.max_retries {
                    return Err(error).context(format!(
                        "chunk {index} failed after {} retries",
                        settings.max_retries
                    ));
                }
                progress.log(&format!(
                    "chunk {index}: {error:#}; retrying ({attempt}/{})",
                    settings.max_retries
                ));
                if !sleep_cancellable(retry_delay(attempt), &mut cancel).await {
                    return Err(interrupted_error());
                }
                continue;
            }
        };
        let status = response.status();

        if status == StatusCode::OK {
            // Either If-Range no longer matches or the server ignores ranges.
            // Re-probe once through the caller instead of mixing representations.
            return Err(anyhow::Error::new(ResourceChanged));
        }
        if status == StatusCode::RANGE_NOT_SATISFIABLE {
            return Err(anyhow::Error::new(ResourceChanged));
        }
        if retryable_status(status) {
            let after = retry_after(response.headers());
            attempt += 1;
            if attempt > settings.max_retries {
                bail!(
                    "chunk {index}: server returned HTTP {status} after {} retries",
                    settings.max_retries
                );
            }
            progress.log(&format!(
                "chunk {index}: HTTP {status}; retrying ({attempt}/{})",
                settings.max_retries
            ));
            discard_response(response).await;
            if !sleep_cancellable(after.unwrap_or_else(|| retry_delay(attempt)), &mut cancel).await
            {
                return Err(interrupted_error());
            }
            continue;
        }
        if status != StatusCode::PARTIAL_CONTENT {
            let reason = status.canonical_reason().unwrap_or("unexpected status");
            bail!("chunk {index}: server returned HTTP {status} ({reason}) for range {range}");
        }

        let declared_end = validate_partial_response(&response, position, end, context)?;
        file.seek(tokio::io::SeekFrom::Start(position)).await?;
        let before = position;
        let mut body_error = None;
        let mut interrupted = false;
        let mut stream = response.bytes_stream();
        loop {
            let piece = tokio::select! {
                biased;
                _ = wait_cancel(&mut cancel) => {
                    interrupted = true;
                    None
                }
                piece = stream.next() => piece,
            };
            let Some(piece) = piece else {
                break;
            };
            match piece {
                Ok(bytes) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    let remaining = declared_end - position + 1;
                    let take = usize::try_from(remaining)
                        .map(|remaining| bytes.len().min(remaining))
                        .unwrap_or(bytes.len());
                    buffer.extend_from_slice(&bytes[..take]);
                    position += take as u64;
                    if buffer.len() >= buffer_capacity {
                        let written = buffer.len() as u64;
                        file.write_all(&buffer).await?;
                        buffer.clear();
                        chunk
                            .downloaded
                            .store(position - chunk.start, Ordering::Relaxed);
                        context.space.record(written).await?;
                    }
                    progress.inc(index, take as u64);
                    if position > declared_end {
                        break;
                    }
                }
                Err(error) => {
                    body_error = Some(error.without_url());
                    break;
                }
            }
        }
        if !buffer.is_empty() {
            let written = buffer.len() as u64;
            file.write_all(&buffer).await?;
            buffer.clear();
            chunk
                .downloaded
                .store(position - chunk.start, Ordering::Relaxed);
            context.space.record(written).await?;
        }
        if interrupted {
            return Err(interrupted_error());
        }

        if position > before {
            attempt = 0;
        }
        if position > end {
            break;
        }
        if position == declared_end + 1 && declared_end < end && body_error.is_none() {
            // A shorter but well-formed range is legal; request the rest.
            continue;
        }

        let error = match body_error {
            Some(error) => anyhow::Error::new(error).context("reading response body"),
            None => anyhow!("connection ended at {position} before {end}"),
        };
        attempt += 1;
        if attempt > settings.max_retries {
            return Err(error).context(format!(
                "chunk {index} failed after {} retries",
                settings.max_retries
            ));
        }
        progress.log(&format!(
            "chunk {index}: {error:#}; retrying ({attempt}/{})",
            settings.max_retries
        ));
        if !sleep_cancellable(retry_delay(attempt), &mut cancel).await {
            return Err(interrupted_error());
        }
    }

    file.flush().await?;
    Ok(())
}

fn retry_delay(attempt: u32) -> Duration {
    let exponent = attempt.saturating_sub(1).min(5);
    let base = 500u64 * (1u64 << exponent);
    let jitter = match getrandom::u64() {
        Ok(value) => value % (base / 2 + 1),
        Err(_) => 0,
    };
    Duration::from_millis(base + jitter)
}

/// Consume a small response body so hyper can keep the connection alive.
/// Large bodies are dropped instead of being downloaded twice.
async fn discard_response(response: reqwest::Response) {
    const LIMIT: u64 = 64 * 1024;
    if response.content_length().is_some_and(|len| len > LIMIT) {
        return;
    }
    let mut stream = response.bytes_stream();
    let mut read = 0u64;
    while let Some(piece) = stream.next().await {
        match piece {
            Ok(bytes) => {
                read = read.saturating_add(bytes.len() as u64);
                if read > LIMIT {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn single_download(
    client: &Client,
    url: &Url,
    output: &Path,
    total_hint: Option<u64>,
    content_encoding: Option<&str>,
    etag: Option<&str>,
    last_modified: Option<&str>,
    settings: &Settings,
    options: &Options,
    guard: &OutputGuard,
    http: &HttpContext,
    initial_response: Option<reqwest::Response>,
    cancel: &watch::Receiver<bool>,
    announce: bool,
) -> Result<()> {
    let pinned_encoding = HeaderValue::from_str(content_encoding.unwrap_or("identity"))
        .context("invalid Accept-Encoding override")?;
    let parent = output_parent(output);
    let mut initial = initial_response;
    let mut cancel = cancel.clone();
    let mut attempt = 0u32;
    let mut printed = false;
    loop {
        if *cancel.borrow() {
            return Err(interrupted_error());
        }
        let response = match initial.take() {
            Some(response) => response,
            None => {
                let mut request_cancel = cancel.clone();
                let request_result = tokio::select! {
                    biased;
                    _ = wait_cancel(&mut request_cancel) => return Err(interrupted_error()),
                    result = send_with_redirects(
                        client,
                        url,
                        http,
                        None,
                        None,
                        Some(&pinned_encoding),
                    ) => result,
                };
                match request_result {
                    Ok((response, _, _)) => response,
                    Err(error) if error.is::<HttpPolicyError>() => return Err(error),
                    Err(error) => {
                        attempt += 1;
                        if attempt > settings.max_retries {
                            return Err(error).context(format!(
                                "download failed after {} retries",
                                settings.max_retries
                            ));
                        }
                        if !options.quiet {
                            errln!("note: download attempt {attempt} failed: {error:#}; retrying");
                        }
                        if !sleep_cancellable(retry_delay(attempt), &mut cancel).await {
                            return Err(interrupted_error());
                        }
                        continue;
                    }
                }
            }
        };
        let status = response.status();
        if status == StatusCode::PARTIAL_CONTENT {
            bail!("server returned HTTP 206 for a non-range request");
        }
        if retryable_status(status) {
            let after = retry_after(response.headers());
            discard_response(response).await;
            attempt += 1;
            if attempt > settings.max_retries {
                bail!(
                    "server returned HTTP {status} after {} retries",
                    settings.max_retries
                );
            }
            if !options.quiet {
                errln!(
                    "note: HTTP {status}; retrying ({attempt}/{})",
                    settings.max_retries
                );
            }
            if !sleep_cancellable(after.unwrap_or_else(|| retry_delay(attempt)), &mut cancel).await
            {
                return Err(interrupted_error());
            }
            continue;
        }
        if !status.is_success() {
            bail!("server returned HTTP {status} for {}", redacted_url(url));
        }
        let actual_encoding = parse_content_encoding(response.headers())?;
        if actual_encoding.as_deref() != content_encoding {
            return Err(anyhow::Error::new(ResourceChanged));
        }
        validate_response_validator(response.headers(), etag, last_modified)?;
        let content_length = response.content_length();
        if let (Some(expected), Some(actual)) = (total_hint, content_length) {
            if expected != actual {
                return Err(anyhow::Error::new(ResourceChanged));
            }
        }
        if is_multipart(response.headers()) {
            bail!("server returned multipart/byteranges for a non-range request");
        }
        let total = content_length.or(total_hint);
        if content_encoding.is_none() {
            if let Some(total) = total {
                check_size_limit(total, output, settings)?;
            }
        }

        if !printed {
            printed = true;
            if !options.quiet && announce {
                outln!(
                    "Downloading {} -> {} ({}, single connection; server does not support ranges)",
                    redacted_url(url),
                    output.display(),
                    total
                        .map(|size| HumanBytes(size).to_string())
                        .unwrap_or_else(|| "unknown size".to_string())
                );
            }
        }

        guard.set_len(0)?;
        let mut file =
            BufWriter::with_capacity(1024 * 1024, tokio::fs::File::from_std(guard.try_clone()?));
        file.get_mut().seek(tokio::io::SeekFrom::Start(0)).await?;
        let progress = Progress::new(total, &[], false, options.quiet);
        let mut next_space_check = SPACE_CHECK_INTERVAL;
        let mut written = 0u64;
        let mut stream = response.bytes_stream();
        let mut body_error = None;
        let mut interrupted = false;
        loop {
            let piece = tokio::select! {
                biased;
                _ = wait_cancel(&mut cancel) => {
                    interrupted = true;
                    None
                }
                piece = stream.next() => piece,
            };
            let Some(piece) = piece else {
                break;
            };
            let bytes = match piece {
                Ok(bytes) => bytes,
                Err(error) => {
                    body_error = Some(error.without_url());
                    break;
                }
            };
            if bytes.is_empty() {
                continue;
            }
            let next = written.saturating_add(bytes.len() as u64);
            if content_encoding.is_none()
                && settings.max_file_size > 0
                && next > settings.max_file_size
            {
                bail!(
                    "download exceeded max_file_size of {}",
                    HumanBytes(settings.max_file_size)
                );
            }
            if next >= next_space_check {
                check_write_space_async(
                    parent.to_path_buf(),
                    bytes.len() as u64,
                    settings.min_free_space,
                )
                .await?;
                next_space_check = next.saturating_add(SPACE_CHECK_INTERVAL);
            }
            file.write_all(&bytes).await?;
            written = next;
            progress.inc(0, bytes.len() as u64);
        }
        file.flush().await?;
        if interrupted {
            progress.finish();
            return Err(interrupted_error());
        }
        if let Some(error) = body_error {
            progress.finish();
            let error = anyhow::Error::new(error).context("reading response body");
            attempt += 1;
            if attempt > settings.max_retries {
                return Err(error).context(format!(
                    "download failed after {} retries",
                    settings.max_retries
                ));
            }
            if !options.quiet {
                errln!(
                    "note: {error:#}; retrying ({attempt}/{})",
                    settings.max_retries
                );
            }
            if !sleep_cancellable(retry_delay(attempt), &mut cancel).await {
                return Err(interrupted_error());
            }
            continue;
        }
        if let Some(expected) = total {
            if written != expected {
                progress.finish();
                let error = anyhow!("response ended after {written} of {expected} bytes");
                attempt += 1;
                if attempt > settings.max_retries {
                    return Err(error);
                }
                if !options.quiet {
                    errln!(
                        "note: {error:#}; retrying ({attempt}/{})",
                        settings.max_retries
                    );
                }
                if !sleep_cancellable(retry_delay(attempt), &mut cancel).await {
                    return Err(interrupted_error());
                }
                continue;
            }
        }
        progress.finish();
        return Ok(());
    }
}

fn resolve_output(
    target: &Target,
    url: &Url,
    content_disposition: Option<&str>,
) -> Result<PathBuf> {
    match target {
        Target::File(path) => Ok(path.clone()),
        Target::Dir(dir) => Ok(dir.join(filename_for(url, content_disposition))),
        Target::Auto => {
            let cwd = std::env::current_dir().context("getting current directory")?;
            Ok(cwd.join(filename_for(url, content_disposition)))
        }
    }
}

fn filename_for(url: &Url, content_disposition: Option<&str>) -> String {
    if let Some(name) = content_disposition {
        return sanitize_filename(name);
    }
    url.path_segments()
        .and_then(|mut segments| segments.next_back())
        .map(|segment| {
            let decoded = percent_encoding::percent_decode_str(segment).decode_utf8_lossy();
            sanitize_filename(decoded.as_ref())
        })
        .unwrap_or_else(|| "download".to_string())
}

fn is_unsafe_format_char(character: char) -> bool {
    matches!(
        character,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

fn sanitize_filename(name: &str) -> String {
    let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let mut cleaned = String::with_capacity(name.len());
    for character in name.chars() {
        if character.is_control()
            || is_unsafe_format_char(character)
            || matches!(
                character,
                '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
            )
        {
            cleaned.push('_');
        } else {
            cleaned.push(character);
        }
    }
    let cleaned: String = cleaned.nfc().collect();
    let cleaned = cleaned.trim().trim_end_matches([' ', '.']);
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return "download".to_string();
    }
    let cleaned = if is_windows_reserved_name(cleaned) {
        format!("_{cleaned}")
    } else {
        cleaned.to_string()
    };
    truncate_filename(&cleaned, 200)
}

fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0')
}

fn truncate_filename(name: &str, max_bytes: usize) -> String {
    let mut output = String::new();
    for character in name.chars() {
        if output.len() + character.len_utf8() > max_bytes {
            break;
        }
        output.push(character);
    }
    let output = output.trim().trim_end_matches([' ', '.']);
    if output.is_empty() {
        "download".to_string()
    } else {
        output.to_string()
    }
}

fn extract_filename(header: &str) -> Option<String> {
    let mut extended = None;
    let mut plain = None;
    for (name, value) in parse_header_parameters(header) {
        if name == "filename*" && extended.is_none() {
            extended = Some(value);
        } else if name == "filename" && plain.is_none() {
            plain = Some(value);
        }
    }
    if let Some(value) = extended {
        if let Some(decoded) = decode_ext_value(&value) {
            return Some(decoded);
        }
    }
    plain.and_then(|value| {
        let value = value.trim();
        if value.is_empty() {
            None
        } else {
            Some(value.to_string())
        }
    })
}

/// Splits header parameters on semicolons outside quoted strings and unquotes
/// quoted values (including backslash escapes).
fn parse_header_parameters(header: &str) -> Vec<(String, String)> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for character in header.chars() {
        if in_quotes {
            current.push(character);
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_quotes = false;
            }
        } else if character == '"' {
            in_quotes = true;
            current.push(character);
        } else if character == ';' {
            segments.push(std::mem::take(&mut current));
        } else {
            current.push(character);
        }
    }
    segments.push(current);

    let mut parameters = Vec::new();
    for segment in segments {
        let Some((name, value)) = segment.split_once('=') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        let value = match value.strip_prefix('"') {
            Some(rest) => unquote_parameter(rest),
            None => value.to_string(),
        };
        parameters.push((name, value));
    }
    parameters
}

fn unquote_parameter(rest: &str) -> String {
    let mut unquoted = String::new();
    let mut chars = rest.chars();
    while let Some(character) = chars.next() {
        match character {
            '\\' => {
                if let Some(escaped) = chars.next() {
                    unquoted.push(escaped);
                }
            }
            '"' => break,
            other => unquoted.push(other),
        }
    }
    unquoted
}

fn decode_ext_value(value: &str) -> Option<String> {
    let mut parts = value.splitn(3, '\'');
    let first = parts.next().unwrap_or("");
    let second = parts.next();
    let third = parts.next();
    let (charset, encoded) = match (second, third) {
        (Some(_), Some(encoded)) => (first.trim(), encoded),
        _ => ("utf-8", value.rsplit('\'').next().unwrap_or(value)),
    };
    let bytes: Vec<u8> = percent_encoding::percent_decode_str(encoded).collect();
    let decoded = if charset.is_empty()
        || charset.eq_ignore_ascii_case("utf-8")
        || charset.eq_ignore_ascii_case("utf8")
    {
        String::from_utf8_lossy(&bytes).into_owned()
    } else if charset.eq_ignore_ascii_case("iso-8859-1")
        || charset.eq_ignore_ascii_case("latin1")
        || charset.eq_ignore_ascii_case("latin-1")
        || charset.eq_ignore_ascii_case("us-ascii")
        || charset.eq_ignore_ascii_case("ascii")
    {
        bytes.iter().map(|&byte| char::from(byte)).collect()
    } else {
        return None;
    };
    let decoded = decoded.trim().to_string();
    if decoded.is_empty() {
        None
    } else {
        Some(decoded)
    }
}

fn header_string(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

#[derive(Debug, PartialEq, Eq)]
struct ContentRange {
    start: u64,
    end: u64,
    total: Option<u64>,
}

fn parse_content_range(value: &str) -> Option<ContentRange> {
    let (_, rest) = split_range_unit(value)?;
    let (range, total) = rest.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let start = start.trim().parse().ok()?;
    let end = end.trim().parse().ok()?;
    let total = total.trim();
    let total = if total == "*" {
        None
    } else {
        Some(total.parse().ok()?)
    };
    Some(ContentRange { start, end, total })
}

fn parse_unsatisfied_total(value: &str) -> Option<u64> {
    let (_, rest) = split_range_unit(value)?;
    let rest = rest.trim();
    let total = rest.strip_prefix("*/")?.trim();
    if total == "*" {
        None
    } else {
        total.parse().ok()
    }
}

fn split_range_unit(value: &str) -> Option<(&str, &str)> {
    let value = value.trim();
    let mut parts = value.splitn(2, char::is_whitespace);
    let unit = parts.next()?;
    let rest = parts.next()?.trim_start();
    if unit.eq_ignore_ascii_case("bytes") {
        Some((unit, rest))
    } else {
        None
    }
}

fn validate_partial_response(
    response: &reqwest::Response,
    requested_start: u64,
    requested_end: u64,
    context: &ChunkContext,
) -> Result<u64> {
    let actual_encoding = parse_content_encoding(response.headers())?;
    if actual_encoding != context.content_encoding {
        return Err(anyhow::Error::new(ResourceChanged));
    }
    if is_multipart(response.headers()) {
        bail!("server returned multipart/byteranges for a single range request");
    }
    let value = response
        .headers()
        .get(CONTENT_RANGE)
        .and_then(|value| value.to_str().ok())
        .context("HTTP 206 response is missing a valid Content-Range header")?;
    let range = parse_content_range(value)
        .with_context(|| format!("invalid Content-Range header `{value}`"))?;
    if range.start != requested_start {
        bail!(
            "server sent range starting at {}, expected {requested_start}",
            range.start
        );
    }
    if range.end < range.start || range.end > requested_end {
        bail!(
            "server sent range {}-{}, expected a subset of {requested_start}-{requested_end}",
            range.start,
            range.end
        );
    }
    if let Some(total) = range.total {
        if total != context.total {
            return Err(anyhow::Error::new(ResourceChanged));
        }
    }
    validate_response_validator(
        response.headers(),
        context.etag.as_deref(),
        context.last_modified.as_deref(),
    )?;
    if let Some(length) = response.content_length() {
        let expected = range.end - range.start + 1;
        if length != expected {
            bail!("Content-Length {length} does not match Content-Range length {expected}");
        }
    }
    Ok(range.end)
}

fn validate_response_validator(
    headers: &HeaderMap,
    expected_etag: Option<&str>,
    expected_last_modified: Option<&str>,
) -> Result<()> {
    let actual_etag = header_string(headers, "etag");
    if let Some(expected) = expected_etag {
        match actual_etag.as_deref() {
            Some(actual) if actual == expected => return Ok(()),
            Some(_) => return Err(anyhow::Error::new(ResourceChanged)),
            None => {}
        }
    }
    let actual_modified = header_string(headers, "last-modified");
    if let Some(expected) = expected_last_modified {
        match actual_modified.as_deref() {
            Some(actual) if actual == expected => return Ok(()),
            Some(_) => return Err(anyhow::Error::new(ResourceChanged)),
            None => {}
        }
    }
    if expected_etag.is_some() || expected_last_modified.is_some() {
        bail!(
            "server omitted ETag and Last-Modified on a follow-up response; refusing to mix unverified responses"
        );
    }
    Ok(())
}

fn parse_content_encoding(headers: &HeaderMap) -> Result<Option<String>> {
    let mut canonical: Option<String> = None;
    for value in headers.get_all(CONTENT_ENCODING) {
        let value = value
            .to_str()
            .context("invalid Content-Encoding header value")?;
        for encoding in value
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
        {
            let encoding = encoding.to_ascii_lowercase();
            if encoding == "identity" {
                continue;
            }
            let name = match encoding.as_str() {
                "gzip" | "x-gzip" => "gzip",
                "deflate" => "deflate",
                "br" => "br",
                "zstd" => "zstd",
                other => bail!("unsupported Content-Encoding `{other}`"),
            };
            if canonical.is_some() {
                bail!("multiple Content-Encoding values are not supported");
            }
            canonical = Some(name.to_string());
        }
    }
    Ok(canonical)
}

fn is_multipart(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .trim()
                .to_ascii_lowercase()
                .starts_with("multipart/byteranges")
        })
        .unwrap_or(false)
}

fn retryable_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 408 | 425 | 429 | 500 | 502 | 503 | 504)
}

fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds.min(60)));
    }
    let when = httpdate::parse_http_date(value).ok()?;
    when.duration_since(std::time::SystemTime::now())
        .ok()
        .map(|delay| delay.min(Duration::from_secs(60)))
}

fn if_range_validator(probe: &Probe) -> Option<HeaderValue> {
    if let Some(etag) = &probe.etag {
        if !etag.trim_start().starts_with("W/") {
            if let Ok(value) = HeaderValue::from_str(etag) {
                return Some(value);
            }
        }
    }
    probe.last_modified.as_ref().and_then(|value| {
        if httpdate::parse_http_date(value).is_ok() {
            HeaderValue::from_str(value).ok()
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{
        extract_filename, is_private_ip, parse_content_encoding, parse_content_range,
        parse_unsatisfied_total, retry_after, retryable_status, same_origin, sanitize_filename,
        split_chunks,
    };
    use reqwest::header::{HeaderMap, HeaderValue, CONTENT_ENCODING, RETRY_AFTER};
    use std::time::Duration;
    use url::Url;

    #[test]
    fn content_range_parsing() {
        let range = parse_content_range("bytes 10-19/100").expect("valid range");
        assert_eq!((range.start, range.end, range.total), (10, 19, Some(100)));
        let range = parse_content_range("BYTES 0-0/*").expect("case-insensitive unit");
        assert_eq!((range.start, range.end, range.total), (0, 0, None));
        assert!(parse_content_range("items 0-0/5").is_none());
        assert!(parse_content_range("bytes 0-0").is_none());
        assert_eq!(parse_unsatisfied_total("bytes */0"), Some(0));
        assert_eq!(parse_unsatisfied_total("bytes */1234"), Some(1234));
        assert!(parse_unsatisfied_total("bytes 0-0/1").is_none());
    }

    #[test]
    fn retry_statuses_are_classified() {
        assert!(retryable_status(reqwest::StatusCode::TOO_MANY_REQUESTS));
        assert!(retryable_status(reqwest::StatusCode::SERVICE_UNAVAILABLE));
        assert!(!retryable_status(reqwest::StatusCode::NOT_FOUND));
        assert!(!retryable_status(reqwest::StatusCode::NOT_IMPLEMENTED));
    }

    #[test]
    fn chunk_plan_covers_file_exactly() {
        assert!(split_chunks(0, 4).is_empty());
        for total in [1u64, 2, 9, 10, 11, 1_000_003] {
            for count in [1usize, 2, 3, 7, 16] {
                let chunks = split_chunks(total, count);
                assert_eq!(chunks.first().map(|c| c.start), Some(0));
                assert_eq!(chunks.last().map(|c| c.end), Some(total - 1));
                let mut expected = 0;
                for chunk in &chunks {
                    assert_eq!(chunk.start, expected);
                    expected = chunk.end + 1;
                }
                assert_eq!(expected, total);
            }
        }
    }

    #[test]
    fn filenames_are_sanitized() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("a:b?.zip"), "a_b_.zip");
        assert_eq!(sanitize_filename("CON"), "_CON");
        assert_eq!(sanitize_filename("con.txt"), "_con.txt");
        assert_eq!(sanitize_filename("COM1"), "_COM1");
        assert_eq!(sanitize_filename("a\u{202e}txt"), "a_txt");
        assert_eq!(sanitize_filename("zero\u{200b}width"), "zero_width");
        assert_eq!(sanitize_filename("e\u{0301}"), "\u{e9}");
        assert_eq!(sanitize_filename(".env"), ".env");
        assert_eq!(sanitize_filename(".."), "download");
        assert!(sanitize_filename(&"a".repeat(500)).len() <= 200);
    }

    #[test]
    fn content_encoding_parsing() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(
            parse_content_encoding(&headers).unwrap(),
            Some("gzip".to_string())
        );
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        assert_eq!(parse_content_encoding(&headers).unwrap(), None);
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("compress"));
        assert!(parse_content_encoding(&headers).is_err());
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip, br"));
        assert!(parse_content_encoding(&headers).is_err());
    }

    #[test]
    fn private_addresses_are_detected() {
        assert!(is_private_ip("127.0.0.1".parse().unwrap()));
        assert!(is_private_ip("10.1.2.3".parse().unwrap()));
        assert!(is_private_ip("169.254.169.254".parse().unwrap()));
        assert!(is_private_ip("224.0.0.1".parse().unwrap()));
        assert!(is_private_ip("240.0.0.1".parse().unwrap()));
        assert!(is_private_ip("192.0.0.8".parse().unwrap()));
        assert!(is_private_ip("192.0.2.1".parse().unwrap()));
        assert!(is_private_ip("198.51.100.1".parse().unwrap()));
        assert!(is_private_ip("203.0.113.1".parse().unwrap()));
        assert!(is_private_ip("198.18.0.1".parse().unwrap()));
        assert!(is_private_ip("::1".parse().unwrap()));
        assert!(is_private_ip("ff02::1".parse().unwrap()));
        assert!(is_private_ip("fec0::1".parse().unwrap()));
        assert!(is_private_ip("2002:0a00:0001::1".parse().unwrap()));
        assert!(is_private_ip("64:ff9b::a00:1".parse().unwrap()));
        assert!(is_private_ip("2001:0:0a00:0001::".parse().unwrap()));
        assert!(is_private_ip(
            "2001:0:0808:0808:0:0:3f57:fefe".parse().unwrap()
        ));
        assert!(is_private_ip("64:ff9b:1:a01:2:300::".parse().unwrap()));
        assert!(is_private_ip("2001:db8::1".parse().unwrap()));
        assert!(is_private_ip("100::1".parse().unwrap()));
        assert!(is_private_ip("2001:2::1".parse().unwrap()));
        assert!(is_private_ip("2001:10::1".parse().unwrap()));
        assert!(is_private_ip("2001:20::1".parse().unwrap()));
        assert!(is_private_ip("3fff::1".parse().unwrap()));
        assert!(is_private_ip("::192.168.1.1".parse().unwrap()));
        assert!(is_private_ip("::ffff:0:127.0.0.1".parse().unwrap()));
        assert!(is_private_ip("::ffff:0:10.0.0.1".parse().unwrap()));
        assert!(!is_private_ip("::ffff:0:8.8.8.8".parse().unwrap()));
        assert!(!is_private_ip("::808:808".parse().unwrap()));
        assert!(!is_private_ip("2002:0808:0808::1".parse().unwrap()));
        assert!(!is_private_ip("64:ff9b::808:808".parse().unwrap()));
        assert!(!is_private_ip(
            "2001:0:0808:0808:0:0:f7f7:fbfb".parse().unwrap()
        ));
        assert!(!is_private_ip("64:ff9b:1:808:8:800::".parse().unwrap()));
        assert!(!is_private_ip("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn extended_filenames_decode_charsets() {
        assert_eq!(
            extract_filename("attachment; filename*=UTF-8''caf%C3%A9.txt").as_deref(),
            Some("café.txt")
        );
        assert_eq!(
            extract_filename("attachment; filename*=iso-8859-1''caf%E9.txt").as_deref(),
            Some("café.txt")
        );
        assert_eq!(
            extract_filename("attachment; filename*=x-unknown''abc.txt; filename=fallback.txt")
                .as_deref(),
            Some("fallback.txt")
        );
        assert_eq!(
            extract_filename("attachment; filename=\"report; filename*=evil.txt\"").as_deref(),
            Some("report; filename*=evil.txt")
        );
        assert_eq!(
            extract_filename("attachment; filename=\"a\\\"b.txt\"").as_deref(),
            Some("a\"b.txt")
        );
        assert_eq!(
            extract_filename("attachment; filename*=UTF-8''a%20b.txt; filename=fallback.txt")
                .as_deref(),
            Some("a b.txt")
        );
    }

    #[test]
    fn retry_after_is_capped() {
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static("300"));
        assert_eq!(retry_after(&headers), Some(Duration::from_secs(60)));
    }

    #[test]
    fn origin_comparison_is_host_case_insensitive() {
        let left = Url::parse("https://example.com/a").unwrap();
        let right = Url::parse("https://example.com/b").unwrap();
        assert!(same_origin(&left, &right));
        let other_port = Url::parse("https://example.com:8443/b").unwrap();
        assert!(!same_origin(&left, &other_port));
        let other_scheme = Url::parse("http://example.com/b").unwrap();
        assert!(!same_origin(&left, &other_scheme));
    }
}
