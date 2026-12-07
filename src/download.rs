use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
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
use sha2::{Digest, Sha256};
use tokio::io::{AsyncSeekExt, AsyncWriteExt, BufWriter};
use tokio::sync::watch;

use crate::config::Settings;
use crate::progress::Progress;
use crate::security::{is_sensitive_header, redacted_url};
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
    pub expected_sha256: Option<[u8; 32]>,
    pub allow_private: bool,
}

#[derive(Clone)]
struct Probe {
    total: Option<u64>,
    ranges: bool,
    version: reqwest::Version,
    etag: Option<String>,
    last_modified: Option<String>,
    filename: Option<String>,
    content_encoding: Option<String>,
}

enum ProbeAttempt {
    Ready(Probe, Url),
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
struct HttpPolicyError(String);

impl std::fmt::Display for HttpPolicyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for HttpPolicyError {}

#[derive(Debug)]
struct ChecksumMismatch;

impl std::fmt::Display for ChecksumMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SHA-256 mismatch")
    }
}

impl std::error::Error for ChecksumMismatch {}

fn policy_error(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(HttpPolicyError(message.into()))
}

struct OutputGuard {
    file: File,
}

impl OutputGuard {
    fn open(path: &Path, force: bool, resumable: bool) -> Result<Self> {
        if path.exists() && !force && !resumable {
            bail!(
                "output file {} already exists; use --force to overwrite it",
                path.display()
            );
        }
        let file = open_output_file(path)?;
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
}

fn open_output_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options
        .open(path)
        .with_context(|| format!("opening {} for writing", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file
            .metadata()
            .with_context(|| format!("statting {}", path.display()))?;
        if metadata.nlink() > 1 {
            bail!(
                "refusing to write to {}: file has multiple hard links",
                path.display()
            );
        }
        let euid = unsafe { libc::geteuid() };
        if metadata.uid() != euid {
            bail!(
                "refusing to write to {}: file is not owned by the current user",
                path.display()
            );
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            bail!("refusing to write through a symlink or reparse point");
        }
    }
    Ok(file)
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
    if_range: Option<HeaderValue>,
    http: HttpContext,
}

pub async fn download(
    url: Url,
    target: Target,
    settings: Settings,
    options: Options,
) -> Result<()> {
    let started = Instant::now();
    if !options.allow_private {
        if let Some(address) = ip_literal(&url) {
            if is_private_ip(address) {
                bail!("refusing to connect to a private or loopback address (use --allow-private)");
            }
        }
    }
    let client = build_client(&settings, options.insecure)?;
    let http = HttpContext {
        base_headers: Arc::new(build_base_headers(&settings)?),
        forced_version: match settings.http_version.as_str() {
            "2" => Some(reqwest::Version::HTTP_2),
            "3" => Some(reqwest::Version::HTTP_3),
            _ => None,
        },
        allow_private: options.allow_private,
    };
    let mut options = options;
    let mut output: Option<PathBuf> = None;
    let mut restarted = false;

    loop {
        let (probe, request_url) =
            probe(&client, &url, &http, settings.max_retries, options.quiet).await?;
        if options.verbose && !options.quiet {
            println!("HTTP version: {:?}", probe.version);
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
        let resume_chunks = {
            let url = url.clone();
            let output_path = output_path.clone();
            let state_path = state_path.clone();
            let probe = probe.clone();
            let options = options;
            tokio::task::spawn_blocking(move || {
                load_resume_chunks(
                    &url,
                    &output_path,
                    &state_path,
                    probe.total,
                    &probe,
                    &options,
                )
            })
            .await
            .context("checking resume state")?
        };
        if let Some(total) = probe.total {
            check_size_limit(total, &output_path, &settings)?;
            if resume_chunks.is_none() {
                check_free_space(total, &output_path, &settings)?;
            }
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
            let _ = tokio::fs::remove_file(&state_path).await;
            if !options.quiet {
                println!("Saved {} (empty file)", output_path.display());
            }
            return Ok(());
        }

        let result = match probe.total {
            Some(total) if probe.ranges => {
                parallel_download(
                    &client,
                    &url,
                    &request_url,
                    &output_path,
                    &state_path,
                    total,
                    &probe,
                    &settings,
                    &options,
                    &guard,
                    resume_chunks,
                    &http,
                )
                .await
            }
            _ => {
                let _ = tokio::fs::remove_file(&state_path).await;
                single_download(
                    &client,
                    &request_url,
                    &output_path,
                    probe.total,
                    probe.content_encoding.as_deref(),
                    &settings,
                    &options,
                    &guard,
                    &http,
                )
                .await
            }
        };

        let mut final_guard: Option<OutputGuard> = None;
        match result {
            Ok(()) => {
                if let Some(encoding) = &probe.content_encoding {
                    if !options.quiet {
                        println!(
                            "Decompressing {} ({encoding}, {} on the wire)",
                            output_path.display(),
                            HumanBytes(probe.total.unwrap_or_default())
                        );
                    }
                    if let Err(error) = decompress_file(
                        &output_path,
                        encoding,
                        guard.try_clone()?,
                        &settings,
                        options.quiet,
                        options.expected_sha256,
                    )
                    .await
                    {
                        if error.is::<ChecksumMismatch>() {
                            drop(guard);
                            let _ = std::fs::remove_file(&output_path);
                            let _ = tokio::fs::remove_file(&state_path).await;
                        }
                        return Err(error);
                    }
                    if let Some(expected) = options.expected_sha256 {
                        if !options.quiet {
                            println!(
                                "SHA-256 verified: {}",
                                crate::security::sha256_hex(&expected)
                            );
                        }
                    }
                    final_guard = Some(OutputGuard::open(&output_path, true, false)?);
                } else {
                    guard.sync_all()?;
                    if let Some(expected) = options.expected_sha256 {
                        let actual = sha256_file_handle(guard.try_clone()?).await?;
                        if actual != expected {
                            drop(guard);
                            let _ = std::fs::remove_file(&output_path);
                            let _ = tokio::fs::remove_file(&state_path).await;
                            bail!(
                                "SHA-256 mismatch: expected {}, got {}",
                                crate::security::sha256_hex(&expected),
                                crate::security::sha256_hex(&actual)
                            );
                        }
                        if !options.quiet {
                            println!("SHA-256 verified: {}", crate::security::sha256_hex(&actual));
                        }
                    }
                }
                let _ = tokio::fs::remove_file(&state_path).await;
                drop(final_guard);
                break;
            }
            Err(error) if error.is::<ResourceChanged>() => {
                if restarted {
                    return Err(error.context(
                        "server stopped honoring byte ranges or the remote file keeps changing",
                    ));
                }
                restarted = true;
                options.force = true;
                let _ = tokio::fs::remove_file(&state_path).await;
                if !options.quiet {
                    eprintln!(
                        "note: the remote file changed or range support was lost; restarting from scratch"
                    );
                }
                continue;
            }
            Err(error) => return Err(error),
        }
    }

    let output = output.expect("output path is set before downloading");
    if !options.quiet {
        match std::fs::metadata(&output) {
            Ok(metadata) => println!(
                "Saved {} ({}) in {:.1}s",
                output.display(),
                HumanBytes(metadata.len()),
                started.elapsed().as_secs_f64()
            ),
            Err(_) => println!(
                "Saved {} in {:.1}s",
                output.display(),
                started.elapsed().as_secs_f64()
            ),
        }
    }
    Ok(())
}

fn load_resume_chunks(
    url: &Url,
    output: &Path,
    state_path: &Path,
    total: Option<u64>,
    probe: &Probe,
    options: &Options,
) -> Option<Vec<Chunk>> {
    let total = total?;
    if !options.resume || !output.exists() {
        return None;
    }
    if std::fs::metadata(output).ok()?.len() != total {
        return None;
    }
    let saved = state::load_state(state_path)?;
    let compatible = saved.is_compatible(
        url.as_str(),
        total,
        probe.etag.as_deref(),
        probe.last_modified.as_deref(),
        probe.content_encoding.as_deref(),
    );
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

fn check_free_space(total: u64, output: &Path, settings: &Settings) -> Result<()> {
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let available = fs4::available_space(parent)
        .with_context(|| format!("checking free space in {}", parent.display()))?;
    if total.saturating_add(settings.min_free_space) > available {
        bail!(
            "not enough free space for {} (need {}, available {})",
            output.display(),
            HumanBytes(total.saturating_add(settings.min_free_space)),
            HumanBytes(available)
        );
    }
    Ok(())
}

async fn decompress_file(
    path: &Path,
    encoding: &str,
    input: File,
    settings: &Settings,
    quiet: bool,
    expected_sha256: Option<[u8; 32]>,
) -> Result<()> {
    let path = path.to_path_buf();
    let encoding = encoding.to_string();
    let settings = settings.clone();
    tokio::task::spawn_blocking(move || {
        decompress_blocking(&path, &encoding, input, &settings, quiet, expected_sha256)
    })
    .await
    .context("decompression task failed")?
}

fn decompress_blocking(
    path: &Path,
    encoding: &str,
    mut input: File,
    settings: &Settings,
    quiet: bool,
    expected_sha256: Option<[u8; 32]>,
) -> Result<()> {
    input
        .seek(SeekFrom::Start(0))
        .with_context(|| format!("rewinding encoded file {}", path.display()))?;
    let encoded_size = input
        .metadata()
        .with_context(|| format!("statting encoded file {}", path.display()))?
        .len();
    let permissions = input.metadata().ok().map(|metadata| metadata.permissions());
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(
        ".riffle-decoded.{}.{}.tmp",
        std::process::id(),
        crate::security::random_suffix()
    ));
    let mut output = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    if let Some(permissions) = permissions {
        let _ = output.set_permissions(permissions);
    }

    let result = decompress_stream(
        input,
        &mut output,
        encoding,
        parent,
        settings,
        quiet,
        encoded_size,
        expected_sha256,
    )
    .with_context(|| format!("decompressing {encoding} stream"));
    let actual = match result {
        Ok(actual) => actual,
        Err(error) => {
            drop(output);
            let _ = std::fs::remove_file(&tmp);
            return Err(error);
        }
    };
    output
        .flush()
        .with_context(|| format!("flushing {}", tmp.display()))?;
    if let (Some(expected), Some(actual)) = (expected_sha256, actual) {
        if actual != expected {
            drop(output);
            let _ = std::fs::remove_file(&tmp);
            return Err(anyhow::Error::new(ChecksumMismatch).context(format!(
                "SHA-256 mismatch: expected {}, got {}",
                crate::security::sha256_hex(&expected),
                crate::security::sha256_hex(&actual)
            )));
        }
    }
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
        let _ = std::fs::remove_file(&tmp);
        bail!("temporary decoded file {} was replaced", tmp.display());
    }
    state::replace_file(&tmp, path).with_context(|| {
        format!(
            "replacing {} with decoded {}",
            path.display(),
            tmp.display()
        )
    })?;
    state::sync_parent(path);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn decompress_stream(
    input: File,
    output: &mut File,
    encoding: &str,
    parent: &Path,
    settings: &Settings,
    quiet: bool,
    encoded_size: u64,
    expected_sha256: Option<[u8; 32]>,
) -> Result<Option<[u8; 32]>> {
    let mut reader = decoder_for(input, encoding)?;
    let progress = Progress::new(None, &[], false, quiet);
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut hasher = expected_sha256.map(|_| Sha256::new());
    let mut written = 0u64;
    let mut next_space_check = 64 * 1024 * 1024u64;
    loop {
        let read = reader.read(&mut buffer).context("decompressing response")?;
        if read == 0 {
            break;
        }
        let next = written.saturating_add(read as u64);
        if settings.max_file_size > 0 && next > settings.max_file_size {
            bail!(
                "decompressed file exceeds max_file_size of {}",
                HumanBytes(settings.max_file_size)
            );
        }
        if settings.max_decompression_ratio > 0 && encoded_size > 0 {
            let ratio_limit = encoded_size.saturating_mul(settings.max_decompression_ratio);
            if next > ratio_limit {
                bail!(
                    "decompressed size exceeds max_decompression_ratio of {} (encoded {}, decoded {})",
                    settings.max_decompression_ratio,
                    HumanBytes(encoded_size),
                    HumanBytes(next)
                );
            }
        }
        if next >= next_space_check {
            let available = fs4::available_space(parent)
                .with_context(|| format!("checking free space in {}", parent.display()))?;
            if next.saturating_add(settings.min_free_space) > available {
                bail!(
                    "not enough free space for decompressed file (need {}, available {})",
                    HumanBytes(next.saturating_add(settings.min_free_space)),
                    HumanBytes(available)
                );
            }
            next_space_check = next.saturating_add(64 * 1024 * 1024);
        }
        output
            .write_all(&buffer[..read])
            .context("writing decompressed output")?;
        if let Some(hasher) = hasher.as_mut() {
            hasher.update(&buffer[..read]);
        }
        written = next;
        progress.inc(0, read as u64);
    }
    progress.finish();
    Ok(hasher.map(|hasher| hasher.finalize().into()))
}

fn decoder_for(mut input: File, encoding: &str) -> Result<Box<dyn Read>> {
    match encoding {
        "gzip" => Ok(Box::new(MultiGzDecoder::new(input))),
        "deflate" => {
            let mut header = [0u8; 2];
            let read = input.read(&mut header).context("reading deflate header")?;
            input
                .seek(SeekFrom::Start(0))
                .context("rewinding deflate stream")?;
            let is_zlib = read == 2
                && (header[0] & 0x0f) == 8
                && (((u16::from(header[0]) << 8) | u16::from(header[1])) % 31 == 0);
            if is_zlib {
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

async fn sha256_file_handle(file: File) -> Result<[u8; 32]> {
    tokio::task::spawn_blocking(move || sha256_handle_blocking(file))
        .await
        .context("SHA-256 task failed")?
}

fn sha256_handle_blocking(file: File) -> Result<[u8; 32]> {
    let mut file = file;
    file.seek(SeekFrom::Start(0))
        .context("rewinding file for hashing")?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().into())
}

fn build_client(settings: &Settings, insecure: bool) -> Result<Client> {
    let mut builder = Client::builder()
        .connect_timeout(settings.connect_timeout)
        .read_timeout(settings.read_timeout)
        .redirect(reqwest::redirect::Policy::none());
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
    builder.build().context("building HTTP client")
}

fn build_base_headers(settings: &Settings) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(
        USER_AGENT,
        HeaderValue::from_str(&settings.user_agent).context("invalid user agent")?,
    );
    for (name, value) in &settings.headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .with_context(|| format!("invalid header name `{name}`"))?;
        let value = HeaderValue::from_str(value)
            .with_context(|| format!("invalid value for header `{name}`"))?;
        headers.insert(name, value);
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
    accept_encoding: Option<&str>,
) -> Result<(reqwest::Response, Url)> {
    const MAX_REDIRECTS: usize = 10;

    let mut current = url.clone();
    let mut headers = (*http.base_headers).clone();
    let mut redirects = 0usize;

    loop {
        let mut request_headers = headers.clone();
        if let Some(accept_encoding) = accept_encoding {
            request_headers.insert(
                ACCEPT_ENCODING,
                HeaderValue::from_str(accept_encoding)
                    .context("invalid Accept-Encoding override")?,
            );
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
        let response = request
            .send()
            .await
            .map_err(|error| error.without_url())
            .with_context(|| format!("requesting {}", redacted_url(&current)))?;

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
            return Ok((response, current));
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
                        "refusing redirect to a private or loopback address {} (use --allow-private)",
                        redacted_url(&next)
                    )));
                }
            }
        }
        if origin(&current) != origin(&next) {
            strip_sensitive_headers(&mut headers);
        }
        current = next;
        redirects += 1;
    }
}

fn origin(url: &Url) -> (String, Option<String>, Option<u16>) {
    (
        url.scheme().to_string(),
        url.host_str().map(str::to_string),
        url.port_or_known_default(),
    )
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
                || address.is_broadcast()
                || address.is_unspecified()
                || octets[0] == 0
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        }
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(mapped));
            }
            let segments = address.segments();
            address.is_loopback()
                || address.is_unspecified()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
        }
    }
}

async fn probe(
    client: &Client,
    url: &Url,
    http: &HttpContext,
    max_retries: u32,
    quiet: bool,
) -> Result<(Probe, Url)> {
    let mut attempt = 0u32;
    loop {
        match probe_once(client, url, http).await? {
            ProbeAttempt::Ready(probe, url) => return Ok((probe, url)),
            ProbeAttempt::Retry { error, after } => {
                attempt += 1;
                if attempt > max_retries {
                    return Err(error)
                        .context(format!("range probe failed after {max_retries} retries"));
                }
                if !quiet {
                    eprintln!("note: probe attempt {attempt} failed: {error:#}; retrying");
                }
                tokio::time::sleep(after.unwrap_or_else(|| retry_delay(attempt))).await;
            }
        }
    }
}

async fn probe_once(client: &Client, url: &Url, http: &HttpContext) -> Result<ProbeAttempt> {
    let (response, request_url) =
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
    let content_encoding = parse_content_encoding(&headers)?;

    if status == StatusCode::PARTIAL_CONTENT {
        if !is_multipart(&headers) {
            if let Some(range) = headers
                .get(CONTENT_RANGE)
                .and_then(|value| value.to_str().ok())
                .and_then(parse_content_range)
            {
                if range.start == 0 && range.end == 0 && range.total != Some(0) {
                    discard_response(response).await;
                    return Ok(ProbeAttempt::Ready(
                        Probe {
                            total: range.total,
                            ranges: true,
                            version,
                            etag,
                            last_modified,
                            filename,
                            content_encoding,
                        },
                        request_url.clone(),
                    ));
                }
            }
        }
        // A malformed 206 is not trustworthy for range planning. Retry as a
        // normal full-body GET instead.
        discard_response(response).await;
        return Ok(ProbeAttempt::Ready(
            Probe {
                total: None,
                ranges: false,
                version,
                etag,
                last_modified,
                filename,
                content_encoding,
            },
            request_url.clone(),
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
                Probe {
                    total,
                    ranges: true,
                    version,
                    etag,
                    last_modified,
                    filename,
                    content_encoding,
                },
                request_url.clone(),
            ));
        }
        discard_response(response).await;
        bail!(
            "server refused the range probe (HTTP 416) for {}",
            redacted_url(url)
        );
    }

    if status.is_success() {
        let total = response
            .content_length()
            .or_else(|| header_string(&headers, "content-length").and_then(|v| v.parse().ok()));
        discard_response(response).await;
        return Ok(ProbeAttempt::Ready(
            Probe {
                total,
                ranges: false,
                version,
                etag,
                last_modified,
                filename,
                content_encoding,
            },
            request_url.clone(),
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
    total: u64,
    probe: &Probe,
    settings: &Settings,
    options: &Options,
    guard: &OutputGuard,
    resume_chunks: Option<Vec<Chunk>>,
    http: &HttpContext,
) -> Result<()> {
    let (chunks, resumed) = prepare_chunks(state_path, total, settings, resume_chunks)?;
    let chunks = Arc::new(chunks);
    let stats: Vec<(u64, u64)> = chunks
        .iter()
        .map(|chunk| (chunk.len(), chunk.downloaded.load(Ordering::Relaxed)))
        .collect();
    let already: u64 = stats.iter().map(|(_, done)| done).sum();

    if !options.quiet {
        if resumed {
            println!(
                "Resuming {} ({} / {} already downloaded, {} chunk(s), {} connection(s))",
                output.display(),
                HumanBytes(already),
                HumanBytes(total),
                chunks.len(),
                settings.connections
            );
        } else {
            println!(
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

    let saver = Arc::new(StateSaver::new(
        state_path.to_path_buf(),
        url.to_string(),
        total,
        probe.etag.clone(),
        probe.last_modified.clone(),
        probe.content_encoding.clone(),
        chunks.clone(),
        guard.try_clone()?,
    ));
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let saver_task = {
        let saver = saver.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let saver = saver.clone();
                        match tokio::task::spawn_blocking(move || saver.save()).await {
                            Ok(Err(error)) => {
                                eprintln!("warning: failed to save resume state: {error:#}");
                            }
                            Err(error) => eprintln!("warning: resume state task failed: {error}"),
                            Ok(Ok(())) => {}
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
                Ok(Err(error)) => {
                    eprintln!("warning: failed to save resume state: {error:#}");
                }
                Err(error) => eprintln!("warning: resume state task failed: {error}"),
                Ok(Ok(())) => {}
            }
        })
    };

    let if_range = if_range_validator(probe);
    if if_range.is_none() && !options.quiet {
        eprintln!(
            "note: server supplied no usable ETag or Last-Modified; a mid-download change cannot be detected"
        );
    }
    let context = ChunkContext {
        total,
        etag: probe.etag.clone(),
        last_modified: probe.last_modified.clone(),
        content_encoding: probe.content_encoding.clone(),
        if_range,
        http: http.clone(),
    };
    let identity =
        Arc::new(Handle::from_file(guard.try_clone()?).context("identifying output file")?);
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..chunks.len() {
        if chunks[index].downloaded.load(Ordering::Relaxed) >= chunks[index].len() {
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
            )
            .await
        });
    }

    let mut first_error = None;
    while let Some(joined) = tasks.join_next().await {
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

    let _ = stop_tx.send(true);
    let _ = saver_task.await;
    progress.finish();

    if let Some(error) = first_error {
        return Err(error);
    }
    Ok(())
}

fn prepare_chunks(
    state_path: &Path,
    total: u64,
    settings: &Settings,
    resume_chunks: Option<Vec<Chunk>>,
) -> Result<(Vec<Chunk>, bool)> {
    if let Some(chunks) = resume_chunks {
        return Ok((chunks, true));
    }

    let _ = std::fs::remove_file(state_path);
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
    let count = (count.max(1) as u64).min(total.max(1));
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
) -> Result<()> {
    let mut position = chunk.start + chunk.downloaded.load(Ordering::Relaxed);
    let end = chunk.end;
    let std_file = tokio::fs::OpenOptions::new()
        .write(true)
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
    let mut file = BufWriter::with_capacity(1024 * 1024, tokio::fs::File::from_std(std_file));
    let mut attempt = 0u32;

    while position <= end {
        let range = format!("bytes={position}-{end}");
        let pinned_encoding = context.content_encoding.as_deref().unwrap_or("identity");
        let (response, _request_url) = match send_with_redirects(
            client,
            url,
            &context.http,
            Some(&range),
            context.if_range.as_ref(),
            Some(pinned_encoding),
        )
        .await
        {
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
                tokio::time::sleep(retry_delay(attempt)).await;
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
            tokio::time::sleep(after.unwrap_or_else(|| retry_delay(attempt))).await;
            continue;
        }
        if status != StatusCode::PARTIAL_CONTENT {
            let reason = status.canonical_reason().unwrap_or("unexpected status");
            bail!("chunk {index}: server returned HTTP {status} ({reason}) for range {range}");
        }

        let declared_end = validate_partial_response(&response, position, end, context)?;
        file.flush().await?;
        file.get_mut()
            .seek(tokio::io::SeekFrom::Start(position))
            .await?;
        let before = position;
        let mut body_error = None;
        let mut stream = response.bytes_stream();
        while let Some(piece) = stream.next().await {
            match piece {
                Ok(bytes) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    let remaining = (declared_end - position + 1) as usize;
                    let take = bytes.len().min(remaining);
                    file.write_all(&bytes[..take]).await?;
                    position += take as u64;
                    chunk
                        .downloaded
                        .store(position - chunk.start, Ordering::Relaxed);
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
        tokio::time::sleep(retry_delay(attempt)).await;
    }

    file.flush().await?;
    Ok(())
}

fn retry_delay(attempt: u32) -> Duration {
    let exponent = attempt.saturating_sub(1).min(5);
    let base = 500u64 * (1u64 << exponent);
    let mut bytes = [0u8; 8];
    let jitter = if getrandom::getrandom(&mut bytes).is_ok() {
        u64::from_le_bytes(bytes) % (base / 2 + 1)
    } else {
        0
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
    total: Option<u64>,
    content_encoding: Option<&str>,
    settings: &Settings,
    options: &Options,
    guard: &OutputGuard,
    http: &HttpContext,
) -> Result<()> {
    let pinned_encoding = content_encoding.unwrap_or("identity");
    let (response, _request_url) =
        send_with_redirects(client, url, http, None, None, Some(pinned_encoding)).await?;
    let status = response.status();
    if status == StatusCode::PARTIAL_CONTENT {
        bail!("server returned HTTP 206 for a non-range request");
    }
    if !status.is_success() {
        bail!("server returned HTTP {status} for {}", redacted_url(url));
    }
    let actual_encoding = parse_content_encoding(response.headers())?;
    if actual_encoding.as_deref() != content_encoding {
        return Err(anyhow::Error::new(ResourceChanged));
    }
    if is_multipart(response.headers()) {
        bail!("server returned multipart/byteranges for a non-range request");
    }
    let total = response.content_length().or(total);
    if let Some(total) = total {
        check_size_limit(total, output, settings)?;
    }

    if !options.quiet {
        println!(
            "Downloading {} -> {} ({}, single connection; server does not support ranges)",
            redacted_url(url),
            output.display(),
            total
                .map(|size| HumanBytes(size).to_string())
                .unwrap_or_else(|| "unknown size".to_string())
        );
    }

    guard.set_len(0)?;
    let mut file =
        BufWriter::with_capacity(1024 * 1024, tokio::fs::File::from_std(guard.try_clone()?));
    file.get_mut().seek(tokio::io::SeekFrom::Start(0)).await?;
    let progress = Progress::new(total, &[], false, options.quiet);
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut next_space_check = 64 * 1024 * 1024u64;
    let mut written = 0u64;
    let mut stream = response.bytes_stream();
    while let Some(piece) = stream.next().await {
        let bytes = piece
            .map_err(|error| error.without_url())
            .context("reading response body")?;
        if bytes.is_empty() {
            continue;
        }
        let next = written.saturating_add(bytes.len() as u64);
        if settings.max_file_size > 0 && next > settings.max_file_size {
            bail!(
                "download exceeded max_file_size of {}",
                HumanBytes(settings.max_file_size)
            );
        }
        if next >= next_space_check {
            let available = fs4::available_space(parent)
                .with_context(|| format!("checking free space in {}", parent.display()))?;
            if next.saturating_add(settings.min_free_space) > available {
                bail!(
                    "not enough free space after writing {}, available {}",
                    HumanBytes(next),
                    HumanBytes(available)
                );
            }
            next_space_check = next.saturating_add(64 * 1024 * 1024);
        }
        file.write_all(&bytes).await?;
        written = next;
        progress.inc(0, bytes.len() as u64);
    }
    file.flush().await?;
    if let Some(expected) = total {
        if written != expected {
            bail!("response ended after {written} of {expected} bytes");
        }
    }
    progress.finish();
    Ok(())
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
    let from_header = content_disposition.map(sanitize_filename);
    let from_url = url
        .path_segments()
        .and_then(|mut segments| segments.next_back())
        .map(|segment| {
            percent_encoding::percent_decode_str(segment)
                .decode_utf8_lossy()
                .into_owned()
        })
        .map(|name| sanitize_filename(&name));
    from_header
        .filter(|name| !name.is_empty())
        .or(from_url)
        .unwrap_or_else(|| "download".to_string())
}

fn sanitize_filename(name: &str) -> String {
    let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let mut cleaned = String::with_capacity(name.len());
    for character in name.chars() {
        if character.is_control()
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
    let cleaned = cleaned
        .trim()
        .trim_matches('.')
        .trim()
        .trim_end_matches([' ', '.']);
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
    let lower = header.to_ascii_lowercase();

    if let Some(position) = lower.find("filename*=") {
        let value = take_param_value(&header[position + "filename*=".len()..]);
        let encoded = value.rsplit('\'').next().unwrap_or(value);
        let decoded = percent_encoding::percent_decode_str(encoded)
            .decode_utf8_lossy()
            .trim()
            .to_string();
        if !decoded.is_empty() {
            return Some(decoded);
        }
    }

    if let Some(position) = lower.find("filename=") {
        let value = take_param_value(&header[position + "filename=".len()..]);
        let value = value.trim().trim_matches('"').trim();
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }

    None
}

fn take_param_value(value: &str) -> &str {
    let value = value.trim_start();
    let Some(rest) = value.strip_prefix('"') else {
        return value.split(';').next().unwrap_or(value).trim();
    };
    let mut end = rest.len();
    let mut escaped = false;
    for (index, character) in rest.char_indices() {
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            end = index;
            break;
        }
    }
    &rest[..end]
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
    validate_response_validator(response.headers(), context)?;
    if let Some(length) = response.content_length() {
        let expected = range.end - range.start + 1;
        if length != expected {
            bail!("Content-Length {length} does not match Content-Range length {expected}");
        }
    }
    Ok(range.end)
}

fn validate_response_validator(headers: &HeaderMap, context: &ChunkContext) -> Result<()> {
    if let Some(expected) = &context.etag {
        if let Some(actual) = header_string(headers, "etag") {
            if &actual != expected {
                return Err(anyhow::Error::new(ResourceChanged));
            }
            return Ok(());
        }
    }
    if let Some(expected) = &context.last_modified {
        if let Some(actual) = header_string(headers, "last-modified") {
            if &actual != expected {
                return Err(anyhow::Error::new(ResourceChanged));
            }
        }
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
        return Some(Duration::from_secs(seconds.min(300)));
    }
    let when = httpdate::parse_http_date(value).ok()?;
    when.duration_since(std::time::SystemTime::now())
        .ok()
        .map(|delay| delay.min(Duration::from_secs(300)))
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
        is_private_ip, parse_content_encoding, parse_content_range, parse_unsatisfied_total,
        retryable_status, sanitize_filename, split_chunks,
    };
    use reqwest::header::{HeaderMap, HeaderValue, CONTENT_ENCODING};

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
        assert!(is_private_ip("::1".parse().unwrap()));
        assert!(!is_private_ip("8.8.8.8".parse().unwrap()));
    }
}
