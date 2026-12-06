use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use futures_util::StreamExt;
use indicatif::HumanBytes;
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT_ENCODING, CONTENT_DISPOSITION, CONTENT_RANGE, RANGE,
    USER_AGENT,
};
use reqwest::{Client, StatusCode, Url};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::watch;

use crate::config::Settings;
use crate::progress::Progress;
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
}

struct Probe {
    total: Option<u64>,
    ranges: bool,
    etag: Option<String>,
    last_modified: Option<String>,
    filename: Option<String>,
}

pub async fn download(
    url: Url,
    target: Target,
    settings: Settings,
    options: Options,
) -> Result<()> {
    let started = Instant::now();
    let client = build_client(&settings, options.insecure)?;
    let probe = probe(&client, &url).await?;
    let output = resolve_output(&target, &url, probe.filename.as_deref())?;

    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("creating directory {}", parent.display()))?;
        }
    }
    let state_path = state::state_path_for(&output);

    if probe.total == Some(0) {
        tokio::fs::File::create(&output)
            .await
            .with_context(|| format!("creating {}", output.display()))?;
        let _ = std::fs::remove_file(&state_path);
        if !options.quiet {
            println!("Saved {} (empty file)", output.display());
        }
        return Ok(());
    }

    match probe.total {
        Some(total) if probe.ranges => {
            parallel_download(
                &client,
                &url,
                &output,
                &state_path,
                total,
                &probe,
                &settings,
                &options,
            )
            .await?;
        }
        _ => {
            let _ = std::fs::remove_file(&state_path);
            single_download(&client, &url, &output, probe.total, &options).await?;
        }
    }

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

fn build_client(settings: &Settings, insecure: bool) -> Result<Client> {
    let mut headers = HeaderMap::new();
    headers.insert(
        USER_AGENT,
        HeaderValue::from_str(&settings.user_agent).context("invalid user agent")?,
    );
    // Ranges are byte ranges of the encoded body. Never let a server compress it.
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    for (name, value) in &settings.headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .with_context(|| format!("invalid header name `{name}`"))?;
        let value = HeaderValue::from_str(value)
            .with_context(|| format!("invalid value for header `{name}`"))?;
        headers.insert(name, value);
    }

    let mut builder = Client::builder()
        .connect_timeout(settings.connect_timeout)
        .read_timeout(settings.read_timeout)
        .default_headers(headers)
        .redirect(reqwest::redirect::Policy::limited(10));
    if insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }
    builder.build().context("building HTTP client")
}

async fn probe(client: &Client, url: &Url) -> Result<Probe> {
    let response = client
        .get(url.clone())
        .header(RANGE, "bytes=0-0")
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    let status = response.status();
    let headers = response.headers().clone();
    let etag = header_string(&headers, "etag");
    let last_modified = header_string(&headers, "last-modified");
    let filename = headers
        .get(CONTENT_DISPOSITION)
        .and_then(|value| value.to_str().ok())
        .and_then(extract_filename);

    if status == StatusCode::PARTIAL_CONTENT {
        let total = headers
            .get(CONTENT_RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_content_range_total);
        drop(response);
        return Ok(Probe {
            total,
            ranges: true,
            etag,
            last_modified,
            filename,
        });
    }

    if status == StatusCode::RANGE_NOT_SATISFIABLE {
        let total = headers
            .get(CONTENT_RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_content_range_total);
        if total == Some(0) {
            drop(response);
            return Ok(Probe {
                total,
                ranges: true,
                etag,
                last_modified,
                filename,
            });
        }
        drop(response);
        bail!("server refused the range probe (HTTP 416) for {url}");
    }

    if status.is_success() {
        let total = response
            .content_length()
            .or_else(|| header_string(&headers, "content-length").and_then(|v| v.parse().ok()));
        drop(response);
        return Ok(Probe {
            total,
            ranges: false,
            etag,
            last_modified,
            filename,
        });
    }

    let reason = status.canonical_reason().unwrap_or("unexpected status");
    drop(response);
    bail!("server returned HTTP {status} ({reason}) for {url}");
}

#[allow(clippy::too_many_arguments)]
async fn parallel_download(
    client: &Client,
    url: &Url,
    output: &Path,
    state_path: &Path,
    total: u64,
    probe: &Probe,
    settings: &Settings,
    options: &Options,
) -> Result<()> {
    let (chunks, resumed) =
        prepare_chunks(url, output, state_path, total, probe, settings, options)?;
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
                url,
                output.display(),
                HumanBytes(total),
                chunks.len(),
                settings.connections
            );
        }
    }

    if already >= total {
        let _ = std::fs::remove_file(state_path);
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
        chunks.clone(),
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
                        if let Err(error) = saver.save() {
                            eprintln!("warning: failed to save resume state: {error:#}");
                        }
                    }
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
            if let Err(error) = saver.save() {
                eprintln!("warning: failed to save resume state: {error:#}");
            }
        })
    };

    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..chunks.len() {
        if chunks[index].downloaded.load(Ordering::Relaxed) >= chunks[index].len() {
            continue;
        }
        let client = client.clone();
        let url = url.clone();
        let path = output.to_path_buf();
        let settings = settings.clone();
        let progress = progress.clone();
        let chunks = chunks.clone();
        tasks.spawn(async move {
            download_chunk(
                &client,
                &url,
                &path,
                &chunks[index],
                index,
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
    saver.remove();
    Ok(())
}

fn prepare_chunks(
    url: &Url,
    output: &Path,
    state_path: &Path,
    total: u64,
    probe: &Probe,
    settings: &Settings,
    options: &Options,
) -> Result<(Vec<Chunk>, bool)> {
    if options.resume {
        if let Some(saved) = state::load_state(state_path) {
            let compatible = saved.is_compatible(
                url.as_str(),
                total,
                probe.etag.as_deref(),
                probe.last_modified.as_deref(),
            );
            if compatible && saved.chunks_valid(total) && output.exists() {
                ensure_file_len(output, total)?;
                return Ok((saved.to_chunks(), true));
            }
        }
    }

    let _ = std::fs::remove_file(state_path);
    let chunk_count = effective_chunks(total, settings);
    let chunks = split_chunks(total, chunk_count);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(output)
        .with_context(|| format!("opening {} for writing", output.display()))?;
    file.set_len(total)
        .with_context(|| format!("allocating {total} bytes for {}", output.display()))?;
    drop(file);
    Ok((chunks, false))
}

fn ensure_file_len(path: &Path, total: u64) -> Result<()> {
    let metadata =
        std::fs::metadata(path).with_context(|| format!("statting {}", path.display()))?;
    if metadata.len() != total {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .with_context(|| format!("opening {} for writing", path.display()))?;
        file.set_len(total)
            .with_context(|| format!("resizing {}", path.display()))?;
    }
    Ok(())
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

async fn download_chunk(
    client: &Client,
    url: &Url,
    path: &Path,
    chunk: &Chunk,
    index: usize,
    settings: &Settings,
    progress: &Progress,
) -> Result<()> {
    let mut position = chunk.start + chunk.downloaded.load(Ordering::Relaxed);
    let end = chunk.end;
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .await
        .with_context(|| format!("opening {} for chunk {index}", path.display()))?;
    let mut attempt = 0u32;

    while position <= end {
        if attempt > 0 {
            tokio::time::sleep(retry_delay(attempt)).await;
        }
        let range = format!("bytes={position}-{end}");
        let attempt_result: Result<()> = async {
            let response = client
                .get(url.clone())
                .header(RANGE, range.clone())
                .send()
                .await?;
            let status = response.status();
            if status != StatusCode::PARTIAL_CONTENT {
                bail!("unexpected HTTP {status} for range {range}");
            }
            if let Some(value) = response.headers().get(CONTENT_RANGE) {
                if let Some(start) = value.to_str().ok().and_then(parse_content_range_start) {
                    if start != position {
                        bail!("server sent range starting at {start}, expected {position}");
                    }
                }
            }

            file.seek(tokio::io::SeekFrom::Start(position)).await?;
            let mut stream = response.bytes_stream();
            while let Some(piece) = stream.next().await {
                let bytes = piece.context("reading response body")?;
                if bytes.is_empty() {
                    continue;
                }
                let remaining = (end - position + 1) as usize;
                let take = bytes.len().min(remaining);
                file.write_all(&bytes[..take]).await?;
                position += take as u64;
                chunk
                    .downloaded
                    .store(position - chunk.start, Ordering::Relaxed);
                progress.inc(index, take as u64);
                if take < bytes.len() || position > end {
                    break;
                }
            }
            Ok(())
        }
        .await;

        match attempt_result {
            Ok(()) => {
                if position > end {
                    break;
                }
                attempt += 1;
                if attempt > settings.max_retries {
                    bail!("chunk {index} ended early at {position} of {}", end + 1);
                }
                progress.log(&format!(
                    "chunk {index}: connection ended early, retrying ({attempt}/{})",
                    settings.max_retries
                ));
            }
            Err(error) => {
                attempt += 1;
                if attempt > settings.max_retries {
                    return Err(error).context(format!(
                        "chunk {index} failed after {} attempts",
                        settings.max_retries
                    ));
                }
                progress.log(&format!(
                    "chunk {index}: {error:#}; retrying ({attempt}/{})",
                    settings.max_retries
                ));
            }
        }
    }

    file.flush().await?;
    Ok(())
}

fn retry_delay(attempt: u32) -> Duration {
    let exponent = attempt.saturating_sub(1).min(5);
    Duration::from_millis(500 * (1u64 << exponent))
}

async fn single_download(
    client: &Client,
    url: &Url,
    output: &Path,
    total: Option<u64>,
    options: &Options,
) -> Result<()> {
    let response = client
        .get(url.clone())
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    let status = response.status();
    if !status.is_success() {
        bail!("server returned HTTP {status} for {url}");
    }
    let total = total.or_else(|| response.content_length());

    if !options.quiet {
        println!(
            "Downloading {} -> {} ({}, single connection; server does not support ranges)",
            url,
            output.display(),
            total
                .map(|size| HumanBytes(size).to_string())
                .unwrap_or_else(|| "unknown size".to_string())
        );
    }

    let mut file = tokio::fs::File::create(output)
        .await
        .with_context(|| format!("creating {}", output.display()))?;
    let progress = Progress::new(total, &[], false, options.quiet);
    let mut stream = response.bytes_stream();
    while let Some(piece) = stream.next().await {
        let bytes = piece.context("reading response body")?;
        if bytes.is_empty() {
            continue;
        }
        file.write_all(&bytes).await?;
        progress.inc(0, bytes.len() as u64);
    }
    file.flush().await?;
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
    let cleaned = cleaned.trim().trim_matches('.').trim();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "download".to_string()
    } else {
        cleaned.to_string()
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

fn parse_content_range_start(value: &str) -> Option<u64> {
    let value = value.trim().strip_prefix("bytes")?.trim_start();
    let (range, _) = value.split_once('/')?;
    let (start, _) = range.split_once('-')?;
    start.trim().parse().ok()
}

fn parse_content_range_total(value: &str) -> Option<u64> {
    let value = value.trim().strip_prefix("bytes")?.trim_start();
    let (_, total) = value.split_once('/')?;
    let total = total.trim();
    if total == "*" {
        None
    } else {
        total.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::{sanitize_filename, split_chunks};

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
    }
}
