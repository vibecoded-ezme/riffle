use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::Compression;
use sha2::{Digest, Sha256};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("riffle-test-{}-{label}-{id}", std::process::id()));
        fs::create_dir_all(&path).expect("create temporary test directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

type Handler = dyn Fn(&str, &HashMap<String, String>) -> Vec<u8> + Send + Sync;

struct TestServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl TestServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &HashMap<String, String>) -> Vec<u8> + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let addr = listener.local_addr().expect("test server address");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handler: Arc<Handler> = Arc::new(handler);
        let thread = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        handle_connection(&mut stream, handler.as_ref());
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn handle_connection(stream: &mut TcpStream, handler: &Handler) {
    let _ = stream.set_nonblocking(false);
    let mut request = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                request.extend_from_slice(&buffer[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
                if request.len() > 64 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&request);
    let mut lines = text.split("\r\n");
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let _method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/").to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let response = handler(&target, &headers);
    let _ = stream.write_all(&response);
    let _ = stream.flush();
}

fn http_response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        response.push_str(name);
        response.push_str(": ");
        response.push_str(value);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    let mut bytes = response.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

fn range_response(data: &[u8], etag: &str, range: Option<&str>) -> Vec<u8> {
    range_response_encoded(data, etag, range, None)
}

fn range_response_encoded(
    data: &[u8],
    etag: &str,
    range: Option<&str>,
    encoding: Option<&str>,
) -> Vec<u8> {
    let total = data.len();
    if let Some(spec) = range.and_then(|value| value.strip_prefix("bytes=")) {
        let (start_text, end_text) = spec.split_once('-').unwrap_or((spec, ""));
        let start = start_text.parse::<usize>().unwrap_or(0);
        if start >= total {
            let unsatisfied = format!("bytes */{total}");
            return http_response(
                "416 Range Not Satisfiable",
                &[("Content-Range", &unsatisfied)],
                b"",
            );
        }
        let end = end_text
            .parse::<usize>()
            .unwrap_or(total - 1)
            .min(total - 1);
        let content_range = format!("bytes {start}-{end}/{total}");
        let mut headers = vec![
            ("Accept-Ranges", "bytes"),
            ("ETag", etag),
            ("Content-Range", content_range.as_str()),
        ];
        if let Some(encoding) = encoding {
            headers.push(("Content-Encoding", encoding));
        }
        return http_response("206 Partial Content", &headers, &data[start..=end]);
    }
    let mut headers = vec![("Accept-Ranges", "bytes"), ("ETag", etag)];
    if let Some(encoding) = encoding {
        headers.push(("Content-Encoding", encoding));
    }
    http_response("200 OK", &headers, data)
}

fn deflate_bytes(data: &[u8], raw: bool) -> Vec<u8> {
    if raw {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).expect("encode raw deflate data");
        encoder.finish().expect("finish raw deflate stream")
    } else {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).expect("encode zlib data");
        encoder.finish().expect("finish zlib stream")
    }
}

fn riffle_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_riffle"));
    command.args(["--no-config", "--allow-private", "--quiet"]);
    command
}

fn assert_success(output: Output) {
    assert!(
        output.status.success(),
        "riffle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn state_path_for(output: &Path) -> PathBuf {
    let mut path = output.as_os_str().to_os_string();
    path.push(".riffle.json");
    PathBuf::from(path)
}

fn write_private(path: &Path, data: &[u8]) {
    fs::write(path, data).expect("write state file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .expect("set state file permissions");
    }
}

#[test]
fn force_discards_compatible_resume_state() {
    let temp = TempDir::new("force");
    let data = b"new-content".to_vec();
    let expected = data.clone();
    let server = TestServer::start(move |_, headers| {
        range_response(&data, "\"v1\"", headers.get("range").map(String::as_str))
    });
    let url = server.url("/file.bin");
    let output_path = temp.path().join("out.bin");
    fs::write(&output_path, b"old-content").expect("write old output");
    let state_path = state_path_for(&output_path);
    let state = serde_json::json!({
        "version": 3,
        "url_hash": sha256_hex(url.as_bytes()),
        "total_size": 11,
        "etag": "\"v1\"",
        "last_modified": null,
        "content_encoding": null,
        "chunks": [{"start": 0, "end": 10, "downloaded": 11}],
    });
    write_private(
        &state_path,
        &serde_json::to_vec(&state).expect("state json"),
    );

    let result = riffle_command()
        .arg("--force")
        .arg("-o")
        .arg(&output_path)
        .arg(&url)
        .output()
        .expect("run riffle");
    assert_success(result);
    assert_eq!(fs::read(&output_path).expect("read output"), expected);
    assert!(!state_path.exists());
}

#[test]
fn no_resume_leaves_state_file_untouched() {
    let temp = TempDir::new("no-resume");
    let data = b"hello world".to_vec();
    let expected = data.clone();
    let server = TestServer::start(move |_, headers| {
        range_response(&data, "\"v1\"", headers.get("range").map(String::as_str))
    });
    let url = server.url("/file.bin");
    let output_path = temp.path().join("out.bin");
    let state_path = state_path_for(&output_path);
    write_private(&state_path, b"do-not-touch");

    let result = riffle_command()
        .arg("--no-resume")
        .arg("-o")
        .arg(&output_path)
        .arg(&url)
        .output()
        .expect("run riffle");
    assert_success(result);
    assert_eq!(fs::read(&output_path).expect("read output"), expected);
    assert_eq!(fs::read(&state_path).expect("read state"), b"do-not-touch");
}

#[test]
fn zero_length_download_verifies_sha256_and_ignores_416_encoding() {
    let temp = TempDir::new("empty");
    let server = TestServer::start(|_, _| {
        http_response(
            "416 Range Not Satisfiable",
            &[("Content-Range", "bytes */0"), ("Content-Encoding", "gzip")],
            b"",
        )
    });
    let url = server.url("/empty.bin");
    let empty_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    let good = temp.path().join("good.bin");
    let result = riffle_command()
        .arg("--sha256")
        .arg(empty_sha256)
        .arg("-o")
        .arg(&good)
        .arg(&url)
        .output()
        .expect("run riffle");
    assert_success(result);
    assert_eq!(fs::read(&good).expect("read output"), b"");
    assert!(!state_path_for(&good).exists());

    let bad = temp.path().join("bad.bin");
    let bad_hash = "0".repeat(64);
    let result = riffle_command()
        .arg("--sha256")
        .arg(&bad_hash)
        .arg("-o")
        .arg(&bad)
        .arg(&url)
        .output()
        .expect("run riffle");
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("SHA-256 mismatch"));
    assert!(!bad.exists());
    assert!(!state_path_for(&bad).exists());
}

#[test]
fn compressed_download_decompresses_with_long_output_name() {
    let temp = TempDir::new("gzip");
    let plain = b"hello compressed world\n".repeat(64);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&plain).expect("encode gzip data");
    let encoded = encoder.finish().expect("finish gzip stream");
    let server_encoded = encoded.clone();
    let server = TestServer::start(move |_, headers| {
        range_response_encoded(
            &server_encoded,
            "\"gz\"",
            headers.get("range").map(String::as_str),
            Some("gzip"),
        )
    });
    let url = server.url("/data.txt.gz");
    let filename = format!("{}.bin", "a".repeat(196));
    assert_eq!(filename.len(), 200);
    let output_path = temp.path().join(&filename);

    let result = riffle_command()
        .arg("-o")
        .arg(&output_path)
        .arg(&url)
        .output()
        .expect("run riffle");
    assert_success(result);
    assert_eq!(fs::read(&output_path).expect("read output"), plain);
    assert!(!state_path_for(&output_path).exists());
    let entries: Vec<_> = fs::read_dir(temp.path())
        .expect("read temp directory")
        .map(|entry| entry.expect("directory entry").file_name())
        .collect();
    assert_eq!(entries.len(), 1, "unexpected leftover files: {entries:?}");
    assert_eq!(entries[0].to_string_lossy(), filename.as_str());
}

#[test]
fn deflate_download_handles_zlib_and_raw_framing() {
    let temp = TempDir::new("deflate");
    let plain = b"deflate content\n".repeat(32);
    for (label, raw) in [("zlib", false), ("raw", true)] {
        let encoded = deflate_bytes(&plain, raw);
        let expected = plain.clone();
        let server_encoded = encoded.clone();
        let server = TestServer::start(move |_, headers| {
            range_response_encoded(
                &server_encoded,
                "\"df\"",
                headers.get("range").map(String::as_str),
                Some("deflate"),
            )
        });
        let url = server.url("/data.txt");
        let output_path = temp.path().join(format!("{label}.bin"));

        let result = riffle_command()
            .arg("-o")
            .arg(&output_path)
            .arg(&url)
            .output()
            .expect("run riffle");
        assert_success(result);
        assert_eq!(fs::read(&output_path).expect("read output"), expected);
    }
}

#[test]
fn follows_redirect_while_preserving_range_requests() {
    let temp = TempDir::new("redirect");
    let data = b"redirected content".to_vec();
    let expected = data.clone();
    let server = TestServer::start(move |target, headers| {
        if target == "/redirect" {
            return http_response("302 Found", &[("Location", "/file.bin")], b"");
        }
        range_response(&data, "\"r1\"", headers.get("range").map(String::as_str))
    });
    let url = server.url("/redirect");
    let output_path = temp.path().join("out.bin");

    let result = riffle_command()
        .arg("-o")
        .arg(&output_path)
        .arg(&url)
        .output()
        .expect("run riffle");
    assert_success(result);
    assert_eq!(fs::read(&output_path).expect("read output"), expected);
}

#[test]
fn ignores_proxy_environment_variables() {
    let temp = TempDir::new("proxy");
    let data = b"direct content".to_vec();
    let expected = data.clone();
    let server = TestServer::start(move |_, headers| {
        range_response(&data, "\"p1\"", headers.get("range").map(String::as_str))
    });
    let url = server.url("/file.bin");
    let output_path = temp.path().join("out.bin");
    let config_path = temp.path().join("config.toml");
    fs::write(&config_path, "max_retries = 0\n").expect("write test config");

    let result = Command::new(env!("CARGO_BIN_EXE_riffle"))
        .arg("--config")
        .arg(&config_path)
        .args(["--allow-private", "--quiet", "-o"])
        .arg(&output_path)
        .arg(&url)
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("http_proxy", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("https_proxy", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .env("all_proxy", "http://127.0.0.1:1")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .expect("run riffle");
    assert_success(result);
    assert_eq!(fs::read(&output_path).expect("read output"), expected);
}

#[cfg(unix)]
#[test]
fn rejects_symlink_and_hardlink_outputs() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("links");
    let data = b"payload".to_vec();
    let server = TestServer::start(move |_, headers| {
        range_response(&data, "\"v1\"", headers.get("range").map(String::as_str))
    });
    let url = server.url("/file.bin");
    let target = temp.path().join("target");
    fs::write(&target, b"secret").expect("write target");

    let symlink_path = temp.path().join("symlink");
    symlink(&target, &symlink_path).expect("create symlink");
    let result = riffle_command()
        .arg("--force")
        .arg("-o")
        .arg(&symlink_path)
        .arg(&url)
        .output()
        .expect("run riffle");
    assert!(!result.status.success());
    assert_eq!(fs::read(&target).expect("read target"), b"secret");

    let hardlink_path = temp.path().join("hardlink");
    fs::hard_link(&target, &hardlink_path).expect("create hard link");
    let result = riffle_command()
        .arg("--force")
        .arg("-o")
        .arg(&hardlink_path)
        .arg(&url)
        .output()
        .expect("run riffle");
    assert!(!result.status.success());
    assert_eq!(fs::read(&target).expect("read target"), b"secret");
}

#[test]
fn sensitive_headers_are_not_resent_after_cross_origin_redirect() {
    let temp = TempDir::new("leak");
    let data = b"cross origin payload".to_vec();
    let expected = data.clone();
    let b_saw_auth = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&b_saw_auth);
    let server_b = TestServer::start(move |_, headers| {
        if headers.contains_key("authorization") {
            flag.store(true, Ordering::Relaxed);
        }
        range_response(&data, "\"v1\"", headers.get("range").map(String::as_str))
    });
    let location = format!("http://{}/file.bin", server_b.addr);
    let server_a = TestServer::start(move |target, _| {
        if target == "/redirect" {
            return http_response("302 Found", &[("Location", location.as_str())], b"");
        }
        http_response("404 Not Found", &[], b"")
    });
    let url = server_a.url("/redirect");
    let output_path = temp.path().join("out.bin");

    let result = riffle_command()
        .arg("-H")
        .arg("Authorization: Bearer sekrit")
        .arg("-o")
        .arg(&output_path)
        .arg(&url)
        .output()
        .expect("run riffle");
    assert_success(result);
    assert_eq!(fs::read(&output_path).expect("read output"), expected);
    assert!(
        !b_saw_auth.load(Ordering::Relaxed),
        "Authorization header leaked to the cross-origin redirect target"
    );
}

#[test]
fn failed_non_resumable_download_removes_partial_output() {
    let temp = TempDir::new("partial");
    let truncated =
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 100\r\n\r\nshort".to_vec();
    let broken = TestServer::start(move |_, _| truncated.clone());
    let config_path = temp.path().join("config.toml");
    fs::write(&config_path, "max_retries = 0\n").expect("write test config");
    let output_path = temp.path().join("out.bin");
    let broken_url = broken.url("/file.bin");

    let result = Command::new(env!("CARGO_BIN_EXE_riffle"))
        .arg("--config")
        .arg(&config_path)
        .args(["--allow-private", "--quiet", "-o"])
        .arg(&output_path)
        .arg(&broken_url)
        .output()
        .expect("run riffle");
    assert!(!result.status.success());
    assert!(
        !output_path.exists(),
        "partial non-resumable output should be removed"
    );
    assert!(!state_path_for(&output_path).exists());

    let data = b"complete content".to_vec();
    let expected = data.clone();
    let working = TestServer::start(move |_, headers| {
        range_response(&data, "\"v1\"", headers.get("range").map(String::as_str))
    });
    let working_url = working.url("/file.bin");
    let result = riffle_command()
        .arg("-o")
        .arg(&output_path)
        .arg(&working_url)
        .output()
        .expect("run riffle");
    assert_success(result);
    assert_eq!(fs::read(&output_path).expect("read output"), expected);
}

#[test]
fn failed_resumable_download_keeps_state_for_retry() {
    let temp = TempDir::new("resume-retry");
    let data = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".repeat(4);
    let expected = data.clone();
    let broken = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&broken);
    let server_data = data.clone();
    let server = TestServer::start(move |_, headers| {
        let range = headers.get("range").map(String::as_str);
        if flag.load(Ordering::Relaxed) && range.is_some_and(|value| value != "bytes=0-0") {
            let (start, end) = range
                .and_then(|value| value.strip_prefix("bytes="))
                .and_then(|value| value.split_once('-'))
                .and_then(|(start, end)| {
                    Some((start.parse::<usize>().ok()?, end.parse::<usize>().ok()?))
                })
                .expect("range");
            let length = end - start + 1;
            let mut response = format!(
                "HTTP/1.1 206 Partial Content\r\nConnection: close\r\nContent-Length: {length}\r\nContent-Range: bytes {start}-{end}/{}\r\nETag: \"r1\"\r\n\r\n",
                server_data.len()
            )
            .into_bytes();
            response.extend_from_slice(&server_data[start..start + 3.min(length)]);
            return response;
        }
        range_response(&server_data, "\"r1\"", range)
    });
    let url = server.url("/file.bin");
    let output_path = temp.path().join("out.bin");
    let state_path = state_path_for(&output_path);
    let config_path = temp.path().join("config.toml");
    fs::write(&config_path, "max_retries = 0\n").expect("write test config");

    let result = Command::new(env!("CARGO_BIN_EXE_riffle"))
        .arg("--config")
        .arg(&config_path)
        .args(["--allow-private", "--quiet", "-o"])
        .arg(&output_path)
        .arg(&url)
        .output()
        .expect("run riffle");
    assert!(!result.status.success());
    assert!(
        output_path.exists(),
        "resumable partial output should remain"
    );
    assert!(state_path.exists(), "resume state should remain");

    broken.store(false, Ordering::Relaxed);
    let result = riffle_command()
        .arg("-o")
        .arg(&output_path)
        .arg(&url)
        .output()
        .expect("run riffle");
    assert_success(result);
    assert_eq!(fs::read(&output_path).expect("read output"), expected);
    assert!(!state_path.exists());
}

#[test]
fn checksum_flags_verify_outputs_and_remove_mismatches() {
    let temp = TempDir::new("checksums");
    let data = b"abc".to_vec();
    let cases = [
        (
            "--sha256",
            "SHA-256",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "--sha1",
            "SHA-1",
            "a9993e364706816aba3e25717850c26c9cd0d89d",
            "0000000000000000000000000000000000000000",
        ),
        (
            "--md5",
            "MD5",
            "900150983cd24fb0d6963f7d28e17f72",
            "00000000000000000000000000000000",
        ),
        ("--crc32", "CRC32", "352441c2", "00000000"),
    ];
    for (index, (flag, label, good, bad)) in cases.into_iter().enumerate() {
        let algorithm = flag.trim_start_matches("--");
        let prefixed_good = format!("{algorithm}:{}", good.to_uppercase());

        let server_data = data.clone();
        let server = TestServer::start(move |_, headers| {
            range_response(
                &server_data,
                "\"hash\"",
                headers.get("range").map(String::as_str),
            )
        });
        let output_path = temp.path().join(format!("good-{index}.bin"));
        let result = riffle_command()
            .arg(flag)
            .arg(&prefixed_good)
            .arg("-o")
            .arg(&output_path)
            .arg(server.url("/file.bin"))
            .output()
            .expect("run riffle");
        assert_success(result);
        assert_eq!(fs::read(&output_path).expect("read output"), data);
        assert!(!state_path_for(&output_path).exists());

        let server_data = data.clone();
        let server = TestServer::start(move |_, headers| {
            range_response(
                &server_data,
                "\"hash\"",
                headers.get("range").map(String::as_str),
            )
        });
        let output_path = temp.path().join(format!("bad-{index}.bin"));
        let result = riffle_command()
            .arg(flag)
            .arg(bad)
            .arg("-o")
            .arg(&output_path)
            .arg(server.url("/file.bin"))
            .output()
            .expect("run riffle");
        assert!(
            !result.status.success(),
            "{label} mismatch unexpectedly succeeded"
        );
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains(&format!("{label} mismatch")),
            "unexpected stderr for {label}: {stderr}"
        );
        assert!(!output_path.exists());
        assert!(!state_path_for(&output_path).exists());
    }
}

#[test]
fn checksum_verifies_decoded_compressed_output() {
    let temp = TempDir::new("checksum-gzip");
    let plain = b"abc".to_vec();
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&plain).expect("encode gzip data");
    let encoded = encoder.finish().expect("finish gzip stream");
    let server_encoded = encoded.clone();
    let server = TestServer::start(move |_, headers| {
        range_response_encoded(
            &server_encoded,
            "\"gz\"",
            headers.get("range").map(String::as_str),
            Some("gzip"),
        )
    });
    let output_path = temp.path().join("out.bin");
    let result = riffle_command()
        .arg("--crc32")
        .arg("crc32:352441c2")
        .arg("-o")
        .arg(&output_path)
        .arg(server.url("/data.gz"))
        .output()
        .expect("run riffle");
    assert_success(result);
    assert_eq!(fs::read(&output_path).expect("read output"), plain);
    assert!(!state_path_for(&output_path).exists());
}

#[test]
fn checksum_options_are_mutually_exclusive_and_single_url() {
    let result = riffle_command()
        .arg("--md5")
        .arg("900150983cd24fb0d6963f7d28e17f72")
        .arg("--sha1")
        .arg("a9993e364706816aba3e25717850c26c9cd0d89d")
        .arg("https://example.com/a")
        .output()
        .expect("run riffle");
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("cannot be combined"));

    let result = riffle_command()
        .arg("--crc32")
        .arg("352441c2")
        .arg("https://example.com/a")
        .arg("https://example.com/b")
        .output()
        .expect("run riffle");
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("single URL"));
}

#[test]
fn hash_flag_infers_algorithm_from_length_and_prefix() {
    let temp = TempDir::new("hash-infer");
    let data = b"abc".to_vec();
    let good_cases = [
        ("352441c2", "CRC32"),
        ("900150983cd24fb0d6963f7d28e17f72", "MD5"),
        ("a9993e364706816aba3e25717850c26c9cd0d89d", "SHA-1"),
        (
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "SHA-256",
        ),
    ];
    for (index, (digest, _label)) in good_cases.into_iter().enumerate() {
        let server_data = data.clone();
        let server = TestServer::start(move |_, headers| {
            range_response(
                &server_data,
                "\"hash\"",
                headers.get("range").map(String::as_str),
            )
        });
        let output_path = temp.path().join(format!("inferred-{index}.bin"));
        let result = riffle_command()
            .arg("--hash")
            .arg(digest)
            .arg("-o")
            .arg(&output_path)
            .arg(server.url("/file.bin"))
            .output()
            .expect("run riffle");
        assert_success(result);
        assert_eq!(fs::read(&output_path).expect("read output"), data);
    }

    // Prefixes select the algorithm explicitly, including case and aliases.
    let prefixed_cases = [
        "CRC32:352441C2",
        "md5:900150983CD24FB0D6963F7D28E17F72",
        "SHA-1:A9993E364706816ABA3E25717850C26C9CD0D89D",
        "sha-256:BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
    ];
    for (index, digest) in prefixed_cases.into_iter().enumerate() {
        let server_data = data.clone();
        let server = TestServer::start(move |_, headers| {
            range_response(
                &server_data,
                "\"hash\"",
                headers.get("range").map(String::as_str),
            )
        });
        let output_path = temp.path().join(format!("prefixed-{index}.bin"));
        let result = riffle_command()
            .arg("--hash")
            .arg(digest)
            .arg("-o")
            .arg(&output_path)
            .arg(server.url("/file.bin"))
            .output()
            .expect("run riffle");
        assert_success(result);
        assert_eq!(fs::read(&output_path).expect("read output"), data);
    }

    // Length inference with the wrong digest still fails and removes output.
    let server_data = data.clone();
    let server = TestServer::start(move |_, headers| {
        range_response(
            &server_data,
            "\"hash\"",
            headers.get("range").map(String::as_str),
        )
    });
    let output_path = temp.path().join("bad.bin");
    let result = riffle_command()
        .arg("--hash")
        .arg("00000000")
        .arg("-o")
        .arg(&output_path)
        .arg(server.url("/file.bin"))
        .output()
        .expect("run riffle");
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("CRC32 mismatch"));
    assert!(!output_path.exists());
    assert!(!state_path_for(&output_path).exists());

    // Malformed inputs and flag conflicts are rejected before downloading.
    for value in ["foo:352441c2", "1234", "md5:352441c2"] {
        let result = riffle_command()
            .arg("--hash")
            .arg(value)
            .arg("https://example.com/a")
            .output()
            .expect("run riffle");
        assert!(!result.status.success(), "{value} unexpectedly accepted");
    }
    let result = riffle_command()
        .arg("--hash")
        .arg("352441c2")
        .arg("--md5")
        .arg("352441c2")
        .arg("https://example.com/a")
        .output()
        .expect("run riffle");
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("cannot be combined"));
}

#[test]
fn help_flags_show_regular_and_extended_help() {
    let regular = riffle_command()
        .arg("--help")
        .output()
        .expect("run riffle --help");
    assert_success(regular.clone());
    let regular_text = String::from_utf8_lossy(&regular.stdout);
    assert!(regular_text.starts_with(&format!(
        "Riffle {} - Download files in parallel byte ranges",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(regular_text.contains("Options:"));
    assert!(regular_text.contains("--connections <N>"));
    assert!(regular_text.contains("--hash <HEX>"));
    assert!(regular_text.contains("-h, --help"));
    assert!(regular_text.contains("-h2, --help2"));
    assert!(regular_text.contains("-V, --version"));
    assert!(!regular_text.contains("Extra Options:"));
    assert!(!regular_text.contains("--insecure"));

    let short_help = riffle_command().arg("-h").output().expect("run riffle -h");
    assert_success(short_help.clone());
    assert_eq!(short_help.stdout, regular.stdout);

    let extended = riffle_command()
        .arg("--help2")
        .output()
        .expect("run riffle --help2");
    assert_success(extended.clone());
    let extended_text = String::from_utf8_lossy(&extended.stdout);
    assert!(extended_text.starts_with(&format!(
        "Riffle {} - Download files in parallel byte ranges",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(extended_text.contains("Extra Options:"));
    assert!(extended_text.contains("-H, --header <HEADER>"));
    assert!(extended_text.contains("--insecure"));
    assert!(extended_text.contains("--sha256 <HEX>"));
    assert!(extended_text.contains("--allow-private"));
    assert!(extended_text.contains("-h2, --help2"));
    assert!(extended_text.contains("The config file defaults to"));
    assert!(!extended_text.contains("--connections <N>"));

    let short_extended = riffle_command()
        .arg("-h2")
        .output()
        .expect("run riffle -h2");
    assert_success(short_extended.clone());
    assert_eq!(short_extended.stdout, extended.stdout);

    let clustered_extended = Command::new(env!("CARGO_BIN_EXE_riffle"))
        .arg("-qh2")
        .output()
        .expect("run riffle -qh2");
    assert_success(clustered_extended.clone());
    assert_eq!(clustered_extended.stdout, extended.stdout);
}

#[test]
fn max_size_applies_to_decoded_size_of_compressed_files() {
    let temp = TempDir::new("max-size-gzip");
    let mut plain = Vec::with_capacity(200_000);
    let mut state = 0x1234_5678u32;
    for _ in 0..200_000 {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        plain.push(state as u8);
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&plain).expect("encode gzip data");
    let encoded = encoder.finish().expect("finish gzip stream");
    assert!(encoded.len() > plain.len(), "test data should expand");
    let server_encoded = encoded.clone();
    let server = TestServer::start(move |_, headers| {
        range_response_encoded(
            &server_encoded,
            "\"gz\"",
            headers.get("range").map(String::as_str),
            Some("gzip"),
        )
    });
    let output_path = temp.path().join("out.bin");
    let result = riffle_command()
        .arg("--max-size")
        .arg(plain.len().to_string())
        .arg("-o")
        .arg(&output_path)
        .arg(server.url("/data.gz"))
        .output()
        .expect("run riffle");
    assert_success(result);
    assert_eq!(fs::read(&output_path).expect("read output"), plain);
}

#[test]
fn show_config_validates_overrides_and_headers() {
    let invalid_hash = riffle_command()
        .args(["--hash", "nothex", "--show-config", "https://example.com/a"])
        .output()
        .expect("run riffle --show-config");
    assert!(!invalid_hash.status.success());

    let invalid_encoding = riffle_command()
        .args([
            "--accept-encoding",
            "gzip\n",
            "--show-config",
            "https://example.com/a",
        ])
        .output()
        .expect("run riffle --show-config");
    assert!(!invalid_encoding.status.success());

    let user_agent_header = riffle_command()
        .args([
            "-H",
            "User-Agent: custom",
            "--show-config",
            "https://example.com/a",
        ])
        .output()
        .expect("run riffle --show-config");
    assert!(!user_agent_header.status.success());
    assert!(String::from_utf8_lossy(&user_agent_header.stderr).contains("managed by riffle"));
}

#[test]
fn config_parse_error_does_not_echo_secret_values() {
    let temp = TempDir::new("config-secret");
    let config_path = temp.path().join("config.toml");
    fs::write(
        &config_path,
        "[domains.\"example.com\"]\nheaders = { Authorization = \"Bearer supersecret\" \n",
    )
    .expect("write bad config");
    let result = Command::new(env!("CARGO_BIN_EXE_riffle"))
        .arg("--config")
        .arg(&config_path)
        .args(["--quiet", "--show-config", "https://example.com/a"])
        .output()
        .expect("run riffle");
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("parsing config"),
        "unexpected error: {stderr}"
    );
    assert!(!stderr.contains("supersecret"), "secret leaked: {stderr}");
    assert!(!stderr.contains("Bearer"), "secret leaked: {stderr}");
}

#[cfg(target_os = "linux")]
#[test]
fn empty_config_sources_are_ignored() {
    let temp = TempDir::new("empty-config");
    for args in [vec!["--show-config"], vec!["--config", "", "--show-config"]] {
        let result = Command::new(env!("CARGO_BIN_EXE_riffle"))
            .env("XDG_CONFIG_HOME", temp.path())
            .env("RIFFLE_CONFIG", "")
            .args(["--quiet"])
            .args(&args)
            .arg("https://example.com/a")
            .output()
            .expect("run riffle");
        assert_success(result.clone());
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(
            stdout.contains("# config: (not found; built-in defaults)"),
            "unexpected stdout: {stdout}"
        );
    }
}

#[test]
fn quiet_show_config_suppresses_connection_cap_note() {
    let result = riffle_command()
        .args(["--show-config", "-n", "999", "https://example.com/a"])
        .output()
        .expect("run riffle --show-config");
    assert_success(result.clone());
    assert!(
        result.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        stdout.contains("connections = 16"),
        "unexpected stdout: {stdout}"
    );
}
