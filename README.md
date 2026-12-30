# riffle

A small Rust downloader that fetches a file in parallel byte ranges, similar to
[axel](https://github.com/axel-download-accelerator/axel). The server is asked
for `Range: bytes=start-end` chunks, so the first half can be fetched by one
connection while other connections fetch the remaining parts. The number of
chunks is arbitrary, and can be configured per domain.

## Features

- Arbitrary number of parallel range requests, written directly at their file
  offsets (no shared seek position, no reassembly buffer).
- Probes with `Range: bytes=0-0` to detect range support and the exact size.
- Per-domain connection limits / defaults via a TOML config file, with
  case-insensitive `*` / `?` glob patterns.
- Per-domain headers and user agent (Referer, Cookie, Authorization, ...).
- Retries with exponential backoff for failed or truncated chunks and for
  single-connection downloads, including `Retry-After` handling for retryable
  429/5xx responses. Ctrl-C stops the transfer with exit status 130; parallel
  downloads save resume state before exiting unless `--no-resume` is given.
- HTTP correctness checks: validates `206` responses and `Content-Range`
  start/end/total values, verifies `Content-Length`, rejects unsafe
  `Content-Encoding` / `multipart/byteranges` responses, and uses `If-Range`
  (strong ETag or Last-Modified) to avoid mixing two versions of a file.
  If the resource changes mid-download, it re-probes and restarts once.
- Resume support: an `<output>.riffle.json` state file records progress, so a
  killed download continues where it stopped (very long output names use a
  short hashed `.riffle-*.riffle.json` name in the same directory). Files are
  preallocated with `set_len`, and chunks are validated with ETag /
  Last-Modified.
- Falls back to a normal single-connection stream when the server does not
  support byte ranges or does not send a Content-Length.
- Resolves filenames from `Content-Disposition` (including RFC 5987
  `filename*`) or the URL path.
- Shows an overall progress bar, ETA and speed; `--verbose` adds one bar per
  chunk when a download is split into multiple chunks.
- HTTP/1.1 and HTTP/2 via ALPN negotiation, plus optional HTTP/3 (`--features
  http3`, `--http-version 3`).
- Compressed transfers: `gzip`, `deflate`, `br` and `zstd` are accepted by
  default. Ranges still refer to the encoded representation, so chunks are
  reassembled in order and decompressed after the transfer. Zlib and zstd use
  their C implementations; brotli uses the Rust crate.
- Rust TLS (`rustls` with `aws-lc-rs`), no OpenSSL, so the same code builds
  for glibc and musl targets. On Android/Termux, certificates are loaded from
  the system CA store (`SSL_CERT_FILE`/`SSL_CERT_DIR`, the Termux
  `ca-certificates` bundle, or the Android system CA directory).
- Refuses to overwrite existing files unless the download can be resumed or
  `--force` is given.
- Checks file sizes against `max_file_size` (including the final decoded size
  of compressed transfers) and available disk space, verifies `Content-Length`,
  and supports optional `--hash`, `--sha256`, `--sha1`, `--md5` and `--crc32`
  checksum verification.
- Uses a lock and stable file identity to prevent two writers or a replaced
  output path from corrupting the result. On Unix and Windows it rejects
  non-regular files, symlinks/reparse points, files with multiple hard links
  and files not owned by the current user. Newly created output files use mode
  `0600` on Unix; overwriting an existing file keeps its existing mode as far
  as the OS allows (decompression explicitly clears setuid, setgid and sticky
  bits).
- Manually follows redirects with a 10-hop limit, strips sensitive headers on
  cross-origin redirects (including follow-up range and retry requests after a
  redirected probe), refuses HTTPS-to-HTTP downgrades, and blocks
  loopback/private/reserved addresses for IP literals and resolved hostnames
  unless `--allow-private` is set. System proxy environment variables are
  ignored so every connection is subject to that filter.
- Redacts credentials and sensitive headers in `--show-config` output.
- Linux, Android/Termux, Windows and macOS on 64-bit targets.

## Install

A C compiler (`cc`, or `clang` for cross builds) and CMake are needed to
build the bundled zlib, zstd and aws-lc sources. On Termux, install the CA
bundle (`pkg install ca-certificates`) for HTTPS downloads.

```sh
cargo install --locked --path .
# installs riffle into ~/.cargo/bin
```

HTTP/3 support is opt-in because reqwest currently requires an unstable cfg:

```sh
cargo install --locked --path . --features http3
```

Or build without installing:

```sh
cargo build --release
# binary: target/release/riffle
```

Static musl build (statically linked against musl, with bundled C zlib/zstd,
aws-lc and no OpenSSL dependency):

```sh
rustup target add x86_64-unknown-linux-musl
RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=static -C link-arg=-no-pie" \
  CC_x86_64_unknown_linux_musl=musl-gcc \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
  cargo build --release --target x86_64-unknown-linux-musl
```

The linker may be called `musl-gcc` or `x86_64-linux-musl-gcc` depending on
the distribution; set `CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER`
accordingly. A clang-based `musl-clang` wrapper also works; point the bundled C
sources at clang's resource headers when using it:

```sh
CFLAGS_x86_64_unknown_linux_musl="-isystem $(clang -print-resource-dir)/include"
```

The resulting binary is a static ELF and runs on glibc systems too.

HTTP/3 builds normally get `--cfg reqwest_unstable` from `.cargo/config.toml`.
Setting `RUSTFLAGS` in the environment replaces those flags, so for an HTTP/3
build with `RUSTFLAGS` set, include `--cfg reqwest_unstable` in `RUSTFLAGS`
and pass `--features http3`, for example:

```sh
RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=static -C link-arg=-no-pie --cfg reqwest_unstable" \
  CC_x86_64_unknown_linux_musl=musl-clang \
  CFLAGS_x86_64_unknown_linux_musl="-isystem $(clang -print-resource-dir)/include" \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-clang \
  cargo build --release --target x86_64-unknown-linux-musl --features http3
```

## Usage

```sh
riffle https://example.com/big.iso
riffle -n 8 https://example.com/big.iso
riffle -o downloads/ https://example.com/a.bin https://example.com/b.bin
riffle -H 'Referer: https://example.com/' https://example.com/file.zip
riffle --hash sha1:2fd4e1c67a2d28fced849ee1bb76e7391b93eb12 https://example.com/file.zip
riffle --show-config https://example.com/big.iso
```

Options:

| Option | Meaning |
| --- | --- |
| `-n, --connections N` | Requested number of chunks/connections |
| `-o, --output PATH` | Output file, or a directory (existing, trailing slash, or multiple URLs) |
| `-c, --config FILE` | Config file instead of the default location |
| `--no-config` | Ignore config files, use built-in defaults |
| `-H, --header 'Name: value'` | Extra request header (repeatable) |
| `-q, --quiet` | No progress, notes or non-fatal warnings |
| `-v, --verbose` | Per-chunk progress bars (when split) and the negotiated HTTP version |
| `--no-resume` | Do not read, write or delete `*.riffle.json` resume state |
| `-f, --force` | Overwrite the output, discard resume state, and start from byte 0 |
| `--hash HEX` | Verify against CRC32, MD5, SHA-1 or SHA-256; algorithm inferred from length or `crc32:`/`md5:`/`sha1:`/`sha256:` prefix (`sha-1:`/`sha-256:` also accepted) |
| `--sha256 HEX` | Verify the finished file against a SHA-256 digest (64 hex chars, optional `sha256:`/`sha-256:` prefix) |
| `--sha1 HEX` | Verify the finished file against a SHA-1 digest (40 hex chars, optional `sha1:`/`sha-1:` prefix) |
| `--md5 HEX` | Verify the finished file against an MD5 digest (32 hex chars, optional `md5:` prefix) |
| `--crc32 HEX` | Verify the finished file against a CRC32 checksum (8 hex chars, optional `crc32:` prefix) |
| `--max-size BYTES` | Refuse final files larger than this many bytes (0 = unlimited) |
| `--min-free-space BYTES` | Free space to leave on the output filesystem (0 = no reserve) |
| `--allow-private` | Allow loopback/private/reserved addresses and redirects |
| `--accept-encoding VALUE` | Override `Accept-Encoding` (`identity` requests no compression) |
| `--http-version VERSION` | auto, 1.1, 2 or 3 (3 needs https and the `http3` feature) |
| `--max-decompression-ratio RATIO` | Maximum decoded/encoded size ratio (0 = unlimited) |
| `--max-download-secs SECONDS` | Abort this URL's download after this long (0 = unlimited) |
| `--insecure` | Accept invalid TLS certificates |
| `--show-config` | Print effective settings and exit (secrets redacted) |
| `-h, --help` | Print regular help |
| `-h2, --help2` | Print extended help (extra options) |

At most one checksum option can be used at a time, and only with a single URL.
Hex digits are case-insensitive; each option also accepts a short algorithm
prefix such as `sha1:` or `crc32:` (`sha-1:` and `sha-256:` are also accepted).
`--hash` determines the algorithm from the prefix when present, otherwise from
the hex length: 8 characters for CRC32, 32 for MD5, 40 for SHA-1 and 64 for
SHA-256.

The requested `-n` is capped by the effective `max_connections`: the matching
domain rule's value if set, otherwise the global value, with a hard limit of 128.
If the file is small, `min_chunk_size` reduces the chunk count further, so
`-n 16` on a 1 KiB file does not create 16 connections.

When the server returns a compressed representation, `Content-Range` offsets
refer to the compressed byte stream. riffle downloads those ranges in parallel,
joins them in order, and then decompresses the completed stream. The selected
coding is pinned for all chunk requests and stored in the resume state. Use
`--accept-encoding identity` for servers that mishandle ranges of compressed
representations. Zlib-wrapped and raw deflate streams are both supported; if the
header is ambiguous, the other framing is tried when decoding fails. Checksum
verification applies to the final decoded file.

## Configuration

Default path: `${XDG_CONFIG_HOME:-~/.config}/riffle/config.toml` on Linux (the
platform config directory returned by `dirs::config_dir`: `~/Library/Application
Support/riffle/config.toml` on macOS and `%APPDATA%\riffle\config.toml` on
Windows). Also honored: `--config FILE` and `RIFFLE_CONFIG`; a leading `~/`
(`~\` on Windows) is expanded, and an empty `--config` or `RIFFLE_CONFIG`
value is ignored. `--no-config` ignores `--config` and `RIFFLE_CONFIG` and uses
the built-in defaults.

Start from [`config.example.toml`](config.example.toml):

```toml
default_connections = 4
max_connections = 16
min_chunk_size = 1048576
max_retries = 5
connect_timeout_secs = 15
read_timeout_secs = 60
max_file_size = 107374182400
min_free_space = 67108864
accept_encoding = "gzip, deflate, br, zstd"
http_version = "auto"
max_decompression_ratio = 1000
max_download_secs = 86400
user_agent = "riffle/0.4.1"

[domains."slow.example.com"]
connections = 2
max_connections = 2

[domains."*.archive.org"]
connections = 8

[domains."files.example.net"]
connections = 10
max_connections = 10
user_agent = "Mozilla/5.0 (compatible; riffle)"
headers = { Referer = "https://example.net/" }
```

Rule precedence: exact host patterns beat wildcard patterns, then the pattern
with the longest literal text wins. `*.example.com` matches subdomains but not
the apex `example.com`; add a separate `example.com` entry for the apex.
Unicode IDN patterns match the punycode form of the host, and a trailing dot in
a pattern is ignored. `connect_timeout_secs` and `read_timeout_secs` set to `0`
disable that timeout.

CLI headers override domain headers with the same name. Missing fields in a
domain rule fall back to the global values. `Host`, `User-Agent`, `Range`,
`If-Range`, `Accept-Encoding`, `Content-Length`, `Transfer-Encoding`,
`Connection`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade`, `Proxy-Connection` and
`Expect` are managed by riffle and are rejected if supplied in the config or
with `-H`; use `user_agent` (global or per domain) to set the user agent.
Domain header names are matched case-insensitively, so duplicate names that
differ only in case are rejected.

## HTTP versions

`--http-version auto` (the default) lets ALPN choose HTTP/2 or HTTP/1.1. Use
`--http-version 1.1` or `2` to force one. HTTP/3 requires `--features http3` at
build time, `--http-version 3` at runtime, and an `https` URL; HTTP/3 is forced
because reqwest does not negotiate it automatically via Alt-Svc.

## How the parallel download works

1. Send `GET` with `Range: bytes=0-0` and the configured `Accept-Encoding`.
2. A `206 Partial Content` response exposes `Content-Range: bytes 0-0/TOTAL`,
   and the file is split into `N` contiguous chunks.
3. Preallocate the output file (`set_len(TOTAL)`) and spawn one task per chunk.
   Each task opens its own file handle, seeks to its chunk start, and requests
   `Range: bytes=position-end`, advancing `position` as bytes arrive. If the
   server supplied a strong validator, requests include `If-Range` so a changed
   resource is never stitched into the old file. Chunk responses must repeat a
   matching validator when the probe supplied one; otherwise the download is
   refused rather than mixing unverified ranges. If the probe supplied no
   strong validator, a warning is printed because `If-Range` is unavailable and
   a mid-download change may go undetected.
4. A background task snapshots each chunk's persisted counter into the state
   file at start, every five seconds when progress changed, and once at the end.
   Counters advance only after buffered bytes are written to the file. A retry
   re-requests only the bytes still missing.
5. On success the state file is deleted. Ctrl-C flushes state before exiting
   (unless `--no-resume` is given).

If the server ignores the range probe (`200 OK`) or sends no length, the
downloader reuses the probe response body and streams with one connection;
failed single-connection transfers are retried from the start (they cannot be
resumed without range support) and their partial output is removed so a later
run does not require `--force`. Existing output files are only replaced with
`--force`; a compatible resume state file is resumed without it.
`--force` ignores any existing resume state and removes it when resume is
enabled, so the download starts from byte 0.

`ETag` and `Last-Modified` are stored in the state file. On resume, the state is
reused only when the total size and content encoding match and a stored
validator still matches (ETag takes precedence when both responses provide one;
otherwise Last-Modified is compared). Otherwise the cached state is ignored, the
existing partial file is not reused, and riffle refuses to overwrite it unless
`--force` is given. Resume keys are computed from the URL after `Url` parser
normalization, with the fragment removed and percent escapes canonicalized
(hex digits uppercased and unreserved escapes decoded), so equivalent URLs share
state.

## Limitations

- Servers must support byte ranges for parallel mode; otherwise it streams
  normally.
- Resume state is per output file. Changing the output name starts fresh.
- Multiple URLs are downloaded sequentially; each URL uses its own connection
  set. If two URLs resolve to the same filename in a directory, the second one
  fails unless `--force` is given.
- Only 64-bit targets are supported.
- No speed limiting, Metalink parsing, or torrent support.
- Loopback, private, link-local, multicast, documentation/benchmarking and
  other reserved ranges, and IPv4-compatible/mapped/translated, 6to4, Teredo
  and NAT64 IPv6 prefixes that embed private IPv4 addresses are blocked by
  default for IP literals and for hostnames resolved through the system
  resolver, including the initial URL and redirects. Use `--allow-private` for
  local or intranet downloads.
- Single-connection downloads are not resumable; retries restart from byte 0,
  and a failed non-resumable download removes its partial output.
- Without a checksum option, integrity depends on the server. A mismatching
  checksum removes the downloaded output instead of leaving a file that looks
  valid.

## Lints / tests

```sh
cargo test
cargo clippy --all-targets -- -D warnings
RUSTFLAGS="-D warnings" cargo build --release
```
