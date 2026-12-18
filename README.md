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
  single-connection downloads, including `Retry-After` handling for 429/5xx
  responses. Ctrl-C stops the transfer and saves resume state.
- HTTP correctness checks: validates `206` responses and `Content-Range`
  start/end/total values, verifies `Content-Length`, rejects unsafe
  `Content-Encoding` / `multipart/byteranges` responses, and uses `If-Range`
  (strong ETag or Last-Modified) to avoid mixing two versions of a file.
  If the resource changes mid-download, it re-probes and restarts once.
- Resume support: an `<output>.riffle.json` state file records progress, so a
  killed download continues where it stopped. Files are preallocated with
  `set_len`, and chunks are validated with ETag / Last-Modified.
- Falls back to a normal single-connection stream when the server does not
  support byte ranges or does not send a Content-Length.
- Resolves filenames from `Content-Disposition` (including RFC 5987
  `filename*`) or the URL path.
- Shows an overall progress bar, ETA and speed; `--verbose` adds one bar per
  chunk.
- HTTP/1.1 and HTTP/2 via ALPN negotiation, plus optional HTTP/3 (`--features
  http3`, `--http-version 3`).
- Compressed transfers: `gzip`, `deflate`, `br` and `zstd` are accepted by
  default. Ranges still refer to the encoded representation, so chunks are
  reassembled in order and decompressed after the transfer. Zlib and zstd use
  their C implementations; brotli uses the Rust crate.
- Pure Rust TLS (`rustls`), no OpenSSL, so the same code builds for glibc and
  musl targets.
- Refuses to overwrite existing files unless the download can be resumed or
  `--force` is given.
- Checks declared size against `max_file_size` and available disk space,
  verifies `Content-Length`, and supports optional `--sha256` verification.
- Uses a lock and stable file identity to prevent two writers or a replaced
  output path from corrupting the result. Newly created output files use mode
  `0600` on Unix; overwriting an existing file preserves its permissions.
- Manually follows redirects with a 10-hop limit, strips sensitive headers on
  cross-origin redirects, refuses HTTPS-to-HTTP downgrades, and blocks
  loopback/private addresses for IP literals and resolved hostnames unless
  `--allow-private` is set.
- Redacts credentials and sensitive headers in `--show-config` output.
- Linux, Windows and macOS on 64-bit targets.

## Install

A C compiler (`cc`, or `clang` for cross builds) is needed to build the bundled
zlib and zstd sources.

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

Static musl build (statically linked against musl, with bundled C zlib/zstd
and no OpenSSL dependency):

```sh
rustup target add x86_64-unknown-linux-musl
RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=static -C link-arg=-no-pie" \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
  cargo build --release --target x86_64-unknown-linux-musl
```

The linker may be called `musl-gcc` or `x86_64-linux-musl-gcc` depending on
the distribution; set `CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER`
accordingly (prefer a clang-based `musl-clang` wrapper when available). The
resulting binary is a static ELF and runs on glibc systems too.

HTTP/3 builds normally get `--cfg reqwest_unstable` from `.cargo/config.toml`.
Setting `RUSTFLAGS` in the environment replaces those flags, so for an HTTP/3
build with `RUSTFLAGS` set, include `--cfg reqwest_unstable` in `RUSTFLAGS`
and pass `--features http3`, for example:

```sh
RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=static -C link-arg=-no-pie --cfg reqwest_unstable" \
  CC_x86_64_unknown_linux_musl=clang \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-clang \
  cargo build --release --target x86_64-unknown-linux-musl --features http3
```

## Usage

```sh
riffle https://example.com/big.iso
riffle -n 8 https://example.com/big.iso
riffle -o downloads/ https://example.com/a.bin https://example.com/b.bin
riffle -H 'Referer: https://example.com/' https://example.com/file.zip
riffle --show-config https://example.com/big.iso
```

Options:

| Option | Meaning |
| --- | --- |
| `-n, --connections N` | Requested number of chunks/connections |
| `-o, --output PATH` | Output file, or a directory (existing or trailing `/`) |
| `-c, --config FILE` | Config file instead of the default location |
| `--no-config` | Ignore config files, use built-in defaults |
| `-H, --header 'Name: value'` | Extra request header (repeatable) |
| `-q, --quiet` | No progress or informational output |
| `-v, --verbose` | One progress bar per chunk plus retry messages |
| `--no-resume` | Do not read or write `*.riffle.json` resume state |
| `-f, --force` | Overwrite an existing output file |
| `--sha256 HEX` | Verify the finished file against a SHA-256 digest (single URL only) |
| `--max-size BYTES` | Refuse server-declared files larger than this |
| `--min-free-space BYTES` | Free space to leave on the output filesystem |
| `--allow-private` | Allow loopback/private addresses and redirects |
| `--accept-encoding VALUE` | Content codings to offer (default gzip, deflate, br, zstd) |
| `--http-version VERSION` | auto, 1.1, 2 or 3 |
| `--max-decompression-ratio N` | Maximum decoded/encoded size ratio (0 = unlimited) |
| `--max-download-secs SECONDS` | Abort the whole download after this long (0 = unlimited) |
| `--insecure` | Accept invalid TLS certificates |
| `--show-config` | Print effective settings and exit (secrets redacted) |

The requested `-n` is capped by the domain rule's `max_connections`. If the file
is small, `min_chunk_size` reduces the chunk count further, so `-n 16` on a
1 KiB file does not create 16 connections.

When the server returns a compressed representation, `Content-Range` offsets
refer to the compressed byte stream. riffle downloads those ranges in parallel,
joins them in order, and then decompresses the completed stream. The selected
coding is pinned for all chunk requests and stored in the resume state. Use
`--accept-encoding identity` for servers that mishandle ranges of compressed
representations. Zlib-wrapped and raw deflate streams are both supported; if the
header is ambiguous, the other framing is tried when decoding fails.

## Configuration

Default path: `${XDG_CONFIG_HOME:-~/.config}/riffle/config.toml` on Linux (the
platform config directory returned by `dirs::config_dir`: `~/Library/Application
Support/riffle/config.toml` on macOS and `%APPDATA%\riffle\config.toml` on
Windows). Also honored: `--config FILE` and `RIFFLE_CONFIG`; a leading `~/` is
expanded.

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
user_agent = "riffle/0.3.0"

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

CLI headers override domain headers with the same name. Missing fields in a
domain rule fall back to the global values. `Host`, `Range`, `If-Range`,
`Accept-Encoding`, `Content-Length`, `Transfer-Encoding` and `Connection` are
managed by riffle and are rejected if supplied in the config or with `-H`.

## HTTP versions

`--http-version auto` (the default) lets ALPN choose HTTP/2 or HTTP/1.1. Use
`--http-version 1.1` or `2` to force one. HTTP/3 requires `--features http3` at
build time and `--http-version 3` at runtime; HTTP/3 is forced because reqwest
does not negotiate it automatically via Alt-Svc.

## How the parallel download works

1. Send `GET` with `Range: bytes=0-0` and the configured `Accept-Encoding`.
2. A `206 Partial Content` response exposes `Content-Range: bytes 0-0/TOTAL`,
   and the file is split into `N` contiguous chunks.
3. Preallocate the output file (`set_len(TOTAL)`) and spawn one task per chunk.
   Each task opens its own file handle, seeks to its chunk start, and requests
   `Range: bytes=position-end`, advancing `position` as bytes arrive. If the
   server supplied a strong validator, requests include `If-Range` so a changed
   resource is never stitched into the old file. Chunk responses must repeat a
   matching validator; otherwise the download is refused rather than mixing
   unverified ranges.
4. A background task snapshots each chunk's persisted counter into the state
   file every five seconds when progress changed (and once at the end). Counters
   advance only after buffered bytes are written to the file. A retry
   re-requests only the bytes still missing.
5. On success the state file is deleted. Ctrl-C flushes state before exiting.

If the server ignores the range probe (`200 OK`) or sends no length, the
downloader reuses the probe response body and streams with one connection;
failed single-connection transfers are retried from the start (they cannot be
resumed without range support). Existing output files are only replaced with
`--force`; a compatible `.riffle.json` state file is resumed without it.

`ETag` and `Last-Modified` are stored in the state file. On resume, if the
server's validators or the total size changed, the partial file is discarded
and the download restarts rather than mixing two versions of a file.

## Limitations

- Servers must support byte ranges for parallel mode; otherwise it streams
  normally.
- Resume state is per output file. Changing the output name starts fresh.
- Multiple URLs are downloaded sequentially; each URL uses its own connection
  set.
- Only 64-bit targets are supported.
- No speed limiting, Metalink parsing, or torrent support.
- Loopback, private, link-local, multicast, documentation/reserved ranges and
  IPv6 transition prefixes that embed private IPv4 addresses are blocked by
  default for IP literals and for hostnames resolved through the system
  resolver, including the initial URL and redirects. Use `--allow-private` for
  local or intranet downloads.
- On Windows, hard-link and file-owner checks and directory fsync are not
  implemented; the Unix build has these protections.
- Single-connection downloads are not resumable; retries restart from byte 0.
- Without `--sha256`, integrity depends on the server. A mismatching SHA-256
  removes the downloaded output instead of leaving a file that looks valid.

## Lints / tests

```sh
cargo test
cargo clippy --all-targets -- -D warnings
RUSTFLAGS="-D warnings" cargo build --release
```
