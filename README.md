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
- Retries with exponential backoff for failed or truncated chunks.
- Resume support: an `<output>.riffle.json` state file records progress, so a
  killed download continues where it stopped. Files are preallocated with
  `set_len`, and chunks are validated with ETag / Last-Modified.
- Falls back to a normal single-connection stream when the server does not
  support byte ranges or does not send a Content-Length.
- Resolves filenames from `Content-Disposition` (including RFC 5987
  `filename*`) or the URL path.
- Shows an overall progress bar, ETA and speed; `--verbose` adds one bar per
  chunk.
- Pure Rust TLS (`rustls`), no OpenSSL, so the same code builds for glibc and
  musl targets.

## Build

```sh
cargo build --release
# binary: target/release/riffle
```

Static musl build (fully static, no libc or OpenSSL dependency):

```sh
rustup target add x86_64-unknown-linux-musl
RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=static -C link-arg=-no-pie" \
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
  cargo build --release --target x86_64-unknown-linux-musl
```

The linker may be called `musl-gcc` or `x86_64-linux-musl-gcc` depending on
the distribution; set `CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER`
accordingly. The resulting binary is a static ELF and runs on glibc systems
too.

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
| `--no-resume` | Ignore/remove `*.riffle.json` and start from scratch |
| `--insecure` | Accept invalid TLS certificates |
| `--show-config` | Print effective settings and exit |

The requested `-n` is capped by the domain rule's `max_connections`. If the file
is small, `min_chunk_size` reduces the chunk count further, so `-n 16` on a
1 KiB file does not create 16 connections.

## Configuration

Default path: `${XDG_CONFIG_HOME:-~/.config}/riffle/config.toml`.
Also honored: `--config FILE` and `RIFFLE_CONFIG`.

Start from [`config.example.toml`](config.example.toml):

```toml
default_connections = 4
max_connections = 16
min_chunk_size = 1048576
max_retries = 5
connect_timeout_secs = 15
read_timeout_secs = 60
user_agent = "riffle/0.1"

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
domain rule fall back to the global values.

## How the parallel download works

1. Send `GET` with `Range: bytes=0-0` and `Accept-Encoding: identity`.
2. A `206 Partial Content` response exposes `Content-Range: bytes 0-0/TOTAL`,
   and the file is split into `N` contiguous chunks.
3. Preallocate the output file (`set_len(TOTAL)`) and spawn one task per chunk.
   Each task opens its own file handle, seeks to its chunk start, and requests
   `Range: bytes=position-end`, advancing `position` as bytes arrive.
4. A background task snapshots each chunk's downloaded counter into the state
   file every second. A retry re-requests only the bytes still missing.
5. On success the state file is deleted.

If the server ignores the range probe (`200 OK`) or sends no length, the
downloader uses one connection instead.

`ETag` and `Last-Modified` are stored in the state file. On resume, if the
server's validators or the total size changed, the partial file is discarded
and the download restarts rather than mixing two versions of a file.

## Limitations

- Servers must support byte ranges for parallel mode; otherwise it streams
  normally.
- Resume state is per output file. Changing the output name starts fresh.
- Multiple URLs are downloaded sequentially; each URL uses its own connection
  set.
- No speed limiting, Metalink parsing, or torrent support.

## Lints / tests

```sh
cargo test
RUSTFLAGS="-D warnings" cargo build --release
```

The code is warning-free.
