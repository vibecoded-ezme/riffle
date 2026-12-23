use std::fmt;
use std::io::{self, Write};

fn handle_stdout_error(error: io::Error) {
    if error.kind() == io::ErrorKind::BrokenPipe {
        return;
    }
    let _ = writeln!(io::stderr(), "error: writing output: {error}");
    std::process::exit(1);
}

/// Writes one line to stdout without panicking if stdout is closed or full.
pub fn stdout_line(args: fmt::Arguments<'_>) {
    let mut stdout = io::stdout().lock();
    if let Err(error) = stdout
        .write_fmt(args)
        .and_then(|()| stdout.write_all(b"\n"))
        .and_then(|()| stdout.flush())
    {
        handle_stdout_error(error);
    }
}

/// Writes formatted text to stdout without a trailing newline.
pub fn stdout_fragment(args: fmt::Arguments<'_>) {
    let mut stdout = io::stdout().lock();
    if let Err(error) = stdout.write_fmt(args).and_then(|()| stdout.flush()) {
        handle_stdout_error(error);
    }
}

/// Writes one line to stderr, ignoring write failures.
pub fn stderr_line(args: fmt::Arguments<'_>) {
    let mut stderr = io::stderr().lock();
    let _ = stderr
        .write_fmt(args)
        .and_then(|()| stderr.write_all(b"\n"))
        .and_then(|()| stderr.flush());
}
