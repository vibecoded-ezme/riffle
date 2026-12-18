use std::io::IsTerminal;
use std::sync::Arc;
use std::time::Duration;

use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressStyle};

#[derive(Clone)]
pub struct Progress {
    inner: Option<Arc<Inner>>,
}

struct Inner {
    multi: MultiProgress,
    overall: ProgressBar,
    chunks: Vec<ProgressBar>,
    verbose: bool,
    interactive: bool,
}

impl Progress {
    /// `stats` holds `(chunk_length, already_downloaded)` pairs.
    pub fn new(total: Option<u64>, stats: &[(u64, u64)], verbose: bool, quiet: bool) -> Self {
        if quiet {
            return Self { inner: None };
        }

        let interactive = std::io::stderr().is_terminal()
            && std::env::var_os("TERM").is_none_or(|term| term != "dumb");
        let target = if interactive {
            ProgressDrawTarget::stderr()
        } else {
            ProgressDrawTarget::hidden()
        };
        let multi = MultiProgress::with_draw_target(target);
        let done: u64 = stats.iter().map(|(_, downloaded)| downloaded).sum();

        let overall = match total {
            Some(size) => {
                let bar = ProgressBar::new(size);
                bar.set_style(
                    ProgressStyle::with_template(
                        "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] \
                         {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})",
                    )
                    .expect("valid progress template")
                    .progress_chars("#>-"),
                );
                bar.set_position(done);
                bar
            }
            None => {
                let bar = ProgressBar::new_spinner();
                bar.set_style(
                    ProgressStyle::with_template(
                        "{spinner:.green} [{elapsed_precise}] {bytes} ({bytes_per_sec})",
                    )
                    .expect("valid progress template"),
                );
                bar.set_position(done);
                bar
            }
        };
        let overall = multi.add(overall);
        if interactive {
            overall.enable_steady_tick(Duration::from_millis(120));
        }

        let mut chunks = Vec::new();
        if verbose {
            for (index, (length, downloaded)) in stats.iter().enumerate() {
                let bar = ProgressBar::new(*length);
                bar.set_style(
                    ProgressStyle::with_template(
                        "{prefix:>5} [{bar:30.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec})",
                    )
                    .expect("valid progress template")
                    .progress_chars("=>-"),
                );
                bar.set_prefix(format!("#{index}"));
                bar.set_position(*downloaded);
                let bar = multi.add(bar);
                chunks.push(bar);
            }
        }

        Self {
            inner: Some(Arc::new(Inner {
                multi,
                overall,
                chunks,
                verbose,
                interactive,
            })),
        }
    }

    pub fn inc(&self, chunk: usize, amount: u64) {
        if let Some(inner) = &self.inner {
            inner.overall.inc(amount);
            if inner.verbose {
                if let Some(bar) = inner.chunks.get(chunk) {
                    bar.inc(amount);
                }
            }
        }
    }

    /// Print a line above the progress bars. No-op when quiet.
    pub fn log(&self, message: &str) {
        if let Some(inner) = &self.inner {
            if inner.interactive {
                let _ = inner.multi.println(message);
            } else {
                eprintln!("{message}");
            }
        }
    }

    pub fn finish(&self) {
        if let Some(inner) = &self.inner {
            inner.overall.finish();
            for bar in &inner.chunks {
                bar.finish();
            }
        }
    }
}
