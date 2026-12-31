//! Bounded, rate-limited, metadata-only diagnostics.
//!
//! Every record is a fixed category plus a fixed detail token and an
//! optional count. Records never carry identifiers, payloads, header or
//! identity values, or parser text, so the sink can be attached to a child
//! process's stderr.

use std::io::Write;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default records emitted per window before suppression starts.
pub const DEFAULT_RECORDS_PER_WINDOW: u32 = 256;
/// Rate-limiting window.
pub const WINDOW: Duration = Duration::from_secs(1);

/// One metadata-only diagnostic record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    /// Fixed category (for example `session`, `invocation`, `finalize`).
    pub category: &'static str,
    /// Fixed detail token (for example `accepted`, `continue`, `rejected`).
    pub detail: &'static str,
    /// Optional count.
    pub count: Option<u64>,
}

impl Record {
    /// Builds a record without a count.
    #[must_use]
    pub const fn new(category: &'static str, detail: &'static str) -> Self {
        Self {
            category,
            detail,
            count: None,
        }
    }

    /// Attaches a count.
    #[must_use]
    pub const fn with_count(mut self, count: u64) -> Self {
        self.count = Some(count);
        self
    }
}

/// Where records go.
pub trait Sink: Send + Sync {
    /// Emits one formatted line.
    fn emit(&self, line: &str);
}

/// Standard-error sink.
#[derive(Debug, Default)]
pub struct StderrSink;

impl Sink for StderrSink {
    fn emit(&self, line: &str) {
        let stderr = std::io::stderr();
        let mut handle = stderr.lock();
        let _ = handle.write_all(line.as_bytes());
        let _ = handle.write_all(b"\n");
    }
}

/// Sink that discards everything.
#[derive(Debug, Default)]
pub struct NullSink;

impl Sink for NullSink {
    fn emit(&self, _line: &str) {}
}

#[derive(Debug)]
struct Window {
    started: Instant,
    emitted: u32,
    suppressed: u64,
}

/// Rate-limited metadata-only diagnostics.
pub struct Diagnostics {
    sink: Box<dyn Sink>,
    per_window: u32,
    window: Mutex<Window>,
}

impl std::fmt::Debug for Diagnostics {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Diagnostics")
            .field("per_window", &self.per_window)
            .finish_non_exhaustive()
    }
}

impl Diagnostics {
    /// Creates diagnostics over `sink` allowing `per_window` records per
    /// [`WINDOW`].
    #[must_use]
    pub fn new(sink: Box<dyn Sink>, per_window: u32) -> Self {
        Self {
            sink,
            per_window,
            window: Mutex::new(Window {
                started: Instant::now(),
                emitted: 0,
                suppressed: 0,
            }),
        }
    }

    /// Creates standard-error diagnostics at the default rate.
    #[must_use]
    pub fn stderr() -> Self {
        Self::new(Box::new(StderrSink), DEFAULT_RECORDS_PER_WINDOW)
    }

    /// Creates diagnostics that discard every record.
    #[must_use]
    pub fn disabled() -> Self {
        Self::new(Box::new(NullSink), 0)
    }

    /// Emits one record, subject to the rate limit.
    pub fn emit(&self, record: Record) {
        let Ok(mut window) = self.window.lock() else {
            return;
        };
        let now = Instant::now();
        if now.duration_since(window.started) >= WINDOW {
            if window.suppressed > 0 {
                self.sink.emit(&format!(
                    "diagnostics suppressed count={}",
                    window.suppressed
                ));
            }
            window.started = now;
            window.emitted = 0;
            window.suppressed = 0;
        }
        if window.emitted >= self.per_window {
            window.suppressed = window.suppressed.saturating_add(1);
            return;
        }
        window.emitted += 1;
        let line = match record.count {
            Some(count) => format!("{} {} count={count}", record.category, record.detail),
            None => format!("{} {}", record.category, record.detail),
        };
        self.sink.emit(&line);
    }
}
