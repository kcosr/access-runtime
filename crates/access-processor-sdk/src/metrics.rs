//! Bounded, payload-free receiver resource and latency measurements.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime};

use access_processor_protocol::SessionClass;
use tokio::time::Instant;

/// Finite upper bounds of the cumulative latency histogram; one infinity bucket follows.
pub const LATENCY_BUCKET_UPPER_BOUNDS: [Duration; 18] = [
    Duration::from_micros(100),
    Duration::from_micros(250),
    Duration::from_micros(500),
    Duration::from_millis(1),
    Duration::from_micros(2500),
    Duration::from_millis(5),
    Duration::from_millis(10),
    Duration::from_millis(25),
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_millis(2500),
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(60),
];
const BUCKETS: usize = LATENCY_BUCKET_UPPER_BOUNDS.len() + 1;
const SLICES: usize = 61;
const SLICE_SECONDS: u64 = 5;
const WINDOW_SECONDS: u64 = 300;
const MAX_PENDING: usize = 65_536;

/// Outcome of a timed operation. Dropped unfinished timers are cancelled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LatencyOutcome {
    /// The operation completed successfully.
    Success,
    /// The operation completed with a failure.
    Failure,
    /// The operation was cancelled or its future was dropped.
    Cancelled,
    /// The operation reached its deadline.
    Timeout,
}

/// Outcome counts within the retained histogram window.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LatencyOutcomeCounts {
    /// Successful completions.
    pub success: u64,
    /// Failed completions.
    pub failure: u64,
    /// Cancelled operations.
    pub cancelled: u64,
    /// Operations reaching a deadline.
    pub timeout: u64,
}

impl LatencyOutcomeCounts {
    fn record(&mut self, outcome: LatencyOutcome) {
        let count = match outcome {
            LatencyOutcome::Success => &mut self.success,
            LatencyOutcome::Failure => &mut self.failure,
            LatencyOutcome::Cancelled => &mut self.cancelled,
            LatencyOutcome::Timeout => &mut self.timeout,
        };
        *count = count.saturating_add(1);
    }

    fn add(&mut self, other: Self) {
        self.success = self.success.saturating_add(other.success);
        self.failure = self.failure.saturating_add(other.failure);
        self.cancelled = self.cancelled.saturating_add(other.cancelled);
        self.timeout = self.timeout.saturating_add(other.timeout);
    }
}

#[derive(Clone, Default)]
struct Slice {
    index: Option<u64>,
    buckets: [u64; BUCKETS],
    sum: Duration,
    outcomes: LatencyOutcomeCounts,
}

struct Histogram {
    slices: [Slice; SLICES],
    pending: Vec<Weak<Instant>>,
}

struct LatencyInner {
    origin: Instant,
    wall_origin: SystemTime,
    pending_limit: usize,
    pending: AtomicU64,
    omitted_samples: AtomicU64,
    omitted_pending: AtomicU64,
    histogram: Mutex<Histogram>,
}

/// A cloneable five-minute latency histogram with bounded pending-age tracking.
///
/// Fixed five-second slices overlap the trailing five minutes, so the oldest
/// slice can extend the window by less than five seconds. Recording never waits
/// for a collector lock: contention is reported as omitted coverage. Counts of
/// current pending work remain exact even when age tracking reaches its bound.
#[derive(Clone)]
pub struct LatencyMetric(Arc<LatencyInner>);

impl std::fmt::Debug for LatencyMetric {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LatencyMetric")
            .field("pending_limit", &self.0.pending_limit)
            .finish_non_exhaustive()
    }
}

/// A point-in-time latency measurement with explicit window and coverage.
#[derive(Clone, Debug)]
pub struct LatencySnapshot {
    /// Snapshot time, mapped from monotonic time through the metric origin.
    pub sampled_at: SystemTime,
    /// Actual beginning of retained coverage; never precedes metric creation.
    pub window_started_at: SystemTime,
    /// Actual duration covered by the retained slices.
    pub window: Duration,
    /// Whether the histogram could be read successfully.
    pub available: bool,
    /// Number of retained completed samples, including unsuccessful outcomes.
    pub sample_count: u64,
    /// Sum of retained elapsed times.
    pub sum: Duration,
    /// Approximate median upper bound; absent for no samples or infinity.
    pub p50: Option<Duration>,
    /// Approximate 95th percentile upper bound; absent for no samples or infinity.
    pub p95: Option<Duration>,
    /// Approximate 99th percentile upper bound; absent for no samples or infinity.
    pub p99: Option<Duration>,
    /// Cumulative bucket counts, finite bounds followed by infinity.
    pub cumulative_buckets: Vec<u64>,
    /// Retained outcomes; their sum equals `sample_count`.
    pub outcomes: LatencyOutcomeCounts,
    /// All currently running timers, including age-tracking overflow.
    pub pending: u64,
    /// Oldest tracked pending age; incomplete if pending coverage was omitted.
    pub oldest_pending_age: Option<Duration>,
    /// Process-lifetime samples omitted because the collector was unavailable.
    pub omitted_samples: u64,
    /// Process-lifetime timers omitted from bounded pending-age tracking.
    pub omitted_pending: u64,
}

impl LatencyMetric {
    /// Creates a histogram, tracking ages for at most `pending_limit` timers.
    /// The age limit is capped at 65,536 and does not limit application work.
    #[must_use]
    pub fn new(pending_limit: usize) -> Self {
        Self(Arc::new(LatencyInner {
            origin: Instant::now(),
            wall_origin: SystemTime::now(),
            pending_limit: pending_limit.min(MAX_PENDING),
            pending: AtomicU64::new(0),
            omitted_samples: AtomicU64::new(0),
            omitted_pending: AtomicU64::new(0),
            histogram: Mutex::new(Histogram {
                slices: std::array::from_fn(|_| Slice::default()),
                pending: Vec::new(),
            }),
        }))
    }

    /// Starts one timed operation. Drop records cancellation unless finished.
    #[must_use]
    pub fn start(&self) -> LatencyTimer {
        let started = Instant::now();
        self.0.pending.fetch_add(1, Ordering::Relaxed);
        let tracked = self.0.histogram.try_lock().ok().and_then(|mut histogram| {
            if histogram.pending.len() >= self.0.pending_limit {
                histogram
                    .pending
                    .retain(|pending| pending.strong_count() > 0);
            }
            if histogram.pending.len() >= self.0.pending_limit {
                return None;
            }
            let tracked = Arc::new(started);
            histogram.pending.push(Arc::downgrade(&tracked));
            Some(tracked)
        });
        if tracked.is_none() {
            self.0.omitted_pending.fetch_add(1, Ordering::Relaxed);
        }
        LatencyTimer {
            metric: self.clone(),
            started,
            _tracked: tracked,
            finished: false,
        }
    }

    /// Reads a bounded snapshot. It neither records samples nor refreshes work.
    #[must_use]
    pub fn snapshot(&self) -> LatencySnapshot {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.0.origin);
        let oldest_index = elapsed.as_secs().saturating_sub(WINDOW_SECONDS) / SLICE_SECONDS;
        let start = Duration::from_secs(oldest_index * SLICE_SECONDS);
        let sampled_at = self
            .0
            .wall_origin
            .checked_add(elapsed)
            .unwrap_or(self.0.wall_origin);
        let mut snapshot = LatencySnapshot {
            sampled_at,
            window_started_at: self
                .0
                .wall_origin
                .checked_add(start)
                .unwrap_or(self.0.wall_origin),
            window: elapsed.saturating_sub(start),
            available: false,
            sample_count: 0,
            sum: Duration::ZERO,
            p50: None,
            p95: None,
            p99: None,
            cumulative_buckets: vec![0; BUCKETS],
            outcomes: LatencyOutcomeCounts::default(),
            pending: self.0.pending.load(Ordering::Relaxed),
            oldest_pending_age: None,
            omitted_samples: self.0.omitted_samples.load(Ordering::Relaxed),
            omitted_pending: self.0.omitted_pending.load(Ordering::Relaxed),
        };
        let Ok(mut histogram) = self.0.histogram.lock() else {
            return snapshot;
        };
        snapshot.available = true;
        for slice in &histogram.slices {
            if slice.index.is_some_and(|index| index >= oldest_index) {
                for (total, count) in snapshot.cumulative_buckets.iter_mut().zip(slice.buckets) {
                    *total = total.saturating_add(count);
                }
                snapshot.sum = snapshot.sum.saturating_add(slice.sum);
                snapshot.outcomes.add(slice.outcomes);
            }
        }
        let mut cumulative = 0_u64;
        for count in &mut snapshot.cumulative_buckets {
            cumulative = cumulative.saturating_add(*count);
            *count = cumulative;
        }
        snapshot.sample_count = cumulative;
        snapshot.p50 = percentile(&snapshot.cumulative_buckets, 50);
        snapshot.p95 = percentile(&snapshot.cumulative_buckets, 95);
        snapshot.p99 = percentile(&snapshot.cumulative_buckets, 99);
        histogram.pending.retain(|pending| {
            let Some(started) = pending.upgrade() else {
                return false;
            };
            let age = now.saturating_duration_since(*started);
            snapshot.oldest_pending_age =
                Some(snapshot.oldest_pending_age.unwrap_or_default().max(age));
            true
        });
        snapshot
    }

    fn finish(&self, started: Instant, outcome: LatencyOutcome) {
        self.0.pending.fetch_sub(1, Ordering::Relaxed);
        let now = Instant::now();
        let duration = now.saturating_duration_since(started);
        let index = now.saturating_duration_since(self.0.origin).as_secs() / SLICE_SECONDS;
        let Ok(mut histogram) = self.0.histogram.try_lock() else {
            self.0.omitted_samples.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let slot = usize::try_from(index % u64::try_from(SLICES).unwrap_or(61)).unwrap_or(0);
        let slice = &mut histogram.slices[slot];
        if slice.index != Some(index) {
            *slice = Slice {
                index: Some(index),
                ..Slice::default()
            };
        }
        let bucket = LATENCY_BUCKET_UPPER_BOUNDS
            .iter()
            .position(|bound| duration <= *bound)
            .unwrap_or(BUCKETS - 1);
        slice.buckets[bucket] = slice.buckets[bucket].saturating_add(1);
        slice.sum = slice.sum.saturating_add(duration);
        slice.outcomes.record(outcome);
    }
}

fn percentile(buckets: &[u64], percent: u64) -> Option<Duration> {
    let total = *buckets.last()?;
    if total == 0 {
        return None;
    }
    let target = total / 100 * percent + (total % 100 * percent).div_ceil(100);
    let index = buckets.iter().position(|count| *count >= target)?;
    LATENCY_BUCKET_UPPER_BOUNDS.get(index).copied()
}

/// Guard for one latency sample and its pending age.
pub struct LatencyTimer {
    metric: LatencyMetric,
    started: Instant,
    _tracked: Option<Arc<Instant>>,
    finished: bool,
}

impl LatencyTimer {
    /// Completes a sample exactly once and removes its pending charge.
    pub fn finish(mut self, outcome: LatencyOutcome) {
        self.metric.finish(self.started, outcome);
        self.finished = true;
    }
}

impl Drop for LatencyTimer {
    fn drop(&mut self) {
        if !self.finished {
            self.metric.finish(self.started, LatencyOutcome::Cancelled);
        }
    }
}

/// Exact receiver-owned resource role. Roles are independent of product labels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiverPoolKind {
    /// One invoke charge, from header admission through handler task return.
    Invoke,
    /// Dedicated finalization count budget.
    Finalize,
    /// Frames waiting in the writer channel, excluding the active write.
    WriterQueue,
    /// Frames in the local backlog behind the writer channel.
    WriterBacklog,
    /// Exact outbound frame-body bytes, including the active write.
    WriterBytes,
}

impl ReceiverPoolKind {
    const ALL: [Self; 5] = [
        Self::Invoke,
        Self::Finalize,
        Self::WriterQueue,
        Self::WriterBacklog,
        Self::WriterBytes,
    ];
    const fn index(self) -> usize {
        match self {
            Self::Invoke => 0,
            Self::Finalize => 1,
            Self::WriterQueue => 2,
            Self::WriterBacklog => 3,
            Self::WriterBytes => 4,
        }
    }
}

/// Receiver-owned elapsed-time stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiverPhase {
    /// Observation ordering admission until permission to enter the callback.
    OrderingWait,
    /// Active application callback, including its awaits and durable work.
    ActiveHandler,
    /// Passive observation application callback, including its awaits.
    ObservationHandler,
    /// Finalization application callback.
    FinalizeHandler,
    /// Handler return until local reply write starts, including completion queue.
    ReplyQueue,
    /// Local frame write start until completion or failure, not peer receipt.
    ReplyWrite,
}

impl ReceiverPhase {
    const ALL: [Self; 6] = [
        Self::OrderingWait,
        Self::ActiveHandler,
        Self::ObservationHandler,
        Self::FinalizeHandler,
        Self::ReplyQueue,
        Self::ReplyWrite,
    ];
    const fn index(self) -> usize {
        match self {
            Self::OrderingWait => 0,
            Self::ActiveHandler => 1,
            Self::ObservationHandler => 2,
            Self::FinalizeHandler => 3,
            Self::ReplyQueue => 4,
            Self::ReplyWrite => 5,
        }
    }
}

const fn class_index(class: SessionClass) -> usize {
    match class {
        SessionClass::Active => 0,
        SessionClass::Observe => 1,
    }
}

#[derive(Default)]
struct ResourceCounters {
    count_capacity: AtomicU64,
    byte_capacity: AtomicU64,
    connected_count_capacity: AtomicU64,
    connected_byte_capacity: AtomicU64,
    count_used: AtomicU64,
    bytes_used: AtomicU64,
    count_high_water: AtomicU64,
    bytes_high_water: AtomicU64,
    attempts: AtomicU64,
    admitted: AtomicU64,
    count_exhausted: AtomicU64,
    bytes_exhausted: AtomicU64,
    refused: AtomicU64,
}

/// Aggregate resource snapshot; current fields are concurrent advisory reads.
#[derive(Clone, Debug)]
pub struct ReceiverPoolSnapshot {
    /// Active or observation lane.
    pub class: SessionClass,
    /// Exact local resource owner.
    pub pool: ReceiverPoolKind,
    /// Capacity of unique retained scopes, including disconnected family pools.
    pub count_capacity: Option<u64>,
    /// Current charged operations/frames, including disconnected durable work.
    /// Writer channel counts are advisory and can briefly include a just-dequeued
    /// frame during handoff to the writer, before its metric charge is released.
    pub count_used: u64,
    /// Highest simultaneous count usage observed by this collector.
    /// Absent for writer channels, whose slot release precedes the observable
    /// handoff, and for byte-only resources where count does not apply.
    pub count_high_water: Option<u64>,
    /// Exact retained body-byte capacity, absent for count-only resources.
    pub byte_capacity: Option<u64>,
    /// Exact currently charged body bytes.
    pub bytes_used: u64,
    /// Highest simultaneous body-byte usage observed by this collector.
    pub bytes_high_water: u64,
    /// Capacity belonging to currently connected unique scopes.
    pub connected_count_capacity: Option<u64>,
    /// Body-byte capacity belonging to currently connected unique scopes.
    pub connected_byte_capacity: Option<u64>,
    /// Lifetime attempts to enter this resource.
    pub attempts: u64,
    /// Lifetime successful admissions to this resource.
    pub admitted: u64,
    /// Lifetime failed attempts caused by count exhaustion.
    pub count_exhausted: u64,
    /// Lifetime failed attempts caused by exact-byte exhaustion.
    pub bytes_exhausted: u64,
    /// Lifetime refusals for another fixed local cause.
    pub refused: u64,
}

/// One fixed receiver stage in one session class.
#[derive(Clone, Debug)]
pub struct ReceiverLatencySnapshot {
    /// Active or observation lane.
    pub class: SessionClass,
    /// Measured stage.
    pub phase: ReceiverPhase,
    /// Bounded rolling latency and pending-work measurements.
    pub metrics: LatencySnapshot,
}

/// Fatal local correlation-registry failures, distinct from retryable pool refusals.
#[derive(Clone, Debug)]
pub struct ReceiverRegistryFailureSnapshot {
    /// Active or observation lane.
    pub class: SessionClass,
    /// Invoke correlation capacity failures.
    pub at_capacity: u64,
    /// Finalization correlation capacity failures.
    pub finalize_at_capacity: u64,
    /// Correlation registry allocation failures.
    pub allocation_failed: u64,
}

/// Process-owned receiver telemetry snapshot without session or payload labels.
#[derive(Clone, Debug)]
pub struct ReceiverMetricsSnapshot {
    /// UTC wall time anchored to the collector's monotonic origin.
    pub sampled_at: SystemTime,
    /// Currently served negotiated sessions.
    pub active_sessions: u64,
    /// Negotiated sessions started since collector creation.
    pub sessions_started: u64,
    /// Negotiated sessions ended since collector creation.
    pub sessions_ended: u64,
    /// Fixed resource rows, separated by session class.
    pub pools: Vec<ReceiverPoolSnapshot>,
    /// Fixed latency rows, separated by session class.
    pub latencies: Vec<ReceiverLatencySnapshot>,
    /// Fixed fatal correlation-registry failure counters by lane.
    pub registry_failures: Vec<ReceiverRegistryFailureSnapshot>,
}

struct ReceiverMetricsInner {
    origin: Instant,
    wall_origin: SystemTime,
    active_sessions: AtomicU64,
    sessions_started: AtomicU64,
    sessions_ended: AtomicU64,
    resources: [[Arc<ResourceCounters>; 5]; 2],
    latencies: [[LatencyMetric; 6]; 2],
    registry_failures: [[AtomicU64; 3]; 2],
}

/// Optional process-owned collector shared across receiver sessions and reloads.
#[derive(Clone)]
pub struct ReceiverMetrics(Arc<ReceiverMetricsInner>);

impl std::fmt::Debug for ReceiverMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiverMetrics").finish_non_exhaustive()
    }
}

impl Default for ReceiverMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ReceiverMetrics {
    /// Creates a collector with fixed dimensions and at most 8192 pending ages per stage.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(ReceiverMetricsInner {
            origin: Instant::now(),
            wall_origin: SystemTime::now(),
            active_sessions: AtomicU64::new(0),
            sessions_started: AtomicU64::new(0),
            sessions_ended: AtomicU64::new(0),
            resources: std::array::from_fn(|_| {
                std::array::from_fn(|_| Arc::new(ResourceCounters::default()))
            }),
            latencies: std::array::from_fn(|_| std::array::from_fn(|_| LatencyMetric::new(8192))),
            registry_failures: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
        }))
    }

    /// Reads resource and latency measurements without acquiring admission permits.
    #[must_use]
    pub fn snapshot(&self) -> ReceiverMetricsSnapshot {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let mut pools = Vec::with_capacity(10);
        let mut latencies = Vec::with_capacity(12);
        let mut registry_failures = Vec::with_capacity(2);
        for class in [SessionClass::Active, SessionClass::Observe] {
            let failures = &self.0.registry_failures[class_index(class)];
            registry_failures.push(ReceiverRegistryFailureSnapshot {
                class,
                at_capacity: load(&failures[0]),
                finalize_at_capacity: load(&failures[1]),
                allocation_failed: load(&failures[2]),
            });
            for pool in ReceiverPoolKind::ALL {
                let c = &self.0.resources[class_index(class)][pool.index()];
                let has_count = pool != ReceiverPoolKind::WriterBytes;
                let has_bytes = matches!(
                    pool,
                    ReceiverPoolKind::Invoke | ReceiverPoolKind::WriterBytes
                );
                pools.push(ReceiverPoolSnapshot {
                    class,
                    pool,
                    count_capacity: has_count.then(|| load(&c.count_capacity)),
                    byte_capacity: has_bytes.then(|| load(&c.byte_capacity)),
                    connected_count_capacity: has_count.then(|| load(&c.connected_count_capacity)),
                    connected_byte_capacity: has_bytes.then(|| load(&c.connected_byte_capacity)),
                    count_used: load(&c.count_used),
                    bytes_used: load(&c.bytes_used),
                    count_high_water: (has_count && pool != ReceiverPoolKind::WriterQueue)
                        .then(|| load(&c.count_high_water)),
                    bytes_high_water: load(&c.bytes_high_water),
                    attempts: load(&c.attempts),
                    admitted: load(&c.admitted),
                    count_exhausted: load(&c.count_exhausted),
                    bytes_exhausted: load(&c.bytes_exhausted),
                    refused: load(&c.refused),
                });
            }
            for phase in ReceiverPhase::ALL {
                latencies.push(ReceiverLatencySnapshot {
                    class,
                    phase,
                    metrics: self.0.latencies[class_index(class)][phase.index()].snapshot(),
                });
            }
        }
        ReceiverMetricsSnapshot {
            sampled_at: self
                .0
                .wall_origin
                .checked_add(self.0.origin.elapsed())
                .unwrap_or(self.0.wall_origin),
            active_sessions: load(&self.0.active_sessions),
            sessions_started: load(&self.0.sessions_started),
            sessions_ended: load(&self.0.sessions_ended),
            pools,
            latencies,
            registry_failures,
        }
    }

    pub(crate) fn registry_failure(
        &self,
        class: SessionClass,
        error: access_rpc_session::CorrelationError,
    ) {
        let index = match error {
            access_rpc_session::CorrelationError::AtCapacity => 0,
            access_rpc_session::CorrelationError::FinalizeAtCapacity => 1,
            access_rpc_session::CorrelationError::AllocationFailed => 2,
            _ => return,
        };
        self.0.registry_failures[class_index(class)][index].fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn timer(&self, class: SessionClass, phase: ReceiverPhase) -> LatencyTimer {
        self.0.latencies[class_index(class)][phase.index()].start()
    }

    pub(crate) fn resource(
        &self,
        class: SessionClass,
        kind: ReceiverPoolKind,
        count: u64,
        bytes: u64,
    ) -> ResourceScope {
        let counters = Arc::clone(&self.0.resources[class_index(class)][kind.index()]);
        counters.count_capacity.fetch_add(count, Ordering::Relaxed);
        counters.byte_capacity.fetch_add(bytes, Ordering::Relaxed);
        ResourceScope(Arc::new(ResourceScopeInner {
            counters,
            count,
            bytes,
            connections: AtomicU64::new(0),
        }))
    }

    pub(crate) fn session(&self) -> SessionMetricGuard {
        self.0.sessions_started.fetch_add(1, Ordering::Relaxed);
        self.0.active_sessions.fetch_add(1, Ordering::Relaxed);
        SessionMetricGuard(self.clone())
    }
}

pub(crate) struct SessionMetricGuard(ReceiverMetrics);
impl Drop for SessionMetricGuard {
    fn drop(&mut self) {
        self.0.0.active_sessions.fetch_sub(1, Ordering::Relaxed);
        self.0.0.sessions_ended.fetch_add(1, Ordering::Relaxed);
    }
}

struct ResourceScopeInner {
    counters: Arc<ResourceCounters>,
    count: u64,
    bytes: u64,
    connections: AtomicU64,
}
impl Drop for ResourceScopeInner {
    fn drop(&mut self) {
        self.counters
            .count_capacity
            .fetch_sub(self.count, Ordering::Relaxed);
        self.counters
            .byte_capacity
            .fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub(crate) struct ResourceScope(Arc<ResourceScopeInner>);
impl std::fmt::Debug for ResourceScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceScope").finish_non_exhaustive()
    }
}

impl ResourceScope {
    pub(crate) fn connect(&self) -> ResourceConnection {
        if self.0.connections.fetch_add(1, Ordering::AcqRel) == 0 {
            self.0
                .counters
                .connected_count_capacity
                .fetch_add(self.0.count, Ordering::Relaxed);
            self.0
                .counters
                .connected_byte_capacity
                .fetch_add(self.0.bytes, Ordering::Relaxed);
        }
        ResourceConnection(self.clone())
    }

    pub(crate) fn attempt(&self) {
        self.0.counters.attempts.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn denied(&self, reason: access_rpc_session::AdmissionDenied) {
        let counter = match reason {
            access_rpc_session::AdmissionDenied::CountExhausted => &self.0.counters.count_exhausted,
            access_rpc_session::AdmissionDenied::BytesExhausted => &self.0.counters.bytes_exhausted,
            access_rpc_session::AdmissionDenied::Refused => &self.0.counters.refused,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn charge(&self, count: u64, bytes: u64) -> ResourceCharge {
        let c = &self.0.counters;
        c.admitted.fetch_add(1, Ordering::Relaxed);
        let used = c
            .count_used
            .fetch_add(count, Ordering::Relaxed)
            .saturating_add(count);
        c.count_high_water.fetch_max(used, Ordering::Relaxed);
        let used = c
            .bytes_used
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes);
        c.bytes_high_water.fetch_max(used, Ordering::Relaxed);
        ResourceCharge {
            scope: self.clone(),
            count,
            bytes,
        }
    }
}

pub(crate) struct ResourceConnection(ResourceScope);
impl Drop for ResourceConnection {
    fn drop(&mut self) {
        let scope = &self.0.0;
        if scope.connections.fetch_sub(1, Ordering::AcqRel) == 1 {
            scope
                .counters
                .connected_count_capacity
                .fetch_sub(scope.count, Ordering::Relaxed);
            scope
                .counters
                .connected_byte_capacity
                .fetch_sub(scope.bytes, Ordering::Relaxed);
        }
    }
}

#[derive(Debug)]
pub(crate) struct ResourceCharge {
    scope: ResourceScope,
    count: u64,
    bytes: u64,
}
impl Drop for ResourceCharge {
    fn drop(&mut self) {
        self.scope
            .0
            .counters
            .count_used
            .fetch_sub(self.count, Ordering::Relaxed);
        self.scope
            .0
            .counters
            .bytes_used
            .fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::Pool;
    use access_rpc_session::AdmissionDenied;

    #[tokio::test(start_paused = true)]
    async fn histogram_tracks_pending_outcomes_overflow_and_window_expiry() {
        let metric = LatencyMetric::new(2);
        assert_eq!(metric.snapshot().p99, None);
        let first = metric.start();
        tokio::time::advance(Duration::from_millis(12)).await;
        let pending = metric.snapshot();
        assert_eq!(pending.pending, 1);
        assert_eq!(pending.oldest_pending_age, Some(Duration::from_millis(12)));
        first.finish(LatencyOutcome::Success);
        let second = metric.start();
        tokio::time::advance(Duration::from_millis(30)).await;
        drop(second);
        let snapshot = metric.snapshot();
        assert_eq!(snapshot.sample_count, 2);
        assert_eq!(snapshot.sum, Duration::from_millis(42));
        assert_eq!(snapshot.outcomes.success, 1);
        assert_eq!(snapshot.outcomes.cancelled, 1);
        assert_eq!(snapshot.p50, Some(Duration::from_millis(25)));
        assert_eq!(snapshot.p99, Some(Duration::from_millis(50)));
        assert_eq!(snapshot.cumulative_buckets.last(), Some(&2));
        assert_eq!(snapshot.pending, 0);
        assert_eq!(snapshot.oldest_pending_age, None);
        let slow = metric.start();
        tokio::time::advance(Duration::from_secs(61)).await;
        slow.finish(LatencyOutcome::Timeout);
        let snapshot = metric.snapshot();
        assert_eq!(snapshot.sample_count, 3);
        assert_eq!(snapshot.p99, None);
        assert_eq!(snapshot.outcomes.timeout, 1);
        tokio::time::advance(Duration::from_secs(305)).await;
        let snapshot = metric.snapshot();
        assert_eq!(snapshot.sample_count, 0);
        assert!(snapshot.window >= Duration::from_secs(300));
        assert!(snapshot.window < Duration::from_secs(305));
        assert_eq!(
            snapshot
                .sampled_at
                .duration_since(snapshot.window_started_at)
                .unwrap(),
            snapshot.window
        );
    }

    #[tokio::test(start_paused = true)]
    async fn age_overflow_and_lock_contention_are_explicit_without_losing_pending_counts() {
        let metric = LatencyMetric::new(1);
        let first = metric.start();
        let overflow = metric.start();
        assert_eq!(metric.snapshot().pending, 2);
        assert_eq!(metric.snapshot().omitted_pending, 1);
        let lock = metric.0.histogram.lock().unwrap();
        first.finish(LatencyOutcome::Success);
        drop(lock);
        overflow.finish(LatencyOutcome::Failure);
        let snapshot = metric.snapshot();
        assert_eq!(snapshot.pending, 0);
        assert_eq!(snapshot.omitted_samples, 1);
        assert_eq!(snapshot.sample_count, 1);
        assert_eq!(snapshot.outcomes.failure, 1);
        for _ in 0..100 {
            metric.start().finish(LatencyOutcome::Success);
        }
        assert!(metric.0.histogram.lock().unwrap().pending.len() <= 1);
    }

    #[test]
    fn exact_pool_failures_and_unique_connected_retained_capacity_are_distinct() {
        let metrics = ReceiverMetrics::new();
        let scope = metrics.resource(SessionClass::Observe, ReceiverPoolKind::Invoke, 2, 100);
        let pool = Pool::new(2, 100).with_metrics(scope);
        let connection = pool.connect_metrics();
        let first = pool.try_acquire(60).unwrap();
        assert_eq!(
            pool.try_acquire(50).unwrap_err(),
            AdmissionDenied::BytesExhausted
        );
        let second = pool.try_acquire(40).unwrap();
        assert_eq!(
            pool.try_acquire(0).unwrap_err(),
            AdmissionDenied::CountExhausted
        );
        let row = || {
            metrics
                .snapshot()
                .pools
                .into_iter()
                .find(|row| {
                    row.class == SessionClass::Observe && row.pool == ReceiverPoolKind::Invoke
                })
                .unwrap()
        };
        let snapshot = row();
        assert_eq!(snapshot.count_capacity, Some(2));
        assert_eq!(snapshot.connected_count_capacity, Some(2));
        assert_eq!(snapshot.count_used, 2);
        assert_eq!(snapshot.bytes_used, 100);
        assert_eq!(snapshot.admitted, 2);
        assert_eq!(snapshot.attempts, 4);
        assert_eq!(snapshot.count_exhausted, 1);
        assert_eq!(snapshot.bytes_exhausted, 1);
        drop(connection);
        assert_eq!(row().connected_count_capacity, Some(0));
        assert_eq!(row().count_used, 2);
        let reconnected = pool.connect_metrics();
        assert_eq!(row().count_capacity, Some(2));
        assert_eq!(row().connected_count_capacity, Some(2));
        drop(reconnected);
        drop(pool);
        assert_eq!(row().count_capacity, Some(2));
        drop(first);
        drop(second);
        assert_eq!(row().count_capacity, Some(0));
        assert_eq!(row().count_used, 0);
        assert_eq!(row().bytes_used, 0);
        assert_eq!(row().count_high_water, Some(2));
        assert_eq!(row().bytes_high_water, 100);
        assert_eq!(row().count_exhausted, 1);
    }

    #[test]
    fn fatal_registry_shortfalls_do_not_increment_retryable_pool_refusals() {
        use access_rpc_session::{CorrelationError, CorrelationId, CorrelationRegistry};

        let metrics = ReceiverMetrics::new();
        let mut registry = CorrelationRegistry::new(1, 1, 4).unwrap();
        registry.admit(CorrelationId::new(1).unwrap()).unwrap();
        let error = registry.admit(CorrelationId::new(2).unwrap()).unwrap_err();
        assert_eq!(error, CorrelationError::AtCapacity);
        metrics.registry_failure(SessionClass::Observe, error);
        registry
            .admit_finalize(CorrelationId::new(3).unwrap())
            .unwrap();
        let error = registry
            .admit_finalize(CorrelationId::new(4).unwrap())
            .unwrap_err();
        assert_eq!(error, CorrelationError::FinalizeAtCapacity);
        metrics.registry_failure(SessionClass::Active, error);
        metrics.registry_failure(SessionClass::Active, CorrelationError::AllocationFailed);
        let snapshot = metrics.snapshot();
        let active = snapshot
            .registry_failures
            .iter()
            .find(|row| row.class == SessionClass::Active)
            .unwrap();
        let observe = snapshot
            .registry_failures
            .iter()
            .find(|row| row.class == SessionClass::Observe)
            .unwrap();
        assert_eq!(active.at_capacity, 0);
        assert_eq!(active.finalize_at_capacity, 1);
        assert_eq!(active.allocation_failed, 1);
        assert_eq!(observe.at_capacity, 1);
        for pool in snapshot.pools {
            assert_eq!(pool.count_exhausted, 0);
            assert_eq!(pool.bytes_exhausted, 0);
        }
    }

    #[test]
    fn concurrent_permit_reuse_cannot_inflate_admission_high_water() {
        let metrics = ReceiverMetrics::new();
        let scope = metrics.resource(SessionClass::Observe, ReceiverPoolKind::Invoke, 1, 1);
        let pool = Pool::new(1, 1).with_metrics(scope);
        std::thread::scope(|threads| {
            for _ in 0..4 {
                let pool = &pool;
                threads.spawn(move || {
                    for _ in 0..10_000 {
                        loop {
                            if let Ok(charge) = pool.try_acquire(1) {
                                std::thread::yield_now();
                                drop(charge);
                                break;
                            }
                            std::hint::spin_loop();
                        }
                    }
                });
            }
        });
        let snapshot = metrics.snapshot();
        let pool = snapshot
            .pools
            .iter()
            .find(|pool| {
                pool.class == SessionClass::Observe && pool.pool == ReceiverPoolKind::Invoke
            })
            .unwrap();
        assert_eq!(pool.admitted, 40_000);
        assert_eq!(pool.count_used, 0);
        assert_eq!(pool.bytes_used, 0);
        assert_eq!(pool.count_high_water, Some(1));
        assert_eq!(pool.bytes_high_water, 1);
    }
}
