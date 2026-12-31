# Receiver metrics

[Documentation](README.md) · [Processor SDK](processors.md#rust-sdk) · [Observation](observation.md)

## Share a collector

Receiver applications can share a process-owned `ReceiverMetrics` through
`ReceiverConfig::with_metrics(metrics.clone())` and read `metrics.snapshot()`.
Metrics are optional and do not affect admission or acknowledgement durability.
Use the same collector for all configurations sharing a `FamilyRegistry`,
including reconnects. A new collector starts new counters. The application owns
its public process/reset identifier and API serialization. Snapshots contain no
session identifiers, binding values or payload metadata.

## Session and pool counts

`ReceiverMetricsSnapshot` reports active/started/ended negotiated sessions,
fixed pool rows and fixed latency rows for active and observation lanes.
`registry_failures` separately counts fatal invoke-capacity,
finalization-capacity and allocation failures in the local correlation registry.
These must not be labelled retryable invoke-pool refusals. Pool rows track the
following resources.

| Role | Count unit | Byte scope |
| --- | --- | --- |
| `Invoke` | Admitted invocations | Exact inbound frame body retained from header admission through handler task return, including completion-channel enqueue |
| `Finalize` | Admitted finalizations | No independently charged byte pool |
| `WriterQueue` | Frames waiting in the writer channel | No independent byte pool |
| `WriterBacklog` | Frames waiting behind the writer channel | No independent byte pool |
| `WriterBytes` | Not applicable | Exact outbound frame bodies across backlog, channel and the active write |

Each row provides current usage, high-water usage where measurable, attempts,
admissions and count/byte/other refusal counters. The writer channel's current
count is an advisory estimate that can briefly include a frame handed to the
writer before its metric charge is released. Its count high-water is unavailable
(`None`), because the channel releases its slot before that handoff is
observable. Count high-water is also `None` for the byte-only writer budget.
Other counters and measured high-water values last for the collector lifetime.
Optional count/byte capacities are `None` for dimensions that do not apply,
rather than invented limits. `count_capacity` and `byte_capacity` sum unique
retained pools, including disconnected families. `connected_count_capacity` and
`connected_byte_capacity` report the subset belonging to currently connected
sessions. Reconnecting a family reuses its pool and never adds its capacity
twice. Detached durable work remains charged after disconnect. An idle
disconnected family can retain capacity without being available for new work.
Current usage and capacity are concurrent advisory reads, not a promise that
another admission will succeed. A full writer channel can successfully spill
into its bounded backlog, so its count-exhausted attempts are not themselves
lost observations.

## Latency and missing samples

The stages are `OrderingWait`, `ActiveHandler`, `ObservationHandler`,
`FinalizeHandler`, `ReplyQueue` and `ReplyWrite`. Ordering includes dispatch
scheduling and waiting for the previous observation under the same ordering key.
Handler durations include awaits and are not CPU time. Handler outcomes classify
the returned callback result. A successful callback can still fail subsequent
SDK output validation. Reply queue time starts when the handler returns (or a
deadline reply is produced), before encoding and completion-channel enqueue, and
ends when the writer starts that reply. Local write completion only means the
full frame was written locally. It proves neither peer receipt nor an end-to-end
acknowledgement. Dropped work, failures and deadlines have separate bounded
outcomes. Cancellation and timeout never become successful local-write samples.

`LatencyMetric::new(pending_limit)` provides the same neutral measurement for
application stages. `start()` returns a timer. `finish(LatencyOutcome)` records
one outcome, and dropping an unfinished timer records cancellation. Histograms
retain all five-second slices overlapping the trailing five minutes, with at
most five seconds of oldest-boundary approximation. Snapshots expose actual
window start/end, count, sum, outcome counts and cumulative buckets with finite
upper bounds of 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 25, 50, 100, 250, 500, 1000,
2500, 5000, 10000, 30000 and 60000 milliseconds, followed by infinity. The
approximate p50/p95/p99 are upper bucket bounds. They are absent for an empty
histogram or a percentile in infinity. Aggregate buckets before computing
percentiles. Snapshot times map monotonic elapsed time through the collector's
wall-clock origin, so later wall-clock corrections cannot change durations.

Pending counts include all timers. Oldest ages track at most the configured
limit, capped at 65,536 (8192 per SDK stage). Histogram recording and age
registration never wait for collection locks. `omitted_samples` and
`omitted_pending` are lifetime coverage-loss counters. Consumers must expose
them and `available`, rather than presenting partial coverage as complete. There
are no per-event database writes, exporters or payload parsing in this
collector. Caller admission losses and caller admitted-to-ACK latency are not
inferable from these receiver-local measurements.
