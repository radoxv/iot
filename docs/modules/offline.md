# Module `iot.offline` (V6 Surface: `iot.offline`)

- **Layer:** 1 (`offline/offline.v`, imports `iot`)
- **Error range:** `140700..140799`
- **DRIFT contract:** [`.drift/contracts/iot-offline.toml`](../../.drift/contracts/iot-offline.toml)

## Responsibility

Provides a crash-recoverable persistent spool (`Spool`) backed by
`storage.journal.Journal` for intermittent connectivity, with explicit quota
and loss policy (`OverflowPolicy`), bounded deduplication, atomic versioned
`Checkpoint` persistence, and distinct delivery tracking (`DeliveryState`).

## Key Types & Signatures

- `pub fn is_lossless_under_drop_oldest() bool` (always `false`)
- `pub enum OverflowPolicy { unset, reject_new, drop_oldest_unacked }`
- `pub enum DeliveryStatus { unset, pending, inflight, acked, retry_scheduled, dead_letter }`
- `SpoolConfig`: `validate() !`
- `Checkpoint` (0-heap): `is_valid() bool` (`journal_id`, `format_version`,
  `committed_seq`, `acked_count`, `dead_letter_count`, CRC32C `checksum`)
- `DeliveryState` (0-heap): `seq`, `attempt_id`, `status`, `attempts`,
  `last_error_code`, `last_attempt_ns`
- `SpoolEntry` (preserves `observed_at()` and `quality()`), `PendingBatch`: `len()`, `at(i) !SpoolEntry`, `destroy()`
- `Spool`: `open_memory(SpoolConfig) !Spool`,
  `open_file(path, SpoolConfig) !Spool`,
  `enqueue(ctx, &iot.DeviceId, dedup_key, payload, observed_at, qual) !EnqueueResult`,
  `pending(max_items) !PendingBatch`, `dead_letter(max_items) !PendingBatch`,
  `mark_inflight(ctx, seq, now_ns) !DeliveryState`,
  `ack(ctx, seq, attempt_id) !Checkpoint`,
  `record_retry(ctx, seq, attempt_id, error_code, now_ns) !DeliveryState`,
  `delivery_state(seq) !DeliveryState`, `checkpoint() !Checkpoint`,
  `stats() SpoolStats`, `sync() !`, `close() !`, `destroy()`

## Invariants & Honest Boundaries

- **Explicit quota & loss accounting:** `max_dedup_keys >= max_entries` is
  enforced in `SpoolConfig.validate()`. `.reject_new` fails closed with
  `err_full` without mutating state; `.drop_oldest_unacked` evicts the oldest
  non-terminal entry and increments `SpoolStats.dropped_count` honestly
  (`is_lossless_under_drop_oldest() == false`).
- **Attempt-generation & ack vs retry separation:** `attempts` increments
  exactly once per `mark_inflight` claim alongside a fresh monotonic
  `attempt_id`; stale completions fail closed with `err_stale_attempt`
  (`140713`). `record_retry` moves exhausted entries (`attempts >= max_retries`)
  to `.dead_letter` (inspectable via `dead_letter()`); retries never masquerade
  as `.acked`.
- **Atomic checkpoint & crash recovery:** `Checkpoint` carries a verified CRC32C
  bound to `journal_id` and advances strictly monotonically across contiguous
  terminal entries. Reopening a file-backed `Spool` restores payloads,
  `SampleTime`/`Quality`, dedup keys, and recovers previously `.inflight`
  entries deterministically to `.retry_scheduled`.
