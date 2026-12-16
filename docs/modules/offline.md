# Module `iot.offline` (V6 Surface: `iot.offline`)

- **Layer:** 1 (`offline/offline.v`, imports `iot`)
- **Error range:** `140700..140799`
- **DRIFT contract:** [`.drift/contracts/iot-offline.toml`](../../.drift/contracts/iot-offline.toml)

## Responsibility

Provides a crash-recoverable persistent spool (`Spool`) backed by
`storage.journal.Journal` for intermittent connectivity, with explicit quota
and loss policy (`OverflowPolicy`), bounded deduplication, atomic versioned
`Checkpoint` persistence, and distinct delivery tracking (`DeliveryState`),
plus an additive opt-in sliding-bitmap sequence deduplicator (`SeqDedupWindow`)
with a bounded far-late exception set for monotonic/bounded-reorder `u64`
device sequence streams.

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
- Opt-in numeric sequence deduplication (`offline/seq_dedup.v`):
  - Bounds & error codes: `min_seq_dedup_window_bits = 64`,
    `max_seq_dedup_window_bits = 1_048_576`, `max_seq_dedup_exceptions = 65_536`,
    `err_epoch_mismatch = 140715`, `err_buffer_too_small = 140716`
  - `pub enum SeqDedupOutcome { unset, accepted, duplicate, too_old }`
  - `SeqDedupConfig` (0-heap): `window_bits`, `max_exceptions`, `max_late_span`,
    `initial_epoch`; `validate() !`
  - `SeqDedupResult` (0-heap): `outcome`, `epoch`, `seq`, `highest_seq`,
    `window_floor`, `horizon_floor`
  - `SeqDedupStats` (0-heap): state, `confirmed_prefix`, counters, and exact
    `memory_footprint_bytes`
  - `SeqDedupWindow`: `new_seq_dedup_window(SeqDedupConfig) !SeqDedupWindow`,
    `decode_seq_dedup_window(src []u8) !SeqDedupWindow`,
    `check(seq) !SeqDedupResult`, `check_epoch(epoch, seq) !SeqDedupResult`,
    `check_batch_into(seqs, mut dst) !int`,
    `peek(seq) !SeqDedupResult`, `peek_epoch(epoch, seq) !SeqDedupResult`,
    `advance_epoch(new_epoch) !`, `stats() SeqDedupStats`,
    `memory_footprint_bytes() u64`, `snapshot_encoded_len() !int`,
    `encode_snapshot_into(mut dst) !int`, `destroy()`

## Invariants & Honest Boundaries

- **Opaque string `dedup_key` preserved unchanged:** `Spool.enqueue` continues
  to support arbitrary UTF-8 `(device_key, dedup_key)` strings (including
  eviction-and-re-enqueue semantics under `.drop_oldest_unacked`).
  `SeqDedupWindow` is strictly opt-in for monotonic/bounded-reorder `u64`
  device sequence numbers.
- **Exact unseen-hole sliding bitmap & bounded exception horizon:** when
  `has_seen == true`, `SeqDedupWindow` maintains a power-of-2 circular bitmap
  covering `[window_floor, highest_seq]` and a preallocated fixed-capacity
  open-addressed exception set (backward-shift deletion, O(1) oldest-hole
  eviction, 0 hot-path heap allocations) storing every unseen sequence in
  `[horizon_floor, window_floor)`. Sequences `< horizon_floor` fail closed as
  `.too_old`; unseen sequences in `[horizon_floor, window_floor)` present in the
  exception set return `.accepted` once and `.duplicate` thereafter; seen
  sequences `>= horizon_floor` return `.duplicate`. When exceptions overflow
  `max_exceptions` (or exceed `max_late_span`), the oldest unseen hole is
  evicted and `horizon_floor` advances to `evicted + 1` (failing closed).
- **Explicit monotonic epochs & CRC32C snapshots:** `check_epoch` classifies
  `epoch < current` as `.too_old` (leaving bitmap, exceptions, and `highest_seq`
  unchanged while incrementing cumulative `too_old_count`) and rejects
  `epoch > current` with `err_epoch_mismatch` so a forged future epoch cannot
  advance the active epoch; callers must still authenticate devices and
  validate/bound untrusted in-epoch jumps before calling `check` (a large
  in-epoch forward jump advances `highest_seq` and `horizon_floor`).
  `advance_epoch(new_epoch)` explicitly resets sequence state (bitmap,
  exceptions, `has_seen`, `highest_seq`, `window_floor`, `horizon_floor`) for
  device reboots or `u64` wraparound while preserving cumulative lifetime
  statistics counters. `encode_snapshot_into` / `decode_seq_dedup_window`
  serialize and validate versioned CRC32C-framed snapshots (including counter
  consistency bounds) for crash recovery across lost trailing checkpoints via
  idempotent WAL replay.

- **Explicit quota & loss accounting:** `max_dedup_keys >= max_entries` is
  enforced in `SpoolConfig.validate()`. `.reject_new` fails closed with
  `err_full` without mutating state; `.drop_oldest_unacked` evicts the oldest
  non-terminal entry and increments `SpoolStats.dropped_count` honestly
  (`is_lossless_under_drop_oldest() == false`).
- **Attempt-generation & ack vs retry separation:** `attempts` increments
  exactly once per durable `mark_inflight` claim (including claims interrupted by
  a crash before `ack`/`record_retry`) alongside a fresh monotonic `attempt_id`;
  stale completions fail closed with `err_stale_attempt` (`140713`).
  `record_retry` moves exhausted entries (`attempts >= max_retries`) to
  `.dead_letter` (inspectable via `dead_letter()`); retries never masquerade as
  `.acked`.
- **Atomic checkpoint & crash recovery:** `Checkpoint` carries a verified CRC32C
  bound to `journal_id` and advances strictly monotonically across contiguous
  terminal entries. Reopening a file-backed `Spool` restores payloads,
  `SampleTime`/`Quality`, dedup keys, and recovers previously `.inflight`
  entries deterministically to `.retry_scheduled` (even when
  `attempts >= max_retries`, because an interrupted dispatch has unknown
  delivery outcome; a post-recovery `ack` commits normally, whereas a
  post-recovery `record_retry` transitions immediately to `.dead_letter`; if
  `attempts` already saturated `max_u32`, recovery transitions the entry to
  `.dead_letter` so checkpoint progression never stalls). Note that persisted
  `SampleTime` values follow the `iot.encode_sample_time_into`/
  `decode_sample_time` namespace boundaries (keep hardware `external_device`
  clock IDs below `1 << 62` when mixing with process-local monotonic samples in
  the same spool).
