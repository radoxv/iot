# Changelog

All notable changes to `radoxv/iot` are documented in this file.

## [Unreleased]

- Require 60% line coverage per executable library source file in Linux CI.

- **CI:** `make restart-check` verifies file-backed spool redelivery and durable acknowledgments across real process kills.

## 0.3.2

- Preserve caller buffer ownership when sealing device IDs so later growth does not leak under `-gc none`.
- Reduce encoder and test fixture allocations, verify the zero-value twin teardown fix under `-gc none`, and update the vlint, DRIFT, and CI workflow baselines.

## 0.3.1
- **Defensive hardening across firmware, offline, provision, twin, iot, management, and registry:**
  - `iot.firmware`: pre-verify rollback ticket policy, source/in-session previous-slot binding, expiry, key ID, signature, and replay (running manager pre-check callbacks outside `st.mtx` and re-checking closed state) before invoking `BootloaderProviderRef.activate_fn`, mark `.recovery_required` on any post-activation `Updater.rollback` failure or concurrent close, record committed digest immediately on `Updater.install`/`Updater.rollback`, require a single journal-matching confirmed slot in `recover()`, distinguish forward completion (`.confirmed`) from trial/explicit rollback (`.rolled_back`), and clean up `bg_ctx` and owned config strings in `destroy()`.
  - `iot.offline`: tighten `decode_seq_dedup_window` counter invariants (`far_late_accepted + bitmap_popcount <= accepted_count`, zero counters on empty epoch-0 snapshots) and word-granularity warm-up stray-bit verification; harden `Spool` journal replay to reject trailing bytes on all record types, non-monotonic/zero/`max_u64` sequences, empty keys, `drop_oldest` on terminal entries, stale `attempt_id` reuse, and `max_entries` overflow (`err_limit_exceeded`), plus live `u64` sequence/attempt/quota overflow guards.
  - `iot.provision`: guard `enroll`/`rotate` TTL timestamp overflow checks against negative pre-1970 wall clocks (preventing signed integer overflow UB), reject stale concurrent `rotate()` interleavings with `err_conflict`, add `u64` credential/version overflow guards, and synchronize `audit_len()` under `st.mtx` with closed-state handling.
  - `iot`: preserve `.unknown` and `.bad` qualities conservatively via `mark_stale(.expired)` in `DeviceStatus.evaluate_at` (never upgrading `.unknown` to `.stale`).
  - `iot.twin`, `iot.management`, `iot.registry`: reorder `Twin.resolve_conflict` and `Twin.apply_concurrent_desired` so all fallible clones/merges complete before mutating live state, bound `management.parse_object_ref` to the 18-byte LwM2M maximum in O(1), and add `max_u64` revision overflow guards in `Registry`.

## 0.3.0

- **`iot.offline` opt-in sliding-bitmap sequence deduplicator (`SeqDedupWindow`):**
  add `SeqDedupWindow`, `SeqDedupConfig`, `SeqDedupOutcome` (`.unset`,
  `.accepted`, `.duplicate`, `.too_old`), `SeqDedupResult`, `SeqDedupStats`,
  `new_seq_dedup_window`, `decode_seq_dedup_window`, bounds constants
  (`min_seq_dedup_window_bits = 64`, `max_seq_dedup_window_bits = 1_048_576`,
  `max_seq_dedup_exceptions = 65_536`), and error codes `err_epoch_mismatch`
  (`140715`) and `err_buffer_too_small` (`140716`), while preserving `Spool`'s
  opaque string `dedup_key` path unchanged.
  - Power-of-2 circular `u64` bitmap with 0 heap allocations on the `check` / `check_epoch` / `check_batch_into` / `peek` hot path, paired with a preallocated fixed-capacity open-addressed exception table (backward-shift deletion, O(1) oldest-hole eviction, zero tombstones) tracking unseen far-late arrivals in `[horizon_floor, window_floor)`.
  - Fail-closed validation on zero/non-power-of-2 configs, uninitialized handles, undersized destination buffers (`err_buffer_too_small`, untouched `dst`), stale epochs (`.too_old`), future epochs (`err_epoch_mismatch`), and `max_u64` boundaries (explicit `advance_epoch` rollover).
  - Versioned CRC32C-verified binary snapshot codec (`snapshot_encoded_len`, `encode_snapshot_into`, `decode_seq_dedup_window`) supporting crash recovery with lost trailing checkpoints via idempotent WAL replay.
  - Add 70,000-step independent `map[u64]bool` + horizon differential oracle tests, concurrent ThreadSanitizer tests, and 10 new DRIFT contract cases in `iot-offline.toml`.

## 0.2.0

- **`iot.gateway` adaptive age-and-size batching:** add `AdaptiveBatcher`,
  `AdaptiveBatchConfig`, `AdaptiveMode` (`.fixed`, `.aimd`), `MessageBatch`,
  `BatchFlushReason`, `BatchPushOutcome`, `BatchFlushOutcome`,
  `BatchPushResult`, `BatchFlushResult`, `BatchStats`,
  `NormalizedMessage.clone()`, and `Gateway.ingest_batched` /
  `Gateway.ingest_batched_at` wrapping `flow.Batch[NormalizedMessage]` and
  `flow.Channel[MessageBatch]` over a bound deterministic monotonic
  `base.clock` domain.
  - Deterministic flush at `(count >= target_items || bytes >= max_bytes || now_ns - oldest_ns >= max_age_ns)` plus `poll_flush`, `flush_now`, `close_and_flush`, post-close `take_pending`, and overflow-checked `next_deadline_ns`, with AIMD clamping in `[min_items, max_items]`.
  - Fail-closed validation on zero-value/`.unset` configs, oversized payloads (`err_limit_exceeded`), clock-domain mismatches (`err_clock_domain_mismatch = 140614`), monotonic clock regressions (`err_clock_regression = 140615`), and capacity/deadline/sequence overflows (`err_overflow = 140616`), with strict transactional rollback under `.fail_fast` (including two-flush pushes), cancellation-aware operation serialization under `.block`, live `inflight_messages` conservation accounting, and `MessageBatch.write_to_sink` borrow-only prefix-ack delivery.
  - Allow `base.clock` in `iot.gateway` (`tools/check_imports.py`), add independent state-machine differential oracle tests on `ManualClock`, concurrent TSan batcher tests, and 12 new DRIFT contract cases in `iot-gateway.toml`.
- **CI & release workflows:** align `v_deps` pins in `.github/workflows/ci.yml`
  with the current ecosystem BOM and enable `attach_drift_evidence: true` in
  `.github/workflows/release.yml`.

## 0.1.3

- **`iot.registry` `-gc none` memory-safety fix:** borrow the existing
  `DeviceRecord` in place (`&st.records[key]`) inside `Registry.update_status`
  instead of copying by value before cloning fields, eliminating a 464-byte/call
  V 0.5.3 `memdup` leak under `-gc none` ASan/LSan.
- **`iot.firmware` mutex teardown parity:** call `st.mtx.destroy()` before
  freeing `FirmwareManagerState` in `FirmwareManager.destroy()`, matching the
  lifecycle contract of all other mutex-synchronized modules.
- **Concurrent ThreadSanitizer suite & CI gate:** add deterministic multi-thread
  `spawn` tests across all 9 `sync.Mutex` modules (`firmware`, `fleet`,
  `gateway`, `health`, `management`, `offline`, `provision`, `registry`,
  `robotfleet`), add the fail-closed `make tsan` target in `Makefile`, enable
  `run_tsan: true` in `.github/workflows/ci.yml`, and align the `wire`
  dependency pin to `radoxv/wire@v0.1.1:wire`.

## 0.1.2

- **`iot` & `iot.offline` persisted `SampleTime` v2 high-bit separation:** encode
  high-bit `.external_device` clock IDs (`bits 62..63`, including re-persisted
  rehydrated process-local monotonic timestamps) under canonical v2 domain tag
  `5` in `encode_sample_time_into`/`decode_sample_time`, export the reserved
  monotonic rehydration constants (`persisted_monotonic_domain_mask`,
  `persisted_monotonic_local_clock_id`, `persisted_monotonic_manual_prefix`),
  and tighten persisted domain/wall-flag/absent-wall-zero validation so every
  `SampleTime` accepted by `Spool.enqueue` survives close/reopen and
  re-persistence without `err_corrupt`.
  - *Compatibility & aliasing boundaries:* low-bit `external_device` IDs
    (`< 1 << 62`) stay disjoint from rehydrated monotonic domains; high-bit
    `external_device` IDs share bits `62..63` with rehydrated monotonic domains
    and `monotonic_manual` IDs project modulo `2^62`; wall timestamps preserve
    exact instant/offset/kind/source (`frac_digits` normalizes to `0`). Stores
    written by `0.1.2` containing v2 tag-`5` frames cannot be read by
    `0.1.0`/`0.1.1`, and legacy `0.1.0`/`0.1.1` tag-`4` frames with bits
    `62..63` set remain rejected as corrupt.
- **`iot.offline` crash-recovery retry semantics:** guard `attempts` against
  `u32` wraparound in `mark_inflight` and journal replay, transition
  `max_u32`-saturated `.inflight` entries to `.dead_letter` on recovery so
  checkpoint advancement never stalls, and document/test how crash-interrupted
  `.inflight` dispatches interact with `max_retries`.

## 0.1.1

- **`iot.offline` crash recovery:** allow valid monotonic post-crash
  `rec_mark_inflight` re-dispatch during journal replay, advance checkpoint and
  reclaim committed `.acked` entries during `rec_drop_oldest` replay so
  subsequent `rec_retry` checkpoints reconcile cleanly, return `err_invalid_state`
  consistently when replaying `ack`/`mark_inflight`/`record_retry` against
  reclaimed `.acked` entries, and add unclean-reopen / torn-frame / ACK-replay
  crash-boundary tests.
- **CI & docs:** pin shared workflows to `radoxv/.github` `v1.0.4`, align
  `embedded` and `inspect` dependency pins to `v0.1.1`, and clean `.github/SECURITY.md`.

## 0.1.0

- Complete Phase-05 implementation, hardening, and verification across all 11
  V6 `iot` surfaces (`140000..141099`) with dual GC / `-gc none` support:
  - Root module `iot` (`iot.device`, `140000..140099`): non-forgeable
    authenticated `DeviceId` derived exclusively from `security.identity.Identity`
    or `security.attestation.AttestationResult` (distinct from `new_discovery_hint`),
    HMAC-SHA256 authenticated storage sealing (`seal_persisted_into`/
    `unseal_persisted_device_id`), clock-domain-separated `SampleTime` codecs,
    `DeviceProfile` with `updates.SemVer`-composed `FirmwareVersion`,
    same-domain `DeviceStatus`, and `Device`.
  - Submodule `iot.registry` (`iot.registry`, `140100..140199`): tenant-isolated
    `Registry` bound at construction to `security.capabilities.CapabilityRegistry`
    with canonical `/iot/registry/<tenant_id>` scopes, monotonic per-key
    revisions across delete/reinsert, referentially checked `DeviceGroup`,
    bounded pagination, and HMAC-authenticated `storage.journal.Journal`
    persistence with strict replay validation.
  - Submodule `iot.provision` (`iot.provision`, `140200..140299`): enrollment
    lifecycle (`Enrollment`, `ProvisionResult`) with `TrustProviderRef`
    verified bootstrap, idempotency replay/conflict detection, redacted
    `CredentialRef` and `EnrollmentRequest`, constant-time `verify_credential`,
    rotation/revocation, and inspectable hash-chained `security.AuditLog`.
  - Submodule `iot.twin` (`iot.twin`, `140300..140399`): digital twin strictly
    separating `DesiredState` intent from `ReportedState` observations
    (`observations.provenance.Source`), causal `DesiredUpdate` replication via
    `syncdata.clock.VectorClock` + `state.Revision`, inspectable/resolvable
    `TwinConflict`s, and convergence-distinguishing `TwinDiff`.
  - Submodule `iot.firmware` (`iot.firmware`, `140400..140499`): cryptographically
    target-bound `FirmwareRef`, A/B `PartitionInfo`, `UpdateStatus`, and durable
    two-phase `stage_for_trial` -> `confirm_boot` / `recover` `FirmwareManager`
    backed by `security.updates.Updater` and `BootloaderProviderRef`.
  - Submodule `iot.fleet` (`iot.fleet`, `140500..140599`): tenant-scoped
    `Fleet` reusing `iot.registry.DeviceGroup`, construction-bound
    `ChangePolicyRef` (approving group revision + membership digest), shared
    cross-rollout monotonic window rate limiting, integer ppm circuit-breaker,
    inspectable `security.AuditLog`, and `FleetHealthReport`.
  - Submodule `iot.gateway` (`iot.gateway`, `140600..140699`): bounded edge
    `Gateway` backed by `flow.Channel` backpressure (including `.drop_oldest`
    eviction ownership), capability-authorized `wire.Endpoint` `Route`s,
    gateway-stamped identity/trust metadata, and quality non-upgrade normalization.
  - Submodule `iot.offline` (`iot.offline`, `140700..140799`): crash-recoverable
    `storage.journal.Journal`-backed `Spool` preserving `SampleTime` and
    `Quality`, explicit `OverflowPolicy`, bounded dedup, CRC32C-verified
    `Checkpoint`, attempt-generation-guarded `DeliveryState`, and inspectable
    dead-letter queue.
  - Submodule `iot.health` (`iot.health`, `140800..140899`): privacy-aware
    `HealthMonitor`, `Health`, `Diagnostic`, and `MaintenanceEvent` reusing
    `observations.quality.Quality`, redacting text via `observe.RedactorRef`,
    supporting `remove_device` reclamation, and issuing zero automatic commands.
  - Submodule `iot.management` (`iot.management`, `140900..140999`):
    LwM2M-aligned `ObjectRef`, fail-closed `CredentialPolicy`, least-privilege
    `/iot/management/<tenant_id>/<object_id>` scopes, construction-bound
    registry/provisioner gates, freshness-checked `Report`, and device-verified
    reported-only twin sync.
  - Submodule `iot.robotfleet` (`robotics.fleet`, `141000..141099`):
    Open-RMF-style `RobotRef`, `FleetView` with `FleetHealthReport` projection,
    `ServiceStatus`, and construction-bound external `SafetyAuthorityRef`
    single-use clearance gating on a trusted clock.

## [Unreleased]


- **Tooling (`vlint.toml`):** enable `vlint 0.3.6` rules `mem-spawn-stack-addr-leak = "error"` (`vlang/v#35004`) and `mem-uninit-voidptr-hazard = "warn"` (76/76 rules).
- **CI (`v_deps`):** sync pinned dependency refs to v0.2.2 (storage), v0.4.2 (bench), v0.4.0 (inspect), v0.3.2 (observations).
