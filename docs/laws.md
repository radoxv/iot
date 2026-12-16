# Mathematical Laws & Independent Oracles — `radoxv/iot`

Every module pairs unit, negative, and boundary suites (`*_test.v`) with
deterministic law and model-based suites (`*_laws_test.v`) using pinned seeds
and independent reference oracles that never reuse internal production
predicates.

## 1. `iot` (`iot.device`)

- **Authenticated Identity Dominance:** `discovery_is_authenticated() == false`;
  any `DeviceId` with `.unverified_discovery_hint` fails `require_authenticated()`
  and `new_device()`, and `DeviceId.format_canonical_into` round-trips
  `<tenant_id>/<device_key>` with exact error atomicity on undersized `dst`.
- **Freshness Monotonicity & Domain Separation:** for any valid `DeviceStatus`
  with `max_age > 0`, `is_fresh_at(now)` transitions monotonically from `true`
  (`age <= max_age`) to `false` (`age > max_age`) in the same clock domain;
  cross-domain `now` or `now < observed_at` always fails closed.
- **Profile & Status Revision Monotonicity:** `update_profile` and
  `update_status` strictly require `new_rev > current_rev`; rejected updates
  leave previous state intact.

## 2. `iot.registry`

- **Model Refinement & Optimistic CAS Law:** over randomized insert/replace/
  remove/group-upsert/query sequences against an independent map oracle,
  revisions increment strictly by `+1` on accepted writes, stale
  `expected_revision` fails atomically, cross-tenant actors never read or
  mutate records, and `query` pages partition the sorted key set without gaps
  or duplicates.
- **Journal Recovery Round-Trip:** closing and reopening a file-backed
  `Registry` recovers the exact live records, revisions, and `DeviceGroup`
  memberships.

## 3. `iot.provision`

- **Enrollment Idempotency & Conflict Law:** replaying an identical
  `(device_key, idempotency_key, evidence)` returns the original
  `CredentialRef` with `idempotent_replay == true` without minting a new secret
  version; reusing `idempotency_key` for a different device or evidence digest
  fails closed with `err_conflict`.
- **Revocation Irreversibility & Zero-Secret-Leak Invariant:** once revoked,
  neither `rotate` nor `is_credential_active` can ever return active; every
  `CredentialRef.str()` returns `'[CREDENTIAL_REF REDACTED]'`.

## 4. `iot.twin`

- **Intent/Observation Orthogonality Law:** `set_desired` /
  `merge_remote_desired` never change `ReportedState`; `report_observed` /
  `report_absent` never change `DesiredState`.
- **Causal Revision Join-Semilattice:** `Revision.merge` is commutative,
  associative, and idempotent across arbitrary multi-replica schedules;
  concurrent updates are detected by `compare() == .concurrent` and handled
  strictly per `ConflictPolicy`.
- **Diff Convergence & Freshness Law:** `diff_at(now)` is converged
  (`blocking_delta_count() == 0`) if and only if every desired key has a
  matching, valid, fresh reported value; informational `.reported_extra` keys
  are counted separately in `extra_count()`, and stale or absent reported
  values always emit blocking `.reported_stale` / `.reported_unknown` deltas.
- **Replicated Order-Independence Law:** exporting `DesiredUpdate`s and merging
  concurrent updates under `.prefer_higher_replica` in reversed delivery order
  converges to identical values and causal `Revision`s; finite floats follow
  IEEE-754 numeric equality (`-0.0 == +0.0`).

## 5. `iot.firmware`

- **Cryptographic Target Binding & Anti-Rollback Law:** `stage_for_trial`
  verifies the signed `canonical_target_payload` (`target_board` + version +
  epoch + digest) before any flash call; installing any firmware with
  `security_epoch < highest_epoch` fails closed with `err_rollback_rejected`,
  and `highest_epoch` advances durably only upon `confirm_boot`.
- **Two-Phase Trial Recovery & Single-Use Rollback Law:** failed or interrupted
  trial boots reconcile via `recover()` back to the prior confirmed slot and
  epoch without needing a `RollbackTicket`; post-confirm rollbacks require a
  signed `updates.RollbackTicket` whose `ticket_id` cannot be replayed.

## 6. `iot.fleet`

- **Integer Failure-Rate Circuit Breaker Law:** exact integer inequality
  `failed * 1_000_000 > attempted * max_failure_rate_ppm` (with `u64`
  overflow-checked math) halts remaining rollout devices once
  `attempted >= min(min_samples_before_halt, group.len())`, with
  `succeeded + failed + skipped == group.len()`.
- **Approval & Cross-Rollout Rate-Limit Conservation:** rollouts under
  `.require_independent_approval` never invoke `executor` if the bound
  `ChangePolicyRef` denies; cumulative executions across back-to-back rollouts
  within any monotonic `rate_window` never exceed `rate_limit_per_window`.
- **Health Partition Law:** `healthy + degraded + stale + unknown + faulty == total_devices`.

## 7. `iot.gateway`

- **Conservative Quality Non-Upgrade Law:** for every normalized message,
  `normalized.quality.severity() >= input.quality.severity()` and
  `(normalized.quality.flags() & input.quality.flags()) == input.quality.flags()`;
  any adapter attempting to upgrade `.stale`/`.uncertain`/`.unknown`/`.bad` or
  strip caveat flags fails closed with `err_quality_upgrade_forbidden`.
- **Bounded Backpressure & Stamped Identity:** inflight depth never exceeds
  `max_inflight`; `Gateway` itself stamps authorized route, destination URI,
  and full `DeviceId`/`IdentityTrust` onto every `NormalizedMessage`.
- **Adaptive Age/Size Batch Conservation & AIMD Clamp Law:** against an
  independent reference state-machine oracle on `ManualClock` across bursty,
  trickle, `min_items == 1` shrink-then-grow, boundary-size, oversize,
  clock-error, and backpressure-rollback schedules, `accepted_messages ==
  delivered_messages + pending_items + inflight_messages + ready_messages +
  dropped_newest_messages + evicted_oldest_messages` holds at every step,
  every rejected `.fail_fast` operation preserves a bit-identical pre/post
  state snapshot (except the designated rejection counter), delivered messages
  preserve strict FIFO sequence order with zero duplicates or silent drops,
  every emitted `MessageBatch` satisfies `1 <= len <= max_items` and
  `bytes <= max_bytes`, `target_items` stays strictly clamped in
  `[min_items, max_items]`, and age expiration uses overflow-free
  `now_ns - oldest_ns >= max_age_ns` with `next_deadline_ns()` failing closed
  on `u64` overflow.

## 8. `iot.offline`

- **Delivery Conservation & Attempt-Generation Law:** against an independent
  model oracle over enqueue/dedup/inflight/ack/retry/drop sequences,
  `pending + inflight + acked + dead_letter + dropped == unique_accepted_enqueues`,
  `attempts` increments once per `mark_inflight`, stale `attempt_id`
  completions fail closed with `err_stale_attempt`, and `Checkpoint` carries a
  verified CRC32C across contiguous terminal entries.
- **Crash-Recovery Persistence Law:** reopening a file-backed `Spool` restores
  the exact durable `Checkpoint`, payload bytes, `SampleTime`/`Quality`,
  dedup keys, and recovers previously `.inflight` claims to `.retry_scheduled`.
- **Sliding-Bitmap Sequence Deduplication & Horizon Parity Law:** across
  70,000+ randomized in-order, burst-reordered, duplicate, far-late exception,
  variable gap-jump (`gap_len == E` vs `E + 1`, verified by naive per-element
  reference scanning for all advances `<= 100,000`), progressive near-`max_u64`
  advancement, zero-exception, and age-decisive (`max_late_span < max_exceptions`)
  schedules, `SeqDedupWindow` achieves 100% exact verdict, `peek`, `highest_seq`,
  `window_floor`, `horizon_floor`, `active_exceptions`, `confirmed_prefix`, and
  all five cumulative counter parity on every step against an independent
  unbounded `map[u64]bool` + horizon cutoff oracle; explicit `advance_epoch`
  transitions reset sequence state fail-closed while preserving cumulative
  lifetime counters; and CRC32C snapshots validate structural and counter
  invariants and recover exact state across lost trailing checkpoints via
  idempotent WAL replay.

## 9. `iot.health`

- **Stale/Unknown Preservation & Redaction Law:** stale or absent device
  statuses never classify as `.healthy`; sensitive tokens in diagnostic details
  or maintenance notes are sanitized by `observe.RedactorRef` and absent from
  every retained `HealthReport`; `remove_device` reclaims bounded capacity.

## 10. `iot.management`

- **LwM2M `ObjectRef` Round-Trip & Error Atomicity:** `parse_object_ref` and
  `format_into` form a bijection over canonical `/<obj>/<inst>` and
  `/<obj>/<inst>/<res>` paths; malformed paths and undersized `dst` fail
  atomically.
- **Pre-Provider Gate & Device-Verified Twin Safety Law:** unregistered
  devices, inactive credentials (under `.require_active_enrollment`), and
  missing `/iot/management/<tenant>/<obj>` capabilities fail before invoking
  `ManagementProviderRef`; `sync_report_to_twin` verifies `tw.matches_device`
  and mutates only `ReportedState`.

## 11. `iot.robotfleet`

- **External Safety Authority Dominance Law:** `request_task_handoff` never
  invokes `provider.handoff_fn` unless the construction-bound
  `SafetyAuthorityRef` verifies and atomically consumes a single-use clearance
  for `(tenant, fleet, robot, task_id)` at the adapter's trusted clock.
- **FleetView Freshness Partition:** `available + stale + fault <= robots.len()`,
  stale/faulted snapshots degrade `ServiceStatus`, and `to_fleet_health_report`
  preserves exact `iot.fleet.FleetHealthReport` partition counts.
