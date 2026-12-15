# Module `iot.gateway` (V6 Surface: `iot.gateway`)

- **Layer:** 1 (`gateway/gateway.v`, `gateway/batch.v`, imports `iot`)
- **Error range:** `140600..140699` (including `err_clock_domain_mismatch = 140614`,
  `err_clock_regression = 140615`, `err_overflow = 140616`)
- **DRIFT contract:** [`.drift/contracts/iot-gateway.toml`](../../.drift/contracts/iot-gateway.toml)

## Responsibility

Implements a bounded edge gateway (`Gateway`), authorized destination routing
(`Route`, `RouteSpec`, `RoutePolicy` backed by `wire.Endpoint`), explicit
backpressure via `flow.Channel`, protocol normalization (`ProtocolAdapterRef`)
preserving observation quality without loss, and deterministic adaptive
age-and-size batching (`AdaptiveBatcher`, `MessageBatch`) wrapping
`flow.Batch[NormalizedMessage]` and `flow.Channel[MessageBatch]` over a
monotonic `base.clock` domain.

## Key Types & Signatures

- `pub fn implements_network_listener() bool` (always `false`)
- `pub const right_write`, `pub fn scope_for_tenant(tenant_id) !string` (`/iot/gateway/<tenant_id>`)
- `pub enum IdentityPolicy { unset, authenticated_only, allow_discovery_hint }`
- `pub enum IngressOutcome { unset, routed, routed_evicted_oldest, dropped_backpressure }`
- `pub enum AdaptiveMode { unset, fixed, aimd }`
- `pub enum BatchFlushReason { unset, none, size_items, size_bytes, max_age, manual, close }`
- `pub enum BatchPushOutcome { unset, buffered, flushed, flushed_evicted_oldest, flushed_dropped_newest }`
- `pub enum BatchFlushOutcome { unset, no_flush, flushed, flushed_evicted_oldest, flushed_dropped_newest }`
- `ProtocolAdapterRef`: `validate() !` (`normalize_fn` -> `!NormalizedPayload`)
- `RoutePolicy`, `RouteSpec`, `GatewayConfig`, `IngressEnvelope`, `AdaptiveBatchConfig`: `validate() !`
- `NormalizedPayload`: `new_normalized_payload(...) !NormalizedPayload`, `destroy()`
- `NormalizedMessage`: gateway-stamped `route_id()`, `destination_uri()`,
  `tenant_id()`, `device_key()`, `device_trust()`, `device_id_clone()`,
  `topic()`, `payload_view()`, `observed_at()`, `quality()`, `sequence()`,
  `clone()`, `destroy()`
- `MessageBatch`: single-owner wrapper over `flow.Batch[NormalizedMessage]`
  exposing `is_valid()`, `len()`, `cap()`, `is_empty()`, `bytes()`, `seq()`,
  `reason()`, `oldest_ns()`, `flushed_ns()`, `clock_domain_id()`, `age_ns()`,
  `as_flow_batch()`, `at(index) !NormalizedMessage`,
  `write_to_sink(mut ctx, sink) !int`, `destroy()`
- `AdaptiveBatcher`: `new_adaptive_batcher(AdaptiveBatchConfig) !AdaptiveBatcher`,
  `is_valid()`, `push(mut ctx, mut msg) !BatchPushResult`,
  `push_at(mut ctx, mut msg, now) !BatchPushResult`,
  `poll_flush(mut ctx) !BatchFlushResult`, `poll_flush_at(mut ctx, now) !BatchFlushResult`,
  `flush_now(mut ctx) !BatchFlushResult`, `flush_now_at(mut ctx, now) !BatchFlushResult`,
  `close_and_flush(mut ctx) !BatchFlushResult`, `close_and_flush_at(mut ctx, now) !BatchFlushResult`,
  `take_pending() !(MessageBatch, bool)`,
  `try_receive_batch() !(MessageBatch, bool)`,
  `next_deadline_ns() !(u64, bool)`, `target_items()`, `pending_len()`,
  `pending_bytes()`, `stats() BatchStats`, `close()`, `destroy()`
- `Gateway`: `new_gateway(GatewayConfig, mut cap_reg) !Gateway`,
  `register_adapter(ProtocolAdapterRef) !`,
  `add_route(actor, cap_tok, RouteSpec) !`,
  `remove_route(actor, cap_tok, route_id) !`, `route_count()`,
  `ingest(mut ctx, &IngressEnvelope) !IngressOutcome`,
  `ingest_batched(mut ctx, &IngressEnvelope, mut AdaptiveBatcher) !BatchPushResult`,
  `ingest_batched_at(mut ctx, &IngressEnvelope, mut AdaptiveBatcher, now) !BatchPushResult`,
  `try_receive() !(NormalizedMessage, bool)`, `stats() GatewayStats`,
  `close()`, `destroy()`

## Invariants & Honest Boundaries

- **Authorized routes & gateway-stamped identity:** every `Route` parses and
  validates its destination via `wire.parse_endpoint` and requires canonical
  scope `'/iot/gateway/<tenant_id>'` against the construction-bound
  `CapabilityRegistry`. `Gateway` itself stamps authorized route, destination
  URI, full `DeviceId`/`IdentityTrust`, and sequence onto `NormalizedMessage`
  in both single-message (`ingest`) and batched (`ingest_batched*`) paths.
- **Conservative quality non-upgrade law:** normalization may preserve or
  conservatively degrade `observations.quality.Quality`, never reduce severity
  or strip caveat flags (`err_quality_upgrade_forbidden`).
- **Deterministic adaptive age/size batching:** flushes at the first satisfied
  condition among `count >= target_items`, `bytes >= max_bytes` (pre-flushing
  existing pending messages whenever `msg_bytes > max_bytes - pending_bytes`),
  and overflow-free `now_ns - oldest_ns >= max_age_ns`, plus explicit
  `flush_now()` and `close_and_flush()`. Under `.aimd`, `target_items` stays
  strictly clamped in `[min_items, max_items]` (`+grow_step` on `.size_items`,
  `/shrink_divisor` on `.max_age`, unchanged on `.size_bytes`/`.manual`/`.close`).
  `next_deadline_ns()` fails closed with `err_overflow` if `oldest_ns + max_age_ns`
  overflows `u64`.
- **Error atomicity & ownership:** `push`/`push_at` move ownership and zero the
  caller's `mut msg` only on success; on any error, `msg` remains valid and
  caller-owned. Under `.fail_fast`, every rejected push or flush (including
  two-flush pushes requiring 2 free ready slots) leaves pending state, clock,
  target, sequence, and ready queue completely unchanged. Under `.block`, if a
  two-flush push commits a prior expired/byte-split pending batch and then fails
  on the second blocking send (cancellation, deadline, or concurrent `close()`),
  the first batch remains safely delivered in `ready`, `pending` is empty, and
  caller retains `msg` intact (100% message conservation). `take_pending()`
  recovers any pending items remaining after an emergency `close()` once active
  operations exit.
- **Sink borrow-only contract:** `MessageBatch.write_to_sink` borrows elements
  to `sink.write` and immediately destroys the acknowledged prefix `[0..wrote)`
  under `-gc none`; sinks that retain messages beyond the callback must clone
  them via `NormalizedMessage.clone()`.
- **Explicit backpressure, stats & concurrency:** delegates inflight and
  ready-batch queuing to `flow.Channel` under an explicit non-unset
  `flow.BackpressurePolicy`. Mutating batcher operations serialize via a
  cancellation-aware waiter queue so waiting callers honor context deadlines
  and cancellation without holding `state_mtx` across blocking sends or holding
  `Gateway.state.mtx` across adapter callbacks. On `Gateway.ingest_batched*`,
  `GatewayStats.accepted`/`routed_bytes` count messages handed to the batcher
  (batch-level drops/evictions are reported in `BatchStats`), and `sequence()`
  is reserved at route admission before external adapter normalization;
  `ingest_batched_at` performs fast pre-adapter clock prevalidation followed by
  authoritative serialized monotonicity validation inside `push_at`.
- **No built-in socket listener:** physical protocol framing/sockets stay in
  external adapters (`implements_network_listener() == false`).
