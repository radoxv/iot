# Ownership, Lifetime (`-gc none`) & Error Atomicity — `radoxv/iot`

`radoxv/iot` compiles and runs under both default Boehm GC and `-gc none`,
and is designed and gated for **0 leaks** under Linux GCC ASan/LSan/UBSan
(`make lsan` and `make ext-probe`) and **0 diagnostics** under `vlint`
(`make lint`).

## 1. Ownership & Teardown Rules

- **Borrowed inputs & explicit rollback:** constructors and mutators borrow
  caller-supplied strings, byte slices, and config structs for the duration of
  the call and deep-clone retained data using explicit rollback guards
  (`mut ok := false; defer { if !ok { ... } }`) so rejected calls leak 0 bytes.
- **Heap-stable mutex handles:** every synchronized single-owner container
  (`Registry`, `Provisioner`, `FirmwareManager`, `Fleet`, `Gateway`, `Spool`,
  `SeqDedupWindow`, `HealthMonitor`, `ManagementClient`, `RobotFleetAdapter`) stores its
  `sync.Mutex` and mutable state in a heap-allocated `*State` struct so
  returning or moving the handle by value never copies an initialized POSIX
  `pthread_mutex_t`. `close()` synchronizes under `state.mtx`, and
  `Gateway.ingest` never holds `state.mtx` across blocking `flow.Channel.send`.
- **Gateway queue drain & backpressure ownership:** `Gateway.destroy()` closes
  the channel, drains every remaining `NormalizedMessage` via `try_recv()`,
  calls `msg.destroy()` on each item, and only then calls `ch.destroy()`. Under
  `flow.BackpressurePolicy.drop_oldest`, `Gateway.ingest` explicitly destroys
  any evicted `NormalizedMessage` returned in `SendResult.evicted` and returns
  `.routed_evicted_oldest`; under `.drop_newest`, the unqueued message is
  destroyed immediately before returning `.dropped_backpressure`. Similarly,
  `AdaptiveBatcher.destroy()` closes and drains every queued `MessageBatch` and
  pending `NormalizedMessage`, and `MessageBatch.write_to_sink` borrows
  elements to `sink.write` and destroys only the acknowledged prefix
  `[0..wrote)` (sinks retaining acknowledged items beyond the callback must
  clone them via `NormalizedMessage.clone()`).
- **Provider-returned owned constructors:** external `*ProviderRef` callbacks
  construct owned return values exclusively via public constructors
  (`provision.new_verified_bootstrap`, `gateway.new_normalized_payload`,
  `management.new_provider_response`, `robotfleet.new_robot_snapshot`) so
  teardown ownership is unambiguous across module boundaries.
- **Borrowed `*Ref` and construction-bound authority lifetimes:** callers must
  keep bound `CapabilityRegistry`, `Registry`, `Provisioner`, `observe.ClockRef`,
  `observe.RedactorRef`, and `*ProviderRef` / `*AuthorityRef` backing objects
  at stable addresses until every dependent handle has called `destroy()`.
- **Provisioner secret/audit failure boundary:** `Provisioner.rotate` and
  `Provisioner.revoke` pre-validate audit capacity, clock, and redaction before
  mutating `SecretStore`; if an external vault callback fails mid-teardown,
  enrollment state fails closed and returns `err_provider_failed` rather than
  claiming rollback of an irreversible secret destruction.
- **Zero raw secret retention:** `iot.provision` mints credentials into a
  bounded scratch slice that is zeroized via `memory.zeroize_bytes` immediately
  after storage in `security.secrets.SecretStore` and on every error path.

### Owning Types Requiring `destroy()` Under `-gc none`

| Module | Owning types |
| --- | --- |
| `iot` | `DeviceId`, `DeviceProfile`, `Device` |
| `iot.registry` | `DeviceRecord`, `DeviceGroup`, `QueryPage`, `Registry` |
| `iot.provision` | `CredentialRef`, `Enrollment`, `ProvisionResult`, `Provisioner` |
| `iot.twin` | `PropertyValue`, `Revision`, `DesiredProperty`, `ReportedProperty`, `PropertyDelta`, `TwinDiff`, `Twin` |
| `iot.firmware` | `FirmwareRef`, `FirmwareManager` |
| `iot.fleet` | `DeviceRolloutOutcome`, `RolloutReport`, `FleetHealthReport`, `Fleet` |
| `iot.gateway` | `Route`, `NormalizedPayload`, `NormalizedMessage`, `MessageBatch`, `Gateway`, `AdaptiveBatcher` |
| `iot.offline` | `SpoolEntry`, `PendingBatch`, `Spool`, `SeqDedupWindow` |
| `iot.health` | `Diagnostic`, `MaintenanceEvent`, `HealthReport`, `HealthMonitor` |
| `iot.management` | `ProviderResponse`, `Report`, `ManagementClient` |
| `iot.robotfleet` | `RobotRef`, `RobotSnapshot`, `ServiceStatus`, `FleetView`, `RobotFleetAdapter` |

### Pure Value Types (0 Heap Allocations)

`iot.FirmwareVersion`, `iot.DeviceStatus`, `firmware.PartitionInfo`,
`firmware.UpdateStatus`, `offline.Checkpoint`, `offline.DeliveryState`,
`offline.EnqueueResult`, `offline.SpoolStats`, `offline.SeqDedupConfig`,
`offline.SeqDedupResult`, `offline.SeqDedupStats`, `health.Health`,
`management.ObjectRef`, `gateway.RoutePolicy`, `gateway.GatewayStats`,
`gateway.AdaptiveBatchConfig`, `gateway.BatchPushResult`,
`gateway.BatchFlushResult`, `gateway.BatchStats`,
`fleet.RolloutPolicy`, and all enum discriminants allocate 0 bytes.

## 2. V 0.5.3 `-gc none` Safeguards

- All domain errors use `base.errors.new_literal(code, category, '...')` with
  disjoint codes in `140000..141099`; release caught errors with
  `base.errors.destroy_error(err)`.
- Fixed-size arrays (`[N]u8`) are avoided inside structs returned in `!R`, and
  `&T` methods do not return `!R` containing raw pointers/`voidptr` (preventing
  V 0.5.3 `vlang/v#33658` heap-promotion leaks).
- No `vlib/log`, `os.stat`, or `os.mmap_open` calls appear anywhere in the
  repository; file-backed persistence delegates to `storage.journal.Journal`.
- `make ext-probe` compiles an external consumer under `-W`, `-no-skip-unused`,
  and `-W -gc none` ASan/LSan/UBSan to verify transitive generic instantiation
  (such as `storage.journal` internal maps).

## 3. Error Atomicity & Concurrency Contract

- Every `*_into(..., mut dst []u8)` function validates inputs and `dst.len`
  before mutating a single byte of `dst`.
- Rejected calls to `Device.update_profile`/`update_status`, `Registry` CAS
  mutations, `Provisioner.enroll`/`rotate`/`revoke`, `Twin.set_desired`/
  `merge_remote_desired`/`report_observed`, `Spool.enqueue`/`ack`/
  `record_retry`, `Gateway.ingest`, `HealthMonitor.record_*`, and
  `RobotFleetAdapter.request_task_handoff` leave live state completely
  unchanged.
- Mutex-protected containers (`Registry`, `Provisioner`, `FirmwareManager`,
  `Fleet`, `Gateway`, `Spool`, `HealthMonitor`, `ManagementClient`,
  `RobotFleetAdapter`) synchronize concurrent calls while alive; callers must
  ensure no concurrent calls overlap `destroy()`. Zero background threads and
  zero global mutable state exist in the library.
