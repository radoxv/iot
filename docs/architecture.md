# Architecture & Phase-05 DAG — `radoxv/iot`

`radoxv/iot` implements all 11 IoT and operational fleet interoperability
surfaces assigned to Phase 05 of the V6 industrial ecosystem across 11 strictly
acyclic V modules (root `iot` + 10 submodules).

## 1. Module & Layer Topology (0 Cycles)

```text
Layer 3:  iot.robotfleet (robotics.fleet)
              │   imports: iot, iot.registry, iot.fleet, iot.health
Layer 2:  iot.fleet (iot.fleet)          iot.management (iot.management)
              │  iot, registry,               │  iot, registry,
              │  firmware, health             │  provision, twin
Layer 1:  iot.registry · iot.provision · iot.twin · iot.firmware
          iot.gateway  · iot.offline   · iot.health
              │  each imports only root `iot` internally
Layer 0:  iot (iot.device) — root module (`iot.v`)
```

- **Zero `vlib` or sibling-repo collisions:** none of the 10 top-level submodule
  directories (`registry`, `provision`, `twin`, `firmware`, `fleet`, `gateway`,
  `offline`, `health`, `management`, `robotfleet`) shadow `vlib` modules or
  sibling `radoxv/*` repositories. In particular, the `robotics.fleet` surface
  lives in `iot.robotfleet` so consumers can simultaneously import
  `radoxv/robotics` without module-name collision.
- **Strict Phase-05 external DAG:** direct runtime dependencies are limited
  exclusively to `flow`, `observations`, `observe`, `security`, `state`,
  `storage`, `syncdata`, `wire` plus permitted lower transitive layers (`base`,
  `memory`, `codec`, `inspect`, and audited `vlib` modules `sync`, `time`).
  `drift_v`, `vlib/log`, and all upper/lateral ecosystem repositories are
  forbidden in production code and rejected by `tools/check_imports.py`.

## 2. Progressive Dogfooding & Semantic Boundaries

| Concern | Reused lower-layer primitive |
| --- | --- |
| Errors & categories | `base.errors` (`new_literal`, `Code`, `destroy_error`) |
| Cancellation & deadlines | `base.context as bctx` (`bctx.Context`) |
| Observation freshness & quality | `observations.provenance.{SampleTime,Source}`, `observations.quality.Quality` |
| Identity, attestation & authz | `security.identity.Identity`, `security.attestation.AttestationResult`, `security.Principal`, `security.capabilities.CapabilityRegistry` |
| Secrets & audit trail | `security.secrets.{SecretStore,SecretBytes}`, `security.AuditLog` |
| Signed anti-rollback updates | `security.updates.{Updater,ReleasePackage,RollbackTicket,SemVer}`, `security.primitives.SignatureProvider` |
| Causal revisions & state seq | `syncdata.clock.{VectorClock,ReplicaId,CausalOrder}`, `state.Revision` |
| Durable CRC32C logs & digests | `storage.journal.Journal`, `storage.pages.DurabilityMode`, `codec.ChecksumPolicy`, `inspect.Digest` |
| Bounded backpressure | `flow.Channel`, `flow.BackpressurePolicy` |
| Validated route endpoints | `wire.Endpoint`, `wire.parse_endpoint` |
| Clocks & privacy redaction | `observe.ClockRef`, `observe.RedactorRef` |

**Why `iot.offline.Spool` is distinct from `flow.telemetry.TelemetrySpool` and
`wire.messaging.Broker`:** `flow.telemetry.TelemetrySpool` stores fixed-layout
numeric `Sample` records (`sensor_id, f64`) with sequence-range acks, whereas
`wire.messaging.Broker` is strictly in-memory (`is_durable() == false`).
`iot.offline.Spool` requires durable multi-device byte payloads with preserved
`SampleTime`/`Quality`, per-`(device_key, dedup_key)` deduplication, attempt-id
guarded retry/dead-letter transitions, and crash recovery of `.inflight` claims
directly on `storage.journal.Journal`.

- **Canonical capability scopes & multi-tenant registry isolation:** all
  capability-gated modules publish `right_*` constants and canonical `/`-prefixed
  scope builders (`security.is_canonical_path`) validated against a
  **construction-bound** `CapabilityRegistry` (never passed by untrusted
  per-operation callers):
  - `/iot/registry/<tenant_id>`
  - `/iot/provision/<tenant_id>`
  - `/iot/fleet/<tenant_id>`
  - `/iot/gateway/<tenant_id>`
  - `/iot/management/<tenant_id>/<object_id>`
  - `/iot/robotfleet/<tenant_id>/<fleet_name>`

  *Boundary note:* because `security.capabilities.CapabilityRegistry.check`
  (`v0.1.0`) validates store identity, expiry, revocation, rights, and canonical
  path containment without comparing `CapNode.tenant_id`, multi-tenant deployments
  sharing one `CapabilityRegistry` must never issue root `'/'` or cross-tenant
  prefix tokens (bind every token strictly under `/iot/<module>/<tenant_id>`,
  or isolate one `CapabilityRegistry` per tenant).

## 3. Honest Architectural Boundaries

- No embedded TLS/CA/LwM2M/flash/network-listener stack is fabricated; external
  trust, bootloader, protocol-normalization, rollout-execution, LwM2M, and
  Open-RMF provider interactions cross explicit borrowed `*ProviderRef` /
  `*AdapterRef` / `*PolicyRef` vtables.
- Operational fleet orchestration (`iot.fleet`, `iot.robotfleet`) and health
  diagnostics (`iot.health`) never exercise autonomous physical actuation or
  override external physical safety controllers.
