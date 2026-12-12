# Module `iot.twin` (V6 Surface: `iot.twin`)

- **Layer:** 1 (`twin/twin.v`, imports `iot`)
- **Error range:** `140300..140399`
- **DRIFT contract:** [`.drift/contracts/iot-twin.toml`](../../.drift/contracts/iot-twin.toml)

## Responsibility

Implements a digital twin that strictly separates versioned desired intent
(`DesiredState`) from provenance-tagged physical observations (`ReportedState`),
tracks causal partial-order revisions (`Revision` wrapping
`syncdata.clock.VectorClock` + `state.Revision`), detects and resolves
concurrent desired conflicts under explicit `ConflictPolicy`, and computes
freshness-aware deltas (`TwinDiff`, `PropertyDelta`).

## Key Types & Signatures

- `pub fn has_implicit_physical_side_effects() bool` (always `false`)
- `pub enum ConflictPolicy { unset, reject_concurrent, prefer_higher_replica, record_pending }`
- `pub enum ValueKind { unset, bool_val, int_val, float_val, string_val }`
- `pub enum DeltaKind { unset, missing_reported, value_mismatch, reported_stale, reported_unknown, reported_extra }`
- `PropertyValue`: `new_bool_value`, `new_i64_value`, `new_f64_value` (rejects NaN/Inf; `-0.0 == +0.0`),
  `new_string_value(s, max_bytes)`, `bool_value()`, `i64_value()`, `f64_value()`,
  `string_value()`, `kind()`, `equals(&PropertyValue)`, `clone()`, `destroy()`
- `Revision`: `new_revision(clock.VectorClockConfig) !Revision`, `local_seq()`,
  `compare(&Revision) !clock.CausalOrder`, `advance(ReplicaId) !u64`,
  `merge(&Revision) !`, `clone() !Revision`, `destroy()`
- Opaque owned types: `DesiredProperty`, `ReportedProperty`, `DesiredUpdate`,
  `TwinConflict`, `PropertyDelta`, `TwinDiff` (`is_converged()`,
  `blocking_delta_count()`, `extra_count()`, `len()`, `at(i)`)
- `Twin`: `new_twin(TwinConfig) !Twin`, `device_id_clone()`, `matches_device(&DeviceId)`,
  `set_desired(key, &val, expected_rev) !u64`, `remove_desired(key, expected_rev) !u64`,
  `export_desired_update(key) !DesiredUpdate`,
  `merge_remote_desired(&DesiredUpdate) !clock.CausalOrder`,
  `desired_get(key)`, `desired_count()`, `desired_key_at(i)`, `desired_revision_clone()`,
  `report_observed(key, &val, at, qual, provenance.Source) !u64`,
  `report_absent(key, at, qual, provenance.Source) !u64`,
  `reported_get(key)`, `reported_count()`, `reported_key_at(i)`,
  `pending_conflict_count()`, `pending_conflict_at(i)`, `resolve_conflict(key, choose_remote) !u64`,
  `diff() !TwinDiff`, `diff_at(now) !TwinDiff`, `destroy()`

## Invariants & Honest Boundaries

- **Orthogonal state planes:** `set_desired` and `merge_remote_desired` never
  mutate reported properties; `report_observed` and `report_absent` never
  mutate desired properties.
- **No implicit physical actuation:** updating desired state records intent
  only (`has_implicit_physical_side_effects() == false`).
- **Causal partial order:** concurrent remote desired writes never silently
  overwrite; behaviour follows `ConflictPolicy` deterministically.
- **Explicit freshness & absence:** `diff_at(now)` flags stale reported values
  as `.reported_stale` and absent/unknown/bad values as `.reported_unknown`.
