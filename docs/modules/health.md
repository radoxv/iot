# Module `iot.health` (V6 Surface: `iot.health`)

- **Layer:** 1 (`health/health.v`, imports `iot`)
- **Error range:** `140800..140899`
- **DRIFT contract:** [`.drift/contracts/iot-health.toml`](../../.drift/contracts/iot-health.toml)

## Responsibility

Provides privacy-preserving device diagnostics and maintenance event tracking
(`HealthMonitor`, `Health`, `Diagnostic`, `MaintenanceEvent`, `HealthReport`)
reusing `observations.quality.Quality`, `observations.provenance.SampleTime`,
and `iot.DeviceStatus`, with mandatory `observe.RedactorRef` sanitization.

## Key Types & Signatures

- `pub fn issues_automatic_commands() bool` (always `false`)
- `pub enum HealthState { unset, healthy, degraded, stale, unknown, faulty }`
- `pub enum DiagnosticSeverity { unset, info, warning, error, critical }`
- `pub enum MaintenanceKind { unset, inspection, calibration, firmware_service, replacement, incident_note }`
- `pub enum HistoryOverflowPolicy { unset, reject_new, drop_oldest }`
- `HealthConfig` (`max_identifier_bytes`, `max_detail_bytes`), `DiagnosticInput`, `MaintenanceEventInput` (`actor security.Principal`): `validate() !`
- `Health` (0-heap): `state`, `quality`, `connectivity`, `observed_at`,
  `diagnostic_count`, `critical_count`
- Opaque owned records: `Diagnostic` (`observed_at()`, `quality()`),
  `MaintenanceEvent` (`occurred_at()`), `HealthReport` (`device_id_clone()`, `evaluated_at()`)
- `HealthMonitor`: `new_health_monitor(HealthConfig) !HealthMonitor`,
  `record_status(&iot.DeviceId, iot.DeviceStatus) !`,
  `record_diagnostic(&iot.DeviceId, DiagnosticInput) !bool`,
  `record_maintenance(&iot.DeviceId, MaintenanceEventInput) !bool`,
  `remove_device(&iot.DeviceId) !`,
  `evaluate(&iot.DeviceId, now) !Health`,
  `report(&iot.DeviceId, now) !HealthReport`, `destroy()`

## Invariants & Honest Boundaries

- **Explicit stale and unknown states:** `evaluate` reuses
  `DeviceStatus.evaluate_at(now)` so expired statuses map to `.stale`, absent
  or unknown statuses map to `.unknown`, `.bad` quality or `.critical`/`.error`
  diagnostics map to `.faulty`, and `.uncertain`/`.warning` map to `.degraded`.
- **Mandatory privacy redaction:** every diagnostic detail and maintenance note
  passes through `observe.RedactorRef.sanitize_text` before retention.
- **Purely observational:** records facts and diagnostics only; never dispatches
  remediation or actuation commands (`issues_automatic_commands() == false`).
