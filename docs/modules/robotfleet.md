# Module `iot.robotfleet` (V6 Surface: `robotics.fleet`)

- **Layer:** 3 (`robotfleet/robotfleet.v`, imports `iot`, `iot.registry`, `iot.fleet`, `iot.health`)
- **Error range:** `141000..141099`
- **DRIFT contract:** [`.drift/contracts/iot-robotfleet.toml`](../../.drift/contracts/iot-robotfleet.toml)

## Responsibility

Provides Open-RMF-aligned operational interoperability for robotic fleets
(`RobotRef`, `FleetView`, `RobotSnapshot`, `ServiceStatus`,
`RobotFleetAdapter`, `RobotFleetProviderRef`) over shared `iot.registry`
identities and `iot.fleet`/`iot.health` semantics while keeping physical safety
and motion actuation strictly external.

## Key Types & Signatures

- `pub fn enforces_physical_safety() bool` (always `false`)
- `pub fn has_motion_actuation_authority() bool` (always `false`)
- `pub const right_read`, `pub const right_write`, `pub const right_exec`, `pub fn scope_for_fleet(tenant_id, fleet_name) !string` (`/iot/robotfleet/<tenant_id>/<fleet_name>`)
- `pub enum ServiceState { unset, available, degraded, stale, offline, unavailable }`
- `pub enum OperationalMode { unset, idle, executing_task, charging, docked, emergency_stopped, fault, unknown }`
- `SafetyAuthorityRef`: construction-bound external safety verification/consumption vtable (`verify_and_consume_fn`)
- `RobotFleetProviderRef`, `RobotFleetConfig` (includes trusted `observe.ClockRef`): `validate() !`
- `RobotRef`: `new_robot_ref(&iot.DeviceId, fleet_name, robot_class) !RobotRef`, getters + `clone()` + `destroy()`
- Opaque owned snapshots: `RobotSnapshot` (`robot_clone()`, `device_key()`, `tenant_id()`, `health_state()`), `ServiceStatus`, `FleetView` (`fleet_name()`, `tenant_id()`, `captured_at()`, `to_fleet_health_report()`)
- `RobotFleetAdapter`: `new_robot_fleet_adapter(RobotFleetConfig, RobotFleetProviderRef, SafetyAuthorityRef, mut cap_reg, mut reg) !RobotFleetAdapter`,
  `register_robot(ctx, actor, cap_tok, &RobotRef) !`,
  `fleet_view(mut ctx, actor, cap_tok, now) !FleetView`,
  `status(mut ctx, actor, cap_tok, now) !ServiceStatus`,
  `request_task_handoff(mut ctx, actor, cap_tok, device_key, task_id, clearance_token) !`,
  `close()`, `destroy()`

## Invariants & Honest Boundaries

- **Registry-backed robot identity:** `RobotRef` requires an authenticated
  `iot.DeviceId` and `register_robot` verifies membership in the
  construction-bound `iot.registry.Registry` via `has_device`.
- **Snapshot freshness & shared fleet health projection:** `fleet_view` and
  `status` evaluate every `RobotSnapshot` against `max_snapshot_age`;
  `RobotSnapshot.health_state()` maps into `iot.health.HealthState` and
  `FleetView.to_fleet_health_report()` projects into `iot.fleet.FleetHealthReport`.
- **External physical safety authority & zero actuation:** `request_task_handoff`
  verifies capability scope `'/iot/robotfleet/<tenant_id>/<fleet_name>'` AND
  calls the construction-bound `SafetyAuthorityRef.verify_and_consume_fn` using
  the adapter's trusted `observe.ClockRef` (enforcing single-use replay
  protection and operation/task binding) before forwarding to
  `provider.handoff_fn` (`enforces_physical_safety() == false`,
  `has_motion_actuation_authority() == false`).
- **No collision with `radoxv/robotics`:** named `robotfleet` so applications
  can import `iot.robotfleet` and `robotics` simultaneously without aliasing.
