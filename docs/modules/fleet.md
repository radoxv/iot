# Module `iot.fleet` (V6 Surface: `iot.fleet`)

- **Layer:** 2 (`fleet/fleet.v`, imports `iot`, `iot.registry`, `iot.firmware`, `iot.health`)
- **Error range:** `140500..140599`
- **DRIFT contract:** [`.drift/contracts/iot-fleet.toml`](../../.drift/contracts/iot-fleet.toml)

## Responsibility

Orchestrates tenant-scoped fleet firmware rollouts and aggregated fleet health
reporting (`Fleet`, `RolloutPolicy`, `RolloutReport`, `DeviceRolloutOutcome`,
`FleetHealthReport`), reusing `iot.registry.DeviceGroup` directly without
defining a duplicate group type.

## Key Types & Signatures

- `pub fn executes_unapproved_changes() bool` (always `false`)
- `pub enum ApprovalPolicy { unset, require_independent_approval, dry_run_only }`
- `pub enum RolloutStatus { unset, completed, halted_failure_rate, halted_rate_limit, canceled, dry_run_completed }`
- `pub enum DeviceOutcomeKind { unset, succeeded, failed, skipped_halted, skipped_rate_limited, dry_run_planned }`
- `pub const right_read`, `pub const right_write`, `pub fn scope_for_tenant(tenant_id) !string` (`/iot/fleet/<tenant_id>`)
- `RolloutExecutorRef`, `ChangePolicyRef` (bound at construction; approver receives `ctx, actor, tenant, group_id, group_revision, membership_digest, target, device_count, policy`)
- `RolloutPolicy` (`approval`, `max_failure_rate_ppm`, `min_samples_before_halt`), `FleetConfig` (`rate_limit_per_window`, `rate_window time.Duration` shared across rollouts)
- Opaque owned types: `DeviceRolloutOutcome`, `RolloutReport`, `FleetHealthReport`
- `Fleet`: `new_fleet(FleetConfig, ChangePolicyRef, RolloutExecutorRef, mut cap_reg, mut reg) !Fleet`,
  `execute_rollout(mut ctx, actor, cap_tok, &registry.DeviceGroup, &firmware.FirmwareRef, RolloutPolicy) !RolloutReport`,
  `health(mut ctx, actor, cap_tok, &registry.DeviceGroup, mut health.HealthMonitor, now) !FleetHealthReport`,
  `audit_len()`, `audit_entry_at(i)`, `audit_head_digest()`, `verify_audit_chain() !`, `close()`, `destroy()`

## Invariants & Honest Boundaries

- **Shared `DeviceGroup` & registry-resolved identities:** consumes
  `iot.registry.DeviceGroup` directly and resolves each member's authenticated
  `iot.DeviceId` via the construction-bound `Registry` (never manufacturing IDs
  from bare strings).
- **Construction-bound independent change approval:** `.require_independent_approval`
  invokes the bound `ChangePolicyRef.approve_fn` with requester, group revision,
  SHA-256 membership digest, firmware target, and policy before any device
  mutation; `.dry_run_only` plans deterministically without calling `executor`.
- **Exact integer failure circuit-breaker & shared cross-rollout rate window:**
  halts serial wave execution once `attempted >= min(min_samples_before_halt, group.len())`
  and `u64(failed) * 1_000_000 > u64(attempted) * u64(max_failure_rate_ppm)`.
  Monotonic rate limits are shared across back-to-back rollouts on the `Fleet`.
- **Honest health aggregation:** unknown/unreported group members count under
  `unknown_count`, never `healthy_count`.
