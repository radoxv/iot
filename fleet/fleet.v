// Module fleet implements the V6 `iot.fleet` surface: tenant-scoped deterministic
// serial fleet rollouts reusing iot.registry.DeviceGroup directly, construction-bound
// independent ChangePolicyRef approval with membership digest, shared cross-rollout
// monotonic window rate limiting, exact integer ppm failure circuit-breakers,
// inspectable security.AuditLog, and aggregated FleetHealthReport.
// Layer 2: imports iot, iot.registry, iot.firmware, iot.health.
module fleet

import base.context as bctx
import base.errors
import inspect
import iot
import iot.firmware
import iot.health
import iot.registry
import observations.provenance
import observe
import security
import security.capabilities
import sync
import time

// Local stable error codes for module iot.fleet (140500..140599).
pub const err_invalid_config = 140501
pub const err_uninitialized = 140502
pub const err_invalid_input = 140503
pub const err_unauthorized = 140504
pub const err_tenant_mismatch = 140505
pub const err_approval_required = 140506
pub const err_limit_exceeded = 140509
pub const err_canceled = 140510
pub const err_deadline_exceeded = 140511
pub const err_closed = 140512
pub const err_not_found = 140513

// Capability rights required for Fleet operations.
pub const right_read = capabilities.right_read
pub const right_write = capabilities.right_write

// executes_unapproved_changes reports whether Fleet applies live rollout changes without independent approval (always false).
pub fn executes_unapproved_changes() bool {
	return false
}

// scope_for_tenant builds the canonical capability path `/iot/fleet/<tenant_id>`.
// Caller owns the returned string under -gc none.
pub fn scope_for_tenant(tenant_id string) !string {
	_ = tenant_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// ApprovalPolicy selects whether a rollout requires independent ChangePolicyRef approval or plans a dry run.
// Zero value .unset fails closed.
pub enum ApprovalPolicy {
	unset
	require_independent_approval
	dry_run_only
}

// RolloutStatus classifies the final outcome of a fleet rollout execution.
// Zero value .unset fails closed.
pub enum RolloutStatus {
	unset
	completed
	halted_failure_rate
	halted_rate_limit
	canceled
	dry_run_completed
}

// DeviceOutcomeKind classifies the per-device result inside a RolloutReport.
// Zero value .unset fails closed.
pub enum DeviceOutcomeKind {
	unset
	succeeded
	failed
	skipped_halted
	skipped_rate_limited
	dry_run_planned
}

// ApplyDeviceFn applies a verified FirmwareRef to a registry-resolved authenticated iot.DeviceId.
pub type ApplyDeviceFn = fn (self voidptr, mut ctx bctx.Context, device_id &iot.DeviceId, target &firmware.FirmwareRef) !

// RolloutExecutorRef is a borrowed vtable handle bound at Fleet construction executing per-device rollout steps.
pub struct RolloutExecutorRef {
pub:
	self     voidptr
	name     string
	apply_fn ApplyDeviceFn = unsafe { nil }
}

// validate verifies non-empty executor name and non-nil apply_fn.
pub fn (e RolloutExecutorRef) validate() ! {
	if e.name == '' || e.apply_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete rollout executor')
	}
}

// ApproveChangeFn evaluates an independent external change-approval policy over the requester,
// exact group revision, SHA-256 membership digest, target FirmwareRef, device count, and RolloutPolicy.
pub type ApproveChangeFn = fn (self voidptr, mut ctx bctx.Context, actor security.Principal, tenant_id string, group_id string, group_revision u64, membership_digest inspect.Digest, target &firmware.FirmwareRef, device_count int, policy RolloutPolicy) !

// ChangePolicyRef is a borrowed vtable handle bound at Fleet construction to an independent approval authority.
pub struct ChangePolicyRef {
pub:
	self       voidptr
	name       string
	approve_fn ApproveChangeFn = unsafe { nil }
}

// validate verifies non-empty policy name and non-nil approve_fn.
pub fn (p ChangePolicyRef) validate() ! {
	if p.name == '' || p.approve_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete change policy')
	}
}

// RolloutPolicy configures approval mode and integer ppm circuit-breaker thresholds for deterministic serial waves.
// Effective sample floor is `min(min_samples_before_halt, group.len())` so small groups remain protected.
pub struct RolloutPolicy {
pub:
	approval                ApprovalPolicy
	max_failure_rate_ppm    u32
	min_samples_before_halt int
}

// validate verifies non-unset approval policy, max_failure_rate_ppm <= 1_000_000, and positive min_samples_before_halt.
pub fn (p RolloutPolicy) validate() ! {
	if p.approval == .unset || p.max_failure_rate_ppm > 1_000_000 || p.min_samples_before_halt <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid rollout policy')
	}
}

// FleetConfig configures tenant binding, rollout size ceiling, cross-rollout monotonic rate-limit window,
// clock, and security.AuditLog.
pub struct FleetConfig {
pub:
	tenant_id             string
	max_rollout_devices   int
	rate_limit_per_window int
	rate_window           time.Duration
	clock                 observe.ClockRef
	audit_log             security.AuditConfig
}

// validate verifies non-empty tenant_id, positive bounds/window, valid clock, and valid AuditConfig.
pub fn (c FleetConfig) validate() ! {
	if c.tenant_id == '' || c.max_rollout_devices <= 0 || c.rate_limit_per_window <= 0
		|| c.rate_window <= 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid fleet config')
	}
	c.audit_log.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid fleet audit config')
	}
}

// DeviceRolloutOutcome is an opaque single-owner rollout result for one device in a RolloutReport.
// Call destroy() idempotently under -gc none.
pub struct DeviceRolloutOutcome {
	device_val  string
	kind_val    DeviceOutcomeKind
	err_val     int
	initialized bool
}

// device_key returns a borrowed view of o's device key.
pub fn (o &DeviceRolloutOutcome) device_key() string {
	return o.device_val
}

// outcome returns o's DeviceOutcomeKind.
pub fn (o &DeviceRolloutOutcome) outcome() DeviceOutcomeKind {
	return o.kind_val
}

// error_code returns the failure error code recorded for o (0 on success/skip/dry_run).
pub fn (o &DeviceRolloutOutcome) error_code() int {
	return o.err_val
}

// destroy releases owned device_key string idempotently under -gc none.
pub fn (mut o DeviceRolloutOutcome) destroy() {
	o = DeviceRolloutOutcome{}
}

// RolloutReport records aggregate and per-device outcomes of a fleet rollout.
// Single owner; call destroy() idempotently under -gc none.
pub struct RolloutReport {
	id_val      u64
	group_val   string
	group_rev   u64
	status_val  RolloutStatus
	outcomes    []DeviceRolloutOutcome
	ok_count    int
	fail_count  int
	skip_count  int
	initialized bool
}

// rollout_id returns the monotonic identifier assigned to this rollout.
pub fn (r &RolloutReport) rollout_id() u64 {
	return r.id_val
}

// group_id returns a borrowed view of the targeted DeviceGroup identifier.
pub fn (r &RolloutReport) group_id() string {
	return r.group_val
}

// group_revision returns the DeviceGroup membership revision observed for this rollout.
pub fn (r &RolloutReport) group_revision() u64 {
	return r.group_rev
}

// status returns the overall RolloutStatus.
pub fn (r &RolloutReport) status() RolloutStatus {
	return r.status_val
}

// outcome_count returns the number of per-device outcomes in r.
pub fn (r &RolloutReport) outcome_count() int {
	return r.outcomes.len
}

// outcome_at returns an owned clone of the DeviceRolloutOutcome at index.
pub fn (r &RolloutReport) outcome_at(index int) !DeviceRolloutOutcome {
	_ = r
	_ = index
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// succeeded_count returns the number of devices that succeeded.
pub fn (r &RolloutReport) succeeded_count() int {
	return r.ok_count
}

// failed_count returns the number of devices that failed.
pub fn (r &RolloutReport) failed_count() int {
	return r.fail_count
}

// skipped_count returns the number of devices skipped due to halt or rate limit.
pub fn (r &RolloutReport) skipped_count() int {
	return r.skip_count
}

// destroy releases all owned outcomes and strings idempotently under -gc none.
pub fn (mut r RolloutReport) destroy() {
	r = RolloutReport{}
}

// FleetHealthReport is an opaque single-owner health partition across a fleet group.
// Call destroy() idempotently under -gc none.
pub struct FleetHealthReport {
	tenant_val  string
	group_val   string
	total_val   int
	healthy_val int
	degrad_val  int
	stale_val   int
	unknown_val int
	faulty_val  int
	initialized bool
}

// new_fleet_health_report constructs a validated owned FleetHealthReport preserving the partition sum invariant.
pub fn new_fleet_health_report(tenant_id string, group_id string, healthy_count int, degraded_count int, stale_count int, unknown_count int, faulty_count int) !FleetHealthReport {
	_ = tenant_id
	_ = group_id
	_ = healthy_count
	_ = degraded_count
	_ = stale_count
	_ = unknown_count
	_ = faulty_count
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// tenant_id returns a borrowed view of r's tenant identifier.
pub fn (r &FleetHealthReport) tenant_id() string {
	return r.tenant_val
}

// group_id returns a borrowed view of r's group or fleet identifier.
pub fn (r &FleetHealthReport) group_id() string {
	return r.group_val
}

// total_devices returns the total device count (`healthy + degraded + stale + unknown + faulty`).
pub fn (r &FleetHealthReport) total_devices() int {
	return r.total_val
}

// healthy_count returns the number of `.healthy` devices.
pub fn (r &FleetHealthReport) healthy_count() int {
	return r.healthy_val
}

// degraded_count returns the number of `.degraded` devices.
pub fn (r &FleetHealthReport) degraded_count() int {
	return r.degrad_val
}

// stale_count returns the number of `.stale` devices.
pub fn (r &FleetHealthReport) stale_count() int {
	return r.stale_val
}

// unknown_count returns the number of `.unknown` or unreported devices.
pub fn (r &FleetHealthReport) unknown_count() int {
	return r.unknown_val
}

// faulty_count returns the number of `.faulty` devices.
pub fn (r &FleetHealthReport) faulty_count() int {
	return r.faulty_val
}

// destroy releases owned tenant_id and group_id strings idempotently under -gc none.
pub fn (mut r FleetHealthReport) destroy() {
	r = FleetHealthReport{}
}

struct FleetState {
mut:
	mtx     sync.Mutex
	closed  bool
	cap_reg &capabilities.CapabilityRegistry = unsafe { nil }
	reg     &registry.Registry               = unsafe { nil }
	audit   security.AuditLog
}

// Fleet is a single-owner handle to a heap-stable, mutex-protected fleet rollout coordinator
// bound at construction to trusted CapabilityRegistry, Registry, ChangePolicyRef, and RolloutExecutorRef.
// Reuses iot.registry.DeviceGroup directly. Call destroy() idempotently under -gc none.
pub struct Fleet {
mut:
	state &FleetState = unsafe { nil }
}

// new_fleet constructs a validated tenant-scoped Fleet coordinator bound to trusted authorities.
pub fn new_fleet(cfg FleetConfig, change_policy ChangePolicyRef, executor RolloutExecutorRef, mut cap_reg capabilities.CapabilityRegistry, mut reg registry.Registry) !Fleet {
	cfg.validate()!
	change_policy.validate()!
	executor.validate()!
	if !cap_reg.is_valid() || !reg.is_valid() || reg.tenant_id() != cfg.tenant_id {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid or tenant-mismatched capability/device registry')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// execute_rollout validates capability, computes canonical membership_digest, requests approval
// from the bound ChangePolicyRef, enforces the shared cross-rollout monotonic rate-limit window,
// resolves each device's authenticated DeviceId via the bound Registry, and applies serial rollout
// steps with an exact integer ppm failure circuit-breaker.
pub fn (mut f Fleet) execute_rollout(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, group &registry.DeviceGroup, target &firmware.FirmwareRef, policy RolloutPolicy) !RolloutReport {
	_ = f
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = group
	_ = target
	policy.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// health resolves group member identities via the bound Registry and aggregates iot.health.Health
// evaluations at now, classifying missing/unreported members explicitly under unknown_count.
pub fn (mut f Fleet) health(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, group &registry.DeviceGroup, mut monitor health.HealthMonitor, now provenance.SampleTime) !FleetHealthReport {
	_ = f
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = group
	_ = monitor
	_ = now
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// audit_len returns the count of recorded security.AuditLog entries.
pub fn (mut f Fleet) audit_len() int {
	if f.state == unsafe { nil } {
		return 0
	}
	return f.state.audit.len()
}

// audit_entry_at returns an owned copy of the security.AuditEntry at index.
pub fn (mut f Fleet) audit_entry_at(index int) !security.AuditEntry {
	_ = f
	_ = index
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// audit_head_digest returns the current SHA-256 head digest of the backing security.AuditLog.
pub fn (mut f Fleet) audit_head_digest() inspect.Digest {
	if f.state == unsafe { nil } {
		return inspect.Digest{}
	}
	return f.state.audit.head_digest()
}

// verify_audit_chain verifies full hash-chain integrity of the backing security.AuditLog.
pub fn (mut f Fleet) verify_audit_chain() ! {
	_ = f
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// close synchronizes and marks f closed idempotently.
pub fn (mut f Fleet) close() {
	if f.state == unsafe { nil } {
		return
	}
	f.state.mtx.lock()
	f.state.closed = true
	f.state.mtx.unlock()
}

// destroy releases AuditLog, rate-limit history, and heap state idempotently under -gc none.
pub fn (mut f Fleet) destroy() {
	if f.state == unsafe { nil } {
		return
	}
	f.state = unsafe { nil }
}
