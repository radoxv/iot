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
import memory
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
	if !is_canonical_id(tenant_id) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid tenant_id for fleet scope')
	}
	return '/iot/fleet/' + tenant_id
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn is_canonical_id(s string) bool {
	if s == '' || s.len > 128 {
		return false
	}
	for i := 0; i < s.len; i++ {
		b := s[i]
		ok := (b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`) || (b >= `0` && b <= `9`)
			|| b == `.` || b == `_` || b == `:` || b == `-`
		if !ok {
			return false
		}
		if b == `.` && i + 1 < s.len && s[i + 1] == `.` {
			return false
		}
	}
	return true
}

fn check_ctx(ctx &bctx.Context) ! {
	if !ctx.is_initialized() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'uninitialized context')
	}
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'fleet operation canceled')
		}
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'fleet operation deadline exceeded')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid context')
	}
}

fn append_u32_be(mut dst []u8, v u32) {
	dst << u8((v >> 24) & u32(0xff))
	dst << u8((v >> 16) & u32(0xff))
	dst << u8((v >> 8) & u32(0xff))
	dst << u8(v & u32(0xff))
}

fn append_u64_be(mut dst []u8, v u64) {
	dst << u8((v >> 56) & u64(0xff))
	dst << u8((v >> 48) & u64(0xff))
	dst << u8((v >> 40) & u64(0xff))
	dst << u8((v >> 32) & u64(0xff))
	dst << u8((v >> 24) & u64(0xff))
	dst << u8((v >> 16) & u64(0xff))
	dst << u8((v >> 8) & u64(0xff))
	dst << u8(v & u64(0xff))
}

fn append_len_str(mut dst []u8, s string) {
	append_u32_be(mut dst, u32(s.len))
	for i := 0; i < s.len; i++ {
		dst << s[i]
	}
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
	if !o.initialized {
		o = DeviceRolloutOutcome{}
		return
	}
	if o.device_val.len > 0 {
		unsafe { o.device_val.free() }
	}
	o = DeviceRolloutOutcome{}
}

fn clone_outcome(o &DeviceRolloutOutcome) DeviceRolloutOutcome {
	if !o.initialized {
		return DeviceRolloutOutcome{}
	}
	return DeviceRolloutOutcome{
		device_val:  clone_str(o.device_val)
		kind_val:    o.kind_val
		err_val:     o.err_val
		initialized: true
	}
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
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rollout report')
	}
	if index < 0 || index >= r.outcomes.len {
		return errors.new_literal(err_invalid_input, .invalid_input, 'rollout outcome index out of bounds')
	}
	return clone_outcome(&r.outcomes[index])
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
	if !r.initialized {
		r = RolloutReport{}
		return
	}
	if r.group_val.len > 0 {
		unsafe { r.group_val.free() }
	}
	for i := 0; i < r.outcomes.len; i++ {
		r.outcomes[i].destroy()
	}
	unsafe { r.outcomes.free() }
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
	if tenant_id == '' || group_id == '' || healthy_count < 0 || degraded_count < 0
		|| stale_count < 0 || unknown_count < 0 || faulty_count < 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid fleet health report inputs')
	}
	s1 := memory.checked_add_u64(u64(healthy_count), u64(degraded_count)) or {
		errors.destroy_error(err)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'fleet health count overflow')
	}
	s2 := memory.checked_add_u64(s1, u64(stale_count)) or {
		errors.destroy_error(err)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'fleet health count overflow')
	}
	s3 := memory.checked_add_u64(s2, u64(unknown_count)) or {
		errors.destroy_error(err)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'fleet health count overflow')
	}
	total_u64 := memory.checked_add_u64(s3, u64(faulty_count)) or {
		errors.destroy_error(err)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'fleet health count overflow')
	}
	if total_u64 > u64(0x7fffffff) {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'fleet health total exceeds int range')
	}
	return FleetHealthReport{
		tenant_val:  clone_str(tenant_id)
		group_val:   clone_str(group_id)
		total_val:   int(total_u64)
		healthy_val: healthy_count
		degrad_val:  degraded_count
		stale_val:   stale_count
		unknown_val: unknown_count
		faulty_val:  faulty_count
		initialized: true
	}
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
	if !r.initialized {
		r = FleetHealthReport{}
		return
	}
	if r.tenant_val.len > 0 {
		unsafe { r.tenant_val.free() }
	}
	if r.group_val.len > 0 {
		unsafe { r.group_val.free() }
	}
	r = FleetHealthReport{}
}

struct FleetState {
mut:
	mtx                sync.Mutex
	closed             bool
	rollout_active     bool
	cfg                FleetConfig
	change_policy      ChangePolicyRef
	executor           RolloutExecutorRef
	cap_reg            &capabilities.CapabilityRegistry = unsafe { nil }
	reg                &registry.Registry               = unsafe { nil }
	audit              security.AuditLog
	next_rollout_id    u64
	exec_timestamps_ns []u64
	last_mono_ns       u64
	has_last_mono      bool
}

fn authorize_locked(mut st FleetState, ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, required_right u32) ! {
	check_ctx(ctx)!
	actor.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid actor principal')
	}
	if actor.tenant_id != st.cfg.tenant_id {
		return errors.new_literal(err_tenant_mismatch, .conflict, 'actor tenant mismatch')
	}
	scope := scope_for_tenant(st.cfg.tenant_id)!
	defer {
		if scope.len > 0 {
			unsafe { scope.free() }
		}
	}
	st.cap_reg.check(cap_tok, required_right, scope) or {
		errors.destroy_error(err)
		return errors.new_literal(err_unauthorized, .conflict, 'capability check failed')
	}
}

fn membership_digest(group &registry.DeviceGroup) !inspect.Digest {
	n := group.len()
	mut indices := []int{len: n, cap: n}
	unsafe { indices.flags.set(.noslices) }
	defer {
		unsafe { indices.free() }
	}
	for i := 0; i < n; i++ {
		indices[i] = i
	}
	for i := 1; i < n; i++ {
		idx_key := indices[i]
		key_s := group.member_at(idx_key) or { '' }
		mut j := i - 1
		for j >= 0 {
			cmp_s := group.member_at(indices[j]) or { '' }
			if cmp_s <= key_s {
				break
			}
			indices[j + 1] = indices[j]
			j--
		}
		indices[j + 1] = idx_key
	}
	tag := 'iot.fleet.group.v1'
	ten := group.tenant_id()
	gid := group.group_id()
	mut total := tag.len + 4 + ten.len + 4 + gid.len + 8 + 4
	for i := 0; i < n; i++ {
		m := group.member_at(indices[i]) or { '' }
		total += 4 + m.len
	}
	mut buf := []u8{cap: total}
	unsafe { buf.flags.set(.noslices) }
	defer {
		unsafe { buf.free() }
	}
	for i := 0; i < tag.len; i++ {
		buf << tag[i]
	}
	append_len_str(mut buf, ten)
	append_len_str(mut buf, gid)
	append_u64_be(mut buf, group.revision())
	append_u32_be(mut buf, u32(n))
	for i := 0; i < n; i++ {
		m := group.member_at(indices[i]) or { '' }
		append_len_str(mut buf, m)
	}
	return inspect.sha256_bytes(buf)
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
	if !is_canonical_id(cfg.tenant_id) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid tenant_id in fleet config')
	}
	change_policy.validate()!
	executor.validate()!
	if !cap_reg.is_valid() || !reg.is_valid() || reg.tenant_id() != cfg.tenant_id {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid or tenant-mismatched capability/device registry')
	}
	mut audit := security.new_audit_log(cfg.audit_log) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to initialize fleet audit log')
	}
	owned_cfg := FleetConfig{
		tenant_id:             clone_str(cfg.tenant_id)
		max_rollout_devices:   cfg.max_rollout_devices
		rate_limit_per_window: cfg.rate_limit_per_window
		rate_window:           cfg.rate_window
		clock:                 cfg.clock
		audit_log:             cfg.audit_log
	}
	mut exec_ts := []u64{cap: cfg.rate_limit_per_window}
	unsafe { exec_ts.flags.set(.noslices) }
	mut st := &FleetState{
		cfg:                owned_cfg
		change_policy:      change_policy
		executor:           executor
		cap_reg:            cap_reg
		reg:                reg
		audit:              audit
		next_rollout_id:    1
		exec_timestamps_ns: exec_ts
	}
	st.mtx.init()
	return Fleet{
		state: st
	}
}

// execute_rollout validates capability, computes canonical membership_digest, requests approval
// from the bound ChangePolicyRef, enforces the shared cross-rollout monotonic rate-limit window,
// resolves each device's authenticated DeviceId via the bound Registry, and applies serial rollout
// steps with an exact integer ppm failure circuit-breaker.
pub fn (mut f Fleet) execute_rollout(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, group &registry.DeviceGroup, target &firmware.FirmwareRef, policy RolloutPolicy) !RolloutReport {
	if f.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized fleet')
	}
	mut st := f.state
	st.mtx.lock()
	mut mtx_held := true
	mut rollout_claimed := false
	defer {
		if rollout_claimed {
			if !mtx_held {
				st.mtx.lock()
				mtx_held = true
			}
			st.rollout_active = false
		}
		if mtx_held {
			st.mtx.unlock()
			mtx_held = false
		}
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'fleet is closed')
	}
	if st.rollout_active {
		return errors.new_literal(err_limit_exceeded, .conflict, 'fleet rollout already in progress')
	}
	st.rollout_active = true
	rollout_claimed = true
	authorize_locked(mut st, &ctx, actor, cap_tok, right_write)!
	policy.validate()!
	if !group.is_valid() || !target.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device group or firmware target')
	}
	if group.tenant_id() != st.cfg.tenant_id {
		return errors.new_literal(err_tenant_mismatch, .conflict, 'device group tenant mismatch')
	}
	n := group.len()
	if n <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'device group must not be empty')
	}
	if n > st.cfg.max_rollout_devices {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'device group exceeds max_rollout_devices')
	}
	if st.audit.len() >= st.cfg.audit_log.max_entries {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'fleet audit log capacity exceeded')
	}

	mem_digest := membership_digest(group)!
	rollout_id := st.next_rollout_id
	st.next_rollout_id++

	if policy.approval == .dry_run_only {
		mut outcomes := []DeviceRolloutOutcome{cap: n}
		unsafe { outcomes.flags.set(.noslices) }
		mut ok_build := false
		defer {
			if !ok_build {
				for i := 0; i < outcomes.len; i++ {
					outcomes[i].destroy()
				}
				unsafe { outcomes.free() }
			}
		}
		for i := 0; i < n; i++ {
			key := group.member_at(i) or { '' }
			outcomes << DeviceRolloutOutcome{
				device_val:  clone_str(key)
				kind_val:    .dry_run_planned
				err_val:     0
				initialized: true
			}
		}
		_ = st.audit.append(security.AuditEventInput{
			severity:      .info
			category:      'iot.fleet'
			actor_subject: actor.subject
			tenant_id:     st.cfg.tenant_id
			action:        'rollout_dry_run'
			resource:      group.group_id()
			outcome:       .allow
			detail:        'dry_run_completed'
		}) or {
			errors.destroy_error(err)
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'fleet audit append failed')
		}
		ok_build = true
		return RolloutReport{
			id_val:      rollout_id
			group_val:   clone_str(group.group_id())
			group_rev:   group.revision()
			status_val:  .dry_run_completed
			outcomes:    outcomes
			ok_count:    0
			fail_count:  0
			skip_count:  0
			initialized: true
		}
	}

	change_policy := st.change_policy
	tenant_id := clone_str(st.cfg.tenant_id)
	mtx_held = false
	st.mtx.unlock()
	mut approve_ok := true
	change_policy.approve_fn(change_policy.self, mut ctx, actor, tenant_id, group.group_id(),
		group.revision(), mem_digest, target, n, policy) or {
		errors.destroy_error(err)
		approve_ok = false
	}
	if tenant_id.len > 0 {
		unsafe { tenant_id.free() }
	}
	st.mtx.lock()
	mtx_held = true
	if !approve_ok {
		if _ := st.audit.append(security.AuditEventInput{
			severity:      .warning
			category:      'iot.fleet'
			actor_subject: actor.subject
			tenant_id:     st.cfg.tenant_id
			action:        'rollout_approval'
			resource:      group.group_id()
			outcome:       .deny
			detail:        'change_policy_denied'
		}) {
		} else {
			errors.destroy_error(err)
		}
		return errors.new_literal(err_approval_required, .conflict, 'independent change policy approval required')
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'fleet is closed')
	}

	effective_min := if policy.min_samples_before_halt < n {
		policy.min_samples_before_halt
	} else {
		n
	}
	mut outcomes := []DeviceRolloutOutcome{cap: n}
	unsafe { outcomes.flags.set(.noslices) }
	mut ok_build := false
	defer {
		if !ok_build {
			for i := 0; i < outcomes.len; i++ {
				outcomes[i].destroy()
			}
			unsafe { outcomes.free() }
		}
	}
	mut status := RolloutStatus.completed
	mut ok_count := 0
	mut fail_count := 0
	mut skip_count := 0
	mut attempted := 0
	mut halted_failure := false
	mut halted_rate := false
	mut halted_cancel := false

	for i := 0; i < n; i++ {
		key := group.member_at(i) or { '' }
		if halted_failure || halted_cancel {
			outcomes << DeviceRolloutOutcome{
				device_val:  clone_str(key)
				kind_val:    .skipped_halted
				err_val:     0
				initialized: true
			}
			skip_count++
			continue
		}
		if halted_rate {
			outcomes << DeviceRolloutOutcome{
				device_val:  clone_str(key)
				kind_val:    .skipped_rate_limited
				err_val:     0
				initialized: true
			}
			skip_count++
			continue
		}
		if st.closed {
			if attempted == 0 {
				return errors.new_literal(err_closed, .closed, 'fleet is closed')
			}
			halted_cancel = true
			status = .canceled
			outcomes << DeviceRolloutOutcome{
				device_val:  clone_str(key)
				kind_val:    .skipped_halted
				err_val:     0
				initialized: true
			}
			skip_count++
			continue
		}
		check_ctx(&ctx) or {
			if attempted == 0 {
				return err
			}
			errors.destroy_error(err)
			halted_cancel = true
			status = .canceled
			outcomes << DeviceRolloutOutcome{
				device_val:  clone_str(key)
				kind_val:    .skipped_halted
				err_val:     0
				initialized: true
			}
			skip_count++
			continue
		}

		now_ns := st.cfg.clock.now_mono_ns() or {
			errors.destroy_error(err)
			if attempted == 0 {
				return errors.new_literal(err_invalid_config, .unavailable, 'fleet clock failed')
			}
			halted_cancel = true
			status = .canceled
			outcomes << DeviceRolloutOutcome{
				device_val:  clone_str(key)
				kind_val:    .skipped_halted
				err_val:     0
				initialized: true
			}
			skip_count++
			continue
		}
		if st.has_last_mono && now_ns < st.last_mono_ns {
			if attempted == 0 {
				return errors.new_literal(err_invalid_input, .invalid_input, 'fleet monotonic clock regressed')
			}
			halted_cancel = true
			status = .canceled
			outcomes << DeviceRolloutOutcome{
				device_val:  clone_str(key)
				kind_val:    .skipped_halted
				err_val:     0
				initialized: true
			}
			skip_count++
			continue
		}
		st.last_mono_ns = now_ns
		st.has_last_mono = true

		win_ns := u64(st.cfg.rate_window)
		mut keep := 0
		for ti := 0; ti < st.exec_timestamps_ns.len; ti++ {
			ts := st.exec_timestamps_ns[ti]
			if now_ns >= ts && now_ns - ts < win_ns {
				st.exec_timestamps_ns[keep] = ts
				keep++
			}
		}
		for st.exec_timestamps_ns.len > keep {
			st.exec_timestamps_ns.pop()
		}
		if st.exec_timestamps_ns.len >= st.cfg.rate_limit_per_window {
			halted_rate = true
			status = .halted_rate_limit
			outcomes << DeviceRolloutOutcome{
				device_val:  clone_str(key)
				kind_val:    .skipped_rate_limited
				err_val:     0
				initialized: true
			}
			skip_count++
			continue
		}

		if attempted == 0 {
			if st.audit.len() >= st.cfg.audit_log.max_entries {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'fleet audit log capacity exceeded')
			}
			_ = st.cfg.audit_log.clock.now_wall() or {
				errors.destroy_error(err)
				return errors.new_literal(err_invalid_config, .unavailable, 'fleet audit clock failed')
			}
		}

		if mut dev_id := st.reg.resolve_device_id(&ctx, key) {
			st.exec_timestamps_ns << now_ns
			executor := st.executor
			mtx_held = false
			st.mtx.unlock()
			mut apply_ok := true
			mut apply_err_code := 0
			executor.apply_fn(executor.self, mut ctx, &dev_id, target) or {
				apply_err_code = errors.code_of(err)
				errors.destroy_error(err)
				apply_ok = false
			}
			st.mtx.lock()
			mtx_held = true
			dev_id.destroy()
			if apply_ok {
				outcomes << DeviceRolloutOutcome{
					device_val:  clone_str(key)
					kind_val:    .succeeded
					err_val:     0
					initialized: true
				}
				ok_count++
				attempted++
			} else {
				outcomes << DeviceRolloutOutcome{
					device_val:  clone_str(key)
					kind_val:    .failed
					err_val:     apply_err_code
					initialized: true
				}
				fail_count++
				attempted++
			}
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			outcomes << DeviceRolloutOutcome{
				device_val:  clone_str(key)
				kind_val:    .failed
				err_val:     code
				initialized: true
			}
			fail_count++
			attempted++
		}

		if attempted >= effective_min {
			lhs := memory.checked_mul_u64(u64(fail_count), u64(1_000_000)) or {
				errors.destroy_error(err)
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'failure rate overflow')
			}
			rhs := memory.checked_mul_u64(u64(attempted), u64(policy.max_failure_rate_ppm)) or {
				errors.destroy_error(err)
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'failure rate overflow')
			}
			if lhs > rhs {
				halted_failure = true
				status = .halted_failure_rate
			}
		}
	}

	detail_str := match status {
		.completed { 'completed' }
		.halted_failure_rate { 'halted_failure_rate' }
		.halted_rate_limit { 'halted_rate_limit' }
		.canceled { 'canceled' }
		.dry_run_completed { 'dry_run_completed' }
		.unset { 'unset' }
	}
	audit_outcome := if status == .completed {
		security.DecisionEffect.allow
	} else {
		security.DecisionEffect.deny
	}
	audit_sev := if status == .completed {
		security.AuditSeverity.notice
	} else {
		security.AuditSeverity.warning
	}
	_ = st.audit.append(security.AuditEventInput{
		severity:      audit_sev
		category:      'iot.fleet'
		actor_subject: actor.subject
		tenant_id:     st.cfg.tenant_id
		action:        'execute_rollout'
		resource:      group.group_id()
		outcome:       audit_outcome
		detail:        detail_str
	}) or {
		errors.destroy_error(err)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'fleet audit append failed')
	}

	ok_build = true
	return RolloutReport{
		id_val:      rollout_id
		group_val:   clone_str(group.group_id())
		group_rev:   group.revision()
		status_val:  status
		outcomes:    outcomes
		ok_count:    ok_count
		fail_count:  fail_count
		skip_count:  skip_count
		initialized: true
	}
}

// health resolves group member identities via the bound Registry and aggregates iot.health.Health
// evaluations at now, classifying missing/unreported members explicitly under unknown_count.
pub fn (mut f Fleet) health(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, group &registry.DeviceGroup, mut monitor health.HealthMonitor, now provenance.SampleTime) !FleetHealthReport {
	if f.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized fleet')
	}
	mut st := f.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'fleet is closed')
	}
	authorize_locked(mut st, &ctx, actor, cap_tok, right_read)!
	if !group.is_valid() || !now.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device group or sample time')
	}
	if group.tenant_id() != st.cfg.tenant_id {
		return errors.new_literal(err_tenant_mismatch, .conflict, 'device group tenant mismatch')
	}
	mut healthy := 0
	mut degraded := 0
	mut stale := 0
	mut unknown := 0
	mut faulty := 0
	n := group.len()
	for i := 0; i < n; i++ {
		key := group.member_at(i) or { '' }
		if mut dev_id := st.reg.resolve_device_id(&ctx, key) {
			if h := monitor.evaluate(&dev_id, now) {
				dev_id.destroy()
				match h.state {
					.healthy { healthy++ }
					.degraded { degraded++ }
					.stale { stale++ }
					.faulty { faulty++ }
					.unknown, .unset { unknown++ }
				}
			} else {
				errors.destroy_error(err)
				dev_id.destroy()
				unknown++
			}
		} else {
			errors.destroy_error(err)
			unknown++
		}
	}
	return new_fleet_health_report(st.cfg.tenant_id, group.group_id(), healthy, degraded,
		stale, unknown, faulty)
}

// audit_len returns the count of recorded security.AuditLog entries.
pub fn (mut f Fleet) audit_len() int {
	if f.state == unsafe { nil } {
		return 0
	}
	f.state.mtx.lock()
	defer {
		f.state.mtx.unlock()
	}
	return f.state.audit.len()
}

// audit_entry_at returns an owned copy of the security.AuditEntry at index.
pub fn (mut f Fleet) audit_entry_at(index int) !security.AuditEntry {
	if f.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized fleet')
	}
	f.state.mtx.lock()
	defer {
		f.state.mtx.unlock()
	}
	return f.state.audit.entry_at(index)
}

// audit_head_digest returns the current SHA-256 head digest of the backing security.AuditLog.
pub fn (mut f Fleet) audit_head_digest() inspect.Digest {
	if f.state == unsafe { nil } {
		return inspect.Digest{}
	}
	f.state.mtx.lock()
	defer {
		f.state.mtx.unlock()
	}
	return f.state.audit.head_digest()
}

// verify_audit_chain verifies full hash-chain integrity of the backing security.AuditLog.
pub fn (mut f Fleet) verify_audit_chain() ! {
	if f.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized fleet')
	}
	f.state.mtx.lock()
	defer {
		f.state.mtx.unlock()
	}
	f.state.audit.verify_chain()!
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
	mut st := f.state
	f.state = unsafe { nil }
	st.mtx.lock()
	st.closed = true
	st.audit.destroy()
	if st.cfg.tenant_id.len > 0 {
		unsafe { st.cfg.tenant_id.free() }
	}
	unsafe { st.exec_timestamps_ns.free() }
	st.mtx.unlock()
	st.mtx.destroy()
	unsafe { free(st) }
}
