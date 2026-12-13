// Module robotfleet implements the V6 `robotics.fleet` surface: Open-RMF-style
// operational interoperability views (RobotRef, FleetView, RobotSnapshot,
// ServiceStatus) over shared iot.registry identities, iot.health states, and
// iot.fleet.FleetHealthReport aggregation, with physical safety verification
// delegated to a construction-bound external SafetyAuthorityRef and trusted clock.
// Layer 3: imports iot, iot.registry, iot.fleet, iot.health.
module robotfleet

import base.context as bctx
import base.errors
import iot
import iot.fleet
import iot.health
import iot.registry
import observations.provenance
import observations.quality
import observe
import security
import security.capabilities
import sync
import time

// Local stable error codes for module iot.robotfleet (141000..141099).
pub const err_invalid_config = 141001
pub const err_uninitialized = 141002
pub const err_invalid_input = 141003
pub const err_unauthorized = 141004
pub const err_tenant_mismatch = 141005
pub const err_safety_clearance_required = 141006
pub const err_not_found = 141007
pub const err_limit_exceeded = 141008
pub const err_provider_failed = 141010
pub const err_canceled = 141011
pub const err_deadline_exceeded = 141012
pub const err_closed = 141013

// Capability rights required for RobotFleetAdapter operations.
pub const right_read = capabilities.right_read
pub const right_write = capabilities.right_write
pub const right_exec = capabilities.right_exec

// enforces_physical_safety reports whether RobotFleetAdapter enforces physical safety or e-stops (always false).
pub fn enforces_physical_safety() bool {
	return false
}

// has_motion_actuation_authority reports whether RobotFleetAdapter directly actuates robot motion (always false).
pub fn has_motion_actuation_authority() bool {
	return false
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
	if unsafe { ctx == nil } || !ctx.is_initialized() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'uninitialized context')
	}
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'robotfleet operation canceled')
		}
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'robotfleet operation deadline exceeded')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid context')
	}
}

// scope_for_fleet builds the canonical capability path `/iot/robotfleet/<tenant_id>/<fleet_name>`.
// Caller owns the returned string under -gc none.
pub fn scope_for_fleet(tenant_id string, fleet_name string) !string {
	if !is_canonical_id(tenant_id) || !is_canonical_id(fleet_name) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid tenant_id or fleet_name for robotfleet scope')
	}
	p1 := '/iot/robotfleet/' + tenant_id
	p2 := '/' + fleet_name
	res := p1 + p2
	unsafe {
		p1.free()
		p2.free()
	}
	return res
}

// ServiceState classifies overall operational readiness of a robotic fleet service.
// Zero value .unset fails closed.
pub enum ServiceState {
	unset
	available
	degraded
	stale
	offline
	unavailable
}

// OperationalMode classifies an individual robot's reported operational state.
// Zero value .unset fails closed.
pub enum OperationalMode {
	unset
	idle
	executing_task
	charging
	docked
	emergency_stopped
	fault
	unknown
}

// VerifyClearanceFn verifies and atomically consumes a single-use, operation-bound external
// safety clearance token for (tenant_id, fleet_name, robot, task_id) at trusted now_unix.
// Must fail closed on e-stop active, expiry, replay, wrong tenant/fleet/robot, or wrong task_id.
pub type VerifyClearanceFn = fn (self voidptr, mut ctx bctx.Context, tenant_id string, fleet_name string, robot &RobotRef, task_id string, clearance_token string, now_unix i64) !

// SafetyAuthorityRef is a borrowed vtable handle bound at RobotFleetAdapter construction
// representing the external physical-safety authorization authority.
pub struct SafetyAuthorityRef {
pub:
	self                  voidptr
	name                  string
	verify_and_consume_fn VerifyClearanceFn = unsafe { nil }
}

// validate verifies non-empty authority name and non-nil verify_and_consume_fn.
pub fn (s SafetyAuthorityRef) validate() ! {
	if s.name == '' || s.verify_and_consume_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete external safety authority')
	}
}

// RobotRef binds an authenticated iot.DeviceId to a robotic fleet name and robot class.
// Single owner; call destroy() idempotently under -gc none.
pub struct RobotRef {
	dev_id      iot.DeviceId
	fleet_val   string
	class_val   string
	initialized bool
}

// new_robot_ref constructs a validated RobotRef requiring an authenticated iot.DeviceId.
pub fn new_robot_ref(device_id &iot.DeviceId, fleet_name string, robot_class string) !RobotRef {
	if unsafe { device_id == nil } {
		return errors.new_literal(err_invalid_input, .invalid_input, 'nil device id')
	}
	device_id.require_authenticated()!
	if !is_canonical_id(fleet_name) || !is_canonical_id(robot_class) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid robot fleet_name or class')
	}
	return RobotRef{
		dev_id:      device_id.clone()
		fleet_val:   clone_str(fleet_name)
		class_val:   clone_str(robot_class)
		initialized: true
	}
}

// is_valid reports whether r holds an initialized RobotRef.
pub fn (r &RobotRef) is_valid() bool {
	return r.initialized
}

// device_id_clone returns an independent owned copy of r's iot.DeviceId.
pub fn (r &RobotRef) device_id_clone() iot.DeviceId {
	return r.dev_id.clone()
}

// tenant_id returns a borrowed view of r's tenant identifier.
pub fn (r &RobotRef) tenant_id() string {
	return r.dev_id.tenant_id()
}

// device_key returns a borrowed view of r's device key.
pub fn (r &RobotRef) device_key() string {
	return r.dev_id.device_key()
}

// fleet_name returns a borrowed view of r's fleet name.
pub fn (r &RobotRef) fleet_name() string {
	return r.fleet_val
}

// robot_class returns a borrowed view of r's robot class label.
pub fn (r &RobotRef) robot_class() string {
	return r.class_val
}

// clone returns an independent owned deep copy of r.
pub fn (r &RobotRef) clone() RobotRef {
	if !r.initialized {
		return RobotRef{}
	}
	return RobotRef{
		dev_id:      r.dev_id.clone()
		fleet_val:   clone_str(r.fleet_val)
		class_val:   clone_str(r.class_val)
		initialized: true
	}
}

// destroy releases owned DeviceId and strings idempotently under -gc none.
pub fn (mut r RobotRef) destroy() {
	if !r.initialized {
		r = RobotRef{}
		return
	}
	r.dev_id.destroy()
	if r.fleet_val.len > 0 {
		unsafe { r.fleet_val.free() }
	}
	if r.class_val.len > 0 {
		unsafe { r.class_val.free() }
	}
	r = RobotRef{}
}

// RobotSnapshot captures a freshness-tagged point-in-time operational snapshot for one robot.
// Single owner; construct via new_robot_snapshot and call destroy() under -gc none.
pub struct RobotSnapshot {
	robot_val   RobotRef
	mode_val    OperationalMode
	battery_val i16
	obs_at      provenance.SampleTime
	qual_val    quality.Quality
	task_val    string
	initialized bool
}

// new_robot_snapshot constructs a validated owned RobotSnapshot (-1 = unknown battery, 0..100 = known).
pub fn new_robot_snapshot(robot &RobotRef, mode OperationalMode, battery_pct i16, observed_at provenance.SampleTime, qual quality.Quality, active_task_id string) !RobotSnapshot {
	if unsafe { robot == nil } || !robot.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid robot ref')
	}
	if mode == .unset {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid operational mode')
	}
	if battery_pct < -1 || battery_pct > 100 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid battery percentage')
	}
	if !observed_at.is_valid() || !qual.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid snapshot timestamp or quality')
	}
	return RobotSnapshot{
		robot_val:   robot.clone()
		mode_val:    mode
		battery_val: battery_pct
		obs_at:      observed_at
		qual_val:    qual
		task_val:    clone_str(active_task_id)
		initialized: true
	}
}

// robot_clone returns an independent owned copy of s's attributed RobotRef.
pub fn (s &RobotSnapshot) robot_clone() RobotRef {
	return s.robot_val.clone()
}

// tenant_id returns a borrowed view of s's robot tenant identifier.
pub fn (s &RobotSnapshot) tenant_id() string {
	return s.robot_val.tenant_id()
}

// device_key returns a borrowed view of s's robot device key.
pub fn (s &RobotSnapshot) device_key() string {
	return s.robot_val.device_key()
}

// mode returns s's OperationalMode.
pub fn (s &RobotSnapshot) mode() OperationalMode {
	return s.mode_val
}

// battery_pct returns s's battery percentage (-1 when unknown, 0..100 when measured).
pub fn (s &RobotSnapshot) battery_pct() i16 {
	return s.battery_val
}

// observed_at returns s's SampleTime.
pub fn (s &RobotSnapshot) observed_at() provenance.SampleTime {
	return s.obs_at
}

// quality returns s's observations.quality.Quality.
pub fn (s &RobotSnapshot) quality() quality.Quality {
	return s.qual_val
}

// health_state maps s's mode and quality into the canonical iot.health.HealthState taxonomy.
pub fn (s &RobotSnapshot) health_state() health.HealthState {
	if !s.initialized || s.mode_val == .unset {
		return .unset
	}
	if s.qual_val.is_stale() {
		return .stale
	}
	if s.qual_val.is_bad() || s.mode_val == .emergency_stopped || s.mode_val == .fault {
		return .faulty
	}
	if s.qual_val.is_unknown() || s.mode_val == .unknown {
		return .unknown
	}
	if s.qual_val.is_uncertain() {
		return .degraded
	}
	return .healthy
}

// active_task_id returns a borrowed view of s's active task identifier.
pub fn (s &RobotSnapshot) active_task_id() string {
	return s.task_val
}

// clone returns an independent owned deep copy of s.
pub fn (s &RobotSnapshot) clone() RobotSnapshot {
	if !s.initialized {
		return RobotSnapshot{}
	}
	return RobotSnapshot{
		robot_val:   s.robot_val.clone()
		mode_val:    s.mode_val
		battery_val: s.battery_val
		obs_at:      s.obs_at
		qual_val:    s.qual_val
		task_val:    clone_str(s.task_val)
		initialized: true
	}
}

// destroy releases owned RobotRef and task string idempotently under -gc none.
pub fn (mut s RobotSnapshot) destroy() {
	if !s.initialized {
		s = RobotSnapshot{}
		return
	}
	s.robot_val.destroy()
	if s.task_val.len > 0 {
		unsafe { s.task_val.free() }
	}
	s = RobotSnapshot{}
}

// ServiceStatus is an opaque single-owner summary of robotic fleet service readiness and diagnostics.
// Call destroy() idempotently under -gc none.
pub struct ServiceStatus {
	state_val   ServiceState
	qual_val    quality.Quality
	obs_at      provenance.SampleTime
	diag_val    string
	avail_val   int
	stale_val   int
	fault_val   int
	initialized bool
}

// state returns s's ServiceState.
pub fn (s &ServiceStatus) state() ServiceState {
	return s.state_val
}

// quality returns s's aggregate observations.quality.Quality.
pub fn (s &ServiceStatus) quality() quality.Quality {
	return s.qual_val
}

// observed_at returns s's evaluation SampleTime.
pub fn (s &ServiceStatus) observed_at() provenance.SampleTime {
	return s.obs_at
}

// diagnostic_code returns a borrowed view of s's diagnostic code string.
pub fn (s &ServiceStatus) diagnostic_code() string {
	return s.diag_val
}

// available_robots returns the count of fresh, healthy robots.
pub fn (s &ServiceStatus) available_robots() int {
	return s.avail_val
}

// stale_robots returns the count of stale robots.
pub fn (s &ServiceStatus) stale_robots() int {
	return s.stale_val
}

// fault_robots returns the count of emergency-stopped or faulted robots.
pub fn (s &ServiceStatus) fault_robots() int {
	return s.fault_val
}

// destroy releases owned diagnostic_code string idempotently under -gc none.
pub fn (mut s ServiceStatus) destroy() {
	if !s.initialized {
		s = ServiceStatus{}
		return
	}
	if s.diag_val.len > 0 {
		unsafe { s.diag_val.free() }
	}
	s = ServiceStatus{}
}

// FleetView holds an immutable point-in-time snapshot of all registered fleet robots and ServiceStatus.
// Single owner; call destroy() idempotently under -gc none.
pub struct FleetView {
	fleet_val   string
	tenant_val  string
	cap_at      provenance.SampleTime
	service_val ServiceStatus
	robots      []RobotSnapshot
	initialized bool
}

// fleet_name returns a borrowed view of v's fleet name.
pub fn (v &FleetView) fleet_name() string {
	return v.fleet_val
}

// tenant_id returns a borrowed view of v's tenant identifier.
pub fn (v &FleetView) tenant_id() string {
	return v.tenant_val
}

// captured_at returns the SampleTime at which v was captured.
pub fn (v &FleetView) captured_at() provenance.SampleTime {
	return v.cap_at
}

// len returns the number of RobotSnapshots in v.
pub fn (v &FleetView) len() int {
	return v.robots.len
}

// robot_at returns an independent owned clone of the RobotSnapshot at index.
pub fn (v &FleetView) robot_at(index int) !RobotSnapshot {
	if !v.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized fleet view')
	}
	if index < 0 || index >= v.robots.len {
		return errors.new_literal(err_invalid_input, .invalid_input, 'robot index out of bounds')
	}
	return v.robots[index].clone()
}

// service_status returns an independent owned clone of v's ServiceStatus.
pub fn (v &FleetView) service_status() ServiceStatus {
	return ServiceStatus{
		state_val:   v.service_val.state_val
		qual_val:    v.service_val.qual_val
		obs_at:      v.service_val.obs_at
		diag_val:    if v.service_val.diag_val == '' { '' } else { v.service_val.diag_val.clone() }
		avail_val:   v.service_val.avail_val
		stale_val:   v.service_val.stale_val
		fault_val:   v.service_val.fault_val
		initialized: v.service_val.initialized
	}
}

// to_fleet_health_report projects v into the shared iot.fleet.FleetHealthReport summary.
pub fn (v &FleetView) to_fleet_health_report() !fleet.FleetHealthReport {
	if !v.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized fleet view')
	}
	mut healthy := 0
	mut degraded := 0
	mut stale := 0
	mut unknown := 0
	mut faulty := 0
	for i := 0; i < v.robots.len; i++ {
		match v.robots[i].health_state() {
			.healthy { healthy++ }
			.degraded { degraded++ }
			.stale { stale++ }
			.unknown { unknown++ }
			.faulty { faulty++ }
			.unset { unknown++ }
		}
	}
	return fleet.new_fleet_health_report(v.tenant_val, v.fleet_val, healthy, degraded, stale,
		unknown, faulty)
}

// destroy releases all owned RobotSnapshots, ServiceStatus, and strings idempotently under -gc none.
pub fn (mut v FleetView) destroy() {
	if !v.initialized {
		v = FleetView{}
		return
	}
	for i := 0; i < v.robots.len; i++ {
		v.robots[i].destroy()
	}
	unsafe { v.robots.free() }
	v.service_val.destroy()
	if v.fleet_val.len > 0 {
		unsafe { v.fleet_val.free() }
	}
	if v.tenant_val.len > 0 {
		unsafe { v.tenant_val.free() }
	}
	v = FleetView{}
}

// FetchSnapshotFn retrieves the latest RobotSnapshot for robot from an external fleet adapter.
pub type FetchSnapshotFn = fn (self voidptr, mut ctx bctx.Context, robot &RobotRef) !RobotSnapshot

// RequestHandoffFn forwards a safety-cleared task handoff request to an external orchestration provider.
pub type RequestHandoffFn = fn (self voidptr, mut ctx bctx.Context, robot &RobotRef, task_id string, clearance_token string) !

// RobotFleetProviderRef is a borrowed vtable handle to an external Open-RMF/fleet provider.
pub struct RobotFleetProviderRef {
pub:
	self              voidptr
	name              string
	fetch_snapshot_fn FetchSnapshotFn  = unsafe { nil }
	handoff_fn        RequestHandoffFn = unsafe { nil }
}

// validate verifies non-empty provider name and non-nil callbacks.
pub fn (p RobotFleetProviderRef) validate() ! {
	if p.name == '' || p.fetch_snapshot_fn == unsafe { nil } || p.handoff_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete robot fleet provider')
	}
}

// RobotFleetConfig configures tenant binding, fleet name, capacity, freshness ceiling, and trusted clock.
pub struct RobotFleetConfig {
pub:
	tenant_id        string
	fleet_name       string
	max_robots       int
	max_snapshot_age time.Duration
	clock            observe.ClockRef
}

// validate enforces non-empty tenant/fleet names, positive limits, and valid trusted clock.
pub fn (c RobotFleetConfig) validate() ! {
	if !is_canonical_id(c.tenant_id) || !is_canonical_id(c.fleet_name) || c.max_robots <= 0
		|| c.max_snapshot_age <= 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid robot fleet config')
	}
}

struct RobotFleetState {
mut:
	mtx        sync.Mutex
	closed     bool
	cfg        RobotFleetConfig
	provider   RobotFleetProviderRef
	safety     SafetyAuthorityRef
	cap_reg    &capabilities.CapabilityRegistry = unsafe { nil }
	reg        &registry.Registry               = unsafe { nil }
	robots     map[string]RobotRef
	robot_keys []string
}

fn authorize_locked(mut st RobotFleetState, ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, required_right u32) ! {
	check_ctx(ctx)!
	actor.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid actor principal')
	}
	if actor.tenant_id != st.cfg.tenant_id {
		return errors.new_literal(err_tenant_mismatch, .conflict, 'actor tenant mismatch')
	}
	scope := scope_for_fleet(st.cfg.tenant_id, st.cfg.fleet_name)!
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

fn require_reg_has_device(mut reg registry.Registry, ctx &bctx.Context, device_id &iot.DeviceId) ! {
	ok := reg.has_device(ctx, device_id) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == registry.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'registry lookup canceled')
		}
		if code == registry.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'registry lookup deadline exceeded')
		}
		if code == registry.err_tenant_mismatch {
			return errors.new_literal(err_tenant_mismatch, .conflict, 'tenant mismatch')
		}
		if code == registry.err_closed {
			return errors.new_literal(err_closed, .conflict, 'backing registry is closed')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'registry lookup failed')
	}
	if !ok {
		return errors.new_literal(err_not_found, .not_found, 'robot device is not registered')
	}
}

// RobotFleetAdapter is a single-owner handle to a heap-stable, mutex-protected robotic fleet
// adapter bound at construction to trusted CapabilityRegistry, Registry, SafetyAuthorityRef,
// and RobotFleetProviderRef. Call destroy() idempotently under -gc none.
pub struct RobotFleetAdapter {
mut:
	state &RobotFleetState = unsafe { nil }
}

// new_robot_fleet_adapter constructs a validated RobotFleetAdapter bound to trusted authorities.
pub fn new_robot_fleet_adapter(cfg RobotFleetConfig, provider RobotFleetProviderRef, safety SafetyAuthorityRef, mut cap_reg capabilities.CapabilityRegistry, mut reg registry.Registry) !RobotFleetAdapter {
	cfg.validate()!
	provider.validate()!
	safety.validate()!
	if !cap_reg.is_valid() || !reg.is_valid() || reg.tenant_id() != cfg.tenant_id {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid or tenant-mismatched capability/device registry')
	}
	mut keys := []string{cap: cfg.max_robots}
	unsafe { keys.flags.set(.noslices) }
	mut st := &RobotFleetState{
		cfg:        RobotFleetConfig{
			tenant_id:        clone_str(cfg.tenant_id)
			fleet_name:       clone_str(cfg.fleet_name)
			max_robots:       cfg.max_robots
			max_snapshot_age: cfg.max_snapshot_age
			clock:            cfg.clock
		}
		provider:   provider
		safety:     safety
		cap_reg:    cap_reg
		reg:        reg
		robots:     map[string]RobotRef{}
		robot_keys: keys
	}
	st.mtx.init()
	return RobotFleetAdapter{
		state: st
	}
}

// register_robot binds a registry-verified RobotRef into this fleet adapter after capability checks.
pub fn (mut a RobotFleetAdapter) register_robot(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, robot &RobotRef) ! {
	if a.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized robot fleet adapter')
	}
	if unsafe { robot == nil } || !robot.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid robot ref')
	}
	mut st := a.state
	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .conflict, 'robot fleet adapter is closed')
	}
	authorize_locked(mut st, ctx, actor, cap_tok, right_write) or {
		st.mtx.unlock()
		return err
	}
	if robot.tenant_id() != st.cfg.tenant_id {
		st.mtx.unlock()
		return errors.new_literal(err_tenant_mismatch, .conflict, 'robot tenant mismatch')
	}
	if robot.fleet_name() != st.cfg.fleet_name {
		st.mtx.unlock()
		return errors.new_literal(err_invalid_input, .invalid_input, 'robot fleet_name mismatch')
	}
	mut did := &iot.DeviceId{}
	unsafe {
		*did = robot.device_id_clone()
	}
	mut reg := st.reg
	st.mtx.unlock()
	defer {
		did.destroy()
		unsafe { free(did) }
	}

	require_reg_has_device(mut reg, ctx, did)!

	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .conflict, 'robot fleet adapter is closed')
	}
	key := robot.device_key()
	if key in st.robots {
		unsafe {
			mut old_ref := &st.robots[key]
			old_ref.destroy()
		}
		st.robots[key] = robot.clone()
		st.mtx.unlock()
		return
	}
	if st.robots.len >= st.cfg.max_robots {
		st.mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'max_robots capacity reached')
	}
	st.robots[key] = robot.clone()
	st.robot_keys << clone_str(key)
	mut idx := st.robot_keys.len - 1
	for idx > 0 && st.robot_keys[idx - 1] > st.robot_keys[idx] {
		tmp := st.robot_keys[idx - 1]
		st.robot_keys[idx - 1] = st.robot_keys[idx]
		st.robot_keys[idx] = tmp
		idx--
	}
	st.mtx.unlock()
}

// fleet_view captures a freshness-evaluated FleetView across all registered robots at now.
pub fn (mut a RobotFleetAdapter) fleet_view(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, now provenance.SampleTime) !FleetView {
	if a.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized robot fleet adapter')
	}
	mut st := a.state
	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .conflict, 'robot fleet adapter is closed')
	}
	authorize_locked(mut st, &ctx, actor, cap_tok, right_read) or {
		st.mtx.unlock()
		return err
	}
	if !now.is_valid() {
		st.mtx.unlock()
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid evaluation time')
	}
	n := st.robot_keys.len
	mut refs := []RobotRef{cap: n}
	unsafe { refs.flags.set(.noslices) }
	for i := 0; i < n; i++ {
		k := st.robot_keys[i]
		unsafe {
			rp := &st.robots[k]
			if rp.is_valid() {
				refs << rp.clone()
			}
		}
	}
	cfg_tenant := clone_str(st.cfg.tenant_id)
	cfg_fleet := clone_str(st.cfg.fleet_name)
	max_age := st.cfg.max_snapshot_age
	provider := st.provider
	st.mtx.unlock()

	mut ok := false
	mut snaps := []RobotSnapshot{cap: n}
	unsafe { snaps.flags.set(.noslices) }
	defer {
		for i := 0; i < refs.len; i++ {
			refs[i].destroy()
		}
		unsafe { refs.free() }
		if !ok {
			for i := 0; i < snaps.len; i++ {
				snaps[i].destroy()
			}
			unsafe { snaps.free() }
			if cfg_tenant.len > 0 {
				unsafe { cfg_tenant.free() }
			}
			if cfg_fleet.len > 0 {
				unsafe { cfg_fleet.free() }
			}
		}
	}

	mut avail_count := 0
	mut stale_count := 0
	mut fault_count := 0
	for i := 0; i < refs.len; i++ {
		rref_ptr := unsafe { &refs[i] }
		mut snap := &RobotSnapshot{}
		unsafe {
			*snap = provider.fetch_snapshot_fn(provider.self, mut ctx, rref_ptr) or {
				errors.destroy_error(err)
				free(snap)
				return errors.new_literal(err_provider_failed, .unavailable, 'fleet provider fetch_snapshot failed')
			}
		}
		if !snap.initialized || snap.tenant_id() != cfg_tenant
			|| snap.robot_val.fleet_name() != cfg_fleet
			|| snap.device_key() != rref_ptr.device_key() {
			snap.destroy()
			unsafe { free(snap) }
			return errors.new_literal(err_provider_failed, .unavailable, 'invalid or mismatched robot snapshot')
		}
		mut is_stale := snap.quality().is_stale()
		if !is_stale {
			if !snap.observed_at().same_domain(now) {
				is_stale = true
			} else {
				mut future_or_err := false
				age := snap.observed_at().age_at(now) or {
					errors.destroy_error(err)
					future_or_err = true
					time.Duration(0)
				}
				if future_or_err || age > max_age {
					is_stale = true
				}
			}
		}
		if is_stale && !snap.quality().is_stale() {
			stale_base := quality.stale(.expired) or {
				errors.destroy_error(err)
				snap.destroy()
				unsafe { free(snap) }
				return errors.new_literal(err_invalid_input, .invalid_input, 'failed to construct stale quality')
			}
			combined_q := quality.combine(snap.quality(), stale_base) or {
				errors.destroy_error(err)
				snap.destroy()
				unsafe { free(snap) }
				return errors.new_literal(err_invalid_input, .invalid_input, 'failed to combine snapshot quality')
			}
			eval_snap := new_robot_snapshot(rref_ptr, snap.mode(), snap.battery_pct(),
				snap.observed_at(), combined_q, snap.active_task_id()) or {
				snap.destroy()
				unsafe { free(snap) }
				return err
			}
			snap.destroy()
			unsafe {
				*snap = eval_snap
			}
		}
		if snap.quality().is_bad() {
			fault_count++
		} else if snap.quality().is_stale() {
			stale_count++
		} else if snap.mode() == .emergency_stopped || snap.mode() == .fault {
			fault_count++
		} else if snap.mode() == .unknown || snap.quality().is_unknown()
			|| snap.quality().is_uncertain() {
			// Degraded/unknown robot: neither available nor stale/fault.
		} else {
			avail_count++
		}
		snaps << *snap
		unsafe { free(snap) }
	}

	mut svc_state := ServiceState.available
	mut svc_diag := 'OK'
	mut svc_qual := quality.valid()
	if snaps.len == 0 {
		svc_state = .unavailable
		svc_diag = 'NO_ROBOTS'
		svc_qual = quality.unknown(.no_data)!
	} else if stale_count > 0 && fault_count == 0 {
		svc_state = .stale
		svc_diag = 'STALE_TELEMETRY'
		svc_qual = quality.stale(.expired)!
	} else if fault_count > 0 {
		svc_state = .degraded
		svc_diag = 'ROBOT_FAULT_OR_ESTOP'
		svc_qual = quality.uncertain(.sensor_fault)!
	} else if avail_count < snaps.len {
		svc_state = .degraded
		svc_diag = 'DEGRADED_FLEET'
		svc_qual = quality.uncertain(.insufficient_samples)!
	}

	svc := ServiceStatus{
		state_val:   svc_state
		qual_val:    svc_qual
		obs_at:      now
		diag_val:    clone_str(svc_diag)
		avail_val:   avail_count
		stale_val:   stale_count
		fault_val:   fault_count
		initialized: true
	}
	ok = true
	return FleetView{
		fleet_val:   cfg_fleet
		tenant_val:  cfg_tenant
		cap_at:      now
		service_val: svc
		robots:      snaps
		initialized: true
	}
}

// status evaluates overall ServiceStatus across all registered robots at now.
pub fn (mut a RobotFleetAdapter) status(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, now provenance.SampleTime) !ServiceStatus {
	mut fv := a.fleet_view(mut ctx, actor, cap_tok, now)!
	defer {
		fv.destroy()
	}
	return fv.service_status()
}

// request_task_handoff verifies capability authorization AND consumes a single-use clearance_token
// through the construction-bound SafetyAuthorityRef using the adapter's trusted clock before
// delegating the task handoff request to RobotFleetProviderRef.
pub fn (mut a RobotFleetAdapter) request_task_handoff(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_key string, task_id string, clearance_token string) ! {
	if a.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized robot fleet adapter')
	}
	mut st := a.state
	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .conflict, 'robot fleet adapter is closed')
	}
	authorize_locked(mut st, &ctx, actor, cap_tok, right_exec) or {
		st.mtx.unlock()
		return err
	}
	if device_key == '' || task_id == '' {
		st.mtx.unlock()
		return errors.new_literal(err_invalid_input, .invalid_input, 'device_key and task_id must be non-empty')
	}
	if clearance_token == '' {
		st.mtx.unlock()
		return errors.new_literal(err_safety_clearance_required, .conflict, 'safety clearance token required')
	}
	if device_key !in st.robots {
		st.mtx.unlock()
		return errors.new_literal(err_not_found, .not_found, 'robot is not registered in fleet adapter')
	}
	mut rref := &RobotRef{}
	unsafe {
		rp := &st.robots[device_key]
		*rref = rp.clone()
	}
	cfg_tenant := clone_str(st.cfg.tenant_id)
	cfg_fleet := clone_str(st.cfg.fleet_name)
	clk := st.cfg.clock
	mut reg := st.reg
	safety := st.safety
	provider := st.provider
	st.mtx.unlock()

	defer {
		rref.destroy()
		unsafe { free(rref) }
		if cfg_tenant.len > 0 {
			unsafe { cfg_tenant.free() }
		}
		if cfg_fleet.len > 0 {
			unsafe { cfg_fleet.free() }
		}
	}

	mut did := &iot.DeviceId{}
	unsafe {
		*did = rref.device_id_clone()
	}
	defer {
		did.destroy()
		unsafe { free(did) }
	}
	require_reg_has_device(mut reg, &ctx, did)!

	wall_ts := clk.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'trusted clock failed')
	}
	now_unix := wall_ts.unix_seconds()

	safety.verify_and_consume_fn(safety.self, mut ctx, cfg_tenant, cfg_fleet, rref,
		task_id, clearance_token, now_unix) or {
		errors.destroy_error(err)
		return errors.new_literal(err_safety_clearance_required, .conflict, 'safety clearance rejected')
	}

	provider.handoff_fn(provider.self, mut ctx, rref, task_id, clearance_token) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'fleet provider handoff failed')
	}
}

// close synchronizes and marks a closed idempotently.
pub fn (mut a RobotFleetAdapter) close() {
	if a.state == unsafe { nil } {
		return
	}
	a.state.mtx.lock()
	a.state.closed = true
	a.state.mtx.unlock()
}

// destroy releases all owned RobotRefs and heap state idempotently under -gc none.
pub fn (mut a RobotFleetAdapter) destroy() {
	if a.state == unsafe { nil } {
		return
	}
	mut st := a.state
	a.state = unsafe { nil }
	st.mtx.lock()
	st.closed = true
	for i := 0; i < st.robot_keys.len; i++ {
		k := st.robot_keys[i]
		mut r := st.robots[k]
		r.destroy()
	}
	unsafe { st.robots.free() }
	unsafe { st.robot_keys.free() }
	if st.cfg.tenant_id.len > 0 {
		unsafe { st.cfg.tenant_id.free() }
	}
	if st.cfg.fleet_name.len > 0 {
		unsafe { st.cfg.fleet_name.free() }
	}
	st.mtx.unlock()
	st.mtx.destroy()
	unsafe { free(st) }
}
