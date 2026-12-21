// Module twin implements the V6 `iot.twin` surface: digital twin strictly
// separating desired intent (DesiredState) from provenance-tagged observations
// (ReportedState), causal partial-order Revisions via syncdata.clock.VectorClock
// and state.Revision, complete read/export/merge/conflict-resolution lifecycle,
// and freshness-aware TwinDiff.
// Layer 1: imports iot.
module twin

import base.errors
import iot
import math
import observations.provenance
import observations.quality
import state
import syncdata.clock
import time

// Local stable error codes for module iot.twin (140300..140399).
pub const err_invalid_config = 140301
pub const err_uninitialized = 140302
pub const err_invalid_input = 140303
pub const err_not_found = 140304
pub const err_conflict = 140305
pub const err_limit_exceeded = 140306
pub const err_clock_domain_mismatch = 140307
pub const err_stale_observation = 140308
pub const err_replica_mismatch = 140309
pub const err_device_mismatch = 140310

// has_implicit_physical_side_effects reports whether Twin updates trigger physical actuation (always false).
pub fn has_implicit_physical_side_effects() bool {
	return false
}

// ConflictPolicy controls handling of causally concurrent remote desired writes.
// Zero value .unset fails closed.
pub enum ConflictPolicy {
	unset
	reject_concurrent
	prefer_higher_replica
	record_pending
}

// ValueKind discriminates the scalar/string type carried by PropertyValue.
// Zero value .unset fails closed.
pub enum ValueKind {
	unset
	bool_val
	int_val
	float_val
	string_val
}

// DeltaKind classifies discrepancies between desired and reported planes.
// Zero value .unset fails closed. `.reported_extra` is informational and does not block convergence.
pub enum DeltaKind {
	unset
	missing_reported
	value_mismatch
	reported_stale
	reported_unknown
	reported_extra
}

// PropertyValue holds a validated typed twin property value.
// Finite float equality follows IEEE-754 numeric equality (`-0.0 == +0.0`); NaN/Inf are rejected at construction.
// Single owner; call destroy() idempotently under -gc none.
pub struct PropertyValue {
	kind_val    ValueKind
	b_val       bool
	i_val       i64
	f_val       f64
	s_val       string
	initialized bool
}

// new_bool_value constructs a boolean PropertyValue.
pub fn new_bool_value(v bool) PropertyValue {
	return PropertyValue{
		kind_val:    .bool_val
		b_val:       v
		initialized: true
	}
}

// new_i64_value constructs a signed 64-bit integer PropertyValue.
pub fn new_i64_value(v i64) PropertyValue {
	return PropertyValue{
		kind_val:    .int_val
		i_val:       v
		initialized: true
	}
}

// new_f64_value constructs a finite f64 PropertyValue, rejecting NaN and Inf fail-closed.
pub fn new_f64_value(v f64) !PropertyValue {
	if math.is_nan(v) || math.is_inf(v, 0) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'float property value must be finite')
	}
	norm := if v == 0.0 { 0.0 } else { v }
	return PropertyValue{
		kind_val:    .float_val
		f_val:       norm
		initialized: true
	}
}

// new_string_value constructs a bounded owned string PropertyValue.
pub fn new_string_value(v string, max_bytes int) !PropertyValue {
	if max_bytes <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'max_bytes must be positive')
	}
	if v.len > max_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'string property value exceeds max_bytes')
	}
	return PropertyValue{
		kind_val:    .string_val
		s_val:       v.clone()
		initialized: true
	}
}

// is_valid reports whether v holds an initialized PropertyValue.
pub fn (v &PropertyValue) is_valid() bool {
	return v.initialized && v.kind_val != .unset
}

// kind returns v's ValueKind discriminant.
pub fn (v &PropertyValue) kind() ValueKind {
	return v.kind_val
}

// bool_value returns the contained bool when kind() == .bool_val, or none otherwise.
pub fn (v &PropertyValue) bool_value() ?bool {
	if !v.initialized || v.kind_val != .bool_val {
		return none
	}
	return v.b_val
}

// i64_value returns the contained i64 when kind() == .int_val, or none otherwise.
pub fn (v &PropertyValue) i64_value() ?i64 {
	if !v.initialized || v.kind_val != .int_val {
		return none
	}
	return v.i_val
}

// f64_value returns the contained finite f64 when kind() == .float_val, or none otherwise.
pub fn (v &PropertyValue) f64_value() ?f64 {
	if !v.initialized || v.kind_val != .float_val {
		return none
	}
	return v.f_val
}

// string_value returns a borrowed view of the contained string when kind() == .string_val, or none otherwise.
pub fn (v &PropertyValue) string_value() ?string {
	if !v.initialized || v.kind_val != .string_val {
		return none
	}
	return v.s_val
}

// equals reports value equality for two initialized PropertyValues (numeric equality for finite floats: -0.0 == +0.0).
pub fn (v &PropertyValue) equals(other &PropertyValue) bool {
	if !v.is_valid() || !other.is_valid() || v.kind_val != other.kind_val {
		return false
	}
	match v.kind_val {
		.bool_val { return v.b_val == other.b_val }
		.int_val { return v.i_val == other.i_val }
		.float_val { return v.f_val == other.f_val }
		.string_val { return v.s_val == other.s_val }
		.unset { return false }
	}
}

// clone returns an independent owned copy of v.
pub fn (v &PropertyValue) clone() PropertyValue {
	if !v.is_valid() {
		return PropertyValue{}
	}
	if v.kind_val == .string_val {
		return PropertyValue{
			kind_val:    .string_val
			s_val:       v.s_val.clone()
			initialized: true
		}
	}
	return PropertyValue{
		kind_val:    v.kind_val
		b_val:       v.b_val
		i_val:       v.i_val
		f_val:       v.f_val
		initialized: true
	}
}

// destroy releases owned string storage idempotently under -gc none.
pub fn (mut v PropertyValue) destroy() {
	if v.initialized && v.kind_val == .string_val {
		unsafe { v.s_val.free() }
	}
	v = PropertyValue{}
}

// Revision combines a monotonic local state.Revision with a syncdata.clock.VectorClock
// for exact causal partial-order comparison and semilattice merge.
// Single owner; call destroy() idempotently under -gc none.
pub struct Revision {
mut:
	local_rev   state.Revision
	vc          clock.VectorClock
	initialized bool
}

// new_revision constructs an empty bounded Revision starting at local sequence 0.
pub fn new_revision(cfg clock.VectorClockConfig) !Revision {
	cfg.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid vector clock config')
	}
	vc := clock.new_vector_clock(cfg) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid vector clock config')
	}
	return Revision{
		local_rev:   state.new_revision(0)
		vc:          vc
		initialized: true
	}
}

// is_valid reports whether r is initialized.
pub fn (r &Revision) is_valid() bool {
	return r.initialized
}

// local_seq returns the local monotonic revision counter.
pub fn (r &Revision) local_seq() u64 {
	return r.local_rev.value()
}

// compare computes the causal partial order between r and other.
pub fn (r &Revision) compare(other &Revision) !clock.CausalOrder {
	if !r.initialized || !other.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized revision')
	}
	ord := r.vc.compare(&other.vc) or {
		errors.destroy_error(err)
		return errors.new_literal(err_uninitialized, .invalid_input, 'vector clock compare failed')
	}
	return ord
}

// advance increments r for replica and advances the monotonic local sequence.
pub fn (mut r Revision) advance(replica clock.ReplicaId) !u64 {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized revision')
	}
	next_rev := r.local_rev.next() or {
		errors.destroy_error(err)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'revision sequence overflow')
	}
	_ = r.vc.increment(replica) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == clock.err_limit_exceeded {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'vector clock limit exceeded')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid replica id for revision advance')
	}
	r.local_rev = next_rev
	return r.local_rev.value()
}

// merge computes the componentwise join of r and other (commutative, associative, idempotent).
pub fn (mut r Revision) merge(other &Revision) ! {
	if !r.initialized || !other.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized revision')
	}
	r.vc.merge(&other.vc) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == clock.err_limit_exceeded {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'merged vector clock exceeds limit')
		}
		return errors.new_literal(err_uninitialized, .invalid_input, 'vector clock merge failed')
	}
	max_seq := if r.local_rev.value() >= other.local_rev.value() {
		r.local_rev.value()
	} else {
		other.local_rev.value()
	}
	r.local_rev = state.new_revision(max_seq)
}

// clone returns an independent owned deep copy of r.
pub fn (r &Revision) clone() !Revision {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized revision')
	}
	vc_copy := r.vc.clone() or {
		errors.destroy_error(err)
		return errors.new_literal(err_uninitialized, .invalid_input, 'vector clock clone failed')
	}
	return Revision{
		local_rev:   r.local_rev
		vc:          vc_copy
		initialized: true
	}
}

// destroy releases the underlying VectorClock idempotently under -gc none.
pub fn (mut r Revision) destroy() {
	r.vc.destroy()
	r = Revision{}
}

// DesiredProperty is an opaque single-owner snapshot of one versioned desired intent entry.
// Call destroy() idempotently under -gc none.
pub struct DesiredProperty {
	key_val     string
	val         PropertyValue
	rev_val     u64
	writer_val  clock.ReplicaId
	initialized bool
}

// key returns a borrowed view of p's property key.
pub fn (p &DesiredProperty) key() string {
	return p.key_val
}

// value_clone returns an independent owned copy of p's PropertyValue.
pub fn (p &DesiredProperty) value_clone() PropertyValue {
	return p.val.clone()
}

// revision returns p's property revision number.
pub fn (p &DesiredProperty) revision() u64 {
	return p.rev_val
}

// writer returns the ReplicaId that authored p.
pub fn (p &DesiredProperty) writer() clock.ReplicaId {
	return p.writer_val
}

// clone returns an independent owned copy of p.
pub fn (p &DesiredProperty) clone() DesiredProperty {
	if !p.initialized {
		return DesiredProperty{}
	}
	return DesiredProperty{
		key_val:     p.key_val.clone()
		val:         p.val.clone()
		rev_val:     p.rev_val
		writer_val:  p.writer_val
		initialized: true
	}
}

// destroy releases owned key and value storage idempotently under -gc none.
pub fn (mut p DesiredProperty) destroy() {
	if p.initialized {
		unsafe { p.key_val.free() }
	}
	p.val.destroy()
	p = DesiredProperty{}
}

// ReportedProperty is an opaque single-owner snapshot of one provenance-tagged observation.
// Call destroy() idempotently under -gc none.
pub struct ReportedProperty {
	key_val     string
	val         PropertyValue
	has_val     bool
	obs_at      provenance.SampleTime
	qual_val    quality.Quality
	src_val     provenance.Source
	rev_val     u64
	initialized bool
}

// key returns a borrowed view of p's property key.
pub fn (p &ReportedProperty) key() string {
	return p.key_val
}

// has_value reports whether p carries a measured value (false for absent/unknown/bad observations).
pub fn (p &ReportedProperty) has_value() bool {
	return p.has_val
}

// value_clone returns an independent owned copy of p's value, or none if absent.
pub fn (p &ReportedProperty) value_clone() ?PropertyValue {
	if !p.initialized || !p.has_val {
		return none
	}
	return p.val.clone()
}

// observed_at returns p's SampleTime.
pub fn (p &ReportedProperty) observed_at() provenance.SampleTime {
	return p.obs_at
}

// quality returns p's observations.quality.Quality.
pub fn (p &ReportedProperty) quality() quality.Quality {
	return p.qual_val
}

// source_id returns a borrowed view of p's provenance.Source identifier.
pub fn (p &ReportedProperty) source_id() string {
	return p.src_val.id()
}

// revision returns p's reported revision counter.
pub fn (p &ReportedProperty) revision() u64 {
	return p.rev_val
}

// clone returns an independent owned deep copy of p.
pub fn (p &ReportedProperty) clone() ReportedProperty {
	if !p.initialized {
		return ReportedProperty{}
	}
	return ReportedProperty{
		key_val:     p.key_val.clone()
		val:         p.val.clone()
		has_val:     p.has_val
		obs_at:      p.obs_at
		qual_val:    p.qual_val
		src_val:     p.src_val.clone()
		rev_val:     p.rev_val
		initialized: true
	}
}

// destroy releases owned key, value, and provenance.Source idempotently under -gc none.
pub fn (mut p ReportedProperty) destroy() {
	if p.initialized {
		unsafe { p.key_val.free() }
	}
	p.val.destroy()
	p.src_val.destroy()
	p = ReportedProperty{}
}

// DesiredUpdate is an opaque single-owner causal replication unit exported by one Twin
// and merged by another Twin via merge_remote_desired. Call destroy() idempotently under -gc none.
pub struct DesiredUpdate {
mut:
	dev_id      iot.DeviceId
	key_val     string
	val         PropertyValue
	writer_val  clock.ReplicaId
	rev_val     Revision
	initialized bool
}

// is_valid reports whether u holds an initialized DesiredUpdate.
pub fn (u &DesiredUpdate) is_valid() bool {
	return u.initialized
}

// key returns a borrowed view of u's property key.
pub fn (u &DesiredUpdate) key() string {
	return u.key_val
}

// writer returns the originating ReplicaId of u.
pub fn (u &DesiredUpdate) writer() clock.ReplicaId {
	return u.writer_val
}

// value_clone returns an independent owned copy of u's PropertyValue.
pub fn (u &DesiredUpdate) value_clone() PropertyValue {
	return u.val.clone()
}

// destroy releases owned DeviceId, key, value, and Revision idempotently under -gc none.
pub fn (mut u DesiredUpdate) destroy() {
	if u.initialized {
		unsafe { u.key_val.free() }
	}
	u.dev_id.destroy()
	u.val.destroy()
	u.rev_val.destroy()
	u = DesiredUpdate{}
}

// TwinConflict is an opaque single-owner record of an unresolved concurrent desired write.
// Call destroy() idempotently under -gc none.
pub struct TwinConflict {
	key_val       string
	local_val     PropertyValue
	remote_val    PropertyValue
	local_writer  clock.ReplicaId
	remote_writer clock.ReplicaId
	initialized   bool
}

// key returns a borrowed view of the conflicted property key.
pub fn (c &TwinConflict) key() string {
	return c.key_val
}

// local_value_clone returns an owned copy of the local competing PropertyValue.
pub fn (c &TwinConflict) local_value_clone() PropertyValue {
	return c.local_val.clone()
}

// remote_value_clone returns an owned copy of the remote competing PropertyValue.
pub fn (c &TwinConflict) remote_value_clone() PropertyValue {
	return c.remote_val.clone()
}

// local_replica returns the local competing ReplicaId.
pub fn (c &TwinConflict) local_replica() clock.ReplicaId {
	return c.local_writer
}

// remote_replica returns the remote competing ReplicaId.
pub fn (c &TwinConflict) remote_replica() clock.ReplicaId {
	return c.remote_writer
}

// destroy releases owned strings and competing PropertyValues idempotently under -gc none.
pub fn (mut c TwinConflict) destroy() {
	if c.initialized {
		unsafe { c.key_val.free() }
	}
	c.local_val.destroy()
	c.remote_val.destroy()
	c = TwinConflict{}
}

// DesiredState holds the versioned desired property plane of a Twin.
// Single owner; call destroy() idempotently under -gc none.
pub struct DesiredState {
mut:
	rev           Revision
	local_mut_seq u64
	props         map[string]DesiredProperty
	key_revs      map[string]Revision
	tombstones    map[string]clock.ReplicaId
	branches      map[string][]CausalBranch
	initialized   bool
	destroyed     bool
}

// local_revision returns the current monotonic local revision of DesiredState.
pub fn (s &DesiredState) local_revision() u64 {
	return s.local_mut_seq
}

// destroy releases owned Revision and property storage idempotently under -gc none.
pub fn (mut s DesiredState) destroy() {
	if s.destroyed {
		return
	}
	for _, mut p in s.props {
		p.destroy()
	}
	unsafe { s.props.free() }
	for _, mut kr in s.key_revs {
		kr.destroy()
	}
	unsafe { s.key_revs.free() }
	unsafe { s.tombstones.free() }
	for _, mut blist in s.branches {
		for mut b in blist {
			b.destroy()
		}
		if blist.cap > 0 {
			unsafe { blist.free() }
		}
	}
	unsafe { s.branches.free() }
	s.rev.destroy()
	s.initialized = false
	s.destroyed = true
}

// ReportedState holds the provenance-annotated observed property plane of a Twin.
// Single owner; call destroy() idempotently under -gc none.
pub struct ReportedState {
mut:
	rev         state.Revision
	props       map[string]ReportedProperty
	initialized bool
	destroyed   bool
}

// local_revision returns the current monotonic local revision of ReportedState.
pub fn (s &ReportedState) local_revision() u64 {
	return s.rev.value()
}

// destroy releases owned property storage idempotently under -gc none.
pub fn (mut s ReportedState) destroy() {
	if s.destroyed {
		return
	}
	for _, mut p in s.props {
		p.destroy()
	}
	unsafe { s.props.free() }
	s.initialized = false
	s.destroyed = true
}

// PropertyDelta is an opaque single-owner discrepancy between desired and reported planes.
// Call destroy() idempotently under -gc none.
pub struct PropertyDelta {
	key_val     string
	kind_val    DeltaKind
	has_des     bool
	has_rep     bool
	des_val     PropertyValue
	rep_val     PropertyValue
	rep_qual    quality.Quality
	initialized bool
}

// key returns a borrowed view of d's property key.
pub fn (d &PropertyDelta) key() string {
	return d.key_val
}

// kind returns d's DeltaKind classification.
pub fn (d &PropertyDelta) kind() DeltaKind {
	return d.kind_val
}

// is_blocking reports whether d prevents Twin convergence (false only for .reported_extra).
pub fn (d &PropertyDelta) is_blocking() bool {
	return d.initialized && d.kind_val != .unset && d.kind_val != .reported_extra
}

// desired_value_clone returns an owned copy of the desired value, or none when !has_desired.
pub fn (d &PropertyDelta) desired_value_clone() ?PropertyValue {
	if !d.initialized || !d.has_des {
		return none
	}
	return d.des_val.clone()
}

// reported_value_clone returns an owned copy of the reported value, or none when absent.
pub fn (d &PropertyDelta) reported_value_clone() ?PropertyValue {
	if !d.initialized || !d.has_rep {
		return none
	}
	return d.rep_val.clone()
}

// reported_quality returns the reported quality associated with d.
pub fn (d &PropertyDelta) reported_quality() quality.Quality {
	return d.rep_qual
}

fn (d &PropertyDelta) clone() PropertyDelta {
	if !d.initialized {
		return PropertyDelta{}
	}
	return PropertyDelta{
		key_val:     d.key_val.clone()
		kind_val:    d.kind_val
		has_des:     d.has_des
		has_rep:     d.has_rep
		des_val:     d.des_val.clone()
		rep_val:     d.rep_val.clone()
		rep_qual:    d.rep_qual
		initialized: true
	}
}

// destroy releases owned key and values idempotently under -gc none.
pub fn (mut d PropertyDelta) destroy() {
	if d.initialized {
		unsafe { d.key_val.free() }
	}
	d.des_val.destroy()
	d.rep_val.destroy()
	d = PropertyDelta{}
}

// TwinDiff captures all discrepancies between DesiredState and ReportedState at a point in time.
// Convergence is strictly `blocking_delta_count() == 0`; informational `.reported_extra` entries
// are counted separately in `extra_count()`. Single owner; call destroy() under -gc none.
pub struct TwinDiff {
	deltas           []PropertyDelta
	blocking_count   int
	extras_count     int
	desired_rev_val  u64
	reported_rev_val u64
	initialized      bool
}

// is_converged reports whether every desired key has a matching, valid, fresh reported value.
pub fn (d &TwinDiff) is_converged() bool {
	return d.initialized && d.blocking_count == 0
}

// blocking_delta_count returns the count of convergence-blocking discrepancies.
pub fn (d &TwinDiff) blocking_delta_count() int {
	return d.blocking_count
}

// extra_count returns the count of informational `.reported_extra` keys not present in DesiredState.
pub fn (d &TwinDiff) extra_count() int {
	return d.extras_count
}

// len returns the total number of PropertyDelta entries (blocking + informational extras).
pub fn (d &TwinDiff) len() int {
	return d.deltas.len
}

// at returns an independent owned clone of the PropertyDelta at index.
pub fn (d &TwinDiff) at(index int) !PropertyDelta {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin diff')
	}
	if index < 0 || index >= d.deltas.len {
		return errors.new_literal(err_invalid_input, .invalid_input, 'twin diff index out of range')
	}
	return d.deltas[index].clone()
}

// desired_revision returns the desired revision captured in d.
pub fn (d &TwinDiff) desired_revision() u64 {
	return d.desired_rev_val
}

// reported_revision returns the reported revision captured in d.
pub fn (d &TwinDiff) reported_revision() u64 {
	return d.reported_rev_val
}

// destroy releases all owned PropertyDelta entries idempotently under -gc none.
pub fn (mut d TwinDiff) destroy() {
	for mut delta in d.deltas {
		delta.destroy()
	}
	if d.deltas.cap > 0 {
		unsafe { d.deltas.free() }
	}
	d = TwinDiff{}
}

// TwinConfig configures device binding, local replica identity, conflict policy, bounds, and freshness window.
pub struct TwinConfig {
pub:
	device_id       iot.DeviceId
	local_replica   clock.ReplicaId
	conflict_policy ConflictPolicy
	max_properties  int
	max_key_bytes   int
	max_value_bytes int
	max_age         time.Duration
	vector_clock    clock.VectorClockConfig
}

// validate enforces authenticated device_id, valid local_replica, non-unset conflict_policy, and positive limits.
pub fn (c TwinConfig) validate() ! {
	c.device_id.require_authenticated() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'twin requires authenticated device_id')
	}
	if !c.local_replica.is_valid() || c.conflict_policy == .unset || c.max_properties <= 0
		|| c.max_key_bytes <= 0 || c.max_value_bytes <= 0 || c.max_age <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid twin config')
	}
	c.vector_clock.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid twin vector clock config')
	}
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

struct CausalBranch {
mut:
	val    PropertyValue
	writer clock.ReplicaId
	rev    Revision
}

fn (mut b CausalBranch) destroy() {
	b.val.destroy()
	b.rev.destroy()
	b = CausalBranch{}
}

struct PendingConflict {
mut:
	conflict   TwinConflict
	remote_rev Revision
}

fn (mut c PendingConflict) destroy() {
	c.conflict.destroy()
	c.remote_rev.destroy()
	c = PendingConflict{}
}

// Twin manages strictly orthogonal DesiredState and ReportedState planes for one authenticated device.
// Single owner; call destroy() idempotently under -gc none.
pub struct Twin {
mut:
	cfg         TwinConfig
	dev_id      iot.DeviceId
	desired     DesiredState
	reported    ReportedState
	conflicts   map[string]PendingConflict
	initialized bool
	destroyed   bool
}

fn (t &Twin) validate_key(key string) ! {
	if key == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'property key must be non-empty')
	}
	if key.len > t.cfg.max_key_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'property key exceeds max_key_bytes')
	}
}

fn (t &Twin) validate_value(value &PropertyValue) ! {
	if !value.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid property value')
	}
	if value.kind_val == .string_val && value.s_val.len > t.cfg.max_value_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'property value exceeds max_value_bytes')
	}
}

fn deterministic_value_tiebreak(a &PropertyValue, b &PropertyValue) bool {
	if a.kind_val != b.kind_val {
		return int(a.kind_val) > int(b.kind_val)
	}
	match a.kind_val {
		.bool_val { return int(a.b_val) > int(b.b_val) }
		.int_val { return a.i_val > b.i_val }
		.float_val { return a.f_val > b.f_val }
		.string_val { return a.s_val > b.s_val }
		.unset { return false }
	}
}

// new_twin constructs a validated Twin for cfg.device_id (borrowing and deep-cloning cfg.device_id).
pub fn new_twin(cfg TwinConfig) !Twin {
	cfg.validate()!
	mut des_rev := new_revision(cfg.vector_clock)!
	stored_cfg := TwinConfig{
		device_id:       iot.DeviceId{}
		local_replica:   cfg.local_replica
		conflict_policy: cfg.conflict_policy
		max_properties:  cfg.max_properties
		max_key_bytes:   cfg.max_key_bytes
		max_value_bytes: cfg.max_value_bytes
		max_age:         cfg.max_age
		vector_clock:    cfg.vector_clock
	}
	mut tmp_id := unsafe { &iot.DeviceId(vcalloc(int(sizeof(iot.DeviceId)))) }
	if tmp_id == unsafe { nil } {
		des_rev.destroy()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'device id allocation failed')
	}
	unsafe {
		*tmp_id = cfg.device_id
	}
	dev_copy := tmp_id.clone()
	unsafe { free(tmp_id) }
	return Twin{
		cfg:         stored_cfg
		dev_id:      dev_copy
		desired:     DesiredState{
			rev:         des_rev
			props:       map[string]DesiredProperty{}
			key_revs:    map[string]Revision{}
			tombstones:  map[string]clock.ReplicaId{}
			branches:    map[string][]CausalBranch{}
			initialized: true
		}
		reported:    ReportedState{
			rev:         state.new_revision(0)
			props:       map[string]ReportedProperty{}
			initialized: true
		}
		conflicts:   map[string]PendingConflict{}
		initialized: true
	}
}

// device_id_clone returns an independent owned copy of t's bound authenticated DeviceId.
pub fn (t &Twin) device_id_clone() !iot.DeviceId {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin')
	}
	return t.dev_id.clone()
}

// matches_device reports whether id identifies the exact same (tenant_id, device_key) bound to t.
pub fn (t &Twin) matches_device(id &iot.DeviceId) bool {
	return t.initialized && t.dev_id.same_device(id)
}

fn (mut t Twin) free_branches_for(key string) {
	if key in t.desired.branches {
		mut old_list := t.desired.branches[key]
		for mut b in old_list {
			b.destroy()
		}
		if old_list.cap > 0 {
			unsafe { old_list.free() }
		}
		t.desired.branches.delete(key)
	}
}

fn (mut t Twin) set_single_branch(key string, val &PropertyValue, writer clock.ReplicaId, rev &Revision) ! {
	rev_copy := rev.clone()!
	t.free_branches_for(key)
	mut list := []CausalBranch{cap: 1}
	unsafe { list.flags.set(.noslices) }
	list << CausalBranch{
		val:    val.clone()
		writer: writer
		rev:    rev_copy
	}
	t.desired.branches[key] = list
}

// set_desired updates DesiredState[key] when current local revision matches expected_local_rev.
// Borrows &PropertyValue and deep-clones on success; never mutates ReportedState.
pub fn (mut t Twin) set_desired(key string, value &PropertyValue, expected_local_rev u64) !u64 {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin')
	}
	t.validate_key(key)!
	t.validate_value(value)!
	mut own_key := clone_str(key)
	defer {
		if own_key.len > 0 {
			unsafe { own_key.free() }
		}
	}
	if expected_local_rev != t.desired.local_revision() {
		return errors.new_literal(err_conflict, .conflict, 'desired revision mismatch')
	}
	is_existing := own_key in t.desired.props
	if !is_existing && t.desired.props.len >= t.cfg.max_properties {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'desired properties at capacity')
	}
	has_krev := own_key in t.desired.key_revs
	is_tombstoned := own_key in t.desired.tombstones
	mut next_des_rev := t.desired.rev.clone()!
	mut next_key_rev := if has_krev {
		unsafe { &t.desired.key_revs[own_key] }.clone()!
	} else {
		new_revision(t.cfg.vector_clock)!
	}
	mut ok := false
	defer {
		if !ok {
			next_des_rev.destroy()
			next_key_rev.destroy()
		}
	}
	if is_tombstoned {
		next_key_rev.merge(&t.desired.rev)!
	}
	_ = next_des_rev.advance(t.cfg.local_replica)!
	_ = next_key_rev.advance(t.cfg.local_replica)!
	t.set_single_branch(own_key, value, t.cfg.local_replica, &next_key_rev)!

	t.desired.rev.destroy()
	t.desired.rev = next_des_rev
	if is_existing {
		mut old_prop := t.desired.props[own_key]
		old_prop.destroy()
	}
	if has_krev {
		mut old_krev := t.desired.key_revs[own_key]
		old_krev.destroy()
	}
	if is_tombstoned {
		t.desired.tombstones.delete(own_key)
	}
	t.desired.props[own_key] = DesiredProperty{
		key_val:     own_key.clone()
		val:         value.clone()
		rev_val:     next_key_rev.local_seq()
		writer_val:  t.cfg.local_replica
		initialized: true
	}
	t.desired.key_revs[own_key] = next_key_rev
	if own_key in t.conflicts {
		mut old_pc := t.conflicts[own_key]
		old_pc.destroy()
		t.conflicts.delete(own_key)
	}
	t.desired.local_mut_seq++
	ok = true
	return t.desired.local_revision()
}

// remove_desired removes DesiredState[key] under expected_local_rev CAS without mutating ReportedState.
// Preserves a monotonic per-key tombstone Revision so delayed older remote updates cannot resurrect the key.
pub fn (mut t Twin) remove_desired(key string, expected_local_rev u64) !u64 {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin')
	}
	t.validate_key(key)!
	mut own_key := clone_str(key)
	defer {
		if own_key.len > 0 {
			unsafe { own_key.free() }
		}
	}
	if expected_local_rev != t.desired.local_revision() {
		return errors.new_literal(err_conflict, .conflict, 'desired revision mismatch')
	}
	if !(own_key in t.desired.props) {
		return errors.new_literal(err_not_found, .not_found, 'desired property not found')
	}
	mut next_des_rev := t.desired.rev.clone()!
	mut ok := false
	defer {
		if !ok {
			next_des_rev.destroy()
		}
	}
	_ = next_des_rev.advance(t.cfg.local_replica)!
	mut next_key_rev := next_des_rev.clone()!
	t.desired.rev.destroy()
	t.desired.rev = next_des_rev
	ok = true

	mut old_prop := t.desired.props[own_key]
	old_prop.destroy()
	t.desired.props.delete(own_key)
	if mut old_krev := t.desired.key_revs[own_key] {
		old_krev.destroy()
	}
	t.desired.key_revs[own_key] = next_key_rev
	t.desired.tombstones[own_key] = t.cfg.local_replica
	t.free_branches_for(own_key)
	if own_key in t.conflicts {
		mut old_pc := t.conflicts[own_key]
		old_pc.destroy()
		t.conflicts.delete(own_key)
	}
	t.desired.local_mut_seq++
	return t.desired.local_revision()
}

// export_desired_update exports an owned causal DesiredUpdate for key to replicate to peer Twins.
pub fn (t &Twin) export_desired_update(key string) !DesiredUpdate {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin')
	}
	t.validate_key(key)!
	if !(key in t.desired.props) {
		return errors.new_literal(err_not_found, .not_found, 'desired property not found')
	}
	prop := unsafe { &t.desired.props[key] }
	krev := unsafe { &t.desired.key_revs[key] }
	rev_copy := krev.clone()!
	return DesiredUpdate{
		dev_id:      t.dev_id.clone()
		key_val:     prop.key_val.clone()
		val:         prop.val.clone()
		writer_val:  prop.writer_val
		rev_val:     rev_copy
		initialized: true
	}
}

// merge_remote_desired applies a remote DesiredUpdate under causal partial-order comparison and ConflictPolicy.
// Rejects updates targeting a different device; never mutates ReportedState.
pub fn (mut t Twin) merge_remote_desired(upd &DesiredUpdate) !clock.CausalOrder {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin')
	}
	if !upd.is_valid() || !upd.rev_val.is_valid() || !upd.writer_val.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid desired update')
	}
	if !t.dev_id.same_device(&upd.dev_id) {
		return errors.new_literal(err_device_mismatch, .conflict, 'desired update device mismatch')
	}
	t.validate_key(upd.key_val)!
	t.validate_value(&upd.val)!

	is_existing := upd.key_val in t.desired.props
	if !is_existing {
		if upd.key_val in t.desired.tombstones {
			tomb_krev := unsafe { &t.desired.key_revs[upd.key_val] }
			tomb_ord := tomb_krev.compare(&upd.rev_val)!
			match tomb_ord {
				.equal, .happens_after {
					return tomb_ord
				}
				.happens_before {
					if t.desired.props.len >= t.cfg.max_properties {
						return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'desired properties at capacity')
					}
					mut next_des_rev := t.desired.rev.clone()!
					mut next_key_rev := tomb_krev.clone()!
					mut ok := false
					defer {
						if !ok {
							next_des_rev.destroy()
							next_key_rev.destroy()
						}
					}
					next_des_rev.merge(&upd.rev_val)!
					next_key_rev.merge(&upd.rev_val)!
					t.set_single_branch(upd.key_val, &upd.val, upd.writer_val, &upd.rev_val)!
					t.desired.rev.destroy()
					t.desired.rev = next_des_rev
					mut old_krev := t.desired.key_revs[upd.key_val]
					old_krev.destroy()
					t.desired.key_revs[upd.key_val] = next_key_rev
					t.desired.tombstones.delete(upd.key_val)
					t.desired.props[upd.key_val] = DesiredProperty{
						key_val:     upd.key_val.clone()
						val:         upd.val.clone()
						rev_val:     next_key_rev.local_seq()
						writer_val:  upd.writer_val
						initialized: true
					}
					t.desired.local_mut_seq++
					ok = true
					return .happens_before
				}
				.concurrent {
					match t.cfg.conflict_policy {
						.unset {
							return errors.new_literal(err_invalid_config, .invalid_input, 'unset conflict policy')
						}
						.reject_concurrent, .record_pending {
							return errors.new_literal(err_conflict, .conflict, 'concurrent desired update against deleted property')
						}
						.prefer_higher_replica {
							tomb_writer := t.desired.tombstones[upd.key_val]
							mut next_des_rev := t.desired.rev.clone()!
							mut next_key_rev := tomb_krev.clone()!
							mut ok := false
							defer {
								if !ok {
									next_des_rev.destroy()
									next_key_rev.destroy()
								}
							}
							next_des_rev.merge(&upd.rev_val)!
							next_key_rev.merge(&upd.rev_val)!
							if upd.writer_val.value() > tomb_writer.value() {
								if t.desired.props.len >= t.cfg.max_properties {
									return errors.new_literal(err_limit_exceeded, .limit_exceeded,
										'desired properties at capacity')
								}
								t.set_single_branch(upd.key_val, &upd.val, upd.writer_val,
									&upd.rev_val)!
								t.desired.tombstones.delete(upd.key_val)
								t.desired.props[upd.key_val] = DesiredProperty{
									key_val:     upd.key_val.clone()
									val:         upd.val.clone()
									rev_val:     next_key_rev.local_seq()
									writer_val:  upd.writer_val
									initialized: true
								}
								t.desired.local_mut_seq++
							}
							t.desired.rev.destroy()
							t.desired.rev = next_des_rev
							mut old_krev := t.desired.key_revs[upd.key_val]
							old_krev.destroy()
							t.desired.key_revs[upd.key_val] = next_key_rev
							ok = true
							return .concurrent
						}
					}
				}
				.unset {
					return errors.new_literal(err_invalid_input, .invalid_input, 'invalid causal order')
				}
			}
		}
		if t.desired.props.len >= t.cfg.max_properties {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'desired properties at capacity')
		}
		mut next_des_rev := t.desired.rev.clone()!
		mut next_key_rev := upd.rev_val.clone()!
		mut ok := false
		defer {
			if !ok {
				next_des_rev.destroy()
				next_key_rev.destroy()
			}
		}
		next_des_rev.merge(&upd.rev_val)!
		t.set_single_branch(upd.key_val, &upd.val, upd.writer_val, &upd.rev_val)!
		t.desired.rev.destroy()
		t.desired.rev = next_des_rev
		t.desired.props[upd.key_val] = DesiredProperty{
			key_val:     upd.key_val.clone()
			val:         upd.val.clone()
			rev_val:     next_key_rev.local_seq()
			writer_val:  upd.writer_val
			initialized: true
		}
		t.desired.key_revs[upd.key_val] = next_key_rev
		t.desired.local_mut_seq++
		ok = true
		return .happens_before
	}

	cur_prop := unsafe { &t.desired.props[upd.key_val] }
	cur_krev := unsafe { &t.desired.key_revs[upd.key_val] }
	ord := cur_krev.compare(&upd.rev_val)!
	match ord {
		.equal {
			if cur_prop.val.equals(&upd.val) {
				return .equal
			}
			// Different values at equal causal clock are treated as concurrent conflict.
			return t.apply_concurrent_desired(upd, cur_prop, cur_krev, .equal)
		}
		.happens_after {
			mut next_des_rev := t.desired.rev.clone()!
			mut next_key_rev := cur_krev.clone()!
			mut ok := false
			defer {
				if !ok {
					next_des_rev.destroy()
					next_key_rev.destroy()
				}
			}
			next_des_rev.merge(&upd.rev_val)!
			next_key_rev.merge(&upd.rev_val)!
			t.desired.rev.destroy()
			t.desired.rev = next_des_rev
			mut old_krev := t.desired.key_revs[upd.key_val]
			old_krev.destroy()
			t.desired.key_revs[upd.key_val] = next_key_rev
			ok = true
			return .happens_after
		}
		.happens_before {
			mut next_des_rev := t.desired.rev.clone()!
			mut next_key_rev := cur_krev.clone()!
			mut ok := false
			defer {
				if !ok {
					next_des_rev.destroy()
					next_key_rev.destroy()
				}
			}
			next_des_rev.merge(&upd.rev_val)!
			next_key_rev.merge(&upd.rev_val)!
			t.set_single_branch(upd.key_val, &upd.val, upd.writer_val, &upd.rev_val)!
			t.desired.rev.destroy()
			t.desired.rev = next_des_rev
			mut old_prop := t.desired.props[upd.key_val]
			old_prop.destroy()
			mut old_krev := t.desired.key_revs[upd.key_val]
			old_krev.destroy()
			t.desired.props[upd.key_val] = DesiredProperty{
				key_val:     upd.key_val.clone()
				val:         upd.val.clone()
				rev_val:     next_key_rev.local_seq()
				writer_val:  upd.writer_val
				initialized: true
			}
			t.desired.key_revs[upd.key_val] = next_key_rev
			if upd.key_val in t.conflicts {
				mut old_pc := t.conflicts[upd.key_val]
				old_pc.destroy()
				t.conflicts.delete(upd.key_val)
			}
			t.desired.local_mut_seq++
			ok = true
			return .happens_before
		}
		.concurrent {
			return t.apply_concurrent_desired(upd, cur_prop, cur_krev, .concurrent)
		}
		.unset {
			return errors.new_literal(err_invalid_input, .invalid_input, 'invalid causal order')
		}
	}
}

fn (mut t Twin) apply_concurrent_desired(upd &DesiredUpdate, cur_prop &DesiredProperty, cur_krev &Revision, result_ord clock.CausalOrder) !clock.CausalOrder {
	match t.cfg.conflict_policy {
		.unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'unset conflict policy')
		}
		.reject_concurrent {
			return errors.new_literal(err_conflict, .conflict, 'concurrent desired update rejected')
		}
		.prefer_higher_replica {
			mut existing_len := 0
			if blist := t.desired.branches[upd.key_val] {
				existing_len = blist.len
			}
			mut next_des_rev := t.desired.rev.clone()!
			mut next_branches := []CausalBranch{cap: existing_len + 1}
			unsafe { next_branches.flags.set(.noslices) }
			mut next_key_rev := new_revision(t.cfg.vector_clock)!
			mut ok := false
			defer {
				if !ok {
					next_des_rev.destroy()
					next_key_rev.destroy()
					for mut b in next_branches {
						b.destroy()
					}
					if next_branches.cap > 0 {
						unsafe { next_branches.free() }
					}
				}
			}
			next_des_rev.merge(&upd.rev_val)!

			mut dominated := false
			mut superseded := []int{cap: existing_len}
			unsafe { superseded.flags.set(.noslices) }
			defer {
				if superseded.cap > 0 {
					unsafe { superseded.free() }
				}
			}
			if blist := t.desired.branches[upd.key_val] {
				for idx, b in blist {
					b_ord := b.rev.compare(&upd.rev_val)!
					if b_ord == .happens_after {
						dominated = true
						break
					}
					if b_ord == .equal && b.val.equals(&upd.val)
						&& b.writer.value() == upd.writer_val.value() {
						dominated = true
						break
					}
					if b_ord == .happens_before {
						superseded << idx
					}
				}
			}
			if dominated {
				mut keep_krev := cur_krev.clone()!
				keep_krev.merge(&upd.rev_val)!
				t.desired.rev.destroy()
				t.desired.rev = next_des_rev
				mut old_krev := t.desired.key_revs[upd.key_val]
				old_krev.destroy()
				t.desired.key_revs[upd.key_val] = keep_krev
				next_key_rev.destroy()
				if next_branches.cap > 0 {
					unsafe { next_branches.free() }
				}
				ok = true
				return result_ord
			}

			// Prepare and validate all fallible clones/merges BEFORE mutating or deleting live branches.
			mut upd_rev_copy := upd.rev_val.clone()!
			mut upd_rev_moved := false
			defer {
				if !upd_rev_moved {
					upd_rev_copy.destroy()
				}
			}
			mut cur_rev_copy := Revision{}
			mut has_cur_rev_copy := false
			defer {
				if has_cur_rev_copy {
					cur_rev_copy.destroy()
				}
			}
			if blist := t.desired.branches[upd.key_val] {
				for idx, b in blist {
					mut is_sup := false
					for sidx in superseded {
						if sidx == idx {
							is_sup = true
							break
						}
					}
					if !is_sup {
						next_key_rev.merge(&b.rev)!
					}
				}
			} else {
				cur_rev_copy = cur_krev.clone()!
				has_cur_rev_copy = true
				next_key_rev.merge(&cur_rev_copy)!
			}
			next_key_rev.merge(&upd_rev_copy)!

			// Point of no return: all fallible operations have succeeded.
			if upd.key_val in t.desired.branches {
				mut old_list := t.desired.branches[upd.key_val]
				for idx, mut b in old_list {
					mut is_sup := false
					for sidx in superseded {
						if sidx == idx {
							is_sup = true
							break
						}
					}
					if is_sup {
						b.destroy()
					} else {
						next_branches << b
					}
				}
				if old_list.cap > 0 {
					unsafe { old_list.free() }
				}
				t.desired.branches.delete(upd.key_val)
			} else {
				has_cur_rev_copy = false
				next_branches << CausalBranch{
					val:    cur_prop.val.clone()
					writer: cur_prop.writer_val
					rev:    cur_rev_copy
				}
			}
			upd_rev_moved = true
			next_branches << CausalBranch{
				val:    upd.val.clone()
				writer: upd.writer_val
				rev:    upd_rev_copy
			}

			mut best_idx := 0
			for idx := 1; idx < next_branches.len; idx++ {
				cur_best := unsafe { &next_branches[best_idx] }
				cand := unsafe { &next_branches[idx] }
				if cand.writer.value() > cur_best.writer.value()
					|| (cand.writer.value() == cur_best.writer.value()
						&& deterministic_value_tiebreak(&cand.val, &cur_best.val)) {
					best_idx = idx
				}
			}

			winner := unsafe { &next_branches[best_idx] }
			mut visible_changed := false
			if !cur_prop.val.equals(&winner.val)
				|| cur_prop.writer_val.value() != winner.writer.value() {
				visible_changed = true
			}
			next_prop := DesiredProperty{
				key_val:     upd.key_val.clone()
				val:         winner.val.clone()
				rev_val:     next_key_rev.local_seq()
				writer_val:  winner.writer
				initialized: true
			}

			t.desired.rev.destroy()
			t.desired.rev = next_des_rev
			mut old_krev := t.desired.key_revs[upd.key_val]
			old_krev.destroy()
			t.desired.key_revs[upd.key_val] = next_key_rev
			mut old_prop := t.desired.props[upd.key_val]
			old_prop.destroy()
			t.desired.props[upd.key_val] = next_prop
			t.desired.branches[upd.key_val] = next_branches
			if visible_changed {
				t.desired.local_mut_seq++
			}
			ok = true
			return result_ord
		}
		.record_pending {
			rem_rev_copy := upd.rev_val.clone()!
			if mut old_pc := t.conflicts[upd.key_val] {
				old_pc.destroy()
			}
			t.conflicts[upd.key_val] = PendingConflict{
				conflict:   TwinConflict{
					key_val:       upd.key_val.clone()
					local_val:     cur_prop.val.clone()
					remote_val:    upd.val.clone()
					local_writer:  cur_prop.writer_val
					remote_writer: upd.writer_val
					initialized:   true
				}
				remote_rev: rem_rev_copy
			}
			return result_ord
		}
	}
}

// desired_get returns an independent owned snapshot of DesiredState[key].
pub fn (t &Twin) desired_get(key string) !DesiredProperty {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin')
	}
	t.validate_key(key)!
	if !(key in t.desired.props) {
		return errors.new_literal(err_not_found, .not_found, 'desired property not found')
	}
	return t.desired.props[key].clone()
}

// desired_count returns the count of desired properties.
pub fn (t &Twin) desired_count() int {
	if !t.initialized {
		return 0
	}
	return t.desired.props.len
}

// desired_key_at returns a borrowed view of the sorted desired key at index, or none if out of range.
pub fn (t &Twin) desired_key_at(index int) ?string {
	if !t.initialized || index < 0 || index >= t.desired.props.len {
		return none
	}
	mut keys := t.desired.props.keys()
	defer {
		unsafe { keys.free() }
	}
	keys.sort()
	target := keys[index]
	return t.desired.props[target].key_val
}

// desired_revision_clone returns an independent owned copy of the current causal desired Revision.
pub fn (t &Twin) desired_revision_clone() !Revision {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin')
	}
	return t.desired.rev.clone()
}

// report_observed records a physical observation with SampleTime, Quality, and provenance.Source in ReportedState.
// Borrows &PropertyValue and provenance.Source; never mutates DesiredState.
pub fn (mut t Twin) report_observed(key string, value &PropertyValue, at provenance.SampleTime, qual quality.Quality, source provenance.Source) !u64 {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin')
	}
	t.validate_key(key)!
	t.validate_value(value)!
	if !at.is_valid() || !qual.is_valid() || !source.is_valid() || !qual.has_value() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid observation metadata or quality')
	}
	mut own_key := clone_str(key)
	defer {
		if own_key.len > 0 {
			unsafe { own_key.free() }
		}
	}
	mut is_existing := false
	if cur := t.reported.props[own_key] {
		is_existing = true
		if !cur.obs_at.same_domain(at) {
			return errors.new_literal(err_clock_domain_mismatch, .conflict, 'observation clock domain mismatch')
		}
		cmp := cur.obs_at.compare_in_domain(at) or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_input, .invalid_input, 'observation timestamp compare failed')
		}
		if cmp > 0 {
			return errors.new_literal(err_stale_observation, .conflict, 'out-of-order older observation rejected')
		}
	} else if t.reported.props.len >= t.cfg.max_properties {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'reported properties at capacity')
	}
	next_rev := t.reported.rev.next() or {
		errors.destroy_error(err)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'reported revision overflow')
	}
	if is_existing {
		mut old_rep := t.reported.props[own_key]
		old_rep.destroy()
	}
	t.reported.props[own_key] = ReportedProperty{
		key_val:     own_key.clone()
		val:         value.clone()
		has_val:     true
		obs_at:      at
		qual_val:    qual
		src_val:     source.clone()
		rev_val:     next_rev.value()
		initialized: true
	}
	t.reported.rev = next_rev
	return t.reported.local_revision()
}

// report_absent records an explicitly absent/unknown/bad observation in ReportedState (distinct from numeric zero).
pub fn (mut t Twin) report_absent(key string, at provenance.SampleTime, qual quality.Quality, source provenance.Source) !u64 {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin')
	}
	t.validate_key(key)!
	if !at.is_valid() || !qual.is_valid() || !source.is_valid() || qual.has_value() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'absent observation requires unknown or bad quality')
	}
	mut own_key := clone_str(key)
	defer {
		if own_key.len > 0 {
			unsafe { own_key.free() }
		}
	}
	mut is_existing := false
	if cur := t.reported.props[own_key] {
		is_existing = true
		if !cur.obs_at.same_domain(at) {
			return errors.new_literal(err_clock_domain_mismatch, .conflict, 'observation clock domain mismatch')
		}
		cmp := cur.obs_at.compare_in_domain(at) or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_input, .invalid_input, 'observation timestamp compare failed')
		}
		if cmp > 0 {
			return errors.new_literal(err_stale_observation, .conflict, 'out-of-order older observation rejected')
		}
	} else if t.reported.props.len >= t.cfg.max_properties {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'reported properties at capacity')
	}
	next_rev := t.reported.rev.next() or {
		errors.destroy_error(err)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'reported revision overflow')
	}
	if is_existing {
		mut old_rep := t.reported.props[own_key]
		old_rep.destroy()
	}
	t.reported.props[own_key] = ReportedProperty{
		key_val:     own_key.clone()
		val:         PropertyValue{}
		has_val:     false
		obs_at:      at
		qual_val:    qual
		src_val:     source.clone()
		rev_val:     next_rev.value()
		initialized: true
	}
	t.reported.rev = next_rev
	return t.reported.local_revision()
}

// reported_get returns an independent owned snapshot of ReportedState[key].
pub fn (t &Twin) reported_get(key string) !ReportedProperty {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin')
	}
	t.validate_key(key)!
	if !(key in t.reported.props) {
		return errors.new_literal(err_not_found, .not_found, 'reported property not found')
	}
	return t.reported.props[key].clone()
}

// reported_count returns the count of reported properties.
pub fn (t &Twin) reported_count() int {
	if !t.initialized {
		return 0
	}
	return t.reported.props.len
}

// reported_key_at returns a borrowed view of the sorted reported key at index, or none if out of range.
pub fn (t &Twin) reported_key_at(index int) ?string {
	if !t.initialized || index < 0 || index >= t.reported.props.len {
		return none
	}
	mut keys := t.reported.props.keys()
	defer {
		unsafe { keys.free() }
	}
	keys.sort()
	target := keys[index]
	return t.reported.props[target].key_val
}

fn (t &Twin) diff_impl(use_now bool, now provenance.SampleTime) !TwinDiff {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin')
	}
	if use_now && !now.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid diff timestamp')
	}
	mut dkeys := t.desired.props.keys()
	mut rkeys := t.reported.props.keys()
	defer {
		unsafe {
			dkeys.free()
			rkeys.free()
		}
	}
	dkeys.sort()
	rkeys.sort()

	max_deltas := dkeys.len + rkeys.len
	mut deltas := []PropertyDelta{cap: max_deltas}
	unsafe { deltas.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			for mut d in deltas {
				d.destroy()
			}
			if deltas.cap > 0 {
				unsafe { deltas.free() }
			}
		}
	}

	mut blocking := 0
	mut extras := 0
	mut i := 0
	mut j := 0
	for i < dkeys.len || j < rkeys.len {
		mut has_d := false
		mut has_r := false
		mut k := ''
		if i < dkeys.len && j < rkeys.len {
			if dkeys[i] < rkeys[j] {
				has_d = true
				k = dkeys[i]
				i++
			} else if rkeys[j] < dkeys[i] {
				has_r = true
				k = rkeys[j]
				j++
			} else {
				has_d = true
				has_r = true
				k = dkeys[i]
				i++
				j++
			}
		} else if i < dkeys.len {
			has_d = true
			k = dkeys[i]
			i++
		} else {
			has_r = true
			k = rkeys[j]
			j++
		}

		if has_d && !has_r {
			des := unsafe { &t.desired.props[k] }
			deltas << PropertyDelta{
				key_val:     k.clone()
				kind_val:    .missing_reported
				has_des:     true
				has_rep:     false
				des_val:     des.val.clone()
				rep_val:     PropertyValue{}
				rep_qual:    quality.Quality{}
				initialized: true
			}
			blocking++
		} else if !has_d && has_r {
			rep := unsafe { &t.reported.props[k] }
			deltas << PropertyDelta{
				key_val:     k.clone()
				kind_val:    .reported_extra
				has_des:     false
				has_rep:     true
				des_val:     PropertyValue{}
				rep_val:     if rep.has_val { rep.val.clone() } else { PropertyValue{} }
				rep_qual:    rep.qual_val
				initialized: true
			}
			extras++
		} else {
			des := unsafe { &t.desired.props[k] }
			rep := unsafe { &t.reported.props[k] }
			mut fresh := true
			if use_now {
				if !rep.obs_at.same_domain(now) {
					return errors.new_literal(err_clock_domain_mismatch, .conflict, 'diff clock domain mismatch')
				}
				fresh = rep.obs_at.is_fresh_at(now, t.cfg.max_age) or {
					errors.destroy_error(err)
					return errors.new_literal(err_invalid_input, .invalid_input, 'diff timestamp precedes observation')
				}
			}
			if !rep.has_val || rep.qual_val.is_unknown() || rep.qual_val.is_bad() {
				deltas << PropertyDelta{
					key_val:     k.clone()
					kind_val:    .reported_unknown
					has_des:     true
					has_rep:     false
					des_val:     des.val.clone()
					rep_val:     PropertyValue{}
					rep_qual:    rep.qual_val
					initialized: true
				}
				blocking++
			} else if rep.qual_val.is_stale() || (use_now && !fresh) {
				deltas << PropertyDelta{
					key_val:     k.clone()
					kind_val:    .reported_stale
					has_des:     true
					has_rep:     true
					des_val:     des.val.clone()
					rep_val:     rep.val.clone()
					rep_qual:    rep.qual_val
					initialized: true
				}
				blocking++
			} else if !des.val.equals(&rep.val) {
				deltas << PropertyDelta{
					key_val:     k.clone()
					kind_val:    .value_mismatch
					has_des:     true
					has_rep:     true
					des_val:     des.val.clone()
					rep_val:     rep.val.clone()
					rep_qual:    rep.qual_val
					initialized: true
				}
				blocking++
			}
		}
	}

	ok = true
	return TwinDiff{
		deltas:           deltas
		blocking_count:   blocking
		extras_count:     extras
		desired_rev_val:  t.desired.local_revision()
		reported_rev_val: t.reported.local_revision()
		initialized:      true
	}
}

// diff computes structural discrepancies between DesiredState and ReportedState.
pub fn (t &Twin) diff() !TwinDiff {
	return t.diff_impl(false, provenance.SampleTime{})
}

// diff_at computes freshness-aware discrepancies at now against TwinConfig.max_age in the same clock domain.
pub fn (t &Twin) diff_at(now provenance.SampleTime) !TwinDiff {
	return t.diff_impl(true, now)
}

// desired_revision returns the current local monotonic revision of DesiredState.
pub fn (t &Twin) desired_revision() u64 {
	return t.desired.local_revision()
}

// reported_revision returns the current local monotonic revision of ReportedState.
pub fn (t &Twin) reported_revision() u64 {
	return t.reported.local_revision()
}

// pending_conflict_count returns the count of unresolved concurrent desired conflicts.
pub fn (t &Twin) pending_conflict_count() int {
	if !t.initialized {
		return 0
	}
	return t.conflicts.len
}

// pending_conflict_at returns an independent owned TwinConflict snapshot at index.
pub fn (t &Twin) pending_conflict_at(index int) !TwinConflict {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin')
	}
	if index < 0 || index >= t.conflicts.len {
		return errors.new_literal(err_invalid_input, .invalid_input, 'pending conflict index out of range')
	}
	mut keys := t.conflicts.keys()
	defer {
		unsafe { keys.free() }
	}
	keys.sort()
	c := unsafe { &t.conflicts[keys[index]].conflict }
	return TwinConflict{
		key_val:       c.key_val.clone()
		local_val:     c.local_val.clone()
		remote_val:    c.remote_val.clone()
		local_writer:  c.local_writer
		remote_writer: c.remote_writer
		initialized:   true
	}
}

// resolve_conflict resolves a recorded pending conflict for key by keeping local (choose_remote == false)
// or accepting remote (choose_remote == true), advancing the merged causal Revision.
pub fn (mut t Twin) resolve_conflict(key string, choose_remote bool) !u64 {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized twin')
	}
	t.validate_key(key)!
	mut own_key := clone_str(key)
	defer {
		if own_key.len > 0 {
			unsafe { own_key.free() }
		}
	}
	if !(own_key in t.conflicts) {
		return errors.new_literal(err_not_found, .not_found, 'pending conflict not found')
	}
	pc := unsafe { &t.conflicts[own_key] }
	cur_krev := unsafe { &t.desired.key_revs[own_key] }

	mut next_des_rev := t.desired.rev.clone()!
	mut next_key_rev := cur_krev.clone()!
	mut ok := false
	defer {
		if !ok {
			next_des_rev.destroy()
			next_key_rev.destroy()
		}
	}
	next_des_rev.merge(&pc.remote_rev)!
	next_key_rev.merge(&pc.remote_rev)!
	_ = next_des_rev.advance(t.cfg.local_replica)!
	_ = next_key_rev.advance(t.cfg.local_replica)!

	if choose_remote {
		t.set_single_branch(own_key, &pc.conflict.remote_val, pc.conflict.remote_writer,
			&next_key_rev)!
		next_prop := DesiredProperty{
			key_val:     own_key.clone()
			val:         pc.conflict.remote_val.clone()
			rev_val:     next_key_rev.local_seq()
			writer_val:  pc.conflict.remote_writer
			initialized: true
		}
		t.desired.rev.destroy()
		t.desired.rev = next_des_rev
		mut old_krev := t.desired.key_revs[own_key]
		old_krev.destroy()
		t.desired.key_revs[own_key] = next_key_rev
		mut old_prop := t.desired.props[own_key]
		old_prop.destroy()
		t.desired.props[own_key] = next_prop
	} else {
		cur_prop := unsafe { &t.desired.props[own_key] }
		t.set_single_branch(own_key, &cur_prop.val, cur_prop.writer_val, &next_key_rev)!
		mut next_prop := DesiredProperty{
			key_val:     own_key.clone()
			val:         cur_prop.val.clone()
			rev_val:     next_key_rev.local_seq()
			writer_val:  cur_prop.writer_val
			initialized: true
		}
		t.desired.rev.destroy()
		t.desired.rev = next_des_rev
		mut old_krev := t.desired.key_revs[own_key]
		old_krev.destroy()
		t.desired.key_revs[own_key] = next_key_rev
		mut old_prop := t.desired.props[own_key]
		old_prop.destroy()
		t.desired.props[own_key] = next_prop
	}

	mut old_pc := t.conflicts[own_key]
	old_pc.destroy()
	t.conflicts.delete(own_key)
	t.desired.local_mut_seq++
	ok = true
	return t.desired.local_revision()
}

// destroy releases owned DeviceId, DesiredState, ReportedState, and conflict state idempotently under -gc none.
pub fn (mut t Twin) destroy() {
	if t.destroyed {
		return
	}
	t.dev_id.destroy()
	t.desired.destroy()
	t.reported.destroy()
	for _, mut pc in t.conflicts {
		pc.destroy()
	}
	unsafe { t.conflicts.free() }
	t.initialized = false
	t.destroyed = true
}
