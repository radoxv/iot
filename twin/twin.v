// Module twin implements the V6 `iot.twin` surface: digital twin strictly
// separating desired intent (DesiredState) from provenance-tagged observations
// (ReportedState), causal partial-order Revisions via syncdata.clock.VectorClock
// and state.Revision, complete read/export/merge/conflict-resolution lifecycle,
// and freshness-aware TwinDiff.
// Layer 1: imports iot.
module twin

import base.errors
import iot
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
	_ = v
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// new_string_value constructs a bounded owned string PropertyValue.
pub fn new_string_value(v string, max_bytes int) !PropertyValue {
	_ = v
	_ = max_bytes
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	_ = v
	_ = other
	return false
}

// clone returns an independent owned copy of v.
pub fn (v &PropertyValue) clone() PropertyValue {
	return PropertyValue{}
}

// destroy releases owned string storage idempotently under -gc none.
pub fn (mut v PropertyValue) destroy() {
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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	_ = r
	_ = other
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// advance increments r for replica and advances the monotonic local sequence.
pub fn (mut r Revision) advance(replica clock.ReplicaId) !u64 {
	_ = r
	_ = replica
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// merge computes the componentwise join of r and other (commutative, associative, idempotent).
pub fn (mut r Revision) merge(other &Revision) ! {
	_ = r
	_ = other
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// clone returns an independent owned deep copy of r.
pub fn (r &Revision) clone() !Revision {
	_ = r
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	return DesiredProperty{}
}

// destroy releases owned key and value storage idempotently under -gc none.
pub fn (mut p DesiredProperty) destroy() {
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
	return ReportedProperty{}
}

// destroy releases owned key, value, and provenance.Source idempotently under -gc none.
pub fn (mut p ReportedProperty) destroy() {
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
	c = TwinConflict{}
}

// DesiredState holds the versioned desired property plane of a Twin.
// Single owner; call destroy() idempotently under -gc none.
pub struct DesiredState {
mut:
	rev         Revision
	initialized bool
}

// local_revision returns the current monotonic local revision of DesiredState.
pub fn (s &DesiredState) local_revision() u64 {
	return s.rev.local_seq()
}

// destroy releases owned Revision and property storage idempotently under -gc none.
pub fn (mut s DesiredState) destroy() {
	s.rev.destroy()
	s = DesiredState{}
}

// ReportedState holds the provenance-annotated observed property plane of a Twin.
// Single owner; call destroy() idempotently under -gc none.
pub struct ReportedState {
mut:
	rev         state.Revision
	initialized bool
}

// local_revision returns the current monotonic local revision of ReportedState.
pub fn (s &ReportedState) local_revision() u64 {
	return s.rev.value()
}

// destroy releases owned property storage idempotently under -gc none.
pub fn (mut s ReportedState) destroy() {
	s = ReportedState{}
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

// destroy releases owned key and values idempotently under -gc none.
pub fn (mut d PropertyDelta) destroy() {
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
	_ = d
	_ = index
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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

// Twin manages strictly orthogonal DesiredState and ReportedState planes for one authenticated device.
// Single owner; call destroy() idempotently under -gc none.
pub struct Twin {
mut:
	dev_id      iot.DeviceId
	desired     DesiredState
	reported    ReportedState
	initialized bool
}

// new_twin constructs a validated Twin for cfg.device_id (borrowing and deep-cloning cfg.device_id).
pub fn new_twin(cfg TwinConfig) !Twin {
	cfg.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// device_id_clone returns an independent owned copy of t's bound authenticated DeviceId.
pub fn (t &Twin) device_id_clone() !iot.DeviceId {
	_ = t
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// matches_device reports whether id identifies the exact same (tenant_id, device_key) bound to t.
pub fn (t &Twin) matches_device(id &iot.DeviceId) bool {
	return t.initialized && t.dev_id.same_device(id)
}

// set_desired updates DesiredState[key] when current local revision matches expected_local_rev.
// Borrows &PropertyValue and deep-clones on success; never mutates ReportedState.
pub fn (mut t Twin) set_desired(key string, value &PropertyValue, expected_local_rev u64) !u64 {
	_ = t
	_ = key
	_ = value
	_ = expected_local_rev
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// remove_desired removes DesiredState[key] under expected_local_rev CAS without mutating ReportedState.
pub fn (mut t Twin) remove_desired(key string, expected_local_rev u64) !u64 {
	_ = t
	_ = key
	_ = expected_local_rev
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// export_desired_update exports an owned causal DesiredUpdate for key to replicate to peer Twins.
pub fn (t &Twin) export_desired_update(key string) !DesiredUpdate {
	_ = t
	_ = key
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// merge_remote_desired applies a remote DesiredUpdate under causal partial-order comparison and ConflictPolicy.
// Rejects updates targeting a different device; never mutates ReportedState.
pub fn (mut t Twin) merge_remote_desired(upd &DesiredUpdate) !clock.CausalOrder {
	_ = t
	_ = upd
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// desired_get returns an independent owned snapshot of DesiredState[key].
pub fn (t &Twin) desired_get(key string) !DesiredProperty {
	_ = t
	_ = key
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// desired_count returns the count of desired properties.
pub fn (t &Twin) desired_count() int {
	_ = t
	return 0
}

// desired_key_at returns a borrowed view of the sorted desired key at index, or none if out of range.
pub fn (t &Twin) desired_key_at(index int) ?string {
	_ = t
	_ = index
	return none
}

// desired_revision_clone returns an independent owned copy of the current causal desired Revision.
pub fn (t &Twin) desired_revision_clone() !Revision {
	_ = t
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// report_observed records a physical observation with SampleTime, Quality, and provenance.Source in ReportedState.
// Borrows &PropertyValue and provenance.Source; never mutates DesiredState.
pub fn (mut t Twin) report_observed(key string, value &PropertyValue, at provenance.SampleTime, qual quality.Quality, source provenance.Source) !u64 {
	_ = t
	_ = key
	_ = value
	_ = at
	_ = qual
	_ = source
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// report_absent records an explicitly absent/unknown/bad observation in ReportedState (distinct from numeric zero).
pub fn (mut t Twin) report_absent(key string, at provenance.SampleTime, qual quality.Quality, source provenance.Source) !u64 {
	_ = t
	_ = key
	_ = at
	_ = qual
	_ = source
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// reported_get returns an independent owned snapshot of ReportedState[key].
pub fn (t &Twin) reported_get(key string) !ReportedProperty {
	_ = t
	_ = key
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// reported_count returns the count of reported properties.
pub fn (t &Twin) reported_count() int {
	_ = t
	return 0
}

// reported_key_at returns a borrowed view of the sorted reported key at index, or none if out of range.
pub fn (t &Twin) reported_key_at(index int) ?string {
	_ = t
	_ = index
	return none
}

// diff computes structural discrepancies between DesiredState and ReportedState.
pub fn (t &Twin) diff() !TwinDiff {
	_ = t
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// diff_at computes freshness-aware discrepancies at now against TwinConfig.max_age in the same clock domain.
pub fn (t &Twin) diff_at(now provenance.SampleTime) !TwinDiff {
	_ = t
	_ = now
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	_ = t
	return 0
}

// pending_conflict_at returns an independent owned TwinConflict snapshot at index.
pub fn (t &Twin) pending_conflict_at(index int) !TwinConflict {
	_ = t
	_ = index
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// resolve_conflict resolves a recorded pending conflict for key by keeping local (choose_remote == false)
// or accepting remote (choose_remote == true), advancing the merged causal Revision.
pub fn (mut t Twin) resolve_conflict(key string, choose_remote bool) !u64 {
	_ = t
	_ = key
	_ = choose_remote
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned DeviceId, DesiredState, ReportedState, and conflict state idempotently under -gc none.
pub fn (mut t Twin) destroy() {
	t.dev_id.destroy()
	t.desired.destroy()
	t.reported.destroy()
	t = Twin{}
}
