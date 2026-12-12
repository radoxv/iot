// Module registry implements the V6 `iot.registry` surface: tenant-isolated,
// capability-authorized, revisioned device inventory with monotonic per-key
// generations across delete/reinsert, versioned DeviceGroup membership,
// bounded cursor pagination, and optional storage.journal persistence.
// Layer 1: imports iot.
module registry

import base.context as bctx
import base.errors
import iot
import observations.provenance
import security
import security.capabilities
import storage.journal
import sync

// Local stable error codes for module iot.registry (140100..140199).
pub const err_invalid_config = 140101
pub const err_uninitialized = 140102
pub const err_invalid_input = 140103
pub const err_not_found = 140104
pub const err_conflict = 140105
pub const err_unauthorized = 140106
pub const err_tenant_mismatch = 140107
pub const err_limit_exceeded = 140108
pub const err_closed = 140109
pub const err_canceled = 140110
pub const err_deadline_exceeded = 140111
pub const err_corrupt = 140112
pub const err_io_failed = 140113

// Capability rights required for Registry operations.
pub const right_read = capabilities.right_read
pub const right_write = capabilities.right_write

// enforces_os_isolation reports whether Registry enforces OS-level process isolation (always false).
pub fn enforces_os_isolation() bool {
	return false
}

// scope_for_tenant builds the canonical capability path `/iot/registry/<tenant_id>`.
// Caller owns the returned string under -gc none.
pub fn scope_for_tenant(tenant_id string) !string {
	_ = tenant_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// PersistenceMode selects explicit Registry backing storage. Zero value .unset fails closed.
pub enum PersistenceMode {
	unset
	memory_only
	memory_journal
	file_journal
}

// RegistryConfig configures tenant binding, persistence mode, capacity limits, and journal settings.
pub struct RegistryConfig {
pub:
	tenant_id             string
	persistence           PersistenceMode
	max_devices           int
	max_groups            int
	max_members_per_group int
	max_page_size         int
	journal               journal.JournalConfig
}

// validate enforces non-empty tenant_id, non-unset persistence, positive bounds, and valid journal config when journaled.
pub fn (c RegistryConfig) validate() ! {
	if c.tenant_id == '' || c.persistence == .unset || c.max_devices <= 0 || c.max_groups <= 0
		|| c.max_members_per_group <= 0 || c.max_page_size <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid registry config')
	}
	if c.persistence == .memory_journal || c.persistence == .file_journal {
		c.journal.validate() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid registry journal config')
		}
	}
}

// DeviceRecord captures a revisioned device inventory entry with observation provenance.
// Single owner; call destroy() idempotently under -gc none.
pub struct DeviceRecord {
	id_val      iot.DeviceId
	prof_val    iot.DeviceProfile
	stat_val    iot.DeviceStatus
	rev_val     u64
	prov_source string
	rec_at      provenance.SampleTime
	initialized bool
}

// is_valid reports whether r holds an initialized DeviceRecord.
pub fn (r &DeviceRecord) is_valid() bool {
	return r.initialized
}

// id_clone returns an independent owned copy of r's DeviceId.
pub fn (r &DeviceRecord) id_clone() iot.DeviceId {
	return r.id_val.clone()
}

// tenant_id returns a borrowed view of r's tenant identifier.
pub fn (r &DeviceRecord) tenant_id() string {
	return r.id_val.tenant_id()
}

// device_key returns a borrowed view of r's device key.
pub fn (r &DeviceRecord) device_key() string {
	return r.id_val.device_key()
}

// profile_clone returns an independent owned copy of r's DeviceProfile.
pub fn (r &DeviceRecord) profile_clone() iot.DeviceProfile {
	return r.prof_val.clone()
}

// status returns r's latest recorded DeviceStatus.
pub fn (r &DeviceRecord) status() iot.DeviceStatus {
	return r.stat_val
}

// revision returns r's monotonic inventory revision number (never resets across delete/reinsert).
pub fn (r &DeviceRecord) revision() u64 {
	return r.rev_val
}

// provenance_source returns a borrowed view of r's provenance source label.
pub fn (r &DeviceRecord) provenance_source() string {
	return r.prov_source
}

// recorded_at returns the SampleTime recorded with r.
pub fn (r &DeviceRecord) recorded_at() provenance.SampleTime {
	return r.rec_at
}

// clone returns an independent owned deep copy of r.
pub fn (r &DeviceRecord) clone() DeviceRecord {
	return DeviceRecord{}
}

// destroy releases owned resources idempotently under -gc none.
pub fn (mut r DeviceRecord) destroy() {
	r = DeviceRecord{}
}

// DeviceGroup stores a versioned, tenant-scoped sorted membership set of device keys.
// Reused directly by iot.fleet without duplication. Single owner; call destroy() under -gc none.
pub struct DeviceGroup {
	tenant_val  string
	group_val   string
	rev_val     u64
	members     []string
	initialized bool
}

// is_valid reports whether g holds an initialized DeviceGroup.
pub fn (g &DeviceGroup) is_valid() bool {
	return g.initialized
}

// tenant_id returns a borrowed view of g's tenant identifier.
pub fn (g &DeviceGroup) tenant_id() string {
	return g.tenant_val
}

// group_id returns a borrowed view of g's group identifier.
pub fn (g &DeviceGroup) group_id() string {
	return g.group_val
}

// revision returns g's monotonic membership revision.
pub fn (g &DeviceGroup) revision() u64 {
	return g.rev_val
}

// len returns the number of member device keys in g.
pub fn (g &DeviceGroup) len() int {
	return g.members.len
}

// member_at returns a borrowed view of the member device key at index, or none if out of range.
pub fn (g &DeviceGroup) member_at(index int) ?string {
	if !g.initialized || index < 0 || index >= g.members.len {
		return none
	}
	return g.members[index]
}

// contains reports whether device_key is a member of g.
pub fn (g &DeviceGroup) contains(device_key string) bool {
	_ = g
	_ = device_key
	return false
}

// clone returns an independent owned copy of g.
pub fn (g &DeviceGroup) clone() DeviceGroup {
	return DeviceGroup{}
}

// destroy releases owned strings and member storage idempotently under -gc none.
pub fn (mut g DeviceGroup) destroy() {
	g = DeviceGroup{}
}

// QueryOptions specifies bounded, deterministic lexicographic pagination over Registry records.
pub struct QueryOptions {
pub:
	prefix   string
	group_id string
	cursor   string
	limit    int
}

// validate enforces strictly positive limit fail-closed.
pub fn (o QueryOptions) validate() ! {
	if o.limit <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'query limit must be positive')
	}
}

// QueryPage holds a bounded page of owned DeviceRecords and an optional continuation cursor.
// Single owner; call destroy() idempotently under -gc none.
pub struct QueryPage {
	records         []DeviceRecord
	next_cursor_val string
	more            bool
	initialized     bool
}

// len returns the number of records in the page.
pub fn (p &QueryPage) len() int {
	return p.records.len
}

// at returns an independent owned clone of the DeviceRecord at index.
pub fn (p &QueryPage) at(index int) !DeviceRecord {
	_ = p
	_ = index
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// next_cursor returns the exclusive lower-bound key cursor for the next page, or empty if done.
pub fn (p &QueryPage) next_cursor() string {
	return p.next_cursor_val
}

// has_more reports whether additional matching records exist after this page.
pub fn (p &QueryPage) has_more() bool {
	return p.more
}

// destroy releases all owned DeviceRecords and cursor memory idempotently under -gc none.
pub fn (mut p QueryPage) destroy() {
	p = QueryPage{}
}

struct RegistryState {
mut:
	mtx         sync.Mutex
	closed      bool
	tenant_val  string
	cap_reg     &capabilities.CapabilityRegistry = unsafe { nil }
	has_journal bool
	j           journal.Journal
}

// Registry is a single-owner handle to a heap-stable, mutex-protected, tenant-scoped,
// capability-gated device inventory bound at construction to a trusted CapabilityRegistry.
// Call destroy() idempotently under -gc none; keep the bound CapabilityRegistry alive until destroy().
pub struct Registry {
mut:
	state &RegistryState = unsafe { nil }
}

// open_memory creates a .memory_only or .memory_journal Registry bound to trusted cap_reg.
pub fn open_memory(cfg RegistryConfig, mut cap_reg capabilities.CapabilityRegistry) !Registry {
	cfg.validate()!
	if cfg.persistence != .memory_only && cfg.persistence != .memory_journal {
		return errors.new_literal(err_invalid_config, .invalid_input, 'open_memory requires memory_only or memory_journal')
	}
	if !cap_reg.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'uninitialized capability registry')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// open_file opens or crash-recovers a .file_journal Registry from path bound to trusted cap_reg.
pub fn open_file(path string, cfg RegistryConfig, mut cap_reg capabilities.CapabilityRegistry) !Registry {
	_ = path
	cfg.validate()!
	if cfg.persistence != .file_journal {
		return errors.new_literal(err_invalid_config, .invalid_input, 'open_file requires file_journal persistence')
	}
	if !cap_reg.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'uninitialized capability registry')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// tenant_id returns a borrowed view of r's bound tenant identifier.
pub fn (r &Registry) tenant_id() string {
	if r.state == unsafe { nil } {
		return ''
	}
	return r.state.tenant_val
}

// is_valid reports whether r holds an initialized Registry handle.
pub fn (r &Registry) is_valid() bool {
	return r.state != unsafe { nil }
}

// insert registers a new authenticated Device at monotonic revision (last_seen + 1, starting at 1).
pub fn (mut r Registry) insert(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, dev &iot.Device, provenance_source string, recorded_at provenance.SampleTime) !u64 {
	_ = r
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = dev
	_ = provenance_source
	_ = recorded_at
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// get retrieves an owned copy of the DeviceRecord for id after tenant and capability checks.
pub fn (mut r Registry) get(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, id &iot.DeviceId) !DeviceRecord {
	_ = r
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// has_device performs a narrow, tenant-bound registration existence check for an authenticated DeviceId
// without disclosing profile or status metadata (enables least-privilege cross-module composition).
pub fn (mut r Registry) has_device(ctx &bctx.Context, id &iot.DeviceId) !bool {
	_ = r
	_ = ctx
	_ = id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// resolve_device_id resolves a registered tenant device_key to its stored authenticated iot.DeviceId
// for trusted intra-tenant coordinators (iot.fleet) without manufacturing identities from bare strings.
pub fn (mut r Registry) resolve_device_id(ctx &bctx.Context, device_key string) !iot.DeviceId {
	_ = r
	_ = ctx
	_ = device_key
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// replace updates an existing device record only if its current revision equals expected_revision.
pub fn (mut r Registry) replace(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, dev &iot.Device, expected_revision u64, provenance_source string, recorded_at provenance.SampleTime) !u64 {
	_ = r
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = dev
	_ = expected_revision
	_ = provenance_source
	_ = recorded_at
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// update_status updates only the DeviceStatus of an existing record under expected_revision CAS.
pub fn (mut r Registry) update_status(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, id &iot.DeviceId, status iot.DeviceStatus, expected_revision u64, recorded_at provenance.SampleTime) !u64 {
	_ = r
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = id
	_ = status
	_ = expected_revision
	_ = recorded_at
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// remove deletes an existing device record under expected_revision CAS, rejecting deletion
// with err_conflict if any DeviceGroup still references the device key.
pub fn (mut r Registry) remove(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, id &iot.DeviceId, expected_revision u64) ! {
	_ = r
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = id
	_ = expected_revision
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// query returns a bounded, deterministically sorted QueryPage matching opts.
pub fn (mut r Registry) query(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, opts QueryOptions) !QueryPage {
	_ = r
	_ = ctx
	_ = actor
	_ = cap_tok
	opts.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// set_group creates (expected_revision == 0) or updates a versioned DeviceGroup whose members all exist.
pub fn (mut r Registry) set_group(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, group_id string, member_keys []string, expected_revision u64) !DeviceGroup {
	_ = r
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = group_id
	_ = member_keys
	_ = expected_revision
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// get_group returns an independent owned copy of the named DeviceGroup.
pub fn (mut r Registry) get_group(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, group_id string) !DeviceGroup {
	_ = r
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = group_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// len returns the current count of registered devices.
pub fn (mut r Registry) len() int {
	_ = r
	return 0
}

// sync flushes the backing journal when journaled persistence is enabled.
pub fn (mut r Registry) sync() ! {
	_ = r
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// close synchronizes and marks the Registry closed, closing its backing journal idempotently.
pub fn (mut r Registry) close() ! {
	_ = r
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases all owned inventory, groups, journal handles, and heap state idempotently under -gc none.
pub fn (mut r Registry) destroy() {
	if r.state == unsafe { nil } {
		return
	}
	r.state = unsafe { nil }
}
