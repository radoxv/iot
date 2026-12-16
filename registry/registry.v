// Module registry implements the V6 `iot.registry` surface: tenant-isolated,
// capability-authorized, revisioned device inventory with monotonic per-key
// generations across delete/reinsert, versioned DeviceGroup membership,
// bounded cursor pagination, and optional storage.journal persistence.
// Layer 1: imports iot.
module registry

import base.context as bctx
import base.errors
import codec
import iot
import observations.provenance
import security
import security.capabilities
import security.primitives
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

const op_upsert_device = u8(1)
const op_remove_device = u8(2)
const op_set_group = u8(3)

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

fn sort_strings(mut items []string) {
	for i := 1; i < items.len; i++ {
		key := items[i]
		mut j := i - 1
		for j >= 0 && items[j] > key {
			items[j + 1] = items[j]
			j--
		}
		items[j + 1] = key
	}
}

fn check_ctx(ctx &bctx.Context) ! {
	if !ctx.is_initialized() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'uninitialized context')
	}
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'registry operation canceled')
		}
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'registry operation deadline exceeded')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid context')
	}
}

fn map_journal_err(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == journal.err_corrupt_record {
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt registry journal')
	}
	if code == journal.err_canceled {
		return errors.new_literal(err_canceled, .canceled, 'registry journal canceled')
	}
	if code == journal.err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'registry journal deadline exceeded')
	}
	if code == journal.err_limit_exceeded {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'registry journal limit exceeded')
	}
	return errors.new_literal(err_io_failed, .unavailable, 'registry journal i/o failed')
}

// enforces_os_isolation reports whether Registry enforces OS-level process isolation (always false).
pub fn enforces_os_isolation() bool {
	return false
}

// scope_for_tenant builds the canonical capability path `/iot/registry/<tenant_id>`.
// Caller owns the returned string under -gc none.
pub fn scope_for_tenant(tenant_id string) !string {
	if !is_canonical_id(tenant_id) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid tenant_id for registry scope')
	}
	return '/iot/registry/' + tenant_id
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
	storage_mac_key       []u8
}

// validate enforces non-empty tenant_id, non-unset persistence, positive bounds, and valid journal config when journaled.
pub fn (c RegistryConfig) validate() ! {
	if !is_canonical_id(c.tenant_id) || c.persistence == .unset || c.max_devices <= 0
		|| c.max_groups <= 0 || c.max_members_per_group <= 0 || c.max_page_size <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid registry config')
	}
	if c.persistence == .memory_journal || c.persistence == .file_journal {
		if c.storage_mac_key.len != primitives.hmac_sha256_bytes {
			return errors.new_literal(err_invalid_config, .invalid_input, 'journaled registry requires 32-byte storage_mac_key')
		}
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

fn clone_record_for_page(r &DeviceRecord) DeviceRecord {
	return r.clone()
}

fn check_dev_id_auth_tenant(id &iot.DeviceId, tenant_id string) ! {
	id.require_authenticated() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'device id is not authenticated')
	}
	id.require_tenant(tenant_id) or {
		errors.destroy_error(err)
		return errors.new_literal(err_tenant_mismatch, .conflict, 'device tenant mismatch')
	}
}

// clone returns an independent owned deep copy of r.
pub fn (r &DeviceRecord) clone() DeviceRecord {
	if !r.initialized {
		return DeviceRecord{}
	}
	return DeviceRecord{
		id_val:      r.id_val.clone()
		prof_val:    r.prof_val.clone()
		stat_val:    r.stat_val
		rev_val:     r.rev_val
		prov_source: clone_str(r.prov_source)
		rec_at:      r.rec_at
		initialized: true
	}
}

// destroy releases owned resources idempotently under -gc none.
pub fn (mut r DeviceRecord) destroy() {
	if !r.initialized {
		r = DeviceRecord{}
		return
	}
	r.id_val.destroy()
	r.prof_val.destroy()
	if r.prov_source.len > 0 {
		unsafe { r.prov_source.free() }
	}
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
	if !g.initialized || device_key == '' {
		return false
	}
	mut lo := 0
	mut hi := g.members.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		if g.members[mid] == device_key {
			return true
		}
		if g.members[mid] < device_key {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return false
}

// clone returns an independent owned copy of g.
pub fn (g &DeviceGroup) clone() DeviceGroup {
	if !g.initialized {
		return DeviceGroup{}
	}
	mut members := []string{cap: g.members.len}
	unsafe { members.flags.set(.noslices) }
	for m in g.members {
		members << clone_str(m)
	}
	return DeviceGroup{
		tenant_val:  clone_str(g.tenant_val)
		group_val:   clone_str(g.group_val)
		rev_val:     g.rev_val
		members:     members
		initialized: true
	}
}

// destroy releases owned strings and member storage idempotently under -gc none.
pub fn (mut g DeviceGroup) destroy() {
	if !g.initialized {
		g = DeviceGroup{}
		return
	}
	if g.tenant_val.len > 0 {
		unsafe { g.tenant_val.free() }
	}
	if g.group_val.len > 0 {
		unsafe { g.group_val.free() }
	}
	if g.members.cap > 0 {
		unsafe { g.members.free() }
	}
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
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'query page uninitialized')
	}
	if index < 0 || index >= p.records.len {
		return errors.new_literal(err_invalid_input, .invalid_input, 'query page index out of bounds')
	}
	return p.records[index].clone()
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
	if !p.initialized {
		p = QueryPage{}
		return
	}
	for mut rec in p.records {
		rec.destroy()
	}
	if p.records.cap > 0 {
		unsafe { p.records.free() }
	}
	if p.next_cursor_val.len > 0 {
		unsafe { p.next_cursor_val.free() }
	}
	p = QueryPage{}
}

struct RegistryState {
mut:
	mtx                      sync.Mutex
	closed                   bool
	tenant_val               string
	max_devices              int
	max_groups               int
	max_members_per_group    int
	max_page_size            int
	max_journal_record_bytes int
	cap_reg                  &capabilities.CapabilityRegistry = unsafe { nil }
	records                  map[string]DeviceRecord
	last_rev                 map[string]u64
	groups                   map[string]DeviceGroup
	has_journal              bool
	j                        journal.Journal
	has_seal_key             bool
	seal_key                 primitives.Key
}

// Registry is a single-owner handle to a heap-stable, mutex-protected, tenant-scoped,
// capability-gated device inventory bound at construction to a trusted CapabilityRegistry.
// Call destroy() idempotently under -gc none; keep the bound CapabilityRegistry alive until destroy().
pub struct Registry {
mut:
	state &RegistryState = unsafe { nil }
}

fn registry_codec_limits(max_frame int) codec.Limits {
	mf := if max_frame > 65536 { u64(max_frame) } else { u64(65536) }
	return codec.Limits{
		max_frame_bytes:   mf
		max_nesting_depth: 8
		max_elements:      1024
		max_string_bytes:  4096
	}
}

fn uvarint_size(v u64) int {
	mut val := v
	mut n := 1
	for val >= 0x80 {
		val >>= 7
		n++
	}
	return n
}

fn write_codec_string(mut ow codec.OwnedWriter, s string) ! {
	ow.write_uvarint(u64(s.len))!
	ow.write_utf8(s)!
}

fn append_journal_upsert(mut st RegistryState, rec &DeviceRecord) ! {
	if !st.has_journal {
		return
	}
	if !st.has_seal_key {
		return errors.new_literal(err_uninitialized, .invalid_input, 'missing registry seal key')
	}
	mut id_buf := []u8{len: 560, cap: 560}
	unsafe { id_buf.flags.set(.noslices) }
	defer {
		unsafe { id_buf.free() }
	}
	id_n := rec.id_val.seal_persisted_into(&st.seal_key, mut id_buf) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to seal device id')
	}

	prof_cap := if st.max_journal_record_bytes > 0 { st.max_journal_record_bytes } else { 4096 }
	mut prof_buf := []u8{len: prof_cap, cap: prof_cap}
	unsafe { prof_buf.flags.set(.noslices) }
	defer {
		unsafe { prof_buf.free() }
	}
	prof_n := rec.prof_val.encode_persisted_into(mut prof_buf) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == iot.err_buffer_too_small {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'device profile exceeds max_record_bytes')
		}
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode device profile')
	}

	mut stat_buf := []u8{len: 64, cap: 64}
	unsafe { stat_buf.flags.set(.noslices) }
	defer {
		unsafe { stat_buf.free() }
	}
	stat_n := rec.stat_val.encode_persisted_into(mut stat_buf) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode device status')
	}

	mut st_buf := []u8{len: 64, cap: 64}
	unsafe { st_buf.flags.set(.noslices) }
	defer {
		unsafe { st_buf.free() }
	}
	st_n := iot.encode_sample_time_into(rec.rec_at, mut st_buf) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode sample time')
	}

	frame_len := 1 + uvarint_size(u64(st.tenant_val.len)) + st.tenant_val.len +
		uvarint_size(u64(id_n)) + id_n + uvarint_size(u64(prof_n)) + prof_n +
		uvarint_size(u64(stat_n)) + stat_n + 8 + uvarint_size(u64(rec.prov_source.len)) +
		rec.prov_source.len + uvarint_size(u64(st_n)) + st_n
	if frame_len > st.max_journal_record_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'upsert journal frame exceeds max_record_bytes')
	}

	mut ow := codec.new_writer(frame_len, .little, registry_codec_limits(st.max_journal_record_bytes)) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to allocate journal frame')
	}
	defer {
		ow.destroy()
	}
	ow.write_u8(op_upsert_device)!
	write_codec_string(mut ow, st.tenant_val)!
	ow.write_length_prefixed(id_buf[..id_n])!
	ow.write_length_prefixed(prof_buf[..prof_n])!
	ow.write_length_prefixed(stat_buf[..stat_n])!
	ow.write_u64_le(rec.rev_val)!
	write_codec_string(mut ow, rec.prov_source)!
	ow.write_length_prefixed(st_buf[..st_n])!

	_ = st.j.append(ow.bytes_view()) or { return map_journal_err(err) }
}

fn append_journal_remove(mut st RegistryState, device_key string, rev u64) ! {
	if !st.has_journal {
		return
	}
	frame_len := 1 + uvarint_size(u64(st.tenant_val.len)) + st.tenant_val.len +
		uvarint_size(u64(device_key.len)) + device_key.len + 8
	if frame_len > st.max_journal_record_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'remove journal frame exceeds max_record_bytes')
	}
	mut ow := codec.new_writer(frame_len, .little, registry_codec_limits(st.max_journal_record_bytes)) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to allocate journal frame')
	}
	defer {
		ow.destroy()
	}
	ow.write_u8(op_remove_device)!
	write_codec_string(mut ow, st.tenant_val)!
	write_codec_string(mut ow, device_key)!
	ow.write_u64_le(rev)!
	_ = st.j.append(ow.bytes_view()) or { return map_journal_err(err) }
}

fn append_journal_group(mut st RegistryState, group_id string, rev u64, members []string) ! {
	if !st.has_journal {
		return
	}
	mut frame_len := 1 + uvarint_size(u64(st.tenant_val.len)) + st.tenant_val.len +
		uvarint_size(u64(group_id.len)) + group_id.len + 8 + 4
	for m in members {
		frame_len += uvarint_size(u64(m.len)) + m.len
	}
	if frame_len > st.max_journal_record_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'group journal frame exceeds max_record_bytes')
	}
	mut ow := codec.new_writer(frame_len, .little, registry_codec_limits(st.max_journal_record_bytes)) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to allocate journal frame')
	}
	defer {
		ow.destroy()
	}
	ow.write_u8(op_set_group)!
	write_codec_string(mut ow, st.tenant_val)!
	write_codec_string(mut ow, group_id)!
	ow.write_u64_le(rev)!
	ow.write_u32_le(u32(members.len))!
	for m in members {
		write_codec_string(mut ow, m)!
	}
	_ = st.j.append(ow.bytes_view()) or { return map_journal_err(err) }
}

fn read_codec_string(mut r codec.Reader) !string {
	n := r.read_uvarint() or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt string length')
	}
	if n > u64(4096) {
		return errors.new_literal(err_corrupt, .corrupt, 'journal string exceeds limit')
	}
	v := r.read_utf8_view(int(n)) or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt journal utf8 string')
	}
	return clone_str(v)
}

fn read_group_members_on_replay(mut r codec.Reader, st &RegistryState, n_members int) ![]string {
	mut members := []string{cap: n_members}
	unsafe { members.flags.set(.noslices) }
	for _ in 0 .. n_members {
		m := read_codec_string(mut r) or {
			for i := 0; i < members.len; i++ {
				if members[i].len > 0 {
					unsafe { members[i].free() }
				}
			}
			if members.cap > 0 {
				unsafe { (&array(&members)).free() }
			}
			return err
		}
		if !is_canonical_id(m) || m !in st.records
			|| (members.len > 0 && m <= members[members.len - 1]) {
			if m.len > 0 {
				unsafe { m.free() }
			}
			for i := 0; i < members.len; i++ {
				if members[i].len > 0 {
					unsafe { members[i].free() }
				}
			}
			if members.cap > 0 {
				unsafe { (&array(&members)).free() }
			}
			return errors.new_literal(err_corrupt, .corrupt, 'invalid or missing group member on replay')
		}
		members << m
	}
	if !r.is_eof() {
		for i := 0; i < members.len; i++ {
			if members[i].len > 0 {
				unsafe { members[i].free() }
			}
		}
		if members.cap > 0 {
			unsafe { (&array(&members)).free() }
		}
		return errors.new_literal(err_corrupt, .corrupt, 'trailing bytes in registry group frame')
	}
	return members
}

fn replay_upsert_record(mut st RegistryState, mut r codec.Reader) ! {
	id_bytes := r.read_length_prefixed_view() or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt persisted device id frame')
	}
	id_val, id_used := iot.unseal_persisted_device_id(id_bytes, &st.seal_key) or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt persisted device id')
	}
	mut id := &iot.DeviceId{}
	unsafe {
		*id = id_val
	}
	mut id_owned := true
	defer {
		if id_owned {
			id.destroy()
		}
		unsafe { free(id) }
	}
	if id_used != id_bytes.len {
		return errors.new_literal(err_corrupt, .corrupt, 'trailing bytes in persisted device id')
	}
	check_dev_id_auth_tenant(id, st.tenant_val) or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt or unauthorized persisted device id')
	}
	prof_bytes := r.read_length_prefixed_view() or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt persisted device profile frame')
	}
	mut prof, prof_used := iot.decode_persisted_device_profile(prof_bytes) or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt persisted device profile')
	}
	mut prof_owned := true
	defer {
		if prof_owned {
			prof.destroy()
		}
	}
	if prof_used != prof_bytes.len {
		return errors.new_literal(err_corrupt, .corrupt, 'trailing bytes in persisted device profile')
	}
	stat_bytes := r.read_length_prefixed_view() or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt persisted device status frame')
	}
	stat, stat_used := iot.decode_persisted_device_status(stat_bytes) or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt persisted device status')
	}
	if stat_used != stat_bytes.len {
		return errors.new_literal(err_corrupt, .corrupt, 'trailing bytes in persisted device status')
	}
	rev := r.read_u64_le() or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt persisted revision')
	}
	mut prov_src := read_codec_string(mut r)!
	mut prov_owned := true
	defer {
		if prov_owned && prov_src.len > 0 {
			unsafe { prov_src.free() }
		}
	}
	st_bytes := r.read_length_prefixed_view() or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt persisted sample time frame')
	}
	rec_at, st_used := iot.decode_sample_time(st_bytes) or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt persisted sample time')
	}
	if st_used != st_bytes.len || !r.is_eof() {
		return errors.new_literal(err_corrupt, .corrupt, 'trailing bytes in registry upsert frame')
	}
	key := clone_str(id.device_key())
	defer {
		if key.len > 0 {
			unsafe { key.free() }
		}
	}
	prev := st.last_rev[key] or { u64(0) }
	if rev <= prev || (key !in st.records && st.records.len >= st.max_devices) {
		return errors.new_literal(err_corrupt, .corrupt, 'invalid revision or device limit exceeded on replay')
	}
	id_owned = false
	prof_owned = false
	prov_owned = false
	rec := DeviceRecord{
		id_val:      *id
		prof_val:    prof
		stat_val:    stat
		rev_val:     rev
		prov_source: prov_src
		rec_at:      rec_at
		initialized: true
	}
	if mut old := st.records[key] {
		old.destroy()
	}
	st.records[key] = rec
	st.last_rev[key] = rev
}

fn replay_remove_record(mut st RegistryState, mut r codec.Reader) ! {
	mut dkey := read_codec_string(mut r)!
	defer {
		if dkey.len > 0 {
			unsafe { dkey.free() }
		}
	}
	rev := r.read_u64_le() or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt remove revision')
	}
	if !r.is_eof() {
		return errors.new_literal(err_corrupt, .corrupt, 'trailing bytes in registry remove frame')
	}
	if dkey !in st.records || st.records[dkey].rev_val != rev {
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt remove target or revision')
	}
	gkeys := st.groups.keys()
	mut referenced := false
	for gk in gkeys {
		if st.groups[gk].contains(dkey) {
			referenced = true
			break
		}
	}
	if gkeys.cap > 0 {
		unsafe { gkeys.free() }
	}
	if referenced {
		return errors.new_literal(err_corrupt, .corrupt, 'journal remove references active group member')
	}
	st.last_rev[dkey] = rev
	mut old := st.records[dkey]
	old.destroy()
	st.records.delete(dkey)
}

fn replay_journal_into_state(ctx &bctx.Context, mut st RegistryState) ! {
	if !st.has_seal_key {
		return errors.new_literal(err_uninitialized, .invalid_input, 'missing registry seal key')
	}
	mut cur := st.j.replay_from(1) or { return map_journal_err(err) }
	for {
		mut jrec, has_next := cur.next(ctx, mut st.j) or {
			cur.destroy()
			return map_journal_err(err)
		}
		if !has_next {
			break
		}
		if jrec.kind() != .event {
			jrec.destroy()
			continue
		}
		raw := jrec.payload_view()
		mut r := codec.new_reader(raw, .little, registry_codec_limits(st.max_journal_record_bytes)) or {
			errors.destroy_error(err)
			jrec.destroy()
			cur.destroy()
			return errors.new_literal(err_corrupt, .corrupt, 'corrupt registry journal payload')
		}
		op := r.read_u8() or {
			errors.destroy_error(err)
			jrec.destroy()
			cur.destroy()
			return errors.new_literal(err_corrupt, .corrupt, 'corrupt registry journal op')
		}
		mut t := read_codec_string(mut r) or {
			jrec.destroy()
			cur.destroy()
			return err
		}
		if t != st.tenant_val {
			if t.len > 0 {
				unsafe { t.free() }
			}
			jrec.destroy()
			cur.destroy()
			return errors.new_literal(err_corrupt, .corrupt, 'journal tenant mismatch')
		}
		if t.len > 0 {
			unsafe { t.free() }
		}
		if op == op_upsert_device {
			replay_upsert_record(mut st, mut r) or {
				jrec.destroy()
				cur.destroy()
				return err
			}
		} else if op == op_remove_device {
			replay_remove_record(mut st, mut r) or {
				jrec.destroy()
				cur.destroy()
				return err
			}
		} else if op == op_set_group {
			mut gid := read_codec_string(mut r) or {
				jrec.destroy()
				cur.destroy()
				return err
			}
			rev := r.read_u64_le() or {
				errors.destroy_error(err)
				if gid.len > 0 {
					unsafe { gid.free() }
				}
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt group revision')
			}
			count := r.read_u32_le() or {
				errors.destroy_error(err)
				if gid.len > 0 {
					unsafe { gid.free() }
				}
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt group count')
			}
			if count > u32(st.max_members_per_group) {
				if gid.len > 0 {
					unsafe { gid.free() }
				}
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'journal group exceeds max_members_per_group')
			}
			prev_g := if g := st.groups[gid] { g.rev_val } else { u64(0) }
			if rev <= prev_g || (prev_g == 0 && st.groups.len >= st.max_groups) {
				if gid.len > 0 {
					unsafe { gid.free() }
				}
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'invalid group revision or group limit exceeded on replay')
			}
			n_members := int(count)
			members := read_group_members_on_replay(mut r, st, n_members) or {
				if gid.len > 0 {
					unsafe { gid.free() }
				}
				jrec.destroy()
				cur.destroy()
				return err
			}
			grp := DeviceGroup{
				tenant_val:  clone_str(st.tenant_val)
				group_val:   clone_str(gid)
				rev_val:     rev
				members:     members
				initialized: true
			}
			if mut old_g := st.groups[gid] {
				old_g.destroy()
			}
			st.groups[gid] = grp
			if gid.len > 0 {
				unsafe { gid.free() }
			}
		} else {
			jrec.destroy()
			cur.destroy()
			return errors.new_literal(err_corrupt, .corrupt, 'unknown registry journal op')
		}
		jrec.destroy()
	}
	cur.destroy()
}

fn free_registry_state(mut st RegistryState) {
	keys := st.records.keys()
	for k in keys {
		mut rec := st.records[k]
		rec.destroy()
	}
	if keys.cap > 0 {
		unsafe { keys.free() }
	}
	unsafe { st.records.free() }
	unsafe { st.last_rev.free() }

	gkeys := st.groups.keys()
	for gk in gkeys {
		mut grp := st.groups[gk]
		grp.destroy()
	}
	if gkeys.cap > 0 {
		unsafe { gkeys.free() }
	}
	unsafe { st.groups.free() }

	if st.has_seal_key {
		st.seal_key.destroy()
		st.has_seal_key = false
	}
	if st.has_journal {
		st.j.destroy()
		st.has_journal = false
	}
	if st.tenant_val.len > 0 {
		unsafe { st.tenant_val.free() }
	}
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
	mut has_j := false
	mut j := journal.Journal{}
	mut has_seal := false
	mut seal_k := primitives.Key{}
	if cfg.persistence == .memory_journal {
		seal_k = primitives.new_key(primitives.KeyConfig{
			key_id:      'reg-seal'
			algorithm:   .hmac_sha256
			usage:       .hmac_auth
			policy_mode: .standard_approved_only
		}, cfg.storage_mac_key) or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid registry storage_mac_key')
		}
		has_seal = true
		j = journal.open_memory(cfg.journal) or {
			seal_k.destroy()
			return map_journal_err(err)
		}
		has_j = true
	}
	mut st := &RegistryState{
		tenant_val:               clone_str(cfg.tenant_id)
		max_devices:              cfg.max_devices
		max_groups:               cfg.max_groups
		max_members_per_group:    cfg.max_members_per_group
		max_page_size:            cfg.max_page_size
		max_journal_record_bytes: cfg.journal.max_record_bytes
		cap_reg:                  unsafe { &cap_reg }
		records:                  map[string]DeviceRecord{}
		last_rev:                 map[string]u64{}
		groups:                   map[string]DeviceGroup{}
		has_journal:              has_j
		j:                        j
		has_seal_key:             has_seal
		seal_key:                 seal_k
	}
	st.mtx.init()
	return Registry{
		state: st
	}
}

// open_file opens or crash-recovers a .file_journal Registry from path bound to trusted cap_reg.
pub fn open_file(path string, cfg RegistryConfig, mut cap_reg capabilities.CapabilityRegistry) !Registry {
	cfg.validate()!
	if cfg.persistence != .file_journal {
		return errors.new_literal(err_invalid_config, .invalid_input, 'open_file requires file_journal persistence')
	}
	if path == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'registry journal path must be non-empty')
	}
	if !cap_reg.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'uninitialized capability registry')
	}
	mut seal_k := primitives.new_key(primitives.KeyConfig{
		key_id:      'reg-seal'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, cfg.storage_mac_key) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid registry storage_mac_key')
	}
	mut j := journal.open_file(path, cfg.journal) or {
		seal_k.destroy()
		return map_journal_err(err)
	}
	mut st := &RegistryState{
		tenant_val:               clone_str(cfg.tenant_id)
		max_devices:              cfg.max_devices
		max_groups:               cfg.max_groups
		max_members_per_group:    cfg.max_members_per_group
		max_page_size:            cfg.max_page_size
		max_journal_record_bytes: cfg.journal.max_record_bytes
		cap_reg:                  unsafe { &cap_reg }
		records:                  map[string]DeviceRecord{}
		last_rev:                 map[string]u64{}
		groups:                   map[string]DeviceGroup{}
		has_journal:              true
		j:                        j
		has_seal_key:             true
		seal_key:                 seal_k
	}
	st.mtx.init()
	mut ctx := bctx.background()
	replay_journal_into_state(&ctx, mut st) or {
		ctx.destroy()
		free_registry_state(mut st)
		st.mtx.destroy()
		unsafe { free(st) }
		return err
	}
	ctx.destroy()
	return Registry{
		state: st
	}
}

fn authorize_locked(mut st RegistryState, ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, required_right u32) ! {
	check_ctx(ctx)!
	actor.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid actor principal')
	}
	if actor.tenant_id != st.tenant_val {
		return errors.new_literal(err_tenant_mismatch, .conflict, 'actor tenant mismatch')
	}
	mut scope := scope_for_tenant(st.tenant_val)!
	defer {
		if scope.len > 0 {
			unsafe { scope.free() }
		}
	}
	st.cap_reg.check(cap_tok, required_right, scope) or {
		errors.destroy_error(err)
		return errors.new_literal(err_unauthorized, .conflict, 'unauthorized capability token')
	}
}

fn check_registry_open(r &Registry) !&RegistryState {
	if r.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized registry')
	}
	return r.state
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
	mut st := check_registry_open(r)!
	if !dev.is_valid() || provenance_source == '' || !recorded_at.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device or provenance')
	}
	mut id := dev.id_clone() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device id')
	}
	check_dev_id_auth_tenant(&id, st.tenant_val) or {
		id.destroy()
		return err
	}
	mut prof := dev.profile() or {
		errors.destroy_error(err)
		id.destroy()
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device profile')
	}
	stat := dev.status() or {
		errors.destroy_error(err)
		prof.destroy()
		id.destroy()
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device status')
	}

	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		prof.destroy()
		id.destroy()
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	authorize_locked(mut st, ctx, actor, cap_tok, right_write) or {
		st.mtx.unlock()
		prof.destroy()
		id.destroy()
		return err
	}

	key := clone_str(id.device_key())
	if key in st.records {
		st.mtx.unlock()
		if key.len > 0 {
			unsafe { key.free() }
		}
		prof.destroy()
		id.destroy()
		return errors.new_literal(err_conflict, .conflict, 'device already registered')
	}
	if st.records.len >= st.max_devices {
		st.mtx.unlock()
		if key.len > 0 {
			unsafe { key.free() }
		}
		prof.destroy()
		id.destroy()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'registry device limit exceeded')
	}

	prev_rev := st.last_rev[key] or { u64(0) }
	if prev_rev == max_u64 {
		st.mtx.unlock()
		if key.len > 0 {
			unsafe { key.free() }
		}
		prof.destroy()
		id.destroy()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'device revision counter overflow')
	}
	new_rev := prev_rev + 1
	mut rec := DeviceRecord{
		id_val:      id
		prof_val:    prof
		stat_val:    stat
		rev_val:     new_rev
		prov_source: clone_str(provenance_source)
		rec_at:      recorded_at
		initialized: true
	}
	append_journal_upsert(mut st, &rec) or {
		st.mtx.unlock()
		if key.len > 0 {
			unsafe { key.free() }
		}
		rec.destroy()
		return err
	}
	st.last_rev[key] = new_rev
	st.records[key] = rec
	st.mtx.unlock()
	if key.len > 0 {
		unsafe { key.free() }
	}
	return new_rev
}

// get retrieves an owned copy of the DeviceRecord for id after tenant and capability checks.
pub fn (mut r Registry) get(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, id &iot.DeviceId) !DeviceRecord {
	mut st := check_registry_open(r)!
	if !id.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device id')
	}
	id.require_tenant(st.tenant_val) or {
		errors.destroy_error(err)
		return errors.new_literal(err_tenant_mismatch, .conflict, 'device tenant mismatch')
	}

	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	authorize_locked(mut st, ctx, actor, cap_tok, right_read)!

	key := id.device_key()
	if key !in st.records {
		return errors.new_literal(err_not_found, .not_found, 'device not found')
	}
	return st.records[key].clone()
}

// has_device performs a narrow, tenant-bound registration existence check for an authenticated DeviceId
// without disclosing profile or status metadata (enables least-privilege cross-module composition).
pub fn (mut r Registry) has_device(ctx &bctx.Context, id &iot.DeviceId) !bool {
	mut st := check_registry_open(r)!
	check_ctx(ctx)!
	check_dev_id_auth_tenant(id, st.tenant_val)!

	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	found := id.device_key() in st.records
	st.mtx.unlock()
	return found
}

// resolve_device_id resolves a registered tenant device_key to its stored authenticated iot.DeviceId
// for trusted intra-tenant coordinators (iot.fleet) without manufacturing identities from bare strings.
pub fn (mut r Registry) resolve_device_id(ctx &bctx.Context, device_key string) !iot.DeviceId {
	mut st := check_registry_open(r)!
	check_ctx(ctx)!
	if !is_canonical_id(device_key) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device_key')
	}

	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	if device_key !in st.records {
		return errors.new_literal(err_not_found, .not_found, 'device not found')
	}
	return st.records[device_key].id_clone()
}

// replace updates an existing device record only if its current revision equals expected_revision.
pub fn (mut r Registry) replace(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, dev &iot.Device, expected_revision u64, provenance_source string, recorded_at provenance.SampleTime) !u64 {
	mut st := check_registry_open(r)!
	if !dev.is_valid() || provenance_source == '' || !recorded_at.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device or provenance')
	}
	mut id := dev.id_clone() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device id')
	}
	check_dev_id_auth_tenant(&id, st.tenant_val) or {
		id.destroy()
		return err
	}
	mut prof := dev.profile() or {
		errors.destroy_error(err)
		id.destroy()
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device profile')
	}
	stat := dev.status() or {
		errors.destroy_error(err)
		prof.destroy()
		id.destroy()
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device status')
	}

	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		prof.destroy()
		id.destroy()
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	authorize_locked(mut st, ctx, actor, cap_tok, right_write) or {
		st.mtx.unlock()
		prof.destroy()
		id.destroy()
		return err
	}

	key := clone_str(id.device_key())
	if key !in st.records {
		st.mtx.unlock()
		if key.len > 0 {
			unsafe { key.free() }
		}
		prof.destroy()
		id.destroy()
		return errors.new_literal(err_not_found, .not_found, 'device not found')
	}
	cur_rev := st.records[key].rev_val
	if expected_revision == 0 || cur_rev != expected_revision {
		st.mtx.unlock()
		if key.len > 0 {
			unsafe { key.free() }
		}
		prof.destroy()
		id.destroy()
		return errors.new_literal(err_conflict, .conflict, 'replace revision conflict')
	}
	if cur_rev == max_u64 {
		st.mtx.unlock()
		if key.len > 0 {
			unsafe { key.free() }
		}
		prof.destroy()
		id.destroy()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'device revision counter overflow')
	}
	new_rev := cur_rev + 1
	mut rec := DeviceRecord{
		id_val:      id
		prof_val:    prof
		stat_val:    stat
		rev_val:     new_rev
		prov_source: clone_str(provenance_source)
		rec_at:      recorded_at
		initialized: true
	}
	append_journal_upsert(mut st, &rec) or {
		st.mtx.unlock()
		if key.len > 0 {
			unsafe { key.free() }
		}
		rec.destroy()
		return err
	}
	mut old := st.records[key]
	old.destroy()
	st.last_rev[key] = new_rev
	st.records[key] = rec
	st.mtx.unlock()
	if key.len > 0 {
		unsafe { key.free() }
	}
	return new_rev
}

// update_status updates only the DeviceStatus of an existing record under expected_revision CAS.
pub fn (mut r Registry) update_status(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, id &iot.DeviceId, status iot.DeviceStatus, expected_revision u64, recorded_at provenance.SampleTime) !u64 {
	mut st := check_registry_open(r)!
	if !id.is_valid() || !status.is_valid() || !recorded_at.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device id or status')
	}
	id.require_authenticated() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'device id is not authenticated')
	}
	id.require_tenant(st.tenant_val) or {
		errors.destroy_error(err)
		return errors.new_literal(err_tenant_mismatch, .conflict, 'device tenant mismatch')
	}

	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	authorize_locked(mut st, ctx, actor, cap_tok, right_write)!

	key := id.device_key()
	if key !in st.records {
		return errors.new_literal(err_not_found, .not_found, 'device not found')
	}
	cur := unsafe { &st.records[key] }
	if expected_revision == 0 || cur.rev_val != expected_revision {
		return errors.new_literal(err_conflict, .conflict, 'update_status revision conflict')
	}
	if cur.rev_val == max_u64 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'device revision counter overflow')
	}
	new_rev := cur.rev_val + 1
	mut rec := DeviceRecord{
		id_val:      cur.id_val.clone()
		prof_val:    cur.prof_val.clone()
		stat_val:    status
		rev_val:     new_rev
		prov_source: clone_str(cur.prov_source)
		rec_at:      recorded_at
		initialized: true
	}
	append_journal_upsert(mut st, &rec) or {
		rec.destroy()
		return err
	}
	mut old := st.records[key]
	old.destroy()
	st.last_rev[key] = new_rev
	st.records[key] = rec
	return new_rev
}

// remove deletes an existing device record under expected_revision CAS, rejecting deletion
// with err_conflict if any DeviceGroup still references the device key.
pub fn (mut r Registry) remove(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, id &iot.DeviceId, expected_revision u64) ! {
	mut st := check_registry_open(r)!
	if !id.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device id')
	}
	id.require_authenticated() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'device id is not authenticated')
	}
	id.require_tenant(st.tenant_val) or {
		errors.destroy_error(err)
		return errors.new_literal(err_tenant_mismatch, .conflict, 'device tenant mismatch')
	}

	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	authorize_locked(mut st, ctx, actor, cap_tok, right_write)!

	key := id.device_key()
	if key !in st.records {
		return errors.new_literal(err_not_found, .not_found, 'device not found')
	}
	cur_rev := st.records[key].rev_val
	if expected_revision == 0 || cur_rev != expected_revision {
		return errors.new_literal(err_conflict, .conflict, 'remove revision conflict')
	}
	gkeys := st.groups.keys()
	defer {
		if gkeys.cap > 0 {
			unsafe { gkeys.free() }
		}
	}
	for gk in gkeys {
		if st.groups[gk].contains(key) {
			return errors.new_literal(err_conflict, .conflict, 'device referenced by group')
		}
	}
	append_journal_remove(mut st, key, cur_rev)!
	mut old := st.records[key]
	old.destroy()
	st.records.delete(key)
	st.last_rev[key] = cur_rev
}

// query returns a bounded, deterministically sorted QueryPage matching opts.
pub fn (mut r Registry) query(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, opts QueryOptions) !QueryPage {
	mut st := check_registry_open(r)!
	opts.validate()!

	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	authorize_locked(mut st, ctx, actor, cap_tok, right_read)!

	has_group := opts.group_id != ''
	if has_group && opts.group_id !in st.groups {
		return errors.new_literal(err_not_found, .not_found, 'query group not found')
	}

	mut all_keys := st.records.keys()
	defer {
		if all_keys.cap > 0 {
			unsafe { all_keys.free() }
		}
	}
	mut write_idx := 0
	for i := 0; i < all_keys.len; i++ {
		k := all_keys[i]
		keep := (opts.prefix == '' || k.starts_with(opts.prefix))
			&& (opts.cursor == '' || k > opts.cursor)
			&& (!has_group || st.groups[opts.group_id].contains(k))
		if keep {
			all_keys[write_idx] = k
			write_idx++
		} else if k.len > 0 {
			unsafe { k.free() }
		}
	}
	unsafe {
		all_keys.len = write_idx
	}
	sort_strings(mut all_keys)

	lim := if opts.limit < st.max_page_size { opts.limit } else { st.max_page_size }
	take := if all_keys.len < lim { all_keys.len } else { lim }
	has_more := all_keys.len > lim

	mut recs := []DeviceRecord{cap: take}
	unsafe { recs.flags.set(.noslices) }
	for i := 0; i < take; i++ {
		recs << clone_record_for_page(unsafe { &st.records[all_keys[i]] })
	}
	next_cur := if has_more && take > 0 { clone_str(all_keys[take - 1]) } else { '' }
	return QueryPage{
		records:         recs
		next_cursor_val: next_cur
		more:            has_more
		initialized:     true
	}
}

fn build_sorted_unique_keys(member_keys []string) []string {
	mut out := []string{cap: member_keys.len}
	unsafe { out.flags.set(.noslices) }
	for mk in member_keys {
		mut seen := false
		for existing in out {
			if existing == mk {
				seen = true
				break
			}
		}
		if !seen {
			out << clone_str(mk)
		}
	}
	sort_strings(mut out)
	return out
}

// set_group creates (expected_revision == 0) or updates a versioned DeviceGroup whose members all exist.
pub fn (mut r Registry) set_group(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, group_id string, member_keys []string, expected_revision u64) !DeviceGroup {
	mut st := check_registry_open(r)!
	if !is_canonical_id(group_id) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid group_id')
	}
	if member_keys.len > st.max_members_per_group {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'group members exceed max_members_per_group')
	}

	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	authorize_locked(mut st, ctx, actor, cap_tok, right_write)!

	exists := group_id in st.groups
	if !exists && st.groups.len >= st.max_groups {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'registry group limit exceeded')
	}
	if expected_revision == 0 {
		if exists {
			return errors.new_literal(err_conflict, .conflict, 'group already exists')
		}
	} else {
		if !exists || st.groups[group_id].rev_val != expected_revision {
			return errors.new_literal(err_conflict, .conflict, 'group revision conflict')
		}
	}

	for mk in member_keys {
		if !is_canonical_id(mk) {
			return errors.new_literal(err_invalid_input, .invalid_input, 'invalid member device_key')
		}
		if mk !in st.records {
			return errors.new_literal(err_not_found, .not_found, 'group member device not found')
		}
	}

	if exists && st.groups[group_id].rev_val == max_u64 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'group revision counter overflow')
	}
	new_rev := if exists { st.groups[group_id].rev_val + 1 } else { u64(1) }
	members := build_sorted_unique_keys(member_keys)
	append_journal_group(mut st, group_id, new_rev, members) or {
		if members.cap > 0 {
			unsafe { members.free() }
		}
		return err
	}
	mut grp := DeviceGroup{
		tenant_val:  clone_str(st.tenant_val)
		group_val:   clone_str(group_id)
		rev_val:     new_rev
		members:     members
		initialized: true
	}
	if mut old := st.groups[group_id] {
		old.destroy()
	}
	st.groups[group_id] = grp
	return DeviceGroup{
		tenant_val:  clone_str(st.tenant_val)
		group_val:   clone_str(group_id)
		rev_val:     new_rev
		members:     build_sorted_unique_keys(member_keys)
		initialized: true
	}
}

// get_group returns an independent owned copy of the named DeviceGroup.
pub fn (mut r Registry) get_group(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, group_id string) !DeviceGroup {
	mut st := check_registry_open(r)!
	if !is_canonical_id(group_id) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid group_id')
	}

	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	authorize_locked(mut st, ctx, actor, cap_tok, right_read)!

	if group_id !in st.groups {
		return errors.new_literal(err_not_found, .not_found, 'group not found')
	}
	return st.groups[group_id].clone()
}

// len returns the current count of registered devices.
pub fn (mut r Registry) len() int {
	if r.state == unsafe { nil } {
		return 0
	}
	mut st := r.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	return st.records.len
}

// sync flushes the backing journal when journaled persistence is enabled.
pub fn (mut r Registry) sync() ! {
	mut st := check_registry_open(r)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	if st.has_journal {
		st.j.sync() or { return map_journal_err(err) }
	}
}

// close synchronizes and marks the Registry closed, closing its backing journal idempotently.
pub fn (mut r Registry) close() ! {
	mut st := check_registry_open(r)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return
	}
	if st.has_journal {
		st.j.sync() or { return map_journal_err(err) }
		st.j.close() or { return map_journal_err(err) }
	}
	st.closed = true
}

// destroy releases all owned inventory, groups, journal handles, and heap state idempotently under -gc none.
pub fn (mut r Registry) destroy() {
	if r.state == unsafe { nil } {
		return
	}
	mut st := r.state
	r.state = unsafe { nil }
	st.mtx.lock()
	free_registry_state(mut st)
	st.mtx.unlock()
	st.mtx.destroy()
	unsafe { free(st) }
}
