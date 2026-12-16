// Module offline implements the V6 `iot.offline` surface: crash-recoverable
// persistent Spool backed by storage.journal.Journal, explicit quota and loss
// OverflowPolicy, bounded deduplication, CRC32C-verified versioned Checkpoint,
// attempt-generation-guarded DeliveryState tracking (ack vs retry vs dead_letter),
// and observation SampleTime/Quality preservation across intermittent connectivity.
// Layer 1: imports iot.
module offline

import base.context as bctx
import base.errors
import codec
import iot
import observations.provenance
import observations.quality
import storage.journal
import sync

// Local stable error codes for module iot.offline (140700..140799).
pub const err_invalid_config = 140701
pub const err_uninitialized = 140702
pub const err_invalid_input = 140703
pub const err_not_found = 140704
pub const err_full = 140705
pub const err_limit_exceeded = 140706
pub const err_invalid_state = 140707
pub const err_closed = 140708
pub const err_canceled = 140709
pub const err_deadline_exceeded = 140710
pub const err_corrupt = 140711
pub const err_io_failed = 140712
pub const err_stale_attempt = 140713
pub const err_tenant_mismatch = 140714

const rec_enqueue = u8(1)
const rec_drop_oldest = u8(2)
const rec_mark_inflight = u8(3)
const rec_ack = u8(4)
const rec_retry = u8(5)
const ckpt_version = u16(1)
const ckpt_payload_len = 34
const ckpt_frame_len = 50

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn clone_bytes(src []u8) []u8 {
	if src.len == 0 {
		return []u8{}
	}
	mut out := []u8{len: src.len, cap: src.len}
	unsafe {
		vmemcpy(out.data, src.data, src.len)
	}
	return out
}

fn is_valid_utf8(s string) bool {
	mut i := 0
	for i < s.len {
		b0 := s[i]
		if b0 < 0x80 {
			i++
			continue
		}
		if b0 >= 0xc2 && b0 <= 0xdf {
			if s.len - i < 2 {
				return false
			}
			if (s[i + 1] & 0xc0) != 0x80 {
				return false
			}
			i += 2
			continue
		}
		if b0 >= 0xe0 && b0 <= 0xef {
			if s.len - i < 3 {
				return false
			}
			b1 := s[i + 1]
			b2 := s[i + 2]
			if (b1 & 0xc0) != 0x80 || (b2 & 0xc0) != 0x80 {
				return false
			}
			if b0 == 0xe0 && b1 < 0xa0 {
				return false
			}
			if b0 == 0xed && b1 >= 0xa0 {
				return false
			}
			i += 3
			continue
		}
		if b0 >= 0xf0 && b0 <= 0xf4 {
			if s.len - i < 4 {
				return false
			}
			b1 := s[i + 1]
			b2 := s[i + 2]
			b3 := s[i + 3]
			if (b1 & 0xc0) != 0x80 || (b2 & 0xc0) != 0x80 || (b3 & 0xc0) != 0x80 {
				return false
			}
			if b0 == 0xf0 && b1 < 0x90 {
				return false
			}
			if b0 == 0xf4 && b1 > 0x8f {
				return false
			}
			i += 4
			continue
		}
		return false
	}
	return true
}

fn uvarint_len(v u64) int {
	mut n := 1
	mut x := v
	for x >= 0x80 {
		x >>= 7
		n++
	}
	return n
}

fn checked_frame_len(total u64, max_record_bytes u64) !int {
	if total > max_record_bytes || total > u64(2147483647) {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'offline journal frame exceeds max_record_bytes')
	}
	return int(total)
}

fn enqueue_frame_len(tenant string, device string, dedup string, payload_len int, max_record_bytes u64) !int {
	total := u64(1) + u64(uvarint_len(u64(tenant.len))) + u64(tenant.len) + u64(8) +
		u64(uvarint_len(u64(device.len))) + u64(device.len) + u64(uvarint_len(u64(dedup.len))) +
		u64(dedup.len) + u64(36) + u64(6) + u64(uvarint_len(u64(payload_len))) +
		u64(payload_len)
	return checked_frame_len(total, max_record_bytes)
}

fn drop_oldest_frame_len(tenant string, max_record_bytes u64) !int {
	total := u64(1) + u64(uvarint_len(u64(tenant.len))) + u64(tenant.len) + u64(8)
	return checked_frame_len(total, max_record_bytes)
}

fn mark_inflight_frame_len(tenant string, max_record_bytes u64) !int {
	total := u64(1) + u64(uvarint_len(u64(tenant.len))) + u64(tenant.len) + u64(8) + u64(8) +
		u64(4) + u64(8)
	return checked_frame_len(total, max_record_bytes)
}

fn ack_frame_len(tenant string, max_record_bytes u64) !int {
	total := u64(1) + u64(uvarint_len(u64(tenant.len))) + u64(tenant.len) + u64(8) + u64(8) +
		u64(8) + u64(8) + u64(8) + u64(4)
	return checked_frame_len(total, max_record_bytes)
}

fn retry_frame_len(tenant string, max_record_bytes u64) !int {
	total := u64(1) + u64(uvarint_len(u64(tenant.len))) + u64(tenant.len) + u64(8) + u64(8) +
		u64(1) + u64(4) + u64(8) + u64(8) + u64(8) + u64(8) + u64(4)
	return checked_frame_len(total, max_record_bytes)
}

fn put_u16_le(mut dst []u8, off int, v u16) {
	dst[off] = u8(v & 0xff)
	dst[off + 1] = u8((v >> 8) & 0xff)
}

fn put_u64_le(mut dst []u8, off int, v u64) {
	for i := 0; i < 8; i++ {
		dst[off + i] = u8((v >> u64(i * 8)) & 0xff)
	}
}

fn get_u32_le(src []u8, off int) u32 {
	return u32(src[off]) | (u32(src[off + 1]) << 8) | (u32(src[off + 2]) << 16) | (u32(src[off + 3]) << 24)
}

fn offline_codec_limits(max_bytes u64) codec.Limits {
	m := if max_bytes < 65536 { u64(65536) } else { max_bytes }
	return codec.Limits{
		max_frame_bytes:   m
		max_nesting_depth: 8
		max_elements:      1024
		max_string_bytes:  m
	}
}

fn compute_checkpoint_checksum(format_version u16, journal_id u64, committed_seq u64, acked_count u64, dead_letter_count u64) !u32 {
	mut payload := []u8{len: ckpt_payload_len, cap: ckpt_payload_len}
	defer {
		unsafe { payload.free() }
	}
	put_u16_le(mut payload, 0, format_version)
	put_u64_le(mut payload, 2, journal_id)
	put_u64_le(mut payload, 10, committed_seq)
	put_u64_le(mut payload, 18, acked_count)
	put_u64_le(mut payload, 26, dead_letter_count)

	mut framed := []u8{len: ckpt_frame_len, cap: ckpt_frame_len}
	defer {
		unsafe { framed.free() }
	}
	n := codec.encode_frame_into(mut framed, payload, .crc32c, offline_codec_limits(65536))!
	if n != ckpt_frame_len {
		return errors.new_literal(err_corrupt, .corrupt, 'unexpected checkpoint frame length')
	}
	return get_u32_le(framed, ckpt_frame_len - 4)
}

fn build_checkpoint(journal_id u64, committed_seq u64, acked_count u64, dead_letter_count u64) !Checkpoint {
	if journal_id == 0 {
		return errors.new_literal(err_corrupt, .corrupt, 'checkpoint journal_id must be non-zero')
	}
	crc := compute_checkpoint_checksum(ckpt_version, journal_id, committed_seq, acked_count,
		dead_letter_count)!
	return Checkpoint{
		journal_id:        journal_id
		format_version:    ckpt_version
		committed_seq:     committed_seq
		acked_count:       acked_count
		dead_letter_count: dead_letter_count
		checksum:          crc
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
			return errors.new_literal(err_canceled, .canceled, 'offline operation canceled')
		}
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'offline operation deadline exceeded')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid context')
	}
}

fn map_journal_err(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == journal.err_corrupt_record {
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt offline journal')
	}
	if code == journal.err_canceled {
		return errors.new_literal(err_canceled, .canceled, 'offline journal canceled')
	}
	if code == journal.err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'offline journal deadline exceeded')
	}
	if code == journal.err_limit_exceeded {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'offline journal limit exceeded')
	}
	return errors.new_literal(err_io_failed, .unavailable, 'offline journal i/o failed')
}

fn make_dedup_key(device_key string, dedup_key string) string {
	total := device_key.len + 1 + dedup_key.len
	mut raw := unsafe { malloc_noscan(int(total + 1)) }
	if device_key != '' {
		unsafe { vmemcpy(raw, device_key.str, device_key.len) }
	}
	unsafe {
		raw[device_key.len] = 0
	}
	if dedup_key != '' {
		unsafe { vmemcpy(&raw[device_key.len + 1], dedup_key.str, dedup_key.len) }
	}
	unsafe {
		raw[total] = 0
		return raw.vstring_with_len(total)
	}
}

// is_lossless_under_drop_oldest reports whether .drop_oldest_unacked preserves all entries under overflow (always false).
pub fn is_lossless_under_drop_oldest() bool {
	return false
}

// OverflowPolicy selects explicit Spool behaviour when max_entries is reached.
// Zero value .unset fails closed.
pub enum OverflowPolicy {
	unset
	reject_new
	drop_oldest_unacked
}

// DeliveryStatus distinguishes pending, inflight, acked, retry_scheduled, and dead_letter outcomes.
// Zero value .unset fails closed.
pub enum DeliveryStatus {
	unset
	pending
	inflight
	acked
	retry_scheduled
	dead_letter
}

// SpoolConfig configures tenant scope, capacity, dedup window (>= max_entries), retry ceiling, overflow policy, and journal.
// max_retries bounds the recorded failure threshold: DeliveryState.attempts increments on every
// mark_inflight dispatch (including dispatches interrupted by a crash before ack/record_retry),
// crash recovery restores .inflight entries to .retry_scheduled without auto-dead-lettering
// unconfirmed dispatches, and record_retry transitions to .dead_letter once attempts >= max_retries.
pub struct SpoolConfig {
pub:
	tenant_id         string
	max_entries       int
	max_payload_bytes int
	max_dedup_keys    int
	max_retries       u32
	overflow          OverflowPolicy
	journal           journal.JournalConfig
}

// validate verifies non-empty tenant_id, positive bounds, max_dedup_keys >= max_entries, non-unset overflow, and JournalConfig.
pub fn (c SpoolConfig) validate() ! {
	if c.tenant_id == '' || c.max_entries <= 0 || c.max_payload_bytes <= 0
		|| c.max_dedup_keys < c.max_entries || c.max_retries == 0 || c.overflow == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid spool config')
	}
	c.journal.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid spool journal config')
	}
}

// Checkpoint is a 0-heap versioned, journal-bound, CRC32C-checked atomic offset marker.
pub struct Checkpoint {
pub:
	journal_id        u64
	format_version    u16
	committed_seq     u64
	acked_count       u64
	dead_letter_count u64
	checksum          u32
}

// is_valid verifies format_version, non-zero journal_id, and exact CRC32C checksum over all fields.
pub fn (c Checkpoint) is_valid() bool {
	if c.format_version != ckpt_version || c.journal_id == 0 {
		return false
	}
	expected := compute_checkpoint_checksum(c.format_version, c.journal_id, c.committed_seq,
		c.acked_count, c.dead_letter_count) or {
		errors.destroy_error(err)
		return false
	}
	return c.checksum == expected
}

// DeliveryState is a 0-heap status record separating ack from retry and dead-letter outcomes,
// carrying an attempt_id generation that guards against stale out-of-order completions.
// Attempts are incremented exactly once per mark_inflight claim.
pub struct DeliveryState {
pub:
	seq             u64
	attempt_id      u64
	status          DeliveryStatus
	attempts        u32
	last_error_code int
	last_attempt_ns u64
}

// EnqueueResult is a 0-heap outcome describing sequence assignment, deduplication, and overflow eviction.
pub struct EnqueueResult {
pub:
	seq            u64
	deduplicated   bool
	dropped_oldest bool
}

// SpoolStats reports descriptive queue depth and delivery counters.
pub struct SpoolStats {
pub:
	total_enqueued     u64
	deduplicated_count u64
	dropped_count      u64
	acked_count        u64
	retry_count        u64
	dead_letter_count  u64
	pending_count      int
	inflight_count     int
}

// SpoolEntry is an opaque single-owner persisted spool item preserving SampleTime and Quality.
// Call destroy() idempotently under -gc none.
pub struct SpoolEntry {
mut:
	seq_val     u64
	tenant_val  string
	device_val  string
	dedup_val   string
	payload     []u8
	obs_at      provenance.SampleTime
	qual_val    quality.Quality
	state_val   DeliveryState
	initialized bool
}

// seq returns e's monotonic 1-based spool sequence number.
pub fn (e &SpoolEntry) seq() u64 {
	return e.seq_val
}

// tenant_id returns a borrowed view of e's tenant identifier.
pub fn (e &SpoolEntry) tenant_id() string {
	return e.tenant_val
}

// device_key returns a borrowed view of e's device key.
pub fn (e &SpoolEntry) device_key() string {
	return e.device_val
}

// dedup_key returns a borrowed view of e's deduplication key.
pub fn (e &SpoolEntry) dedup_key() string {
	return e.dedup_val
}

// payload_view returns a non-owning view of e's payload bytes.
pub fn (e &SpoolEntry) payload_view() []u8 {
	return e.payload
}

// observed_at returns the preserved SampleTime of e.
pub fn (e &SpoolEntry) observed_at() provenance.SampleTime {
	return e.obs_at
}

// quality returns the preserved observations.quality.Quality of e.
pub fn (e &SpoolEntry) quality() quality.Quality {
	return e.qual_val
}

// state returns e's current DeliveryState.
pub fn (e &SpoolEntry) state() DeliveryState {
	return e.state_val
}

// clone returns an independent owned deep copy of e.
pub fn (e &SpoolEntry) clone() SpoolEntry {
	if !e.initialized {
		return SpoolEntry{}
	}
	return SpoolEntry{
		seq_val:     e.seq_val
		tenant_val:  clone_str(e.tenant_val)
		device_val:  clone_str(e.device_val)
		dedup_val:   clone_str(e.dedup_val)
		payload:     clone_bytes(e.payload)
		obs_at:      e.obs_at
		qual_val:    e.qual_val
		state_val:   e.state_val
		initialized: true
	}
}

// destroy releases owned strings and payload buffer idempotently under -gc none.
pub fn (mut e SpoolEntry) destroy() {
	if !e.initialized {
		return
	}
	e.initialized = false
	if e.tenant_val.len > 0 {
		unsafe { e.tenant_val.free() }
	}
	if e.device_val.len > 0 {
		unsafe { e.device_val.free() }
	}
	if e.dedup_val.len > 0 {
		unsafe { e.dedup_val.free() }
	}
	if e.payload.cap > 0 {
		unsafe { e.payload.free() }
	}
	e = SpoolEntry{}
}

// PendingBatch owns a bounded slice of SpoolEntry snapshots for leak-free -gc none consumption.
// Single owner; call destroy() idempotently under -gc none.
pub struct PendingBatch {
mut:
	entries     []SpoolEntry
	initialized bool
}

// len returns the number of entries in b.
pub fn (b &PendingBatch) len() int {
	if !b.initialized {
		return 0
	}
	return b.entries.len
}

// at returns an independent owned clone of the SpoolEntry at index.
pub fn (b &PendingBatch) at(index int) !SpoolEntry {
	if !b.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'pending batch uninitialized')
	}
	if index < 0 || index >= b.entries.len {
		return errors.new_literal(err_not_found, .invalid_input, 'pending batch index out of bounds')
	}
	return b.entries[index].clone()
}

// destroy releases all owned SpoolEntry items idempotently under -gc none.
pub fn (mut b PendingBatch) destroy() {
	if !b.initialized {
		return
	}
	b.initialized = false
	for i := 0; i < b.entries.len; i++ {
		b.entries[i].destroy()
	}
	if b.entries.cap > 0 {
		unsafe { b.entries.free() }
	}
	b = PendingBatch{}
}

struct SpoolState {
mut:
	mtx             sync.Mutex
	closed          bool
	cfg             SpoolConfig
	tenant_val      string
	j               journal.Journal
	journal_id      u64
	next_seq        u64
	next_attempt_id u64
	entries         []SpoolEntry
	dedup_order     []string
	dedup_map       map[string]u64
	acked_order     []u64
	acked_states    map[u64]DeliveryState
	ckpt            Checkpoint
	stats           SpoolStats
}

// Spool is a single-owner handle to a heap-stable, mutex-protected, journal-backed offline queue.
// On reopen after crash, any previously `.inflight` entries recover deterministically to `.retry_scheduled`.
// Call destroy() idempotently under -gc none.
pub struct Spool {
mut:
	state &SpoolState = unsafe { nil }
}

fn free_spool_state(mut st SpoolState) {
	for i := 0; i < st.entries.len; i++ {
		mut e := st.entries[i]
		e.destroy()
	}
	if st.entries.cap > 0 {
		unsafe { st.entries.free() }
	}
	st.entries = []SpoolEntry{}
	if st.dedup_order.cap > 0 {
		unsafe { st.dedup_order.free() }
	}
	st.dedup_order = []string{}
	unsafe { st.dedup_map.free() }
	if st.acked_order.cap > 0 {
		unsafe { st.acked_order.free() }
	}
	st.acked_order = []u64{}
	unsafe { st.acked_states.free() }
	st.j.destroy()
	if st.cfg.tenant_id.len > 0 {
		unsafe { st.cfg.tenant_id.free() }
	}
	if st.tenant_val.len > 0 {
		unsafe { st.tenant_val.free() }
	}
	st.tenant_val = ''
}

fn check_spool_open(s &Spool) !&SpoolState {
	if s.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'spool is uninitialized')
	}
	return s.state
}

fn write_codec_string(mut ow codec.OwnedWriter, s string) ! {
	ow.write_uvarint(u64(s.len))!
	ow.write_utf8(s)!
}

fn read_codec_string(mut r codec.Reader) !string {
	n := r.read_uvarint() or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt offline string length')
	}
	if n > u64(4096) {
		return errors.new_literal(err_corrupt, .corrupt, 'offline journal string exceeds limit')
	}
	v := r.read_utf8_view(int(n)) or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt offline utf8 string')
	}
	return clone_str(v)
}

fn find_entry_index(entries []SpoolEntry, seq u64) int {
	for i := 0; i < entries.len; i++ {
		if entries[i].seq_val == seq {
			return i
		}
	}
	return -1
}

fn remove_entry_at(mut st SpoolState, idx int) {
	mut old := st.entries[idx]
	old.destroy()
	for i := idx; i + 1 < st.entries.len; i++ {
		st.entries[i] = st.entries[i + 1]
	}
	unsafe {
		st.entries.len = st.entries.len - 1
	}
}

fn is_active_status(status DeliveryStatus) bool {
	return status == .pending || status == .inflight || status == .retry_scheduled
}

fn is_terminal_status(status DeliveryStatus) bool {
	return status == .acked || status == .dead_letter
}

fn count_active_entries(entries []SpoolEntry) int {
	mut count := 0
	for i := 0; i < entries.len; i++ {
		if is_active_status(entries[i].state_val.status) {
			count++
		}
	}
	return count
}

fn find_drop_victim_index(entries []SpoolEntry) int {
	for i := 0; i < entries.len; i++ {
		if is_active_status(entries[i].state_val.status) {
			return i
		}
	}
	return -1
}

fn remove_dedup_key(mut st SpoolState, device_key string, dedup_key string) {
	dk := make_dedup_key(device_key, dedup_key)
	defer {
		if dk.len > 0 {
			unsafe { dk.free() }
		}
	}
	if dk in st.dedup_map {
		st.dedup_map.delete(dk)
	}
	for i := 0; i < st.dedup_order.len; i++ {
		if st.dedup_order[i] == dk {
			old := st.dedup_order[i]
			if old.len > 0 {
				unsafe { old.free() }
			}
			for j := i; j + 1 < st.dedup_order.len; j++ {
				st.dedup_order[j] = st.dedup_order[j + 1]
			}
			unsafe {
				st.dedup_order.len = st.dedup_order.len - 1
			}
			break
		}
	}
}

fn record_acked_state(mut st SpoolState, ds DeliveryState) {
	max_acked := st.cfg.max_entries * 4
	if max_acked <= 0 {
		return
	}
	if ds.seq !in st.acked_states && st.acked_order.len >= max_acked {
		evict_seq := st.acked_order[0]
		st.acked_states.delete(evict_seq)
		for i := 0; i + 1 < st.acked_order.len; i++ {
			st.acked_order[i] = st.acked_order[i + 1]
		}
		unsafe {
			st.acked_order.len = st.acked_order.len - 1
		}
	}
	if ds.seq !in st.acked_states {
		st.acked_order << ds.seq
	}
	st.acked_states[ds.seq] = ds
}

fn reclaim_committed_acked(mut st SpoolState, committed_seq u64) {
	mut i := 0
	for i < st.entries.len {
		if st.entries[i].seq_val > committed_seq {
			break
		}
		if st.entries[i].state_val.status == .acked {
			record_acked_state(mut st, st.entries[i].state_val)
			remove_entry_at(mut st, i)
		} else {
			i++
		}
	}
}

fn compute_committed_seq(st &SpoolState) u64 {
	if st.next_seq <= 1 {
		return 0
	}
	for i := 0; i < st.entries.len; i++ {
		e := st.entries[i]
		if !is_terminal_status(e.state_val.status) {
			return if e.seq_val > 0 { e.seq_val - 1 } else { 0 }
		}
	}
	return st.next_seq - 1
}

fn record_dedup_key(mut st SpoolState, dkey string, seq u64) {
	if dkey in st.dedup_map {
		st.dedup_map[dkey] = seq
		return
	}
	if st.dedup_order.len >= st.cfg.max_dedup_keys {
		mut evict_idx := -1
		for i := 0; i < st.dedup_order.len; i++ {
			cand := st.dedup_order[i]
			cand_seq := st.dedup_map[cand] or { u64(0) }
			entry_idx := find_entry_index(st.entries, cand_seq)
			if entry_idx < 0 || !is_active_status(st.entries[entry_idx].state_val.status) {
				evict_idx = i
				break
			}
		}
		if evict_idx >= 0 {
			evict_key := st.dedup_order[evict_idx]
			st.dedup_map.delete(evict_key)
			if evict_key.len > 0 {
				unsafe { evict_key.free() }
			}
			for i := evict_idx; i + 1 < st.dedup_order.len; i++ {
				st.dedup_order[i] = st.dedup_order[i + 1]
			}
			unsafe {
				st.dedup_order.len = st.dedup_order.len - 1
			}
		}
	}
	st.dedup_map[dkey] = seq
	st.dedup_order << clone_str(dkey)
}

fn encode_enqueue_frame(st &SpoolState, e &SpoolEntry) !codec.OwnedWriter {
	flen := enqueue_frame_len(st.tenant_val, e.device_val, e.dedup_val, e.payload.len,
		st.cfg.journal.max_record_bytes)!
	lim := offline_codec_limits(st.cfg.journal.max_record_bytes)
	mut ow := codec.new_writer(flen, .little, lim) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to allocate enqueue frame')
	}
	mut st_buf := []u8{len: 36, cap: 36}
	defer {
		unsafe { st_buf.free() }
	}
	_ = iot.encode_sample_time_into(e.obs_at, mut st_buf) or {
		ow.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid sample time')
	}
	mut q_buf := []u8{len: 6, cap: 6}
	defer {
		unsafe { q_buf.free() }
	}
	_ = iot.encode_quality_into(e.qual_val, mut q_buf) or {
		ow.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid quality')
	}
	ow.write_u8(rec_enqueue) or {
		ow.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode enqueue tag')
	}
	write_codec_string(mut ow, st.tenant_val) or {
		ow.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode tenant')
	}
	ow.write_u64_le(e.seq_val) or {
		ow.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode seq')
	}
	write_codec_string(mut ow, e.device_val) or {
		ow.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode device')
	}
	write_codec_string(mut ow, e.dedup_val) or {
		ow.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode dedup')
	}
	ow.write_bytes(st_buf) or {
		ow.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode sample time')
	}
	ow.write_bytes(q_buf) or {
		ow.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode quality')
	}
	ow.write_length_prefixed(e.payload) or {
		ow.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode payload')
	}
	if u64(ow.bytes_view().len) > st.cfg.journal.max_record_bytes {
		ow.destroy()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'enqueue frame exceeds max_record_bytes')
	}
	return ow
}

fn encode_drop_oldest_frame(st &SpoolState, seq u64) !codec.OwnedWriter {
	flen := drop_oldest_frame_len(st.tenant_val, st.cfg.journal.max_record_bytes)!
	lim := offline_codec_limits(st.cfg.journal.max_record_bytes)
	mut ow := codec.new_writer(flen, .little, lim) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to allocate drop frame')
	}
	ow.write_u8(rec_drop_oldest) or {
		ow.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode drop tag')
	}
	write_codec_string(mut ow, st.tenant_val) or {
		ow.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode tenant')
	}
	ow.write_u64_le(seq) or {
		ow.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode drop seq')
	}
	if u64(ow.bytes_view().len) > st.cfg.journal.max_record_bytes {
		ow.destroy()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'drop frame exceeds max_record_bytes')
	}
	return ow
}

fn append_journal_mark_inflight(mut st SpoolState, seq u64, attempt_id u64, attempts u32, now_ns u64) ! {
	flen := mark_inflight_frame_len(st.tenant_val, st.cfg.journal.max_record_bytes)!
	lim := offline_codec_limits(st.cfg.journal.max_record_bytes)
	mut ow := codec.new_writer(flen, .little, lim) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to allocate inflight frame')
	}
	defer {
		ow.destroy()
	}
	ow.write_u8(rec_mark_inflight) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode inflight tag')
	}
	write_codec_string(mut ow, st.tenant_val) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode tenant')
	}
	ow.write_u64_le(seq) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode seq')
	}
	ow.write_u64_le(attempt_id) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode attempt_id')
	}
	ow.write_u32_le(attempts) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode attempts')
	}
	ow.write_u64_le(now_ns) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode now_ns')
	}
	_ = st.j.append(ow.bytes_view()) or { return map_journal_err(err) }
}

fn append_journal_ack(mut st SpoolState, seq u64, attempt_id u64, ckpt Checkpoint) ! {
	flen := ack_frame_len(st.tenant_val, st.cfg.journal.max_record_bytes)!
	lim := offline_codec_limits(st.cfg.journal.max_record_bytes)
	mut ow := codec.new_writer(flen, .little, lim) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to allocate ack frame')
	}
	defer {
		ow.destroy()
	}
	ow.write_u8(rec_ack) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode ack tag')
	}
	write_codec_string(mut ow, st.tenant_val) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode tenant')
	}
	ow.write_u64_le(seq) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode seq')
	}
	ow.write_u64_le(attempt_id) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode attempt_id')
	}
	ow.write_u64_le(ckpt.committed_seq) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode committed_seq')
	}
	ow.write_u64_le(ckpt.acked_count) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode acked_count')
	}
	ow.write_u64_le(ckpt.dead_letter_count) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode dead_letter_count')
	}
	ow.write_u32_le(ckpt.checksum) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode checksum')
	}
	_ = st.j.append(ow.bytes_view()) or { return map_journal_err(err) }
}

fn append_journal_retry(mut st SpoolState, seq u64, attempt_id u64, status DeliveryStatus, error_code int, now_ns u64, ckpt Checkpoint) ! {
	flen := retry_frame_len(st.tenant_val, st.cfg.journal.max_record_bytes)!
	lim := offline_codec_limits(st.cfg.journal.max_record_bytes)
	mut ow := codec.new_writer(flen, .little, lim) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to allocate retry frame')
	}
	defer {
		ow.destroy()
	}
	ow.write_u8(rec_retry) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode retry tag')
	}
	write_codec_string(mut ow, st.tenant_val) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode tenant')
	}
	ow.write_u64_le(seq) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode seq')
	}
	ow.write_u64_le(attempt_id) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode attempt_id')
	}
	ow.write_u8(u8(status)) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode retry status')
	}
	ow.write_i32(i32(error_code)) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode error_code')
	}
	ow.write_u64_le(now_ns) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode now_ns')
	}
	ow.write_u64_le(ckpt.committed_seq) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode committed_seq')
	}
	ow.write_u64_le(ckpt.acked_count) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode acked_count')
	}
	ow.write_u64_le(ckpt.dead_letter_count) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode dead_letter_count')
	}
	ow.write_u32_le(ckpt.checksum) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode checksum')
	}
	_ = st.j.append(ow.bytes_view()) or { return map_journal_err(err) }
}

fn replay_journal_into_state(ctx &bctx.Context, mut st SpoolState) ! {
	mut cur := st.j.replay_from(1) or { return map_journal_err(err) }
	lim := offline_codec_limits(st.cfg.journal.max_record_bytes)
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
		mut r := codec.new_reader(raw, .little, lim) or {
			errors.destroy_error(err)
			jrec.destroy()
			cur.destroy()
			return errors.new_literal(err_corrupt, .corrupt, 'corrupt offline journal payload')
		}
		tag := r.read_u8() or {
			errors.destroy_error(err)
			jrec.destroy()
			cur.destroy()
			return errors.new_literal(err_corrupt, .corrupt, 'corrupt offline journal tag')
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
			return errors.new_literal(err_corrupt, .corrupt, 'offline journal tenant mismatch')
		}
		if t.len > 0 {
			unsafe { t.free() }
		}

		if tag == rec_enqueue {
			seq := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt enqueue seq')
			}
			mut dkey := read_codec_string(mut r) or {
				jrec.destroy()
				cur.destroy()
				return err
			}
			mut dedup := read_codec_string(mut r) or {
				if dkey.len > 0 {
					unsafe { dkey.free() }
				}
				jrec.destroy()
				cur.destroy()
				return err
			}
			st_bytes := r.read_bytes_view(36) or {
				errors.destroy_error(err)
				if dedup.len > 0 {
					unsafe { dedup.free() }
				}
				if dkey.len > 0 {
					unsafe { dkey.free() }
				}
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt enqueue sample time')
			}
			obs_at, _ := iot.decode_sample_time(st_bytes) or {
				errors.destroy_error(err)
				if dedup.len > 0 {
					unsafe { dedup.free() }
				}
				if dkey.len > 0 {
					unsafe { dkey.free() }
				}
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'invalid persisted sample time')
			}
			q_bytes := r.read_bytes_view(6) or {
				errors.destroy_error(err)
				if dedup.len > 0 {
					unsafe { dedup.free() }
				}
				if dkey.len > 0 {
					unsafe { dkey.free() }
				}
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt enqueue quality')
			}
			qual, _ := iot.decode_quality(q_bytes) or {
				errors.destroy_error(err)
				if dedup.len > 0 {
					unsafe { dedup.free() }
				}
				if dkey.len > 0 {
					unsafe { dkey.free() }
				}
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'invalid persisted quality')
			}
			pay_view := r.read_length_prefixed_view() or {
				errors.destroy_error(err)
				if dedup.len > 0 {
					unsafe { dedup.free() }
				}
				if dkey.len > 0 {
					unsafe { dkey.free() }
				}
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt enqueue payload')
			}
			if pay_view.len > st.cfg.max_payload_bytes || !r.is_eof() || seq == 0
				|| seq < st.next_seq || seq == max_u64 || dkey == '' || dedup == '' {
				if dedup.len > 0 {
					unsafe { dedup.free() }
				}
				if dkey.len > 0 {
					unsafe { dkey.free() }
				}
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt enqueue record bounds or trailing bytes')
			}
			if count_active_entries(st.entries) >= st.cfg.max_entries {
				if dedup.len > 0 {
					unsafe { dedup.free() }
				}
				if dkey.len > 0 {
					unsafe { dkey.free() }
				}
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'persisted active entries exceed configured max_entries')
			}
			st.next_seq = seq + 1
			dk_full := make_dedup_key(dkey, dedup)
			record_dedup_key(mut st, dk_full, seq)
			if dk_full.len > 0 {
				unsafe { dk_full.free() }
			}
			entry := SpoolEntry{
				seq_val:     seq
				tenant_val:  clone_str(st.tenant_val)
				device_val:  dkey
				dedup_val:   dedup
				payload:     clone_bytes(pay_view)
				obs_at:      obs_at
				qual_val:    qual
				state_val:   DeliveryState{
					seq:    seq
					status: .pending
				}
				initialized: true
			}
			st.entries << entry
			st.stats = SpoolStats{
				...st.stats
				total_enqueued: st.stats.total_enqueued + 1
			}
		} else if tag == rec_drop_oldest {
			seq := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt drop seq')
			}
			if !r.is_eof() {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'trailing bytes in drop_oldest record')
			}
			idx := find_entry_index(st.entries, seq)
			if idx < 0 || !is_active_status(st.entries[idx].state_val.status) {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'drop_oldest references unknown or terminal seq')
			}
			remove_dedup_key(mut st, st.entries[idx].device_val, st.entries[idx].dedup_val)
			remove_entry_at(mut st, idx)
			st.stats = SpoolStats{
				...st.stats
				dropped_count: st.stats.dropped_count + 1
			}
			c_seq := compute_committed_seq(st)
			if c_seq > st.ckpt.committed_seq {
				st.ckpt = build_checkpoint(st.journal_id, c_seq, st.stats.acked_count,
					st.stats.dead_letter_count) or {
					jrec.destroy()
					cur.destroy()
					return err
				}
				reclaim_committed_acked(mut st, st.ckpt.committed_seq)
			}
		} else if tag == rec_mark_inflight {
			seq := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt inflight seq')
			}
			attempt_id := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt inflight attempt_id')
			}
			attempts := r.read_u32_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt inflight attempts')
			}
			now_ns := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt inflight timestamp')
			}
			if !r.is_eof() {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'trailing bytes in mark_inflight record')
			}
			idx := find_entry_index(st.entries, seq)
			if idx < 0 {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'mark_inflight references unknown seq')
			}
			cur_val := st.entries[idx].state_val
			cur_st := cur_val.status
			valid_attempt_id := attempt_id >= st.next_attempt_id && attempt_id < max_u64
			valid_normal := (cur_st == .pending || cur_st == .retry_scheduled) && valid_attempt_id
				&& cur_val.attempts < max_u32 && attempts == cur_val.attempts + 1
			// A prior process may have crashed while an entry was .inflight; on reopen
			// that entry recovers in-memory to .retry_scheduled and a subsequent
			// mark_inflight appends another rec_mark_inflight with strictly higher attempt_id.
			valid_post_crash_redispatch := cur_st == .inflight && valid_attempt_id
				&& attempt_id > cur_val.attempt_id && cur_val.attempts < max_u32
				&& attempts == cur_val.attempts + 1
			if !valid_normal && !valid_post_crash_redispatch {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'mark_inflight requires pending or retry_scheduled entry')
			}
			st.next_attempt_id = attempt_id + 1
			st.entries[idx].state_val = DeliveryState{
				seq:             seq
				attempt_id:      attempt_id
				status:          .inflight
				attempts:        attempts
				last_error_code: st.entries[idx].state_val.last_error_code
				last_attempt_ns: now_ns
			}
		} else if tag == rec_ack {
			seq := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt ack seq')
			}
			attempt_id := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt ack attempt_id')
			}
			c_seq := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt ack committed_seq')
			}
			a_cnt := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt ack acked_count')
			}
			dl_cnt := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt ack dead_letter_count')
			}
			crc := r.read_u32_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt ack checksum')
			}
			if !r.is_eof() {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'trailing bytes in ack record')
			}
			ckpt := Checkpoint{
				journal_id:        st.journal_id
				format_version:    ckpt_version
				committed_seq:     c_seq
				acked_count:       a_cnt
				dead_letter_count: dl_cnt
				checksum:          crc
			}
			if !ckpt.is_valid() {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt ack checkpoint checksum')
			}
			idx := find_entry_index(st.entries, seq)
			if idx < 0 {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'ack references unknown seq')
			}
			if st.entries[idx].state_val.status != .inflight {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'ack requires inflight entry in journal')
			}
			if st.entries[idx].state_val.attempt_id != attempt_id {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'ack attempt_id mismatch in journal')
			}
			st.entries[idx].state_val = DeliveryState{
				...st.entries[idx].state_val
				status: .acked
			}
			if st.entries[idx].payload.cap > 0 {
				unsafe { st.entries[idx].payload.free() }
				st.entries[idx].payload = []u8{}
			}
			exp_acked := st.stats.acked_count + 1
			exp_committed := compute_committed_seq(st)
			if ckpt.committed_seq != exp_committed || ckpt.acked_count != exp_acked
				|| ckpt.dead_letter_count != st.stats.dead_letter_count {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'ack checkpoint state mismatch in journal')
			}
			st.ckpt = ckpt
			st.stats = SpoolStats{
				...st.stats
				acked_count: exp_acked
			}
			reclaim_committed_acked(mut st, c_seq)
		} else if tag == rec_retry {
			seq := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt retry seq')
			}
			attempt_id := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt retry attempt_id')
			}
			st_u8 := r.read_u8() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt retry status')
			}
			err_code := int(r.read_i32() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt retry error_code')
			})
			now_ns := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt retry timestamp')
			}
			c_seq := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt retry committed_seq')
			}
			a_cnt := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt retry acked_count')
			}
			dl_cnt := r.read_u64_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt retry dead_letter_count')
			}
			crc := r.read_u32_le() or {
				errors.destroy_error(err)
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt retry checksum')
			}
			if !r.is_eof() {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'trailing bytes in retry record')
			}
			status := if st_u8 == u8(DeliveryStatus.dead_letter) {
				DeliveryStatus.dead_letter
			} else if st_u8 == u8(DeliveryStatus.retry_scheduled) {
				DeliveryStatus.retry_scheduled
			} else {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'invalid retry status in journal')
			}
			ckpt := Checkpoint{
				journal_id:        st.journal_id
				format_version:    ckpt_version
				committed_seq:     c_seq
				acked_count:       a_cnt
				dead_letter_count: dl_cnt
				checksum:          crc
			}
			if !ckpt.is_valid() {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'corrupt retry checkpoint checksum')
			}
			idx := find_entry_index(st.entries, seq)
			if idx < 0 {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'retry references unknown seq')
			}
			if st.entries[idx].state_val.status != .inflight {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'retry requires inflight entry in journal')
			}
			if st.entries[idx].state_val.attempt_id != attempt_id {
				jrec.destroy()
				cur.destroy()
				return errors.new_literal(err_corrupt, .corrupt, 'retry attempt_id mismatch in journal')
			}
			st.entries[idx].state_val = DeliveryState{
				...st.entries[idx].state_val
				status:          status
				last_error_code: err_code
				last_attempt_ns: now_ns
			}
			if status == .dead_letter {
				exp_dl := st.stats.dead_letter_count + 1
				exp_committed := compute_committed_seq(st)
				if ckpt.committed_seq != exp_committed || ckpt.acked_count != st.stats.acked_count
					|| ckpt.dead_letter_count != exp_dl {
					jrec.destroy()
					cur.destroy()
					return errors.new_literal(err_corrupt, .corrupt, 'dead_letter checkpoint state mismatch in journal')
				}
				st.ckpt = ckpt
				reclaim_committed_acked(mut st, c_seq)
			} else {
				if ckpt.committed_seq != st.ckpt.committed_seq
					|| ckpt.acked_count != st.stats.acked_count
					|| ckpt.dead_letter_count != st.stats.dead_letter_count
					|| ckpt.checksum != st.ckpt.checksum {
					jrec.destroy()
					cur.destroy()
					return errors.new_literal(err_corrupt, .corrupt, 'retry checkpoint state mismatch in journal')
				}
			}
			st.stats = SpoolStats{
				...st.stats
				retry_count:       st.stats.retry_count + 1
				dead_letter_count: if status == .dead_letter {
					st.stats.dead_letter_count + 1
				} else {
					st.stats.dead_letter_count
				}
			}
		} else {
			jrec.destroy()
			cur.destroy()
			return errors.new_literal(err_corrupt, .corrupt, 'unknown offline journal record tag')
		}
		jrec.destroy()
	}
	cur.destroy()
	recover_inflight_entries(mut st)!
}

fn recover_inflight_entries(mut st SpoolState) ! {
	// Crash recovery: any entry left .inflight with attempts < max_u32 recovers
	// deterministically to .retry_scheduled (even if attempts >= max_retries) because
	// an interrupted dispatch has unknown delivery outcome; its accumulated attempts
	// remain preserved so a subsequent record_retry fails to .dead_letter once
	// attempts >= max_retries, while a subsequent ack still commits cleanly.
	// If attempts already saturated max_u32, mark_inflight cannot increment further,
	// so recovery durably appends a .dead_letter rec_retry record (matching normal
	// replay accounting bit-for-bit) to prevent permanent checkpoint stalls.
	mut saturated_seqs := []u64{cap: st.entries.len}
	unsafe { saturated_seqs.flags.set(.noslices) }
	defer {
		unsafe { saturated_seqs.free() }
	}
	for i := 0; i < st.entries.len; i++ {
		if st.entries[i].state_val.status == .inflight
			&& st.entries[i].state_val.attempts == max_u32 {
			saturated_seqs << st.entries[i].seq_val
		}
	}
	for seq in saturated_seqs {
		idx := find_entry_index(st.entries, seq)
		if idx < 0 {
			continue
		}
		cur := st.entries[idx].state_val
		old_state := cur
		st.entries[idx].state_val = DeliveryState{
			...cur
			status:          .dead_letter
			last_error_code: err_limit_exceeded
		}
		new_dl := st.stats.dead_letter_count + 1
		new_committed := compute_committed_seq(st)
		next_ckpt := build_checkpoint(st.journal_id, new_committed, st.stats.acked_count,
			new_dl) or {
			st.entries[idx].state_val = old_state
			return err
		}
		append_journal_retry(mut st, cur.seq, cur.attempt_id, .dead_letter, err_limit_exceeded,
			cur.last_attempt_ns, next_ckpt) or {
			st.entries[idx].state_val = old_state
			return err
		}
		st.ckpt = next_ckpt
		st.stats = SpoolStats{
			...st.stats
			retry_count:       st.stats.retry_count + 1
			dead_letter_count: new_dl
		}
		reclaim_committed_acked(mut st, next_ckpt.committed_seq)
	}
	mut pending_cnt := 0
	for i := 0; i < st.entries.len; i++ {
		if st.entries[i].state_val.status == .inflight {
			st.entries[i].state_val = DeliveryState{
				...st.entries[i].state_val
				status: .retry_scheduled
			}
		}
		est := st.entries[i].state_val.status
		if est == .pending || est == .retry_scheduled {
			pending_cnt++
		}
	}
	st.stats = SpoolStats{
		...st.stats
		pending_count:  pending_cnt
		inflight_count: 0
	}
	c_seq := compute_committed_seq(st)
	if c_seq > st.ckpt.committed_seq {
		st.ckpt = build_checkpoint(st.journal_id, c_seq, st.stats.acked_count, st.stats.dead_letter_count)!
		reclaim_committed_acked(mut st, st.ckpt.committed_seq)
	}
}

fn new_spool_state(cfg SpoolConfig, mut j journal.Journal) !&SpoolState {
	jid := j.id()
	init_ckpt := build_checkpoint(jid, 0, 0, 0) or {
		j.destroy()
		return err
	}
	mut entries := []SpoolEntry{cap: cfg.max_entries + 1}
	unsafe { entries.flags.set(.noslices) }
	mut dedup_order := []string{cap: cfg.max_dedup_keys + 1}
	unsafe { dedup_order.flags.set(.noslices) }
	mut acked_order := []u64{cap: cfg.max_entries * 4 + 1}
	unsafe { acked_order.flags.set(.noslices) }
	mut st := &SpoolState{
		cfg:             SpoolConfig{
			...cfg
			tenant_id: clone_str(cfg.tenant_id)
		}
		tenant_val:      clone_str(cfg.tenant_id)
		j:               j
		journal_id:      jid
		next_seq:        1
		next_attempt_id: 1
		entries:         entries
		dedup_order:     dedup_order
		dedup_map:       map[string]u64{}
		acked_order:     acked_order
		acked_states:    map[u64]DeliveryState{}
		ckpt:            init_ckpt
	}
	st.mtx.init()
	return st
}

// open_memory creates an in-memory journaled Spool.
pub fn open_memory(cfg SpoolConfig) !Spool {
	cfg.validate()!
	mut j := journal.open_memory(cfg.journal) or { return map_journal_err(err) }
	mut st := new_spool_state(cfg, mut j)!
	return Spool{
		state: st
	}
}

// open_file opens or crash-recovers a file-backed Spool from path, verifying tenant and journal integrity.
pub fn open_file(path string, cfg SpoolConfig) !Spool {
	cfg.validate()!
	if path == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'spool journal path must be non-empty')
	}
	mut j := journal.open_file(path, cfg.journal) or { return map_journal_err(err) }
	mut st := new_spool_state(cfg, mut j)!
	mut ctx := bctx.background()
	replay_journal_into_state(&ctx, mut st) or {
		ctx.destroy()
		free_spool_state(mut st)
		st.mtx.destroy()
		unsafe { free(st) }
		return err
	}
	ctx.destroy()
	return Spool{
		state: st
	}
}

// enqueue appends a payload with preserved SampleTime and Quality for an authenticated tenant device,
// deduplicating on (device_key, dedup_key) and enforcing OverflowPolicy when full.
pub fn (mut s Spool) enqueue(ctx &bctx.Context, id &iot.DeviceId, dedup_key string, payload []u8, observed_at provenance.SampleTime, qual quality.Quality) !EnqueueResult {
	mut st := check_spool_open(s)!
	check_ctx(ctx)!
	if !id.is_valid() || !id.is_authenticated() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'device id must be valid and authenticated')
	}
	if id.tenant_id() != st.tenant_val {
		return errors.new_literal(err_tenant_mismatch, .conflict, 'device tenant mismatch')
	}
	if dedup_key == '' || dedup_key.len > 4096 || !is_valid_utf8(dedup_key)
		|| !observed_at.is_valid() || !qual.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid dedup_key, sample_time, or quality')
	}
	if payload.len > st.cfg.max_payload_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'payload exceeds max_payload_bytes')
	}

	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'spool is closed')
	}

	dk := make_dedup_key(id.device_key(), dedup_key)
	defer {
		if dk.len > 0 {
			unsafe { dk.free() }
		}
	}
	if existing_seq := st.dedup_map[dk] {
		st.stats = SpoolStats{
			...st.stats
			deduplicated_count: st.stats.deduplicated_count + 1
		}
		return EnqueueResult{
			seq:            existing_seq
			deduplicated:   true
			dropped_oldest: false
		}
	}

	mut need_drop := false
	mut victim_idx := -1
	mut victim_seq := u64(0)
	mut victim_status := DeliveryStatus.unset
	active_count := count_active_entries(st.entries)
	if active_count >= st.cfg.max_entries {
		if st.cfg.overflow == .reject_new {
			return errors.new_literal(err_full, .limit_exceeded, 'spool is full')
		}
		victim_idx = find_drop_victim_index(st.entries)
		if victim_idx < 0 {
			return errors.new_literal(err_full, .limit_exceeded, 'spool has no evictable entry')
		}
		victim_seq = st.entries[victim_idx].seq_val
		victim_status = st.entries[victim_idx].state_val.status
		need_drop = true
	}

	if st.next_seq == max_u64 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'spool sequence counter overflow')
	}
	seq := st.next_seq
	mut entry := SpoolEntry{
		seq_val:     seq
		tenant_val:  clone_str(st.tenant_val)
		device_val:  clone_str(id.device_key())
		dedup_val:   clone_str(dedup_key)
		payload:     clone_bytes(payload)
		obs_at:      observed_at
		qual_val:    qual
		state_val:   DeliveryState{
			seq:    seq
			status: .pending
		}
		initialized: true
	}
	mut ow_enq := encode_enqueue_frame(st, &entry) or {
		entry.destroy()
		return err
	}
	defer {
		ow_enq.destroy()
	}
	enq_rec_bytes := u64(journal.record_overhead_bytes) + u64(ow_enq.bytes_view().len)
	cur_bytes := st.j.size_bytes()

	if need_drop {
		mut ow_drop := encode_drop_oldest_frame(st, victim_seq) or {
			entry.destroy()
			return err
		}
		drop_rec_bytes := u64(journal.record_overhead_bytes) + u64(ow_drop.bytes_view().len)
		if cur_bytes > st.cfg.journal.max_total_bytes
			|| drop_rec_bytes > st.cfg.journal.max_total_bytes - cur_bytes
			|| enq_rec_bytes > st.cfg.journal.max_total_bytes - cur_bytes - drop_rec_bytes {
			ow_drop.destroy()
			entry.destroy()
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'offline journal exceeds max_total_bytes')
		}
		_ = st.j.append(ow_drop.bytes_view()) or {
			ow_drop.destroy()
			entry.destroy()
			return map_journal_err(err)
		}
		ow_drop.destroy()
		remove_dedup_key(mut st, st.entries[victim_idx].device_val, st.entries[victim_idx].dedup_val)
		remove_entry_at(mut st, victim_idx)
	} else {
		if cur_bytes > st.cfg.journal.max_total_bytes
			|| enq_rec_bytes > st.cfg.journal.max_total_bytes - cur_bytes {
			entry.destroy()
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'offline journal exceeds max_total_bytes')
		}
	}

	dropped_pending_delta := if need_drop && victim_status != .inflight { 1 } else { 0 }
	dropped_inflight_delta := if need_drop && victim_status == .inflight { 1 } else { 0 }

	_ = st.j.append(ow_enq.bytes_view()) or {
		entry.destroy()
		if need_drop {
			st.stats = SpoolStats{
				...st.stats
				dropped_count:  st.stats.dropped_count + 1
				pending_count:  st.stats.pending_count - dropped_pending_delta
				inflight_count: st.stats.inflight_count - dropped_inflight_delta
			}
			c_seq := compute_committed_seq(st)
			if c_seq > st.ckpt.committed_seq {
				st.ckpt = build_checkpoint(st.journal_id, c_seq, st.stats.acked_count,
					st.stats.dead_letter_count) or {
					errors.destroy_error(err)
					st.ckpt
				}
				reclaim_committed_acked(mut st, st.ckpt.committed_seq)
			}
		}
		return map_journal_err(err)
	}

	st.next_seq = seq + 1
	st.entries << entry
	record_dedup_key(mut st, dk, seq)
	st.stats = SpoolStats{
		...st.stats
		total_enqueued: st.stats.total_enqueued + 1
		dropped_count:  st.stats.dropped_count + if need_drop { u64(1) } else { u64(0) }
		pending_count:  st.stats.pending_count - dropped_pending_delta + 1
		inflight_count: st.stats.inflight_count - dropped_inflight_delta
	}
	if need_drop {
		c_seq := compute_committed_seq(st)
		if c_seq > st.ckpt.committed_seq {
			st.ckpt = build_checkpoint(st.journal_id, c_seq, st.stats.acked_count,
				st.stats.dead_letter_count)!
			reclaim_committed_acked(mut st, st.ckpt.committed_seq)
		}
	}
	return EnqueueResult{
		seq:            seq
		deduplicated:   false
		dropped_oldest: need_drop
	}
}

fn collect_entries_by_status(mut st SpoolState, max_items int, want_dead_letter bool) PendingBatch {
	mut count := 0
	for i := 0; i < st.entries.len && count < max_items; i++ {
		est := st.entries[i].state_val.status
		matched := if want_dead_letter {
			est == .dead_letter
		} else {
			est == .pending || est == .retry_scheduled
		}
		if matched {
			count++
		}
	}
	mut out := []SpoolEntry{cap: count}
	unsafe { out.flags.set(.noslices) }
	for i := 0; i < st.entries.len && out.len < max_items; i++ {
		est := st.entries[i].state_val.status
		matched := if want_dead_letter {
			est == .dead_letter
		} else {
			est == .pending || est == .retry_scheduled
		}
		if matched {
			out << st.entries[i].clone()
		}
	}
	return PendingBatch{
		entries:     out
		initialized: true
	}
}

// pending returns up to max_items entries in FIFO order whose status is .pending or .retry_scheduled.
pub fn (mut s Spool) pending(max_items int) !PendingBatch {
	mut st := check_spool_open(s)!
	if max_items <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'max_items must be > 0')
	}
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'spool is closed')
	}
	return collect_entries_by_status(mut st, max_items, false)
}

// dead_letter returns up to max_items entries in FIFO order whose status is .dead_letter.
pub fn (mut s Spool) dead_letter(max_items int) !PendingBatch {
	mut st := check_spool_open(s)!
	if max_items <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'max_items must be > 0')
	}
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'spool is closed')
	}
	return collect_entries_by_status(mut st, max_items, true)
}

// mark_inflight claims a pending or retry-scheduled entry, increments attempts by 1,
// assigns a fresh monotonic attempt_id, and persists the transition.
pub fn (mut s Spool) mark_inflight(ctx &bctx.Context, seq u64, now_ns u64) !DeliveryState {
	mut st := check_spool_open(s)!
	check_ctx(ctx)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'spool is closed')
	}
	idx := find_entry_index(st.entries, seq)
	if idx < 0 {
		if ds := st.acked_states[seq] {
			if ds.status == .acked {
				return errors.new_literal(err_invalid_state, .conflict, 'entry is already acked')
			}
		}
		return errors.new_literal(err_not_found, .not_found, 'spool entry not found')
	}
	cur := st.entries[idx].state_val
	if cur.status != .pending && cur.status != .retry_scheduled {
		return errors.new_literal(err_invalid_state, .conflict, 'entry is not pending or retry_scheduled')
	}
	if cur.attempts == max_u32 || st.next_attempt_id == max_u64 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'attempt counter overflow')
	}
	attempt_id := st.next_attempt_id
	attempts := cur.attempts + 1
	append_journal_mark_inflight(mut st, seq, attempt_id, attempts, now_ns)!
	st.next_attempt_id = attempt_id + 1
	next_state := DeliveryState{
		seq:             seq
		attempt_id:      attempt_id
		status:          .inflight
		attempts:        attempts
		last_error_code: cur.last_error_code
		last_attempt_ns: now_ns
	}
	st.entries[idx].state_val = next_state
	st.stats = SpoolStats{
		...st.stats
		pending_count:  st.stats.pending_count - 1
		inflight_count: st.stats.inflight_count + 1
	}
	return next_state
}

// ack durably marks (seq, attempt_id) delivered and advances the atomic CRC32C Checkpoint
// across contiguous terminal entries. Rejects mismatched attempt_id with err_stale_attempt.
pub fn (mut s Spool) ack(ctx &bctx.Context, seq u64, attempt_id u64) !Checkpoint {
	mut st := check_spool_open(s)!
	check_ctx(ctx)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'spool is closed')
	}
	idx := find_entry_index(st.entries, seq)
	if idx < 0 {
		if ds := st.acked_states[seq] {
			if ds.status == .acked {
				return errors.new_literal(err_invalid_state, .conflict, 'entry is already acked')
			}
		}
		return errors.new_literal(err_not_found, .not_found, 'spool entry not found')
	}
	cur := st.entries[idx].state_val
	if cur.status != .inflight {
		return errors.new_literal(err_invalid_state, .conflict, 'entry is not inflight')
	}
	if attempt_id == 0 || cur.attempt_id != attempt_id {
		return errors.new_literal(err_stale_attempt, .conflict, 'stale attempt_id for ack')
	}

	old_state := cur
	st.entries[idx].state_val = DeliveryState{
		...cur
		status: .acked
	}
	new_acked := st.stats.acked_count + 1
	new_committed := compute_committed_seq(st)
	new_ckpt := build_checkpoint(st.journal_id, new_committed, new_acked, st.stats.dead_letter_count) or {
		st.entries[idx].state_val = old_state
		return err
	}
	append_journal_ack(mut st, seq, attempt_id, new_ckpt) or {
		st.entries[idx].state_val = old_state
		return err
	}
	if st.entries[idx].payload.cap > 0 {
		unsafe { st.entries[idx].payload.free() }
		st.entries[idx].payload = []u8{}
	}
	st.ckpt = new_ckpt
	st.stats = SpoolStats{
		...st.stats
		acked_count:    new_acked
		inflight_count: st.stats.inflight_count - 1
	}
	reclaim_committed_acked(mut st, new_ckpt.committed_seq)
	return new_ckpt
}

// record_retry records a failed attempt for (seq, attempt_id), transitioning to .retry_scheduled
// or .dead_letter when attempts >= max_retries (where attempts includes prior crash-interrupted
// mark_inflight dispatches). Rejects mismatched attempt_id with err_stale_attempt.
pub fn (mut s Spool) record_retry(ctx &bctx.Context, seq u64, attempt_id u64, error_code int, now_ns u64) !DeliveryState {
	mut st := check_spool_open(s)!
	check_ctx(ctx)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'spool is closed')
	}
	idx := find_entry_index(st.entries, seq)
	if idx < 0 {
		if ds := st.acked_states[seq] {
			if ds.status == .acked {
				return errors.new_literal(err_invalid_state, .conflict, 'entry is already acked')
			}
		}
		return errors.new_literal(err_not_found, .not_found, 'spool entry not found')
	}
	cur := st.entries[idx].state_val
	if cur.status != .inflight {
		return errors.new_literal(err_invalid_state, .conflict, 'entry is not inflight')
	}
	if attempt_id == 0 || cur.attempt_id != attempt_id {
		return errors.new_literal(err_stale_attempt, .conflict, 'stale attempt_id for retry')
	}

	exhausted := cur.attempts >= st.cfg.max_retries
	next_status := if exhausted {
		DeliveryStatus.dead_letter
	} else {
		DeliveryStatus.retry_scheduled
	}
	old_state := cur
	next_state := DeliveryState{
		seq:             seq
		attempt_id:      cur.attempt_id
		status:          next_status
		attempts:        cur.attempts
		last_error_code: error_code
		last_attempt_ns: now_ns
	}
	st.entries[idx].state_val = next_state
	new_dl := if exhausted { st.stats.dead_letter_count + 1 } else { st.stats.dead_letter_count }
	new_committed := if exhausted { compute_committed_seq(st) } else { st.ckpt.committed_seq }
	ckpt_to_write := if exhausted {
		build_checkpoint(st.journal_id, new_committed, st.stats.acked_count, new_dl) or {
			st.entries[idx].state_val = old_state
			return err
		}
	} else {
		st.ckpt
	}
	append_journal_retry(mut st, seq, attempt_id, next_status, error_code, now_ns, ckpt_to_write) or {
		st.entries[idx].state_val = old_state
		return err
	}
	if exhausted {
		st.ckpt = ckpt_to_write
		reclaim_committed_acked(mut st, ckpt_to_write.committed_seq)
	}
	st.stats = SpoolStats{
		...st.stats
		retry_count:       st.stats.retry_count + 1
		dead_letter_count: new_dl
		inflight_count:    st.stats.inflight_count - 1
		pending_count:     if exhausted {
			st.stats.pending_count
		} else {
			st.stats.pending_count + 1
		}
	}
	return next_state
}

// delivery_state returns the current DeliveryState of seq.
pub fn (mut s Spool) delivery_state(seq u64) !DeliveryState {
	mut st := check_spool_open(s)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'spool is closed')
	}
	idx := find_entry_index(st.entries, seq)
	if idx >= 0 {
		return st.entries[idx].state_val
	}
	if ds := st.acked_states[seq] {
		return ds
	}
	return errors.new_literal(err_not_found, .not_found, 'spool entry not found')
}

// checkpoint returns the latest CRC32C-verified atomic Checkpoint of s.
pub fn (mut s Spool) checkpoint() !Checkpoint {
	mut st := check_spool_open(s)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'spool is closed')
	}
	if !st.ckpt.is_valid() {
		return errors.new_literal(err_corrupt, .corrupt, 'spool checkpoint is invalid')
	}
	return st.ckpt
}

// stats returns descriptive SpoolStats counters.
pub fn (mut s Spool) stats() SpoolStats {
	if s.state == unsafe { nil } {
		return SpoolStats{}
	}
	mut st := s.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	return st.stats
}

// sync flushes the underlying storage.journal.Journal to its configured durability level.
pub fn (mut s Spool) sync() ! {
	mut st := check_spool_open(s)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'spool is closed')
	}
	st.j.sync() or { return map_journal_err(err) }
}

// close synchronizes and marks s closed, closing its backing journal idempotently.
pub fn (mut s Spool) close() ! {
	if s.state == unsafe { nil } {
		return
	}
	mut st := s.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return
	}
	st.j.sync() or { return map_journal_err(err) }
	st.j.close() or { return map_journal_err(err) }
	st.closed = true
}

// destroy releases all owned entries, dedup state, backing journal, and heap state idempotently under -gc none.
pub fn (mut s Spool) destroy() {
	if s.state == unsafe { nil } {
		return
	}
	mut st := s.state
	s.state = unsafe { nil }
	st.mtx.lock()
	st.closed = true
	free_spool_state(mut st)
	st.mtx.unlock()
	st.mtx.destroy()
	unsafe { free(st) }
}
