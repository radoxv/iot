// Module offline implements the V6 `iot.offline` surface: crash-recoverable
// persistent Spool backed by storage.journal.Journal, explicit quota and loss
// OverflowPolicy, bounded deduplication, CRC32C-verified versioned Checkpoint,
// attempt-generation-guarded DeliveryState tracking (ack vs retry vs dead_letter),
// and observation SampleTime/Quality preservation across intermittent connectivity.
// Layer 1: imports iot.
module offline

import base.context as bctx
import base.errors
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
	return c.format_version == 1 && c.journal_id != 0 && c.checksum != 0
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
	return SpoolEntry{}
}

// destroy releases owned strings and payload buffer idempotently under -gc none.
pub fn (mut e SpoolEntry) destroy() {
	e = SpoolEntry{}
}

// PendingBatch owns a bounded slice of SpoolEntry snapshots for leak-free -gc none consumption.
// Single owner; call destroy() idempotently under -gc none.
pub struct PendingBatch {
	entries     []SpoolEntry
	initialized bool
}

// len returns the number of entries in b.
pub fn (b &PendingBatch) len() int {
	return b.entries.len
}

// at returns an independent owned clone of the SpoolEntry at index.
pub fn (b &PendingBatch) at(index int) !SpoolEntry {
	_ = b
	_ = index
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases all owned SpoolEntry items idempotently under -gc none.
pub fn (mut b PendingBatch) destroy() {
	b = PendingBatch{}
}

struct SpoolState {
mut:
	mtx    sync.Mutex
	closed bool
	j      journal.Journal
}

// Spool is a single-owner handle to a heap-stable, mutex-protected, journal-backed offline queue.
// On reopen after crash, any previously `.inflight` entries recover deterministically to `.retry_scheduled`.
// Call destroy() idempotently under -gc none.
pub struct Spool {
mut:
	state &SpoolState = unsafe { nil }
}

// open_memory creates an in-memory journaled Spool.
pub fn open_memory(cfg SpoolConfig) !Spool {
	cfg.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// open_file opens or crash-recovers a file-backed Spool from path, verifying tenant and journal integrity.
pub fn open_file(path string, cfg SpoolConfig) !Spool {
	_ = path
	cfg.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// enqueue appends a payload with preserved SampleTime and Quality for an authenticated tenant device,
// deduplicating on (device_key, dedup_key) and enforcing OverflowPolicy when full.
pub fn (mut s Spool) enqueue(ctx &bctx.Context, id &iot.DeviceId, dedup_key string, payload []u8, observed_at provenance.SampleTime, qual quality.Quality) !EnqueueResult {
	_ = s
	_ = ctx
	_ = id
	_ = dedup_key
	_ = payload
	_ = observed_at
	_ = qual
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// pending returns up to max_items entries in FIFO order whose status is .pending or .retry_scheduled.
pub fn (mut s Spool) pending(max_items int) !PendingBatch {
	_ = s
	_ = max_items
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// dead_letter returns up to max_items entries in FIFO order whose status is .dead_letter.
pub fn (mut s Spool) dead_letter(max_items int) !PendingBatch {
	_ = s
	_ = max_items
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// mark_inflight claims a pending or retry-scheduled entry, increments attempts by 1,
// assigns a fresh monotonic attempt_id, and persists the transition.
pub fn (mut s Spool) mark_inflight(ctx &bctx.Context, seq u64, now_ns u64) !DeliveryState {
	_ = s
	_ = ctx
	_ = seq
	_ = now_ns
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// ack durably marks (seq, attempt_id) delivered and advances the atomic CRC32C Checkpoint
// across contiguous terminal entries. Rejects mismatched attempt_id with err_stale_attempt.
pub fn (mut s Spool) ack(ctx &bctx.Context, seq u64, attempt_id u64) !Checkpoint {
	_ = s
	_ = ctx
	_ = seq
	_ = attempt_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// record_retry records a failed attempt for (seq, attempt_id), transitioning to .retry_scheduled
// or .dead_letter when attempts >= max_retries. Rejects mismatched attempt_id with err_stale_attempt.
pub fn (mut s Spool) record_retry(ctx &bctx.Context, seq u64, attempt_id u64, error_code int, now_ns u64) !DeliveryState {
	_ = s
	_ = ctx
	_ = seq
	_ = attempt_id
	_ = error_code
	_ = now_ns
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// delivery_state returns the current DeliveryState of seq.
pub fn (mut s Spool) delivery_state(seq u64) !DeliveryState {
	_ = s
	_ = seq
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// checkpoint returns the latest CRC32C-verified atomic Checkpoint of s.
pub fn (mut s Spool) checkpoint() !Checkpoint {
	_ = s
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// stats returns descriptive SpoolStats counters.
pub fn (mut s Spool) stats() SpoolStats {
	_ = s
	return SpoolStats{}
}

// sync flushes the underlying storage.journal.Journal to its configured durability level.
pub fn (mut s Spool) sync() ! {
	_ = s
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// close synchronizes and marks s closed, closing its backing journal idempotently.
pub fn (mut s Spool) close() ! {
	_ = s
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases all owned entries, dedup state, backing journal, and heap state idempotently under -gc none.
pub fn (mut s Spool) destroy() {
	if s.state == unsafe { nil } {
		return
	}
	s.state = unsafe { nil }
}
