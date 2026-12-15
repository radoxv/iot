// Adaptive age-and-size batching for iot.gateway backed by flow.Batch[NormalizedMessage]
// and flow.Channel[MessageBatch] over a deterministic monotonic base.clock domain.
module gateway

import base.clock
import base.context as bctx
import base.errors
import flow
import sync

// AdaptiveMode selects whether the item flush threshold is fixed or AIMD-adapted in [min_items, max_items].
// Zero value .unset fails closed.
pub enum AdaptiveMode {
	unset
	fixed
	aimd
}

// BatchFlushReason reports why a MessageBatch was flushed.
// Zero value .unset fails closed.
pub enum BatchFlushReason {
	unset
	none
	size_items
	size_bytes
	max_age
	manual
	close
}

// BatchPushOutcome reports the disposition of an accepted message push into AdaptiveBatcher.
// Zero value .unset fails closed.
pub enum BatchPushOutcome {
	unset
	buffered
	flushed
	flushed_evicted_oldest
	flushed_dropped_newest
}

// BatchFlushOutcome reports the disposition of an explicit or timer-driven batch flush.
// Zero value .unset fails closed.
pub enum BatchFlushOutcome {
	unset
	no_flush
	flushed
	flushed_evicted_oldest
	flushed_dropped_newest
}

// AdaptiveBatchConfig configures an AdaptiveBatcher with explicit age, size, AIMD clamp,
// backpressure, and monotonic clock-domain parameters. Zero values fail closed.
//
// Byte ceiling `max_bytes` bounds the cumulative normalized payload bytes per batch.
// Under `.fixed`, `grow_step` and `shrink_divisor` must be 0 and the item threshold remains
// `initial_items`. Under `.aimd`, `grow_step >= 1` and `shrink_divisor >= 2` adapt the item
// threshold within `[min_items, max_items]` (+grow_step on `.size_items` bursts, /shrink_divisor
// on `.max_age` trickle timeouts).
pub struct AdaptiveBatchConfig {
pub:
	min_items         int
	max_items         int
	initial_items     int
	max_bytes         int
	max_age_ns        u64
	mode              AdaptiveMode
	grow_step         int
	shrink_divisor    int
	max_ready_batches int
	backpressure      flow.BackpressurePolicy
	clock             bctx.MonotonicClockRef
}

// validate rejects zero-value, `.unset`, inverted, or out-of-range configuration fail-closed.
pub fn (c AdaptiveBatchConfig) validate() ! {
	if c.min_items <= 0 || c.max_items < c.min_items || c.initial_items < c.min_items
		|| c.initial_items > c.max_items || c.max_bytes <= 0 || c.max_age_ns == 0
		|| c.mode == .unset || c.max_ready_batches <= 0 || c.backpressure == .unset
		|| !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid adaptive batch config')
	}
	match c.mode {
		.aimd {
			if c.grow_step <= 0 || c.shrink_divisor < 2 {
				return errors.new_literal(err_invalid_config, .invalid_input, 'invalid aimd adaptive batch parameters')
			}
		}
		.fixed {
			if c.grow_step != 0 || c.shrink_divisor != 0 {
				return errors.new_literal(err_invalid_config, .invalid_input, 'fixed batch mode requires zero grow_step and shrink_divisor')
			}
		}
		.unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'adaptive batch mode must not be unset')
		}
	}
}

// BatchPushResult summarizes the deterministic outcome of AdaptiveBatcher.push / push_at.
pub struct BatchPushResult {
pub:
	outcome         BatchPushOutcome
	flushed_batches int
	evicted_batches int
	dropped_batches int
	last_reason     BatchFlushReason
	target_items    int
}

// BatchFlushResult summarizes the outcome of poll_flush, flush_now, or close_and_flush.
pub struct BatchFlushResult {
pub:
	flushed       bool
	outcome       BatchFlushOutcome
	reason        BatchFlushReason
	flushed_items int
	flushed_bytes int
	target_items  int
}

// BatchStats reports conservation and adaptive telemetry counters for AdaptiveBatcher.
// Conservation law (exact for all non-blocking policies, quiescent .block states, and while blocked in .block send):
//   accepted_messages == delivered_messages + pending_items + inflight_messages
//                      + ready_messages + dropped_newest_messages + evicted_oldest_messages
pub struct BatchStats {
pub:
	accepted_messages       u64
	flushed_batches         u64
	flushed_messages        u64
	flushed_bytes           u64
	delivered_batches       u64
	delivered_messages      u64
	dropped_newest_batches  u64
	dropped_newest_messages u64
	evicted_oldest_batches  u64
	evicted_oldest_messages u64
	rejected_oversize       u64
	rejected_backpressure   u64
	flushes_by_items        u64
	flushes_by_bytes        u64
	flushes_by_age          u64
	flushes_by_manual       u64
	flushes_by_close        u64
	pending_items           int
	pending_bytes           int
	inflight_messages       int
	ready_batches           int
	ready_messages          int
	target_items            int
}

// MessageBatch is an opaque single-owner flushed batch of gateway-stamped NormalizedMessages
// backed directly by flow.Batch[NormalizedMessage].
// Call destroy() idempotently under -gc none.
pub struct MessageBatch {
mut:
	inner       flow.Batch[NormalizedMessage]
	byte_len    int
	seq_val     u64
	reason_val  BatchFlushReason
	oldest_val  u64
	flushed_val u64
	clock_dom   u64
	initialized bool
}

// is_valid reports whether b holds an initialized MessageBatch.
pub fn (b &MessageBatch) is_valid() bool {
	return b.initialized && b.inner.is_initialized()
}

// len returns the number of messages currently held in b.
pub fn (b &MessageBatch) len() int {
	return if b.initialized { b.inner.len() } else { 0 }
}

// cap returns the backing flow.Batch capacity of b.
pub fn (b &MessageBatch) cap() int {
	return if b.initialized { b.inner.cap() } else { 0 }
}

// is_empty reports whether b has zero messages (or is uninitialized).
pub fn (b &MessageBatch) is_empty() bool {
	return !b.initialized || b.inner.is_empty()
}

// bytes returns the cumulative normalized payload byte count of messages in b.
pub fn (b &MessageBatch) bytes() int {
	return if b.initialized { b.byte_len } else { 0 }
}

// seq returns the monotonic 1-based batch sequence number assigned on flush.
pub fn (b &MessageBatch) seq() u64 {
	return if b.initialized { b.seq_val } else { 0 }
}

// reason returns the BatchFlushReason that triggered b's flush.
pub fn (b &MessageBatch) reason() BatchFlushReason {
	return if b.initialized { b.reason_val } else { .unset }
}

// oldest_ns returns the monotonic nanosecond arrival timestamp of b's first message.
pub fn (b &MessageBatch) oldest_ns() u64 {
	return if b.initialized { b.oldest_val } else { 0 }
}

// flushed_ns returns the monotonic nanosecond timestamp when b was flushed.
pub fn (b &MessageBatch) flushed_ns() u64 {
	return if b.initialized { b.flushed_val } else { 0 }
}

// clock_domain_id returns the monotonic clock domain identifier for oldest_ns/flushed_ns.
pub fn (b &MessageBatch) clock_domain_id() u64 {
	return if b.initialized { b.clock_dom } else { 0 }
}

// age_ns returns the elapsed monotonic wait duration (flushed_ns - oldest_ns) of b's oldest item.
pub fn (b &MessageBatch) age_ns() u64 {
	if !b.initialized || b.flushed_val < b.oldest_val {
		return 0
	}
	return b.flushed_val - b.oldest_val
}

// as_flow_batch returns a non-owning borrowed view of b's underlying flow.Batch[NormalizedMessage].
// Do not call destroy() on elements read from the borrowed flow.Batch.
pub fn (b &MessageBatch) as_flow_batch() &flow.Batch[NormalizedMessage] {
	return &b.inner
}

// at returns an independent owned clone of the NormalizedMessage at index in b.
// Caller owns the returned NormalizedMessage and must call destroy() under -gc none.
pub fn (b &MessageBatch) at(index int) !NormalizedMessage {
	if !b.initialized || !b.inner.is_initialized() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized message batch')
	}
	if index < 0 || index >= b.inner.len() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'message batch index out of bounds')
	}
	m := b.inner.at(index) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'message batch read failed')
	}
	return m.clone()
}

// write_to_sink delivers a prefix of b directly to a flow.BatchSinkRef[NormalizedMessage]
// without cloning message payloads, destroys only the acknowledged prefix [0..wrote),
// and retains any unacknowledged suffix inside b for retry or teardown.
//
// Sink ownership contract: sink.write receives a borrowed view of b's elements and
// write_to_sink immediately destroys the acknowledged prefix [0..wrote) under -gc none.
// Sinks that need to retain acknowledged messages beyond the callback must clone them via clone().
pub fn (mut b MessageBatch) write_to_sink(mut ctx bctx.Context, sink flow.BatchSinkRef[NormalizedMessage]) !int {
	if !b.initialized || !b.inner.is_initialized() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized message batch')
	}
	check_ctx(&ctx)!
	if b.inner.is_empty() {
		return 0
	}
	n := b.inner.len()
	wrote := sink.write(mut ctx, &b.inner) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == flow.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'batch sink write canceled')
		}
		if code == flow.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'batch sink write deadline exceeded')
		}
		if code == flow.err_uninitialized {
			return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized batch sink')
		}
		return errors.new_literal(err_adapter_failed, .unavailable, 'batch sink write failed')
	}
	if wrote <= 0 || wrote > n {
		return errors.new_literal(err_adapter_failed, .unavailable, 'batch sink returned invalid write count')
	}
	mut acked_bytes := 0
	for i := 0; i < wrote; i++ {
		if mut m := b.inner.at(i) {
			acked_bytes += m.payload.len
			m.destroy()
		} else {
			errors.destroy_error(err)
		}
	}
	b.inner.drop_front(wrote) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .internal, 'failed to advance acknowledged batch prefix')
	}
	if acked_bytes >= b.byte_len {
		b.byte_len = 0
	} else {
		b.byte_len -= acked_bytes
	}
	return wrote
}

// destroy releases every remaining NormalizedMessage in b and destroys its backing flow.Batch
// idempotently under -gc none.
pub fn (mut b MessageBatch) destroy() {
	if !b.initialized {
		b = MessageBatch{}
		return
	}
	n := b.inner.len()
	for i := 0; i < n; i++ {
		if mut m := b.inner.at(i) {
			m.destroy()
		} else {
			errors.destroy_error(err)
		}
	}
	b.inner.destroy()
	b = MessageBatch{}
}

fn sat_add_u64(cur u64, add u64) u64 {
	if add > max_u64 - cur {
		return max_u64
	}
	return cur + add
}

fn adapt_target_items(cur int, reason BatchFlushReason, cfg AdaptiveBatchConfig) int {
	if cfg.mode != .aimd {
		return cur
	}
	match reason {
		.size_items {
			if cfg.grow_step >= cfg.max_items - cur {
				return cfg.max_items
			}
			return cur + cfg.grow_step
		}
		.max_age {
			next := cur / cfg.shrink_divisor
			return if next < cfg.min_items { cfg.min_items } else { next }
		}
		else {
			return cur
		}
	}
}

fn move_pending_to_batch(mut pending flow.Batch[NormalizedMessage], extra &NormalizedMessage, has_extra bool, byte_len int, seq u64, reason BatchFlushReason, oldest_ns u64, flushed_ns u64, clock_dom u64) !MessageBatch {
	base_n := pending.len()
	total_n := if has_extra {
		if base_n > max_int - 1 {
			return errors.new_literal(err_overflow, .invalid_input, 'batch item count overflow')
		}
		base_n + 1
	} else {
		base_n
	}
	if total_n <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'cannot flush empty batch')
	}
	mut out := flow.new_batch[NormalizedMessage](flow.BatchConfig{
		capacity:      total_n
		zero_on_clear: true
	}) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == flow.err_overflow {
			return errors.new_literal(err_overflow, .invalid_input, 'batch capacity overflow')
		}
		return errors.new_literal(err_invalid_config, .unavailable, 'batch buffer allocation failed')
	}
	for i := 0; i < base_n; i++ {
		m := pending.at(i) or {
			errors.destroy_error(err)
			out.clear()
			out.destroy()
			return errors.new_literal(err_invalid_input, .internal, 'failed to read pending batch item')
		}
		out.push(m) or {
			errors.destroy_error(err)
			out.clear()
			out.destroy()
			return errors.new_literal(err_invalid_input, .internal, 'failed to move pending batch item')
		}
	}
	if has_extra && extra != unsafe { nil } {
		out.push(*extra) or {
			errors.destroy_error(err)
			out.clear()
			out.destroy()
			return errors.new_literal(err_invalid_input, .internal, 'failed to append message to batch')
		}
	}
	out.set_seq(seq) or {
		errors.destroy_error(err)
		out.clear()
		out.destroy()
		return errors.new_literal(err_invalid_input, .internal, 'failed to assign batch sequence')
	}
	// Ownership of all pending elements moved cleanly into out; clear zeroes slots without destroying them.
	pending.clear()
	return MessageBatch{
		inner:       out
		byte_len:    byte_len
		seq_val:     seq
		reason_val:  reason
		oldest_val:  oldest_ns
		flushed_val: flushed_ns
		clock_dom:   clock_dom
		initialized: true
	}
}

fn build_single_message_batch(msg &NormalizedMessage, byte_len int, seq u64, reason BatchFlushReason, now_ns u64, clock_dom u64) !MessageBatch {
	mut out := flow.new_batch[NormalizedMessage](flow.BatchConfig{
		capacity:      1
		zero_on_clear: true
	}) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == flow.err_overflow {
			return errors.new_literal(err_overflow, .invalid_input, 'batch capacity overflow')
		}
		return errors.new_literal(err_invalid_config, .unavailable, 'batch buffer allocation failed')
	}
	out.push(*msg) or {
		errors.destroy_error(err)
		out.clear()
		out.destroy()
		return errors.new_literal(err_invalid_input, .internal, 'failed to append message to batch')
	}
	out.set_seq(seq) or {
		errors.destroy_error(err)
		out.clear()
		out.destroy()
		return errors.new_literal(err_invalid_input, .internal, 'failed to assign batch sequence')
	}
	return MessageBatch{
		inner:       out
		byte_len:    byte_len
		seq_val:     seq
		reason_val:  reason
		oldest_val:  now_ns
		flushed_val: now_ns
		clock_dom:   clock_dom
		initialized: true
	}
}

fn discard_uncommitted_batch(mut batch MessageBatch) {
	if !batch.initialized {
		return
	}
	// Clear zeroes backing slots without destroying caller-retained NormalizedMessages.
	batch.inner.clear()
	batch.inner.destroy()
	batch = MessageBatch{}
}

fn rollback_batch_to_pending(mut batch MessageBatch, mut pending flow.Batch[NormalizedMessage], has_extra bool) {
	if !batch.initialized {
		return
	}
	n := batch.inner.len()
	restore_n := if has_extra && n > 0 { n - 1 } else { n }
	for i := 0; i < restore_n; i++ {
		if m := batch.inner.at(i) {
			pending.push(m) or { errors.destroy_error(err) }
		} else {
			errors.destroy_error(err)
		}
	}
	// Clear zeroes backing buffer without destroying restored/caller-retained NormalizedMessages.
	batch.inner.clear()
	batch.inner.destroy()
	batch = MessageBatch{}
}

fn map_ready_send_code(code int) IError {
	if code == flow.err_full {
		return errors.new_literal(err_backpressure_full, .limit_exceeded, 'batcher ready queue is full')
	}
	if code == flow.err_closed {
		return errors.new_literal(err_closed, .closed, 'adaptive batcher is closed')
	}
	if code == flow.err_canceled {
		return errors.new_literal(err_canceled, .canceled, 'adaptive batcher operation canceled')
	}
	if code == flow.err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'adaptive batcher deadline exceeded')
	}
	if code == flow.err_context_callbacks_full {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'context callback capacity exceeded')
	}
	return errors.new_literal(err_invalid_input, .invalid_input, 'adaptive batcher channel send failed')
}

fn map_op_ctx_code(code int) IError {
	if code == bctx.err_canceled {
		return errors.new_literal(err_canceled, .canceled, 'adaptive batcher operation canceled')
	}
	if code == bctx.err_deadline_exceeded {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'adaptive batcher deadline exceeded')
	}
	if code == bctx.err_limit_exceeded {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'context callback capacity exceeded')
	}
	return errors.new_literal(err_invalid_input, .invalid_input, 'invalid context')
}

struct BatchOpWaiter {
mut:
	sem    &sync.Semaphore = unsafe { nil }
	linked bool
	prev   &BatchOpWaiter = unsafe { nil }
	next   &BatchOpWaiter = unsafe { nil }
}

fn batch_op_cancel_wake_cb(_ int, user_data voidptr) {
	if user_data == unsafe { nil } {
		return
	}
	mut w := unsafe { &BatchOpWaiter(user_data) }
	if w.sem != unsafe { nil } {
		w.sem.post()
	}
}

fn append_op_waiter(mut st AdaptiveBatcherState, w_in &BatchOpWaiter) {
	mut w := unsafe { &BatchOpWaiter(w_in) }
	w.prev = st.op_wait_tail
	w.next = unsafe { nil }
	w.linked = true
	if st.op_wait_tail != unsafe { nil } {
		st.op_wait_tail.next = w
	} else {
		st.op_wait_head = w
	}
	st.op_wait_tail = w
}

fn unlink_op_waiter(mut st AdaptiveBatcherState, w_in &BatchOpWaiter) {
	mut w := unsafe { &BatchOpWaiter(w_in) }
	if !w.linked {
		return
	}
	if w.prev != unsafe { nil } {
		w.prev.next = w.next
	} else {
		st.op_wait_head = w.next
	}
	if w.next != unsafe { nil } {
		w.next.prev = w.prev
	} else {
		st.op_wait_tail = w.prev
	}
	w.prev = unsafe { nil }
	w.next = unsafe { nil }
	w.linked = false
}

fn wake_one_op_waiter(mut st AdaptiveBatcherState) {
	if st.op_wait_head != unsafe { nil } {
		mut w := st.op_wait_head
		unlink_op_waiter(mut st, w)
		w.sem.post()
	}
}

fn wake_all_op_waiters(mut st AdaptiveBatcherState) {
	for st.op_wait_head != unsafe { nil } {
		mut w := st.op_wait_head
		unlink_op_waiter(mut st, w)
		w.sem.post()
	}
}

struct AdaptiveBatcherState {
mut:
	// Strict lock hierarchy: state_mtx -> ready.mtx (never reversed).
	// Mutating operations serialize via cancellation-aware op_busy / op_wait_* under state_mtx,
	// and state_mtx is never held across blocking ready.send waits.
	state_mtx               sync.Mutex
	op_busy                 bool
	op_wait_head            &BatchOpWaiter = unsafe { nil }
	op_wait_tail            &BatchOpWaiter = unsafe { nil }
	closed                  bool
	cfg                     AdaptiveBatchConfig
	clock_domain_id         u64
	last_now_ns             u64
	oldest_ns               u64
	pending_bytes           int
	inflight_accepted_items int
	ready_messages          int
	target_items            int
	next_batch_seq          u64
	pending                 flow.Batch[NormalizedMessage]
	ready                   flow.Channel[MessageBatch]
	accepted_messages       u64
	flushed_batches         u64
	flushed_messages        u64
	flushed_bytes           u64
	delivered_batches       u64
	delivered_messages      u64
	dropped_newest_batches  u64
	dropped_newest_messages u64
	evicted_oldest_batches  u64
	evicted_oldest_messages u64
	rejected_oversize       u64
	rejected_backpressure   u64
	flushes_by_items        u64
	flushes_by_bytes        u64
	flushes_by_age          u64
	flushes_by_manual       u64
	flushes_by_close        u64
}

// AdaptiveBatcher is a single-owner, thread-safe, deterministic age-and-size batcher for
// NormalizedMessages backed by flow.Batch[NormalizedMessage] and flow.Channel[MessageBatch].
//
// Flush determinism: pending messages flush at the first satisfied condition among
//   (count >= target_items || bytes >= max_bytes || now_ns - oldest_ns >= max_age_ns),
// or immediately on flush_now() / close_and_flush().
//
// Error atomicity: under `.fail_fast`, every rejected push or flush (including two-flush pushes
// when fewer than two ready slots are free) leaves pending state, clock, target, ready queue,
// sequence, and caller's msg completely unchanged. Under `.block`, if a two-flush push commits
// a prior expired/byte-split pending batch and then fails on the second blocking send (cancellation,
// deadline, or concurrent close), the first batch remains safely delivered in ready, pending is
// empty, and caller retains msg intact (100% message conservation, retryable).
//
// Lifetime: the clock backing cfg.clock must outlive AdaptiveBatcher. Call destroy() idempotently
// under -gc none after all concurrent callers have finished.
pub struct AdaptiveBatcher {
mut:
	state &AdaptiveBatcherState = unsafe { nil }
}

// new_adaptive_batcher constructs a validated AdaptiveBatcher bound to cfg.clock's monotonic domain.
pub fn new_adaptive_batcher(cfg AdaptiveBatchConfig) !AdaptiveBatcher {
	cfg.validate()!
	mut pending := flow.new_batch[NormalizedMessage](flow.BatchConfig{
		capacity:      cfg.max_items
		zero_on_clear: true
	}) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == flow.err_overflow {
			return errors.new_literal(err_overflow, .invalid_input, 'adaptive batcher max_items overflow')
		}
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to allocate adaptive batch buffer')
	}
	ready := flow.new_channel[MessageBatch](flow.ChannelConfig{
		capacity:      cfg.max_ready_batches
		backpressure:  cfg.backpressure
		zero_on_clear: true
	}) or {
		pending.destroy()
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == flow.err_overflow {
			return errors.new_literal(err_overflow, .invalid_input, 'adaptive batcher max_ready_batches overflow')
		}
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to allocate adaptive batch ready channel')
	}
	init_now := cfg.clock.now_ns()
	mut st := &AdaptiveBatcherState{
		cfg:             cfg
		clock_domain_id: cfg.clock.domain_id()
		last_now_ns:     init_now
		target_items:    cfg.initial_items
		next_batch_seq:  1
		pending:         pending
		ready:           ready
	}
	st.state_mtx.init()
	return AdaptiveBatcher{
		state: st
	}
}

// is_valid reports whether b holds an initialized AdaptiveBatcher.
pub fn (b &AdaptiveBatcher) is_valid() bool {
	return b.state != unsafe { nil }
}

fn (mut b AdaptiveBatcher) acquire_op(mut ctx bctx.Context) ! {
	check_ctx(&ctx)!
	mut st := b.state
	st.state_mtx.lock()
	if st.closed {
		st.state_mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'adaptive batcher is closed')
	}
	if !st.op_busy {
		st.op_busy = true
		st.state_mtx.unlock()
		return
	}
	st.state_mtx.unlock()

	mut sem := sync.new_semaphore()
	mut w := &BatchOpWaiter{
		sem: sem
	}
	mut reg := ctx.on_cancel(batch_op_cancel_wake_cb, voidptr(w)) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		sem.destroy()
		unsafe {
			free(sem)
			free(w)
		}
		return map_op_ctx_code(code)
	}

	mut acquired := false
	mut err_code_out := 0
	for {
		ctx_code := ctx.cause_code()
		if ctx_code != 0 {
			st.state_mtx.lock()
			if w.linked {
				unlink_op_waiter(mut st, w)
			} else if !st.op_busy && !st.closed {
				wake_one_op_waiter(mut st)
			}
			st.state_mtx.unlock()
			err_code_out = ctx_code
			break
		}
		st.state_mtx.lock()
		if st.closed {
			if w.linked {
				unlink_op_waiter(mut st, w)
			}
			st.state_mtx.unlock()
			err_code_out = err_closed
			break
		}
		if !st.op_busy {
			st.op_busy = true
			if w.linked {
				unlink_op_waiter(mut st, w)
			}
			st.state_mtx.unlock()
			acquired = true
			break
		}
		if !w.linked {
			append_op_waiter(mut st, w)
		}
		st.state_mtx.unlock()

		if rem := ctx.remaining() {
			rem_ns := i64(rem)
			if rem_ns <= 0 {
				continue
			}
			slice := if rem_ns > 20_000_000 { i64(20_000_000) } else { rem_ns }
			w.sem.timed_wait(slice)
		} else {
			w.sem.wait()
		}
	}

	reg.close()
	sem.destroy()
	unsafe {
		free(sem)
		free(w)
	}
	if !acquired {
		if err_code_out == err_closed {
			return errors.new_literal(err_closed, .closed, 'adaptive batcher is closed')
		}
		return map_op_ctx_code(err_code_out)
	}
	check_ctx(&ctx) or {
		b.release_op()
		return err
	}
}

fn (mut b AdaptiveBatcher) release_op() {
	mut st := b.state
	st.state_mtx.lock()
	st.op_busy = false
	wake_one_op_waiter(mut st)
	st.state_mtx.unlock()
}

// send_ready_locked delivers batch into st.ready.
// Precondition: caller holds op_busy AND st.state_mtx.
// Postcondition: returns (on success or error) with st.state_mtx held.
// For non-blocking policies and uncontended .block, state_mtx is never released (atomic with stats/recv).
// For full .block queues, state_mtx is released across the blocking wait with inflight_accepted_items recorded.
fn send_ready_locked(mut st AdaptiveBatcherState, mut ctx bctx.Context, batch MessageBatch, inflight_accepted int) !flow.SendResult[MessageBatch] {
	if st.cfg.backpressure != .block {
		return st.ready.send(mut ctx, batch) or {
			code := errors.code_of(err)
			errors.destroy_error(err)
			return map_ready_send_code(code)
		}
	}
	if st.ready.try_send(batch) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		return map_ready_send_code(code)
	} {
		return flow.SendResult[MessageBatch]{
			status: .accepted
		}
	}
	st.inflight_accepted_items = inflight_accepted
	st.state_mtx.unlock()
	res := st.ready.send(mut ctx, batch) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		st.state_mtx.lock()
		st.inflight_accepted_items = 0
		return map_ready_send_code(code)
	}
	st.state_mtx.lock()
	st.inflight_accepted_items = 0
	return res
}

fn (mut b AdaptiveBatcher) check_instant(now clock.Instant) ! {
	if b.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	if !now.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid monotonic instant')
	}
	b.state.state_mtx.lock()
	dom := b.state.clock_domain_id
	last := b.state.last_now_ns
	b.state.state_mtx.unlock()
	if now.domain_id() != dom {
		return errors.new_literal(err_clock_domain_mismatch, .invalid_input, 'monotonic clock domain mismatch')
	}
	if now.nanos() < last {
		return errors.new_literal(err_clock_regression, .invalid_input, 'monotonic clock regression')
	}
}

fn record_flush_reason(mut st AdaptiveBatcherState, reason BatchFlushReason) {
	match reason {
		.size_items { st.flushes_by_items = sat_add_u64(st.flushes_by_items, 1) }
		.size_bytes { st.flushes_by_bytes = sat_add_u64(st.flushes_by_bytes, 1) }
		.max_age { st.flushes_by_age = sat_add_u64(st.flushes_by_age, 1) }
		.manual { st.flushes_by_manual = sat_add_u64(st.flushes_by_manual, 1) }
		.close { st.flushes_by_close = sat_add_u64(st.flushes_by_close, 1) }
		else {}
	}
}

fn commit_flush_send_locked(mut st AdaptiveBatcherState, status flow.SendStatus, batch_items int, batch_bytes int, evicted_items int, reason BatchFlushReason, now_ns u64) (BatchFlushOutcome, int, int) {
	st.flushed_batches = sat_add_u64(st.flushed_batches, 1)
	st.flushed_messages = sat_add_u64(st.flushed_messages, u64(batch_items))
	st.flushed_bytes = sat_add_u64(st.flushed_bytes, u64(batch_bytes))
	st.next_batch_seq++
	st.last_now_ns = now_ns
	record_flush_reason(mut st, reason)
	st.target_items = adapt_target_items(st.target_items, reason, st.cfg)
	match status {
		.accepted {
			st.ready_messages += batch_items
			return .flushed, 0, 0
		}
		.dropped_oldest {
			st.ready_messages += batch_items - evicted_items
			if evicted_items > 0 {
				st.evicted_oldest_batches = sat_add_u64(st.evicted_oldest_batches, 1)
				st.evicted_oldest_messages = sat_add_u64(st.evicted_oldest_messages, u64(evicted_items))
				return .flushed_evicted_oldest, 1, 0
			}
			return .flushed_evicted_oldest, 0, 0
		}
		.dropped_newest {
			st.dropped_newest_batches = sat_add_u64(st.dropped_newest_batches, 1)
			st.dropped_newest_messages = sat_add_u64(st.dropped_newest_messages, u64(batch_items))
			return .flushed_dropped_newest, 0, 1
		}
		.unset {
			return .no_flush, 0, 0
		}
	}
}

// push accepts msg into b using b's bound monotonic clock, flushing deterministically on
// count/bytes/age thresholds. On success, ownership moves into b and caller's msg is zeroed
// (making deferred msg.destroy() a safe no-op). On error, msg remains valid and caller-owned;
// under `.fail_fast`, pending and ready state are completely unchanged (see struct doc for `.block`).
pub fn (mut b AdaptiveBatcher) push(mut ctx bctx.Context, mut msg NormalizedMessage) !BatchPushResult {
	if b.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	if !msg.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid normalized message')
	}
	b.acquire_op(mut ctx)!
	defer {
		b.release_op()
	}
	now_ns := b.state.cfg.clock.now_ns()
	return b.push_locked(mut ctx, mut msg, now_ns, b.state.clock_domain_id)
}

// push_at accepts msg into b at explicit monotonic Instant now, enforcing clock domain
// identity and monotonic non-regression fail-closed. On success, caller's msg is zeroed;
// on error, msg remains valid and caller-owned (full rollback under `.fail_fast`).
pub fn (mut b AdaptiveBatcher) push_at(mut ctx bctx.Context, mut msg NormalizedMessage, now clock.Instant) !BatchPushResult {
	if b.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	if !msg.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid normalized message')
	}
	if !now.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid monotonic instant')
	}
	b.acquire_op(mut ctx)!
	defer {
		b.release_op()
	}
	return b.push_locked(mut ctx, mut msg, now.nanos(), now.domain_id())
}

fn (mut b AdaptiveBatcher) push_locked(mut ctx bctx.Context, mut msg NormalizedMessage, now_ns u64, now_dom u64) !BatchPushResult {
	mut st := b.state
	msg_bytes := msg.payload.len

	st.state_mtx.lock()
	if st.closed {
		st.state_mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'adaptive batcher is closed')
	}
	if now_dom != st.clock_domain_id {
		st.state_mtx.unlock()
		return errors.new_literal(err_clock_domain_mismatch, .invalid_input, 'monotonic clock domain mismatch')
	}
	if now_ns < st.last_now_ns {
		st.state_mtx.unlock()
		return errors.new_literal(err_clock_regression, .invalid_input, 'monotonic clock regression')
	}
	if msg_bytes > st.cfg.max_bytes {
		st.rejected_oversize = sat_add_u64(st.rejected_oversize, 1)
		st.state_mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'message payload exceeds batch max_bytes')
	}

	pending_len := st.pending.len()
	mut need_pre := false
	mut pre_reason := BatchFlushReason.none
	if pending_len > 0 {
		if now_ns - st.oldest_ns >= st.cfg.max_age_ns {
			need_pre = true
			pre_reason = .max_age
		} else if msg_bytes > st.cfg.max_bytes - st.pending_bytes {
			need_pre = true
			pre_reason = .size_bytes
		} else if pending_len >= st.target_items {
			need_pre = true
			pre_reason = .size_items
		}
	}

	after_count := if need_pre || pending_len == 0 { 1 } else { pending_len + 1 }
	after_bytes := if need_pre || pending_len == 0 {
		msg_bytes
	} else {
		st.pending_bytes + msg_bytes
	}
	target_after_pre := if need_pre {
		adapt_target_items(st.target_items, pre_reason, st.cfg)
	} else {
		st.target_items
	}
	mut need_post := false
	mut post_reason := BatchFlushReason.none
	if after_count >= target_after_pre {
		need_post = true
		post_reason = .size_items
	} else if after_bytes >= st.cfg.max_bytes {
		need_post = true
		post_reason = .size_bytes
	}

	// Reserve sequence headroom for all immediate flushes PLUS any pending batch left buffered
	// so an accepted message can never be stranded by next_batch_seq exhaustion.
	needed_flushes := (if need_pre { 1 } else { 0 }) + (if need_post { 1 } else { 0 })
	leaves_pending := !need_post
	seqs_required := u64(needed_flushes + if leaves_pending { 1 } else { 0 })
	if seqs_required > max_u64 - st.next_batch_seq {
		st.state_mtx.unlock()
		return errors.new_literal(err_overflow, .invalid_input, 'batch sequence overflow')
	}

	// Strict pre-flight capacity check under .fail_fast (monotonic lower bound while op_busy is held;
	// requires free_slots >= needed_flushes with zero partial-commit exceptions).
	if st.cfg.backpressure == .fail_fast && needed_flushes > 0 {
		ready_len := st.ready.len()
		free_slots := if ready_len >= st.cfg.max_ready_batches {
			0
		} else {
			st.cfg.max_ready_batches - ready_len
		}
		if free_slots < needed_flushes {
			st.rejected_backpressure = sat_add_u64(st.rejected_backpressure, 1)
			st.state_mtx.unlock()
			return errors.new_literal(err_backpressure_full, .limit_exceeded, 'batcher ready queue is full')
		}
	}

	// Case 1: pure buffer (neither pre-flush nor post-flush).
	if !need_pre && !need_post {
		if pending_len == 0 {
			st.oldest_ns = now_ns
		}
		st.pending.push(msg) or {
			errors.destroy_error(err)
			st.state_mtx.unlock()
			return errors.new_literal(err_invalid_input, .internal, 'failed to buffer pending message')
		}
		msg = NormalizedMessage{}
		st.pending_bytes = after_bytes
		st.last_now_ns = now_ns
		st.accepted_messages = sat_add_u64(st.accepted_messages, 1)
		cur_target := st.target_items
		st.state_mtx.unlock()
		return BatchPushResult{
			outcome:      .buffered
			last_reason:  .none
			target_items: cur_target
		}
	}

	// Case 2: single combined flush of [old_pending..., msg].
	if !need_pre && need_post {
		saved_oldest := st.oldest_ns
		saved_bytes := st.pending_bytes
		saved_last := st.last_now_ns
		batch_oldest := if pending_len == 0 { now_ns } else { saved_oldest }
		mut batch := move_pending_to_batch(mut st.pending, &msg, true, after_bytes, st.next_batch_seq,
			post_reason, batch_oldest, now_ns, st.clock_domain_id) or {
			st.state_mtx.unlock()
			return err
		}
		st.pending_bytes = 0
		st.oldest_ns = 0

		res := send_ready_locked(mut st, mut ctx, batch, pending_len) or {
			rollback_batch_to_pending(mut batch, mut st.pending, true)
			st.oldest_ns = saved_oldest
			st.pending_bytes = saved_bytes
			st.last_now_ns = saved_last
			if errors.code_of(err) == err_backpressure_full {
				st.rejected_backpressure = sat_add_u64(st.rejected_backpressure, 1)
			}
			st.state_mtx.unlock()
			return err
		}

		// Message ownership is committed; clear caller handle and commit stats under state_mtx.
		msg = NormalizedMessage{}
		mut evicted_items := 0
		mut ev_batch := MessageBatch{}
		has_ev := res.status == .dropped_oldest && res.has_evicted
		if has_ev {
			ev_batch = res.evicted
			evicted_items = ev_batch.len()
		}
		st.accepted_messages = sat_add_u64(st.accepted_messages, 1)
		out_kind, ev_cnt, drop_cnt := commit_flush_send_locked(mut st, res.status, after_count,
			after_bytes, evicted_items, post_reason, now_ns)
		cur_target := st.target_items
		st.state_mtx.unlock()

		if has_ev {
			ev_batch.destroy()
		} else if res.status == .dropped_newest {
			batch.destroy()
		}
		return BatchPushResult{
			outcome:         flush_to_push_outcome(out_kind)
			flushed_batches: 1
			evicted_batches: ev_cnt
			dropped_batches: drop_cnt
			last_reason:     post_reason
			target_items:    cur_target
		}
	}

	// Case 3 & 4: pre-flush existing pending [old_pending...], then buffer or post-flush [msg].
	// For Case 4, pre-allocate post_batch before touching st.pending so allocation errors are 100% atomic.
	mut post_batch := MessageBatch{}
	if need_post {
		post_batch = build_single_message_batch(&msg, msg_bytes, st.next_batch_seq + 1,
			post_reason, now_ns, st.clock_domain_id) or {
			st.state_mtx.unlock()
			return err
		}
	}

	saved_oldest := st.oldest_ns
	saved_bytes := st.pending_bytes
	saved_last := st.last_now_ns
	mut pre_batch := move_pending_to_batch(mut st.pending, unsafe { &NormalizedMessage(nil) },
		false, saved_bytes, st.next_batch_seq, pre_reason, saved_oldest, now_ns, st.clock_domain_id) or {
		discard_uncommitted_batch(mut post_batch)
		st.state_mtx.unlock()
		return err
	}
	st.pending_bytes = 0
	st.oldest_ns = 0

	pre_res := send_ready_locked(mut st, mut ctx, pre_batch, pending_len) or {
		rollback_batch_to_pending(mut pre_batch, mut st.pending, false)
		discard_uncommitted_batch(mut post_batch)
		st.oldest_ns = saved_oldest
		st.pending_bytes = saved_bytes
		st.last_now_ns = saved_last
		if errors.code_of(err) == err_backpressure_full {
			st.rejected_backpressure = sat_add_u64(st.rejected_backpressure, 1)
		}
		st.state_mtx.unlock()
		return err
	}

	mut pre_evicted_items := 0
	mut pre_ev_batch := MessageBatch{}
	pre_has_ev := pre_res.status == .dropped_oldest && pre_res.has_evicted
	if pre_has_ev {
		pre_ev_batch = pre_res.evicted
		pre_evicted_items = pre_ev_batch.len()
	}

	pre_out, pre_ev_cnt, pre_drop_cnt := commit_flush_send_locked(mut st, pre_res.status,
		pending_len, saved_bytes, pre_evicted_items, pre_reason, now_ns)

	if st.closed {
		discard_uncommitted_batch(mut post_batch)
		st.state_mtx.unlock()
		if pre_has_ev {
			pre_ev_batch.destroy()
		} else if pre_res.status == .dropped_newest {
			pre_batch.destroy()
		}
		return errors.new_literal(err_closed, .closed, 'adaptive batcher is closed')
	}

	// Case 3: buffer incoming msg into now-empty pending.
	if !need_post {
		st.pending.push(msg) or {
			errors.destroy_error(err)
			st.state_mtx.unlock()
			if pre_has_ev {
				pre_ev_batch.destroy()
			} else if pre_res.status == .dropped_newest {
				pre_batch.destroy()
			}
			return errors.new_literal(err_invalid_input, .internal, 'failed to buffer incoming message after pre-flush')
		}
		msg = NormalizedMessage{}
		st.oldest_ns = now_ns
		st.pending_bytes = msg_bytes
		st.accepted_messages = sat_add_u64(st.accepted_messages, 1)
		cur_target := st.target_items
		st.state_mtx.unlock()
		if pre_has_ev {
			pre_ev_batch.destroy()
		} else if pre_res.status == .dropped_newest {
			pre_batch.destroy()
		}
		return BatchPushResult{
			outcome:         flush_to_push_outcome(pre_out)
			flushed_batches: 1
			evicted_batches: pre_ev_cnt
			dropped_batches: pre_drop_cnt
			last_reason:     pre_reason
			target_items:    cur_target
		}
	}

	// Case 4: send pre-allocated post_batch ([msg]).
	// Release any dropped/evicted pre_batch outside state_mtx only after post_res completes or fails.
	post_res := send_ready_locked(mut st, mut ctx, post_batch, 0) or {
		discard_uncommitted_batch(mut post_batch)
		if errors.code_of(err) == err_backpressure_full {
			st.rejected_backpressure = sat_add_u64(st.rejected_backpressure, 1)
		}
		st.state_mtx.unlock()
		if pre_has_ev {
			pre_ev_batch.destroy()
		} else if pre_res.status == .dropped_newest {
			pre_batch.destroy()
		}
		return err
	}

	msg = NormalizedMessage{}
	mut post_evicted_items := 0
	mut post_ev_batch := MessageBatch{}
	post_has_ev := post_res.status == .dropped_oldest && post_res.has_evicted
	if post_has_ev {
		post_ev_batch = post_res.evicted
		post_evicted_items = post_ev_batch.len()
	}

	st.accepted_messages = sat_add_u64(st.accepted_messages, 1)
	post_out, post_ev_cnt, post_drop_cnt := commit_flush_send_locked(mut st, post_res.status,
		1, msg_bytes, post_evicted_items, post_reason, now_ns)
	cur_target := st.target_items
	st.state_mtx.unlock()

	if pre_has_ev {
		pre_ev_batch.destroy()
	} else if pre_res.status == .dropped_newest {
		pre_batch.destroy()
	}
	if post_has_ev {
		post_ev_batch.destroy()
	} else if post_res.status == .dropped_newest {
		post_batch.destroy()
	}

	total_ev := pre_ev_cnt + post_ev_cnt
	total_drop := pre_drop_cnt + post_drop_cnt
	combined := if total_drop > 0 {
		BatchPushOutcome.flushed_dropped_newest
	} else if total_ev > 0 {
		BatchPushOutcome.flushed_evicted_oldest
	} else {
		flush_to_push_outcome(post_out)
	}
	return BatchPushResult{
		outcome:         combined
		flushed_batches: 2
		evicted_batches: total_ev
		dropped_batches: total_drop
		last_reason:     post_reason
		target_items:    cur_target
	}
}

fn flush_to_push_outcome(o BatchFlushOutcome) BatchPushOutcome {
	return match o {
		.unset { .unset }
		.no_flush { .buffered }
		.flushed { .flushed }
		.flushed_evicted_oldest { .flushed_evicted_oldest }
		.flushed_dropped_newest { .flushed_dropped_newest }
	}
}

// poll_flush checks whether pending messages have reached max_age_ns on b's bound monotonic
// clock and flushes them with reason `.max_age` even without new arrivals.
pub fn (mut b AdaptiveBatcher) poll_flush(mut ctx bctx.Context) !BatchFlushResult {
	if b.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	b.acquire_op(mut ctx)!
	defer {
		b.release_op()
	}
	now_ns := b.state.cfg.clock.now_ns()
	return b.flush_pending_locked(mut ctx, now_ns, b.state.clock_domain_id, .max_age, true,
		false)
}

// poll_flush_at checks whether pending messages have reached max_age_ns at explicit Instant now
// and flushes them with reason `.max_age` without requiring new message arrivals.
pub fn (mut b AdaptiveBatcher) poll_flush_at(mut ctx bctx.Context, now clock.Instant) !BatchFlushResult {
	if b.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	if !now.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid monotonic instant')
	}
	b.acquire_op(mut ctx)!
	defer {
		b.release_op()
	}
	return b.flush_pending_locked(mut ctx, now.nanos(), now.domain_id(), .max_age, true, false)
}

// flush_now immediately flushes any pending messages with reason `.manual` using b's bound clock.
// Returns flushed == false (.no_flush) when pending is empty.
pub fn (mut b AdaptiveBatcher) flush_now(mut ctx bctx.Context) !BatchFlushResult {
	if b.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	b.acquire_op(mut ctx)!
	defer {
		b.release_op()
	}
	now_ns := b.state.cfg.clock.now_ns()
	return b.flush_pending_locked(mut ctx, now_ns, b.state.clock_domain_id, .manual, false,
		false)
}

// flush_now_at immediately flushes any pending messages with reason `.manual` at explicit Instant now.
pub fn (mut b AdaptiveBatcher) flush_now_at(mut ctx bctx.Context, now clock.Instant) !BatchFlushResult {
	if b.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	if !now.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid monotonic instant')
	}
	b.acquire_op(mut ctx)!
	defer {
		b.release_op()
	}
	return b.flush_pending_locked(mut ctx, now.nanos(), now.domain_id(), .manual, false, false)
}

// close_and_flush flushes any remaining pending messages with reason `.close`, marks the batcher
// closed, and closes the ready channel so consumers can drain every remaining MessageBatch in FIFO order.
// If flushing fails (e.g. `.fail_fast` queue full or canceled), pending is rolled back and b remains open.
pub fn (mut b AdaptiveBatcher) close_and_flush(mut ctx bctx.Context) !BatchFlushResult {
	if b.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	b.acquire_op(mut ctx)!
	defer {
		b.release_op()
	}
	now_ns := b.state.cfg.clock.now_ns()
	return b.flush_pending_locked(mut ctx, now_ns, b.state.clock_domain_id, .close, false, true)
}

// close_and_flush_at flushes remaining pending messages at explicit Instant now, then closes b.
pub fn (mut b AdaptiveBatcher) close_and_flush_at(mut ctx bctx.Context, now clock.Instant) !BatchFlushResult {
	if b.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	if !now.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid monotonic instant')
	}
	b.acquire_op(mut ctx)!
	defer {
		b.release_op()
	}
	return b.flush_pending_locked(mut ctx, now.nanos(), now.domain_id(), .close, false, true)
}

fn (mut b AdaptiveBatcher) flush_pending_locked(mut ctx bctx.Context, now_ns u64, now_dom u64, reason BatchFlushReason, age_only bool, close_after bool) !BatchFlushResult {
	mut st := b.state
	st.state_mtx.lock()
	if st.closed {
		st.state_mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'adaptive batcher is closed')
	}
	if now_dom != st.clock_domain_id {
		st.state_mtx.unlock()
		return errors.new_literal(err_clock_domain_mismatch, .invalid_input, 'monotonic clock domain mismatch')
	}
	if now_ns < st.last_now_ns {
		st.state_mtx.unlock()
		return errors.new_literal(err_clock_regression, .invalid_input, 'monotonic clock regression')
	}

	pending_len := st.pending.len()
	if pending_len == 0 || (age_only && now_ns - st.oldest_ns < st.cfg.max_age_ns) {
		st.last_now_ns = now_ns
		cur_target := st.target_items
		if close_after {
			st.closed = true
			st.ready.close()
			wake_all_op_waiters(mut st)
		}
		st.state_mtx.unlock()
		return BatchFlushResult{
			flushed:      false
			outcome:      .no_flush
			reason:       .none
			target_items: cur_target
		}
	}

	if st.next_batch_seq == max_u64 {
		st.state_mtx.unlock()
		return errors.new_literal(err_overflow, .invalid_input, 'batch sequence overflow')
	}

	saved_oldest := st.oldest_ns
	saved_bytes := st.pending_bytes
	saved_last := st.last_now_ns
	mut batch := move_pending_to_batch(mut st.pending, unsafe { &NormalizedMessage(nil) },
		false, saved_bytes, st.next_batch_seq, reason, saved_oldest, now_ns, st.clock_domain_id) or {
		st.state_mtx.unlock()
		return err
	}
	st.pending_bytes = 0
	st.oldest_ns = 0

	res := send_ready_locked(mut st, mut ctx, batch, pending_len) or {
		rollback_batch_to_pending(mut batch, mut st.pending, false)
		st.oldest_ns = saved_oldest
		st.pending_bytes = saved_bytes
		st.last_now_ns = saved_last
		if errors.code_of(err) == err_backpressure_full {
			st.rejected_backpressure = sat_add_u64(st.rejected_backpressure, 1)
		}
		st.state_mtx.unlock()
		return err
	}

	mut evicted_items := 0
	mut ev_batch := MessageBatch{}
	has_ev := res.status == .dropped_oldest && res.has_evicted
	if has_ev {
		ev_batch = res.evicted
		evicted_items = ev_batch.len()
	}

	out_kind, _, _ := commit_flush_send_locked(mut st, res.status, pending_len, saved_bytes,
		evicted_items, reason, now_ns)
	cur_target := st.target_items
	if close_after {
		st.closed = true
		st.ready.close()
		wake_all_op_waiters(mut st)
	}
	st.state_mtx.unlock()

	if has_ev {
		ev_batch.destroy()
	} else if res.status == .dropped_newest {
		batch.destroy()
	}
	return BatchFlushResult{
		flushed:       true
		outcome:       out_kind
		reason:        reason
		flushed_items: pending_len
		flushed_bytes: saved_bytes
		target_items:  cur_target
	}
}

// take_pending extracts any remaining pending messages directly as a MessageBatch after close()
// (for example, to recover rolled-back pending items after unblocking a `.block` producer via close()).
// Fails closed with err_invalid_input if b is not yet closed or a mutating operation is still active.
// Returns (MessageBatch{}, false) if pending is empty.
pub fn (mut b AdaptiveBatcher) take_pending() !(MessageBatch, bool) {
	if b.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	mut st := b.state
	st.state_mtx.lock()
	if !st.closed {
		st.state_mtx.unlock()
		return errors.new_literal(err_invalid_input, .invalid_input, 'take_pending requires a closed batcher')
	}
	if st.op_busy {
		st.state_mtx.unlock()
		return errors.new_literal(err_invalid_input, .conflict, 'cannot take_pending while an operation is active')
	}
	pending_len := st.pending.len()
	if pending_len == 0 {
		st.state_mtx.unlock()
		return MessageBatch{}, false
	}
	if st.next_batch_seq == max_u64 {
		st.state_mtx.unlock()
		return errors.new_literal(err_overflow, .invalid_input, 'batch sequence overflow')
	}
	saved_oldest := st.oldest_ns
	saved_bytes := st.pending_bytes
	flushed_ns := st.last_now_ns
	batch := move_pending_to_batch(mut st.pending, unsafe { &NormalizedMessage(nil) }, false,
		saved_bytes, st.next_batch_seq, .close, saved_oldest, flushed_ns, st.clock_domain_id) or {
		st.state_mtx.unlock()
		return err
	}
	st.pending_bytes = 0
	st.oldest_ns = 0
	st.next_batch_seq++
	st.flushed_batches = sat_add_u64(st.flushed_batches, 1)
	st.flushed_messages = sat_add_u64(st.flushed_messages, u64(pending_len))
	st.flushed_bytes = sat_add_u64(st.flushed_bytes, u64(saved_bytes))
	st.flushes_by_close = sat_add_u64(st.flushes_by_close, 1)
	st.delivered_batches = sat_add_u64(st.delivered_batches, 1)
	st.delivered_messages = sat_add_u64(st.delivered_messages, u64(pending_len))
	st.state_mtx.unlock()
	return batch, true
}

// try_receive_batch drains the next flushed MessageBatch in FIFO order without blocking.
// Returns (MessageBatch{}, false) when empty, or err_closed once closed and completely drained.
pub fn (mut b AdaptiveBatcher) try_receive_batch() !(MessageBatch, bool) {
	if b.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	mut st := b.state
	st.state_mtx.lock()
	r := st.ready.try_recv() or {
		st.state_mtx.unlock()
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == flow.err_closed {
			return errors.new_literal(err_closed, .closed, 'adaptive batcher is closed')
		}
		return errors.new_literal(err_uninitialized, .invalid_input, 'adaptive batcher channel uninitialized')
	}
	match r.status {
		.item {
			item_len := r.value.len()
			st.delivered_batches = sat_add_u64(st.delivered_batches, 1)
			st.delivered_messages = sat_add_u64(st.delivered_messages, u64(item_len))
			st.ready_messages -= item_len
			st.state_mtx.unlock()
			return r.value, true
		}
		.empty {
			st.state_mtx.unlock()
			return MessageBatch{}, false
		}
		.closed {
			st.state_mtx.unlock()
			return errors.new_literal(err_closed, .closed, 'adaptive batcher is closed')
		}
		.unset {
			st.state_mtx.unlock()
			return MessageBatch{}, false
		}
	}
}

// next_deadline_ns returns (oldest_ns + max_age_ns, true) when at least one message is pending,
// or (0, false) when pending is empty. Fails closed with err_overflow if oldest_ns + max_age_ns
// would overflow u64.
pub fn (mut b AdaptiveBatcher) next_deadline_ns() !(u64, bool) {
	if b.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	b.state.state_mtx.lock()
	if b.state.pending.is_empty() {
		b.state.state_mtx.unlock()
		return u64(0), false
	}
	oldest := b.state.oldest_ns
	max_age := b.state.cfg.max_age_ns
	b.state.state_mtx.unlock()
	if max_age > max_u64 - oldest {
		return errors.new_literal(err_overflow, .invalid_input, 'batch deadline overflows u64')
	}
	return oldest + max_age, true
}

// target_items returns the current adaptive item flush threshold (clamped in [min_items, max_items]).
pub fn (mut b AdaptiveBatcher) target_items() int {
	if b.state == unsafe { nil } {
		return 0
	}
	b.state.state_mtx.lock()
	t := b.state.target_items
	b.state.state_mtx.unlock()
	return t
}

// pending_len returns the number of messages currently buffered in the active pending batch.
pub fn (mut b AdaptiveBatcher) pending_len() int {
	if b.state == unsafe { nil } {
		return 0
	}
	b.state.state_mtx.lock()
	n := b.state.pending.len()
	b.state.state_mtx.unlock()
	return n
}

// pending_bytes returns the cumulative payload bytes currently buffered in the active pending batch.
pub fn (mut b AdaptiveBatcher) pending_bytes() int {
	if b.state == unsafe { nil } {
		return 0
	}
	b.state.state_mtx.lock()
	n := b.state.pending_bytes
	b.state.state_mtx.unlock()
	return n
}

// stats returns a snapshot of AdaptiveBatcher counters and queue depths.
// Snapshot is strictly atomic under all non-blocking policies and quiescent .block states;
// while a .block send is blocked waiting for ready capacity, inflight_messages accounts for
// already-accepted pending items in that send so the conservation equation remains exact.
pub fn (mut b AdaptiveBatcher) stats() BatchStats {
	if b.state == unsafe { nil } {
		return BatchStats{}
	}
	mut st := b.state
	st.state_mtx.lock()
	ready_msgs := if st.ready_messages > 0 { st.ready_messages } else { 0 }
	s := BatchStats{
		accepted_messages:       st.accepted_messages
		flushed_batches:         st.flushed_batches
		flushed_messages:        st.flushed_messages
		flushed_bytes:           st.flushed_bytes
		delivered_batches:       st.delivered_batches
		delivered_messages:      st.delivered_messages
		dropped_newest_batches:  st.dropped_newest_batches
		dropped_newest_messages: st.dropped_newest_messages
		evicted_oldest_batches:  st.evicted_oldest_batches
		evicted_oldest_messages: st.evicted_oldest_messages
		rejected_oversize:       st.rejected_oversize
		rejected_backpressure:   st.rejected_backpressure
		flushes_by_items:        st.flushes_by_items
		flushes_by_bytes:        st.flushes_by_bytes
		flushes_by_age:          st.flushes_by_age
		flushes_by_manual:       st.flushes_by_manual
		flushes_by_close:        st.flushes_by_close
		pending_items:           st.pending.len()
		pending_bytes:           st.pending_bytes
		inflight_messages:       st.inflight_accepted_items
		ready_batches:           st.ready.len()
		ready_messages:          ready_msgs
		target_items:            st.target_items
	}
	st.state_mtx.unlock()
	return s
}

// close atomically publishes the closed state, closes the ready channel, and wakes all
// blocked `.block` senders and op waiters idempotently. Existing flushed batches remain
// drainable in FIFO order via try_receive_batch(), and any remaining pending items can be
// recovered via take_pending() once active operations finish.
pub fn (mut b AdaptiveBatcher) close() {
	if b.state == unsafe { nil } {
		return
	}
	mut st := b.state
	st.state_mtx.lock()
	st.closed = true
	st.ready.close()
	wake_all_op_waiters(mut st)
	st.state_mtx.unlock()
}

// destroy closes b, drains and destroys every queued MessageBatch and pending NormalizedMessage,
// releases the backing flow.Batch and flow.Channel, and frees heap state idempotently under -gc none.
pub fn (mut b AdaptiveBatcher) destroy() {
	if b.state == unsafe { nil } {
		return
	}
	mut st := b.state
	b.state = unsafe { nil }

	st.state_mtx.lock()
	st.closed = true
	st.ready.close()
	wake_all_op_waiters(mut st)
	st.state_mtx.unlock()

	for {
		r := st.ready.try_recv() or {
			errors.destroy_error(err)
			break
		}
		if r.status == .item {
			mut mb := r.value
			mb.destroy()
		} else {
			break
		}
	}
	st.ready.destroy()

	pn := st.pending.len()
	for i := 0; i < pn; i++ {
		if mut m := st.pending.at(i) {
			m.destroy()
		} else {
			errors.destroy_error(err)
		}
	}
	st.pending.destroy()

	st.state_mtx.destroy()
	unsafe { free(st) }
}
