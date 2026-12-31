// Sliding-bitmap sequence deduplicator with bounded far-late exception tracking
// for monotonic and bounded-reorder u64 device sequence numbers.
//
// Preserves Spool's opaque string dedup_key unchanged; SeqDedupWindow is an
// additive, opt-in primitive for numeric per-device sequence streams.
module offline

import base.errors
import codec
import sync

// Additional stable error codes in iot.offline's 140700..140799 sub-block.
pub const err_epoch_mismatch = 140715
pub const err_buffer_too_small = 140716

// Bounds for SeqDedupConfig validation.
pub const min_seq_dedup_window_bits = 64
pub const max_seq_dedup_window_bits = 1_048_576
pub const max_seq_dedup_exceptions = 65_536

const seq_dedup_snap_version = u16(1)
const seq_dedup_snap_header_len = 96
const seq_dedup_snap_frame_overhead = 16

// SeqDedupOutcome classifies a u64 sequence number against a SeqDedupWindow.
// Zero value .unset fails closed.
pub enum SeqDedupOutcome {
	unset
	accepted
	duplicate
	too_old
}

// SeqDedupConfig configures an opt-in SeqDedupWindow.
// Zero value fails closed: window_bits must be a power of 2 in
// [min_seq_dedup_window_bits, max_seq_dedup_window_bits], and max_exceptions
// must lie in [0, max_seq_dedup_exceptions].
// max_late_span == 0 bounds late tracking strictly by max_exceptions;
// max_late_span > 0 additionally expires sequences older than window_floor - max_late_span.
pub struct SeqDedupConfig {
pub:
	window_bits    int
	max_exceptions int
	max_late_span  u64
	initial_epoch  u64
}

// validate verifies power-of-2 window_bits and bounded max_exceptions.
pub fn (c SeqDedupConfig) validate() ! {
	if c.window_bits < min_seq_dedup_window_bits || c.window_bits > max_seq_dedup_window_bits
		|| (c.window_bits & (c.window_bits - 1)) != 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'window_bits must be a power of 2 in [64, 1048576]')
	}
	if c.max_exceptions < 0 || c.max_exceptions > max_seq_dedup_exceptions {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_exceptions out of bounds')
	}
}

// SeqDedupResult is a 0-heap verdict returned by SeqDedupWindow check and peek operations.
pub struct SeqDedupResult {
pub:
	outcome       SeqDedupOutcome
	epoch         u64
	seq           u64
	highest_seq   u64
	window_floor  u64
	horizon_floor u64
}

// SeqDedupStats is a 0-heap descriptive snapshot of SeqDedupWindow state,
// confirmed prefix, counters, and allocated heap footprint.
pub struct SeqDedupStats {
pub:
	epoch                  u64
	has_seen               bool
	highest_seq            u64
	window_floor           u64
	horizon_floor          u64
	confirmed_prefix       u64
	has_confirmed_prefix   bool
	window_bits            int
	max_exceptions         int
	active_exceptions      int
	accepted_count         u64
	duplicate_count        u64
	too_old_count          u64
	far_late_accepted      u64
	exception_evictions    u64
	memory_footprint_bytes u64
}

struct SeqHoleNode {
mut:
	seq  u64
	prev i32
	next i32
}

struct SeqDedupWindowState {
mut:
	mtx                 sync.Mutex
	cfg                 SeqDedupConfig
	bit_mask            u64
	words               []u64
	exc_nodes           []SeqHoleNode
	exc_buckets         []i32
	exc_bucket_mask     u64
	exc_free_head       i32
	exc_head            i32
	exc_tail            i32
	exc_len             int
	epoch               u64
	has_seen            bool
	highest_seq         u64
	window_floor        u64
	horizon_floor       u64
	accepted_count      u64
	duplicate_count     u64
	too_old_count       u64
	far_late_accepted   u64
	exception_evictions u64
}

// SeqDedupWindow is a single-owner, heap-stable, mutex-protected sliding-bitmap
// sequence deduplicator with a fixed-capacity open-addressed exception table for
// far-late arrivals. Performs 0 heap allocations on the check/peek hot path.
// Call destroy() idempotently under -gc none.
pub struct SeqDedupWindow {
mut:
	state &SeqDedupWindowState = unsafe { nil }
}

@[inline]
fn seq_window_floor(highest_seq u64, window_bits u64) u64 {
	span := window_bits - 1
	return if highest_seq >= span { highest_seq - span } else { u64(0) }
}

@[inline]
fn seq_age_floor(window_floor u64, max_late_span u64) u64 {
	if max_late_span == 0 {
		return u64(0)
	}
	return if window_floor > max_late_span { window_floor - max_late_span } else { u64(0) }
}

@[inline]
fn sat_add_u64(a u64, b u64) u64 {
	if a > max_u64 - b {
		return max_u64
	}
	return a + b
}

@[inline]
fn seq_ctz64(v u64) u64 {
	// Caller guarantees v != 0. Binary search avoids fixed-array lookup promotions under -gc none.
	mut x := v
	mut n := u64(0)
	if (x & u64(0x00000000ffffffff)) == 0 {
		n += 32
		x >>= 32
	}
	if (x & u64(0x000000000000ffff)) == 0 {
		n += 16
		x >>= 16
	}
	if (x & u64(0x00000000000000ff)) == 0 {
		n += 8
		x >>= 8
	}
	if (x & u64(0x000000000000000f)) == 0 {
		n += 4
		x >>= 4
	}
	if (x & u64(0x0000000000000003)) == 0 {
		n += 2
		x >>= 2
	}
	if (x & u64(1)) == 0 {
		n += 1
	}
	return n
}

@[inline]
fn seq_popcnt64(v u64) u64 {
	mut x := v
	x = x - ((x >> 1) & u64(0x5555555555555555))
	x = (x & u64(0x3333333333333333)) + ((x >> 2) & u64(0x3333333333333333))
	x = (x + (x >> 4)) & u64(0x0f0f0f0f0f0f0f0f)
	x = x + (x >> 8)
	x = x + (x >> 16)
	x = x + (x >> 32)
	return x & u64(0x7f)
}

@[inline]
fn seq_hash_u64(seq u64) u64 {
	// Non-linear shift-xor-add avalanche (Wang/SplitMix-inspired) avoiding
	// GF(2) linearity and unsigned multiplication overflow diagnostics.
	mut x := seq ^ u64(0x9e3779b97f4a7c15)
	x = (~x) + (x << 21)
	x = x ^ (x >> 24)
	x = (x + (x << 3)) + (x << 8)
	x = x ^ (x >> 14)
	x = (x + (x << 2)) + (x << 4)
	x = x ^ (x >> 28)
	x = x + (x << 31)
	return x
}

fn next_pow2_ge(n int) int {
	mut p := 8
	for p < n {
		p <<= 1
	}
	return p
}

@[inline]
fn seq_bitmap_get(words []u64, bit_mask u64, seq u64) bool {
	slot := seq & bit_mask
	return ((words[int(slot >> 6)] >> (slot & 63)) & u64(1)) != 0
}

@[inline]
fn seq_bitmap_set(mut words []u64, bit_mask u64, seq u64) {
	slot := seq & bit_mask
	words[int(slot >> 6)] |= u64(1) << (slot & 63)
}

fn exc_find_bucket(st &SeqDedupWindowState, seq u64) int {
	if st.exc_len == 0 {
		return -1
	}
	mask := st.exc_bucket_mask
	mut pos := int(seq_hash_u64(seq) & mask)
	for {
		nidx := st.exc_buckets[pos]
		if nidx < 0 {
			return -1
		}
		if st.exc_nodes[nidx].seq == seq {
			return pos
		}
		pos = int((u64(pos) + 1) & mask)
	}
	return -1
}

fn exc_insert_tail(mut st SeqDedupWindowState, seq u64) {
	nidx := st.exc_free_head
	st.exc_free_head = st.exc_nodes[nidx].next
	st.exc_nodes[nidx] = SeqHoleNode{
		seq:  seq
		prev: st.exc_tail
		next: i32(-1)
	}
	if st.exc_tail >= 0 {
		st.exc_nodes[st.exc_tail].next = nidx
	} else {
		st.exc_head = nidx
	}
	st.exc_tail = nidx
	st.exc_len++

	mask := st.exc_bucket_mask
	mut pos := int(seq_hash_u64(seq) & mask)
	for st.exc_buckets[pos] >= 0 {
		pos = int((u64(pos) + 1) & mask)
	}
	st.exc_buckets[pos] = nidx
}

fn exc_delete_at_bucket(mut st SeqDedupWindowState, bucket_pos int) {
	nidx := st.exc_buckets[bucket_pos]
	node := st.exc_nodes[nidx]
	if node.prev >= 0 {
		st.exc_nodes[node.prev].next = node.next
	} else {
		st.exc_head = node.next
	}
	if node.next >= 0 {
		st.exc_nodes[node.next].prev = node.prev
	} else {
		st.exc_tail = node.prev
	}
	st.exc_nodes[nidx] = SeqHoleNode{
		seq:  0
		prev: i32(-1)
		next: st.exc_free_head
	}
	st.exc_free_head = nidx
	st.exc_len--

	// Backward-shift deletion preserves probe invariants with zero tombstones.
	mask := st.exc_bucket_mask
	mut hole := bucket_pos
	mut cur := int((u64(hole) + 1) & mask)
	for {
		cidx := st.exc_buckets[cur]
		if cidx < 0 {
			st.exc_buckets[hole] = i32(-1)
			break
		}
		home := int(seq_hash_u64(st.exc_nodes[cidx].seq) & mask)
		dist_home := (u64(cur) - u64(home)) & mask
		dist_hole := (u64(cur) - u64(hole)) & mask
		if dist_home >= dist_hole {
			st.exc_buckets[hole] = cidx
			hole = cur
		}
		cur = int((u64(cur) + 1) & mask)
	}
}

fn exc_pop_oldest(mut st SeqDedupWindowState) u64 {
	hidx := st.exc_head
	h_seq := st.exc_nodes[hidx].seq
	bpos := exc_find_bucket(st, h_seq)
	exc_delete_at_bucket(mut st, bpos)
	return h_seq
}

fn exc_reset(mut st SeqDedupWindowState) {
	for i := 0; i < st.exc_buckets.len; i++ {
		st.exc_buckets[i] = i32(-1)
	}
	for i := 0; i < st.exc_nodes.len; i++ {
		nxt := if i + 1 < st.exc_nodes.len { i32(i + 1) } else { i32(-1) }
		st.exc_nodes[i] = SeqHoleNode{
			seq:  0
			prev: i32(-1)
			next: nxt
		}
	}
	st.exc_free_head = if st.exc_nodes.len > 0 { i32(0) } else { i32(-1) }
	st.exc_head = i32(-1)
	st.exc_tail = i32(-1)
	st.exc_len = 0
}

fn exc_expire_below(mut st SeqDedupWindowState, min_floor u64) {
	if min_floor <= st.horizon_floor {
		return
	}
	for st.exc_len > 0 {
		oldest := st.exc_nodes[st.exc_head].seq
		if oldest >= min_floor {
			break
		}
		_ = exc_pop_oldest(mut st)
		st.exception_evictions = sat_add_u64(st.exception_evictions, 1)
	}
	st.horizon_floor = min_floor
}

fn record_hole_locked(mut st SeqDedupWindowState, seq u64) {
	if st.cfg.max_exceptions == 0 {
		st.exception_evictions = sat_add_u64(st.exception_evictions, 1)
		if seq + 1 > st.horizon_floor {
			st.horizon_floor = seq + 1
		}
		return
	}
	if st.exc_len >= st.cfg.max_exceptions {
		evicted := exc_pop_oldest(mut st)
		st.exception_evictions = sat_add_u64(st.exception_evictions, 1)
		if evicted + 1 > st.horizon_floor {
			st.horizon_floor = evicted + 1
		}
	}
	exc_insert_tail(mut st, seq)
}

fn count_unseen_in_bitmap_range(st &SeqDedupWindowState, bm_start u64, bm_end u64) u64 {
	mut total := u64(0)
	mut x := bm_start
	for x < bm_end {
		slot := x & st.bit_mask
		widx := int(slot >> 6)
		bit_off := slot & 63
		rem := bm_end - x
		avail := u64(64) - bit_off
		take := if rem < avail { rem } else { avail }
		word := st.words[widx]
		if bit_off == 0 && take == 64 {
			inv := ~word
			if inv != 0 {
				total += seq_popcnt64(inv)
			}
			x += 64
		} else {
			sub_mask := ((u64(1) << take) - u64(1)) << bit_off
			inv := (~word) & sub_mask
			if inv != 0 {
				total += seq_popcnt64(inv)
			}
			x += take
		}
	}
	return total
}

fn harvest_bitmap_holes_locked(mut st SeqDedupWindowState, bm_start u64, bm_end u64) {
	mut x := bm_start
	for x < bm_end {
		slot := x & st.bit_mask
		widx := int(slot >> 6)
		bit_off := slot & 63
		rem := bm_end - x
		avail := u64(64) - bit_off
		take := if rem < avail { rem } else { avail }
		word := st.words[widx]
		if bit_off == 0 && take == 64 {
			inv := ~word
			if inv != 0 {
				mut m := inv
				for m != 0 {
					tz := seq_ctz64(m)
					record_hole_locked(mut st, x + tz)
					m &= m - 1
				}
			}
			x += 64
		} else {
			sub_mask := ((u64(1) << take) - u64(1)) << bit_off
			inv := (~word) & sub_mask
			if inv != 0 {
				mut m := inv
				for m != 0 {
					tz := seq_ctz64(m)
					record_hole_locked(mut st, x + (tz - bit_off))
					m &= m - 1
				}
			}
			x += take
		}
	}
}

fn clear_bitmap_span_locked(mut st SeqDedupWindowState, start_seq u64, count u64) {
	w := u64(st.cfg.window_bits)
	if count >= w {
		for i := 0; i < st.words.len; i++ {
			st.words[i] = 0
		}
		return
	}
	mut pos := start_seq & st.bit_mask
	mut rem := count
	for rem > 0 {
		widx := int(pos >> 6)
		bit_off := pos & 63
		avail := u64(64) - bit_off
		if bit_off == 0 && rem >= 64 {
			st.words[widx] = 0
			pos = (pos + 64) & st.bit_mask
			rem -= 64
		} else {
			take := if rem < avail { rem } else { avail }
			clear_mask := ((u64(1) << take) - u64(1)) << bit_off
			st.words[widx] &= ~clear_mask
			pos = (pos + take) & st.bit_mask
			rem -= take
		}
	}
}

fn advance_window_slow_locked(mut st SeqDedupWindowState, new_hi u64) {
	w := u64(st.cfg.window_bits)
	old_hi := st.highest_seq
	old_wf := st.window_floor
	prev_hf := st.horizon_floor
	new_wf := seq_window_floor(new_hi, w)
	delta := new_hi - old_hi

	// Step 1: apply age horizon cutoff before harvesting leaving bitmap slots.
	if st.cfg.max_late_span > 0 {
		exc_expire_below(mut st, seq_age_floor(new_wf, st.cfg.max_late_span))
	}

	// Step 2: harvest any unseen sequences falling out of [old_wf, new_wf) BEFORE clearing words.
	if new_wf > old_wf {
		e_cap := u64(st.cfg.max_exceptions)
		gap_start := old_hi + 1
		if new_wf > gap_start && (new_wf - gap_start) > e_cap {
			// Strictly more than e_cap guaranteed-unseen numbers lie in [gap_start, new_wf).
			// The last evicted unseen sequence is at least new_wf - e_cap - 1 >= gap_start.
			cut := new_wf - e_cap
			bm_start := if old_wf > prev_hf { old_wf } else { prev_hf }
			mut bm_unseen := u64(0)
			if bm_start < gap_start {
				bm_unseen = count_unseen_in_bitmap_range(st, bm_start, gap_start)
			}
			// Clamp effective_cut with existing age-based horizon_floor.
			effective_cut := if cut > st.horizon_floor { cut } else { st.horizon_floor }
			gap_count_start := if gap_start > prev_hf { gap_start } else { prev_hf }
			gap_evicted := if effective_cut > gap_count_start {
				effective_cut - gap_count_start
			} else {
				u64(0)
			}
			st.exception_evictions = sat_add_u64(st.exception_evictions, u64(st.exc_len))
			st.exception_evictions = sat_add_u64(st.exception_evictions, bm_unseen)
			st.exception_evictions = sat_add_u64(st.exception_evictions, gap_evicted)
			if st.exc_len > 0 {
				exc_reset(mut st)
			}
			st.horizon_floor = effective_cut
			for x := effective_cut; x < new_wf; x++ {
				exc_insert_tail(mut st, x)
			}
		} else {
			bm_end := if new_wf <= gap_start { new_wf } else { gap_start }
			// Count any unseen bitmap bits already expired by Step 1 age_floor.
			exp_bm_start := if old_wf > prev_hf { old_wf } else { prev_hf }
			exp_bm_end := if st.horizon_floor < bm_end { st.horizon_floor } else { bm_end }
			if exp_bm_start < exp_bm_end {
				st.exception_evictions = sat_add_u64(st.exception_evictions, count_unseen_in_bitmap_range(st,
					exp_bm_start, exp_bm_end))
			}
			bm_start := if old_wf > st.horizon_floor { old_wf } else { st.horizon_floor }
			if bm_start < bm_end {
				harvest_bitmap_holes_locked(mut st, bm_start, bm_end)
			}
			if new_wf > gap_start {
				exp_g_start := if gap_start > prev_hf { gap_start } else { prev_hf }
				exp_g_end := if st.horizon_floor < new_wf { st.horizon_floor } else { new_wf }
				if exp_g_start < exp_g_end {
					st.exception_evictions = sat_add_u64(st.exception_evictions, exp_g_end - exp_g_start)
				}
				g_start := if gap_start > st.horizon_floor { gap_start } else { st.horizon_floor }
				for x := g_start; x < new_wf; x++ {
					record_hole_locked(mut st, x)
				}
			}
		}
	}

	// Step 3: clear newly exposed bitmap slots (old_hi + 1 .. new_hi - 1) and set new_hi.
	if delta >= w {
		for i := 0; i < st.words.len; i++ {
			st.words[i] = 0
		}
	} else {
		clear_bitmap_span_locked(mut st, old_hi + 1, delta - 1)
	}
	seq_bitmap_set(mut st.words, st.bit_mask, new_hi)
	st.highest_seq = new_hi
	st.window_floor = new_wf
}

@[inline]
fn check_outcome_locked(mut st SeqDedupWindowState, seq u64) SeqDedupOutcome {
	if !st.has_seen {
		wf := seq_window_floor(seq, u64(st.cfg.window_bits))
		st.has_seen = true
		st.highest_seq = seq
		st.window_floor = wf
		st.horizon_floor = wf
		seq_bitmap_set(mut st.words, st.bit_mask, seq)
		st.accepted_count = sat_add_u64(st.accepted_count, 1)
		return .accepted
	}

	hi := st.highest_seq
	if seq > hi {
		if seq - hi == 1 {
			// Hot path: +1 in-order advance (0 loops, 0 hash lookups, 0 allocs).
			slot := seq & st.bit_mask
			widx := int(slot >> 6)
			bmask := u64(1) << (slot & 63)
			if seq >= u64(st.cfg.window_bits) {
				evicted := st.window_floor
				was_seen := (st.words[widx] & bmask) != 0
				st.words[widx] |= bmask
				new_wf := evicted + 1
				st.highest_seq = seq
				st.window_floor = new_wf
				if !was_seen && evicted >= st.horizon_floor {
					record_hole_locked(mut st, evicted)
				}
				if st.cfg.max_late_span > 0 {
					exc_expire_below(mut st, seq_age_floor(new_wf, st.cfg.max_late_span))
				}
			} else {
				st.words[widx] |= bmask
				st.highest_seq = seq
			}
		} else {
			advance_window_slow_locked(mut st, seq)
		}
		st.accepted_count = sat_add_u64(st.accepted_count, 1)
		return .accepted
	}

	wf := st.window_floor
	if seq >= wf {
		slot := seq & st.bit_mask
		widx := int(slot >> 6)
		bmask := u64(1) << (slot & 63)
		if (st.words[widx] & bmask) != 0 {
			st.duplicate_count = sat_add_u64(st.duplicate_count, 1)
			return .duplicate
		}
		st.words[widx] |= bmask
		st.accepted_count = sat_add_u64(st.accepted_count, 1)
		return .accepted
	}

	if seq < st.horizon_floor {
		st.too_old_count = sat_add_u64(st.too_old_count, 1)
		return .too_old
	}

	// Far-late arrival in [horizon_floor, window_floor).
	bpos := exc_find_bucket(st, seq)
	if bpos >= 0 {
		exc_delete_at_bucket(mut st, bpos)
		st.accepted_count = sat_add_u64(st.accepted_count, 1)
		st.far_late_accepted = sat_add_u64(st.far_late_accepted, 1)
		return .accepted
	}
	st.duplicate_count = sat_add_u64(st.duplicate_count, 1)
	return .duplicate
}

@[inline]
fn check_locked(mut st SeqDedupWindowState, seq u64) SeqDedupResult {
	out := check_outcome_locked(mut st, seq)
	return SeqDedupResult{
		outcome:       out
		epoch:         st.epoch
		seq:           seq
		highest_seq:   st.highest_seq
		window_floor:  st.window_floor
		horizon_floor: st.horizon_floor
	}
}

fn peek_locked(st &SeqDedupWindowState, seq u64) SeqDedupResult {
	if !st.has_seen {
		return SeqDedupResult{
			outcome:       .accepted
			epoch:         st.epoch
			seq:           seq
			highest_seq:   0
			window_floor:  0
			horizon_floor: 0
		}
	}
	wf := st.window_floor
	mut out := SeqDedupOutcome.unset
	if seq > st.highest_seq {
		out = .accepted
	} else if seq >= wf {
		out = if seq_bitmap_get(st.words, st.bit_mask, seq) {
			SeqDedupOutcome.duplicate
		} else {
			SeqDedupOutcome.accepted
		}
	} else if seq < st.horizon_floor {
		out = .too_old
	} else {
		out = if exc_find_bucket(st, seq) >= 0 {
			SeqDedupOutcome.accepted
		} else {
			SeqDedupOutcome.duplicate
		}
	}
	return SeqDedupResult{
		outcome:       out
		epoch:         st.epoch
		seq:           seq
		highest_seq:   st.highest_seq
		window_floor:  wf
		horizon_floor: st.horizon_floor
	}
}

fn compute_confirmed_prefix_locked(st &SeqDedupWindowState) (u64, bool) {
	if !st.has_seen {
		return u64(0), false
	}
	if st.exc_len > 0 {
		min_hole := st.exc_nodes[st.exc_head].seq
		if min_hole == st.horizon_floor {
			return u64(0), false
		}
		return min_hole - 1, true
	}
	mut x := st.window_floor
	for {
		slot := x & st.bit_mask
		widx := int(slot >> 6)
		bit_off := slot & 63
		// Remaining elements in closed interval [x, highest_seq] is (highest_seq - x) + 1.
		dist := st.highest_seq - x
		avail := u64(64) - bit_off
		word := st.words[widx]
		if bit_off == 0 && dist >= 63 {
			inv := ~word
			if inv != 0 {
				first_zero := x + seq_ctz64(inv)
				if first_zero == st.horizon_floor {
					return u64(0), false
				}
				return first_zero - 1, true
			}
			if dist == 63 {
				return st.highest_seq, true
			}
			x += 64
		} else {
			take := if dist + 1 < avail { dist + 1 } else { avail }
			// take is in [1..63] whenever bit_off > 0 or dist < 63.
			sub_mask := ((u64(1) << take) - u64(1)) << bit_off
			inv := (~word) & sub_mask
			if inv != 0 {
				first_zero := x + (seq_ctz64(inv) - bit_off)
				if first_zero == st.horizon_floor {
					return u64(0), false
				}
				return first_zero - 1, true
			}
			if dist + 1 <= avail {
				return st.highest_seq, true
			}
			x += take
		}
	}
	return st.highest_seq, true
}

fn memory_footprint_locked(st &SeqDedupWindowState) u64 {
	words_bytes := u64(st.words.cap) << 3
	nodes_bytes := u64(st.exc_nodes.cap) << 4
	buckets_bytes := u64(st.exc_buckets.cap) << 2
	return u64(sizeof(SeqDedupWindowState)) + words_bytes + nodes_bytes + buckets_bytes
}

fn check_seq_dedup_open(w &SeqDedupWindow) !&SeqDedupWindowState {
	if w.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'seq dedup window is uninitialized')
	}
	return w.state
}

fn free_seq_dedup_state(mut st SeqDedupWindowState) {
	if st.words.cap > 0 {
		unsafe { st.words.free() }
	}
	st.words = []u64{}
	if st.exc_nodes.cap > 0 {
		unsafe { st.exc_nodes.free() }
	}
	st.exc_nodes = []SeqHoleNode{}
	if st.exc_buckets.cap > 0 {
		unsafe { st.exc_buckets.free() }
	}
	st.exc_buckets = []i32{}
}

// new_seq_dedup_window creates an empty SeqDedupWindow with preallocated
// power-of-2 bitmap and bounded open-addressed exception table (0 hot-path allocs).
pub fn new_seq_dedup_window(cfg SeqDedupConfig) !SeqDedupWindow {
	cfg.validate()!
	word_count := cfg.window_bits >> 6
	mut words := []u64{len: word_count, cap: word_count}
	mut exc_nodes := []SeqHoleNode{}
	mut exc_buckets := []i32{}
	mut exc_bucket_mask := u64(0)
	mut exc_free_head := i32(-1)
	if cfg.max_exceptions > 0 {
		exc_nodes = []SeqHoleNode{len: cfg.max_exceptions, cap: cfg.max_exceptions}
		for i := 0; i < cfg.max_exceptions; i++ {
			nxt := if i + 1 < cfg.max_exceptions { i32(i + 1) } else { i32(-1) }
			exc_nodes[i] = SeqHoleNode{
				seq:  0
				prev: i32(-1)
				next: nxt
			}
		}
		exc_free_head = i32(0)
		bcap := next_pow2_ge(cfg.max_exceptions << 1)
		exc_buckets = []i32{len: bcap, cap: bcap, init: i32(-1)}
		exc_bucket_mask = u64(bcap - 1)
	}
	mut st := &SeqDedupWindowState{
		cfg:             cfg
		bit_mask:        u64(cfg.window_bits - 1)
		words:           words
		exc_nodes:       exc_nodes
		exc_buckets:     exc_buckets
		exc_bucket_mask: exc_bucket_mask
		exc_free_head:   exc_free_head
		exc_head:        i32(-1)
		exc_tail:        i32(-1)
		exc_len:         0
		epoch:           cfg.initial_epoch
	}
	st.mtx.init()
	return SeqDedupWindow{
		state: st
	}
}

// check evaluates and records seq in w's current epoch, returning .accepted,
// .duplicate, or fail-closed .too_old with 0 heap allocations.
pub fn (mut w SeqDedupWindow) check(seq u64) !SeqDedupResult {
	mut st := check_seq_dedup_open(w)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	return check_locked(mut st, seq)
}

// check_epoch validates epoch against w's current epoch and evaluates seq:
// epoch < current classifies as .too_old (leaving bitmap, exceptions, and
// highest_seq unchanged while incrementing lifetime too_old_count), epoch > current
// fails closed with err_epoch_mismatch (callers must verify and call advance_epoch),
// and epoch == current executes the zero-alloc check path.
pub fn (mut w SeqDedupWindow) check_epoch(epoch u64, seq u64) !SeqDedupResult {
	mut st := check_seq_dedup_open(w)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if epoch < st.epoch {
		st.too_old_count = sat_add_u64(st.too_old_count, 1)
		return SeqDedupResult{
			outcome:       .too_old
			epoch:         st.epoch
			seq:           seq
			highest_seq:   st.highest_seq
			window_floor:  st.window_floor
			horizon_floor: st.horizon_floor
		}
	}
	if epoch > st.epoch {
		return errors.new_literal(err_epoch_mismatch, .conflict, 'sequence epoch exceeds active window epoch')
	}
	return check_locked(mut st, seq)
}

// check_batch_into evaluates all sequence numbers in seqs under a single lock
// acquisition and writes each verdict into dst[0..seqs.len]. Fails atomically
// with err_buffer_too_small without mutating dst or w if dst.len < seqs.len.
pub fn (mut w SeqDedupWindow) check_batch_into(seqs []u64, mut dst []SeqDedupOutcome) !int {
	mut st := check_seq_dedup_open(w)!
	if dst.len < seqs.len {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination outcome buffer too small')
	}
	if seqs.len == 0 {
		return 0
	}
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	for i := 0; i < seqs.len; i++ {
		dst[i] = check_outcome_locked(mut st, seqs[i])
	}
	return seqs.len
}

// peek classifies seq in w's current epoch without mutating bitmap, exceptions, or counters.
pub fn (mut w SeqDedupWindow) peek(seq u64) !SeqDedupResult {
	mut st := check_seq_dedup_open(w)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	return peek_locked(st, seq)
}

// peek_epoch classifies (epoch, seq) without mutating w.
// Rejects epoch > current with err_epoch_mismatch and classifies epoch < current as .too_old.
pub fn (mut w SeqDedupWindow) peek_epoch(epoch u64, seq u64) !SeqDedupResult {
	mut st := check_seq_dedup_open(w)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if epoch < st.epoch {
		return SeqDedupResult{
			outcome:       .too_old
			epoch:         st.epoch
			seq:           seq
			highest_seq:   st.highest_seq
			window_floor:  st.window_floor
			horizon_floor: st.horizon_floor
		}
	}
	if epoch > st.epoch {
		return errors.new_literal(err_epoch_mismatch, .conflict, 'sequence epoch exceeds active window epoch')
	}
	return peek_locked(st, seq)
}

// advance_epoch transitions w to strictly higher new_epoch, clearing sequence
// state (bitmap, exceptions, has_seen, highest_seq, window_floor, horizon_floor)
// for the new device counter lifecycle (e.g. post-reboot or u64 counter wrap)
// while preserving cumulative lifetime statistics counters. Fails closed with
// err_epoch_mismatch if new_epoch <= current epoch.
pub fn (mut w SeqDedupWindow) advance_epoch(new_epoch u64) ! {
	mut st := check_seq_dedup_open(w)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if new_epoch <= st.epoch {
		return errors.new_literal(err_epoch_mismatch, .conflict, 'new_epoch must be strictly greater than current epoch')
	}
	for i := 0; i < st.words.len; i++ {
		st.words[i] = 0
	}
	if st.exc_len > 0 {
		exc_reset(mut st)
	}
	st.epoch = new_epoch
	st.has_seen = false
	st.highest_seq = 0
	st.window_floor = 0
	st.horizon_floor = 0
}

// stats returns a 0-heap descriptive snapshot of w's state, confirmed prefix, and counters.
pub fn (mut w SeqDedupWindow) stats() SeqDedupStats {
	if w.state == unsafe { nil } {
		return SeqDedupStats{}
	}
	mut st := w.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	cp, has_cp := compute_confirmed_prefix_locked(st)
	return SeqDedupStats{
		epoch:                  st.epoch
		has_seen:               st.has_seen
		highest_seq:            st.highest_seq
		window_floor:           st.window_floor
		horizon_floor:          st.horizon_floor
		confirmed_prefix:       cp
		has_confirmed_prefix:   has_cp
		window_bits:            st.cfg.window_bits
		max_exceptions:         st.cfg.max_exceptions
		active_exceptions:      st.exc_len
		accepted_count:         st.accepted_count
		duplicate_count:        st.duplicate_count
		too_old_count:          st.too_old_count
		far_late_accepted:      st.far_late_accepted
		exception_evictions:    st.exception_evictions
		memory_footprint_bytes: memory_footprint_locked(st)
	}
}

// memory_footprint_bytes returns the logical retained storage footprint in bytes
// of w's heap state, bitmap words, and fixed-capacity exception table (excluding
// V runtime array headers and OS allocator metadata).
pub fn (mut w SeqDedupWindow) memory_footprint_bytes() u64 {
	if w.state == unsafe { nil } {
		return 0
	}
	mut st := w.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	return memory_footprint_locked(st)
}

fn snapshot_payload_len_for(word_count int, active_exc int) int {
	return seq_dedup_snap_header_len + (word_count << 3) + (active_exc << 3)
}

// snapshot_encoded_len returns the exact byte length needed by encode_snapshot_into
// for w's current state.
pub fn (mut w SeqDedupWindow) snapshot_encoded_len() !int {
	mut st := check_seq_dedup_open(w)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	return snapshot_payload_len_for(st.words.len, st.exc_len) + seq_dedup_snap_frame_overhead
}

fn put_u32_le_buf(mut dst []u8, off int, v u32) {
	dst[off] = u8(v & 0xff)
	dst[off + 1] = u8((v >> 8) & 0xff)
	dst[off + 2] = u8((v >> 16) & 0xff)
	dst[off + 3] = u8((v >> 24) & 0xff)
}

fn get_u16_le_buf(src []u8, off int) u16 {
	return u16(src[off]) | (u16(src[off + 1]) << 8)
}

fn get_u64_le_buf(src []u8, off int) u64 {
	mut out := u64(0)
	for i := 0; i < 8; i++ {
		out |= u64(src[off + i]) << u64(i * 8)
	}
	return out
}

// encode_snapshot_into writes a versioned, CRC32C-verified binary snapshot of w
// into dst. Leaves dst completely untouched on error (including err_buffer_too_small).
pub fn (mut w SeqDedupWindow) encode_snapshot_into(mut dst []u8) !int {
	mut st := check_seq_dedup_open(w)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	payload_len := snapshot_payload_len_for(st.words.len, st.exc_len)
	needed := payload_len + seq_dedup_snap_frame_overhead
	if dst.len < needed {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'snapshot destination buffer too small')
	}
	// vlint:allow(mem-into-direct-alloc): The frame codec requires a disjoint variable-length payload and rejects overlap; stage before touching dst.
	mut payload := []u8{len: payload_len, cap: payload_len}
	defer {
		unsafe { payload.free() }
	}
	payload[0] = `S`
	payload[1] = `D`
	payload[2] = `W`
	payload[3] = `1`
	put_u16_le(mut payload, 4, seq_dedup_snap_version)
	payload[6] = if st.has_seen { u8(1) } else { u8(0) }
	payload[7] = 0
	put_u32_le_buf(mut payload, 8, u32(st.cfg.window_bits))
	put_u32_le_buf(mut payload, 12, u32(st.cfg.max_exceptions))
	put_u64_le(mut payload, 16, st.cfg.max_late_span)
	put_u64_le(mut payload, 24, st.epoch)
	put_u64_le(mut payload, 32, st.highest_seq)
	put_u64_le(mut payload, 40, st.horizon_floor)
	put_u64_le(mut payload, 48, st.accepted_count)
	put_u64_le(mut payload, 56, st.duplicate_count)
	put_u64_le(mut payload, 64, st.too_old_count)
	put_u64_le(mut payload, 72, st.far_late_accepted)
	put_u64_le(mut payload, 80, st.exception_evictions)
	put_u32_le_buf(mut payload, 88, u32(st.exc_len))
	put_u32_le_buf(mut payload, 92, u32(st.words.len))
	mut off := seq_dedup_snap_header_len
	for i := 0; i < st.words.len; i++ {
		put_u64_le(mut payload, off, st.words[i])
		off += 8
	}
	mut cur := st.exc_head
	for cur >= 0 {
		put_u64_le(mut payload, off, st.exc_nodes[cur].seq)
		off += 8
		cur = st.exc_nodes[cur].next
	}
	lim := offline_codec_limits(u64(needed) + 64)
	n := codec.encode_frame_into(mut dst, payload, .crc32c, lim) or {
		errors.destroy_error(err)
		return errors.new_literal(err_io_failed, .unavailable, 'failed to encode seq dedup snapshot frame')
	}
	if n != needed {
		return errors.new_literal(err_corrupt, .corrupt, 'unexpected seq dedup snapshot frame length')
	}
	return n
}

// decode_seq_dedup_window verifies CRC32C framing, header bounds, bitmap consistency,
// and strictly sorted exception ranges, restoring an owned SeqDedupWindow or failing
// closed with err_corrupt.
pub fn decode_seq_dedup_window(src []u8) !SeqDedupWindow {
	if src.len < seq_dedup_snap_header_len + seq_dedup_snap_frame_overhead {
		return errors.new_literal(err_corrupt, .corrupt, 'seq dedup snapshot too short')
	}
	max_snap := u64(seq_dedup_snap_header_len + seq_dedup_snap_frame_overhead +
		((max_seq_dedup_window_bits >> 6) << 3) + (max_seq_dedup_exceptions << 3))
	if u64(src.len) > max_snap {
		return errors.new_literal(err_corrupt, .corrupt, 'seq dedup snapshot exceeds maximum frame size')
	}
	lim := offline_codec_limits(max_snap + 64)
	fv, consumed := codec.decode_frame(src, .crc32c, lim) or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt seq dedup snapshot frame')
	}
	if !fv.checksum_verified || consumed != src.len || fv.payload.len < seq_dedup_snap_header_len {
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt seq dedup snapshot length or trailing bytes')
	}
	p := fv.payload
	if p[0] != `S` || p[1] != `D` || p[2] != `W` || p[3] != `1` {
		return errors.new_literal(err_corrupt, .corrupt, 'invalid seq dedup snapshot magic')
	}
	ver := get_u16_le_buf(p, 4)
	if ver != seq_dedup_snap_version {
		return errors.new_literal(err_corrupt, .corrupt, 'unsupported seq dedup snapshot version')
	}
	flags := p[6]
	if (flags & ~u8(1)) != 0 || p[7] != 0 {
		return errors.new_literal(err_corrupt, .corrupt, 'invalid seq dedup snapshot flags')
	}
	has_seen := (flags & u8(1)) != 0
	wbits_u32 := get_u32_le(p, 8)
	mexc_u32 := get_u32_le(p, 12)
	if wbits_u32 > u32(max_seq_dedup_window_bits) || mexc_u32 > u32(max_seq_dedup_exceptions) {
		return errors.new_literal(err_corrupt, .corrupt, 'seq dedup snapshot config out of bounds')
	}
	max_late := get_u64_le_buf(p, 16)
	epoch := get_u64_le_buf(p, 24)
	highest_seq := get_u64_le_buf(p, 32)
	horizon_floor := get_u64_le_buf(p, 40)
	accepted_count := get_u64_le_buf(p, 48)
	duplicate_count := get_u64_le_buf(p, 56)
	too_old_count := get_u64_le_buf(p, 64)
	far_late_accepted := get_u64_le_buf(p, 72)
	exception_evictions := get_u64_le_buf(p, 80)
	active_exc_u32 := get_u32_le(p, 88)
	word_count_u32 := get_u32_le(p, 92)

	cfg := SeqDedupConfig{
		window_bits:    int(wbits_u32)
		max_exceptions: int(mexc_u32)
		max_late_span:  max_late
		initial_epoch:  epoch
	}
	cfg.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_corrupt, .corrupt, 'invalid seq dedup snapshot config')
	}
	word_count := cfg.window_bits >> 6
	if word_count_u32 != u32(word_count) || active_exc_u32 > u32(cfg.max_exceptions) {
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt seq dedup snapshot counts')
	}
	active_exc := int(active_exc_u32)
	expected_len := snapshot_payload_len_for(word_count, active_exc)
	if p.len != expected_len {
		return errors.new_literal(err_corrupt, .corrupt, 'corrupt seq dedup snapshot payload length')
	}

	if far_late_accepted > accepted_count {
		return errors.new_literal(err_corrupt, .corrupt, 'far_late_accepted exceeds accepted_count in snapshot')
	}
	if cfg.max_exceptions == 0 && far_late_accepted > 0 {
		return errors.new_literal(err_corrupt, .corrupt, 'far_late_accepted non-zero when max_exceptions is zero')
	}

	if !has_seen {
		if highest_seq != 0 || horizon_floor != 0 || active_exc != 0 {
			return errors.new_literal(err_corrupt, .corrupt, 'non-zero fields in empty seq dedup snapshot')
		}
		if epoch == 0 && (accepted_count != 0 || duplicate_count != 0 || too_old_count != 0
			|| far_late_accepted != 0 || exception_evictions != 0) {
			return errors.new_literal(err_corrupt, .corrupt, 'non-zero counters in empty epoch-0 seq dedup snapshot')
		}
	} else {
		if accepted_count == 0 {
			return errors.new_literal(err_corrupt, .corrupt, 'seen seq dedup snapshot has zero accepted_count')
		}
		wf := seq_window_floor(highest_seq, u64(cfg.window_bits))
		af := seq_age_floor(wf, cfg.max_late_span)
		if horizon_floor > wf || horizon_floor < af {
			return errors.new_literal(err_corrupt, .corrupt, 'corrupt seq dedup snapshot horizon_floor')
		}
		if u64(active_exc) > wf - horizon_floor {
			return errors.new_literal(err_corrupt, .corrupt, 'exception count exceeds behind-window span in snapshot')
		}
	}

	mut win := new_seq_dedup_window(cfg)!
	mut ok := false
	defer {
		if !ok {
			win.destroy()
		}
	}
	mut st := win.state
	mut off := seq_dedup_snap_header_len
	mut bitmap_ones := u64(0)
	for i := 0; i < word_count; i++ {
		w_val := get_u64_le_buf(p, off)
		off += 8
		if !has_seen && w_val != 0 {
			return errors.new_literal(err_corrupt, .corrupt, 'non-zero bitmap in empty seq dedup snapshot')
		}
		st.words[i] = w_val
		if has_seen && w_val != 0 {
			bitmap_ones += seq_popcnt64(w_val)
		}
	}
	if has_seen {
		if !seq_bitmap_get(st.words, st.bit_mask, highest_seq) {
			return errors.new_literal(err_corrupt, .corrupt, 'highest_seq bit not set in seq dedup snapshot')
		}
		w_u64 := u64(cfg.window_bits)
		if highest_seq < w_u64 - 1 {
			// Verify no stray bits exist beyond highest_seq in a warm-up window (word-granularity).
			hi_word := int(highest_seq >> 6)
			hi_bit := highest_seq & 63
			if hi_bit < 63 {
				above_mask := ~((u64(1) << (hi_bit + 1)) - u64(1))
				if (st.words[hi_word] & above_mask) != 0 {
					return errors.new_literal(err_corrupt, .corrupt, 'stray bitmap bit above highest_seq in snapshot')
				}
			}
			for wi := hi_word + 1; wi < word_count; wi++ {
				if st.words[wi] != 0 {
					return errors.new_literal(err_corrupt, .corrupt, 'stray bitmap bit above highest_seq in snapshot')
				}
			}
		}
		wf := seq_window_floor(highest_seq, w_u64)
		behind_seen := (wf - horizon_floor) - u64(active_exc)
		min_accepted := sat_add_u64(bitmap_ones, behind_seen)
		if accepted_count < min_accepted {
			return errors.new_literal(err_corrupt, .corrupt, 'accepted_count below represented seen count in snapshot')
		}
		if accepted_count < sat_add_u64(far_late_accepted, bitmap_ones) {
			return errors.new_literal(err_corrupt, .corrupt, 'accepted_count below far_late_accepted + bitmap popcount in snapshot')
		}
		mut prev_h := u64(0)
		for i := 0; i < active_exc; i++ {
			h := get_u64_le_buf(p, off)
			off += 8
			if h < horizon_floor || h >= wf {
				return errors.new_literal(err_corrupt, .corrupt, 'exception hole outside [horizon_floor, window_floor)')
			}
			if i > 0 && h <= prev_h {
				return errors.new_literal(err_corrupt, .corrupt, 'exception holes not strictly sorted in snapshot')
			}
			exc_insert_tail(mut st, h)
			prev_h = h
		}
	}
	st.epoch = epoch
	st.has_seen = has_seen
	st.highest_seq = highest_seq
	st.window_floor = if has_seen {
		seq_window_floor(highest_seq, u64(cfg.window_bits))
	} else {
		u64(0)
	}
	st.horizon_floor = horizon_floor
	st.accepted_count = accepted_count
	st.duplicate_count = duplicate_count
	st.too_old_count = too_old_count
	st.far_late_accepted = far_late_accepted
	st.exception_evictions = exception_evictions
	ok = true
	return win
}

// destroy releases all owned bitmap, exception table, mutex, and heap state
// idempotently under -gc none.
pub fn (mut w SeqDedupWindow) destroy() {
	if w.state == unsafe { nil } {
		return
	}
	mut st := w.state
	w.state = unsafe { nil }
	st.mtx.lock()
	free_seq_dedup_state(mut st)
	st.mtx.unlock()
	st.mtx.destroy()
	unsafe { free(st) }
}
