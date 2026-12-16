module offline

import base.clock
import base.context as bctx
import base.errors
import codec
import iot
import observations.provenance
import observations.quality
import observe
import os
import security.identity
import security.primitives
import storage.journal
import time

struct OracleEntry {
mut:
	seq        u64
	dedup_key  string
	status     DeliveryStatus
	attempts   u32
	attempt_id u64
}

fn make_law_identity_into(tenant_id string, device_key string, mut out_ident identity.Identity) ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	clk := observe.manual_clock_ref(mc)!
	mut key_bytes := [u8(`k`), `e`, `y`, `-`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`,
		`a`, `b`, `c`, `d`, `e`, `f`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`, `b`]
	defer {
		unsafe { key_bytes.free() }
	}
	mut hmac_key := primitives.new_key(primitives.KeyConfig{
		key_id:      'idp-k1'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, key_bytes)!
	mut tok := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'idp-k1'
		sub:      device_key
		iss:      'idp.acme.test'
		aud:      'iot.control'
		tenant:   tenant_id
		jti:      'jti-law'
		nonce:    'n-law'
		exp_unix: 1700003600
		has_nbf:  true
		nbf_unix: 1700000000
		has_iat:  true
		iat_unix: 1700000000
	}, &hmac_key, 2048)!
	mut issuers := []string{cap: 1}
	unsafe { issuers.flags.set(.noslices) }
	issuers << 'idp.acme.test'.clone()
	defer {
		unsafe { issuers.free() }
	}
	mut algs := []identity.TokenAlg{cap: 1}
	unsafe { algs.flags.set(.noslices) }
	algs << identity.TokenAlg.hs256
	defer {
		unsafe { algs.free() }
	}
	mut verifier := identity.new_token_verifier(identity.VerifierConfig{
		allowed_issuers:    issuers
		expected_audience:  'iot.control'
		allowed_algs:       algs
		max_clock_skew_sec: 30
		max_token_bytes:    2048
		require_nonce:      true
		require_jti:        true
		clock:              clk
	})!
	mut claims := verifier.verify_hs256(tok, 'idp.acme.test', &hmac_key, 'n-law')!
	unsafe { tok.free() }
	out_ident = claims.to_identity()!
	claims.destroy()
	verifier.destroy()
	hmac_key.destroy()
	mc.destroy()
}

fn make_law_device_id_into(tenant_id string, device_key string, mut out_id iot.DeviceId) ! {
	mut ident := identity.Identity{}
	make_law_identity_into(tenant_id, device_key, mut ident)!
	out_id = iot.device_id_from_identity(&ident)!
	ident.destroy()
}

fn oracle_committed_seq(entries []OracleEntry, next_seq u64) u64 {
	if next_seq <= 1 {
		return 0
	}
	for e in entries {
		if e.status != .acked && e.status != .dead_letter {
			return if e.seq > 0 { e.seq - 1 } else { 0 }
		}
	}
	return next_seq - 1
}

// Section 8 Law 1: Delivery Conservation & Attempt-Generation Law.
fn test_law_delivery_conservation_and_attempt_generation() ! {
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut dev := iot.DeviceId{}
	make_law_device_id_into('tenant-law', 'dev-law', mut dev)!
	defer {
		dev.destroy()
	}
	wall := clock.from_v_time(time.unix(1700000100), .manual)!
	t0 := provenance.from_device_clock_with_wall(7, 100, wall)!
	q0 := quality.valid()

	cfg := SpoolConfig{
		tenant_id:         'tenant-law'
		max_entries:       5
		max_payload_bytes: 256
		max_dedup_keys:    16
		max_retries:       3
		overflow:          .drop_oldest_unacked
		journal:           journal.JournalConfig{
			durability:       .buffered_write
			checksum:         .crc32c
			recovery:         .truncate_corrupt_tail
			max_record_bytes: 4096
			max_total_bytes:  131072
		}
	}
	mut s := open_memory(cfg)!
	defer {
		s.destroy()
	}

	mut keys := ['k0', 'k1', 'k2', 'k3', 'k4', 'k5', 'k6', 'k7', 'k8', 'k9', 'k10', 'k11', 'k12',
		'k13', 'k14', 'k15']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut pay := [u8(`o`), `k`]
	defer {
		unsafe { pay.free() }
	}

	mut oracle := []OracleEntry{cap: 64}
	unsafe { oracle.flags.set(.noslices) }
	defer {
		unsafe { oracle.free() }
	}
	mut oracle_dedup := map[string]u64{}
	defer {
		unsafe { oracle_dedup.free() }
	}
	mut oracle_next_seq := u64(1)
	mut oracle_next_attempt := u64(1)
	mut oracle_dropped := u64(0)
	mut oracle_unique := u64(0)
	mut rng := u64(0x9e3779b97f4a7c15)
	mut prev_committed := u64(0)

	for step := 0; step < 80; step++ {
		rng = rng * 6364136223846793005 + 1442695040888963407
		op := int((rng >> 32) % 4)
		if op == 0 || oracle.len == 0 {
			kidx := int((rng >> 16) % u64(keys.len))
			dk := keys[kidx]
			res := s.enqueue(&ctx, &dev, dk, pay, t0, q0)!
			if found_seq := oracle_dedup[dk] {
				assert res.deduplicated
				assert res.seq == found_seq
			} else {
				assert !res.deduplicated
				mut active := 0
				for oe in oracle {
					if oe.status == .pending || oe.status == .inflight
						|| oe.status == .retry_scheduled {
						active++
					}
				}
				if active >= 5 {
					assert res.dropped_oldest
					mut v_idx := -1
					for i := 0; i < oracle.len; i++ {
						if oracle[i].status == .pending || oracle[i].status == .inflight
							|| oracle[i].status == .retry_scheduled {
							v_idx = i
							break
						}
					}
					assert v_idx >= 0
					oracle_dedup.delete(oracle[v_idx].dedup_key)
					for i := v_idx; i + 1 < oracle.len; i++ {
						oracle[i] = oracle[i + 1]
					}
					unsafe {
						oracle.len = oracle.len - 1
					}
					oracle_dropped++
				} else {
					assert !res.dropped_oldest
				}
				assert res.seq == oracle_next_seq
				oracle_dedup[dk] = oracle_next_seq
				oracle << OracleEntry{
					seq:       oracle_next_seq
					dedup_key: dk
					status:    .pending
				}
				oracle_next_seq++
				oracle_unique++
			}
		} else if op == 1 {
			// Pick first pending or retry_scheduled
			mut idx := -1
			for i := 0; i < oracle.len; i++ {
				if oracle[i].status == .pending || oracle[i].status == .retry_scheduled {
					idx = i
					break
				}
			}
			if idx >= 0 {
				ds := s.mark_inflight(&ctx, oracle[idx].seq, u64(step + 1))!
				oracle[idx].attempts++
				oracle[idx].attempt_id = oracle_next_attempt
				oracle[idx].status = .inflight
				oracle_next_attempt++
				assert ds.attempts == oracle[idx].attempts
				assert ds.attempt_id == oracle[idx].attempt_id
				assert ds.status == .inflight
			}
		} else {
			// Pick first inflight for ack (op == 2) or retry (op == 3)
			mut idx := -1
			for i := 0; i < oracle.len; i++ {
				if oracle[i].status == .inflight {
					idx = i
					break
				}
			}
			if idx >= 0 {
				// First verify stale attempt_id fails closed with err_stale_attempt.
				stale_id := oracle[idx].attempt_id + 99
				if _ := s.ack(&ctx, oracle[idx].seq, stale_id) {
					assert false, 'stale attempt_id must fail'
				} else {
					assert errors.code_of(err) == err_stale_attempt
					errors.destroy_error(err)
				}
				if op == 2 {
					ck := s.ack(&ctx, oracle[idx].seq, oracle[idx].attempt_id)!
					oracle[idx].status = .acked
					assert ck.is_valid()
				} else {
					ds := s.record_retry(&ctx, oracle[idx].seq, oracle[idx].attempt_id,
						-5, u64(step + 1))!
					if oracle[idx].attempts >= 3 {
						oracle[idx].status = .dead_letter
					} else {
						oracle[idx].status = .retry_scheduled
					}
					assert ds.status == oracle[idx].status
				}
			}
		}

		// Conservation & checkpoint check every step.
		st := s.stats()
		assert st.total_enqueued == oracle_unique
		assert st.dropped_count == oracle_dropped
		assert u64(st.pending_count) + u64(st.inflight_count) + st.acked_count +
			st.dead_letter_count + st.dropped_count == st.total_enqueued
		ck := s.checkpoint()!
		assert ck.is_valid()
		expected_committed := oracle_committed_seq(oracle, oracle_next_seq)
		assert ck.committed_seq == expected_committed
		assert ck.committed_seq >= prev_committed
		prev_committed = ck.committed_seq
	}
}

// Section 8 Law 2: Crash-Recovery Persistence Law.
fn test_law_crash_recovery_persistence() ! {
	tdir := os.temp_dir()
	mut fname := 'iot_offline_law_${os.getpid()}.jrnl'
	jpath := '${tdir}/${fname}'
	unsafe {
		fname.free()
		tdir.free()
	}
	if os.exists(jpath) {
		os.rm(jpath)!
	}
	defer {
		if os.exists(jpath) {
			os.rm(jpath) or {}
		}
		unsafe { jpath.free() }
	}

	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut dev := iot.DeviceId{}
	make_law_device_id_into('tenant-law', 'dev-rec', mut dev)!
	defer {
		dev.destroy()
	}
	wall := clock.from_v_time(time.unix(1700000500), .manual)!
	t1 := provenance.from_device_clock_with_wall(9, 555, wall)!
	q1 := quality.new_quality(.valid, .ok, 0x22)!
	mut pay := [u8(`r`), `e`, `c`, `o`, `v`]
	defer {
		unsafe { pay.free() }
	}

	cfg := SpoolConfig{
		tenant_id:         'tenant-law'
		max_entries:       4
		max_payload_bytes: 256
		max_dedup_keys:    4
		max_retries:       2
		overflow:          .reject_new
		journal:           journal.JournalConfig{
			durability:       .buffered_write
			checksum:         .crc32c
			recovery:         .truncate_corrupt_tail
			max_record_bytes: 4096
			max_total_bytes:  65536
		}
	}

	mut s1 := open_file(jpath, cfg)!
	_ = s1.enqueue(&ctx, &dev, 'k1', pay, t1, q1)!
	_ = s1.enqueue(&ctx, &dev, 'k2', pay, t1, q1)!
	d1 := s1.mark_inflight(&ctx, 1, 10)!
	_ = s1.ack(&ctx, 1, d1.attempt_id)!
	_ = s1.mark_inflight(&ctx, 2, 20)! // left inflight
	ckpt1 := s1.checkpoint()!
	s1.sync()!
	s1.close()!
	s1.destroy()

	mut s2 := open_file(jpath, cfg)!
	defer {
		s2.destroy()
	}
	ckpt2 := s2.checkpoint()!
	assert ckpt2.is_valid()
	assert ckpt2.committed_seq == ckpt1.committed_seq
	assert ckpt2.acked_count == ckpt1.acked_count
	assert ckpt2.checksum == ckpt1.checksum
	assert s2.delivery_state(2)!.status == .retry_scheduled
	mut b := s2.pending(4)!
	defer {
		b.destroy()
	}
	assert b.len() == 1
	mut e2 := b.at(0)!
	defer {
		e2.destroy()
	}
	assert e2.payload_view() == pay
	assert e2.observed_at().monotonic_ns() or { u64(0) } == 555
	assert e2.quality().flags() == 0x22
	dup := s2.enqueue(&ctx, &dev, 'k1', pay, t1, q1)!
	assert dup.seq == 1
	assert dup.deduplicated
}

fn test_law_drop_oldest_evicts_older_inflight_before_newer_pending() ! {
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut dev := iot.DeviceId{}
	make_law_device_id_into('tenant-law', 'dev-ord', mut dev)!
	defer {
		dev.destroy()
	}
	wall := clock.from_v_time(time.unix(1700000100), .manual)!
	t0 := provenance.from_device_clock_with_wall(7, 100, wall)!
	q0 := quality.valid()
	mut pay := [u8(`x`)]
	defer {
		unsafe { pay.free() }
	}
	cfg := SpoolConfig{
		tenant_id:         'tenant-law'
		max_entries:       2
		max_payload_bytes: 64
		max_dedup_keys:    4
		max_retries:       2
		overflow:          .drop_oldest_unacked
		journal:           journal.JournalConfig{
			durability:       .buffered_write
			checksum:         .crc32c
			recovery:         .truncate_corrupt_tail
			max_record_bytes: 4096
			max_total_bytes:  65536
		}
	}
	mut s := open_memory(cfg)!
	defer {
		s.destroy()
	}
	_ = s.enqueue(&ctx, &dev, 'k1', pay, t0, q0)!
	_ = s.enqueue(&ctx, &dev, 'k2', pay, t0, q0)!
	// Mark seq 1 inflight while seq 2 remains pending.
	d1 := s.mark_inflight(&ctx, 1, 10)!
	assert d1.status == .inflight

	// Enqueueing seq 3 must evict seq 1 (oldest non-terminal by seq), NOT seq 2.
	r3 := s.enqueue(&ctx, &dev, 'k3', pay, t0, q0)!
	assert r3.dropped_oldest
	assert r3.seq == 3
	if _ := s.delivery_state(1) {
		assert false, 'seq 1 (older inflight) must have been evicted'
	} else {
		assert errors.code_of(err) == err_not_found
		errors.destroy_error(err)
	}
	assert s.delivery_state(2)!.status == .pending
	assert s.delivery_state(3)!.status == .pending
	st := s.stats()
	assert st.inflight_count == 0
	assert st.pending_count == 2
	assert st.dropped_count == 1
}

// Independent reference oracle for SeqDedupWindow: uses ONLY an unbounded map[u64]bool
// and a sorted list of unseen sequences in [horizon, window_floor), sharing zero
// production bitmap, hash-bucket, or eviction helpers.
// For all advances with (new_wf - old_wf) <= 100_000 (covering Phases 1-4, all gap-jump
// sweeps up to 50_000, zero-exception, and age-decisive regimes), the oracle iterates
// naively over every individual departing integer against `seen`. Only for astronomical
// jumps (> 100_000, e.g. jumping into the max_u64 regime) does it evaluate the exact
// order statistic over the symbolic contiguous unseen interval [old_hi + 1, new_wf).
struct RefSeqDedupOracle {
mut:
	w_bits              u64
	max_exc             int
	max_late            u64
	has_seen            bool
	hi                  u64
	horizon             u64
	seen                map[u64]bool
	unseen_lo           []u64
	accepted_count      u64
	duplicate_count     u64
	too_old_count       u64
	far_late_accepted   u64
	exception_evictions u64
	age_decisive_steps  int
}

fn new_ref_seq_oracle(w_bits int, max_exc int, max_late u64) RefSeqDedupOracle {
	mut ul := []u64{cap: if max_exc > 0 { max_exc + 2 } else { 4 }}
	unsafe { ul.flags.set(.noslices) }
	return RefSeqDedupOracle{
		w_bits:    u64(w_bits)
		max_exc:   max_exc
		max_late:  max_late
		seen:      map[u64]bool{}
		unseen_lo: ul
	}
}

fn (mut o RefSeqDedupOracle) destroy() {
	unsafe { o.seen.free() }
	if o.unseen_lo.cap > 0 {
		unsafe { o.unseen_lo.free() }
	}
}

fn (o &RefSeqDedupOracle) cur_window_floor() u64 {
	if !o.has_seen {
		return 0
	}
	return if o.hi >= o.w_bits - 1 { o.hi - (o.w_bits - 1) } else { u64(0) }
}

fn (o &RefSeqDedupOracle) peek(seq u64) SeqDedupOutcome {
	if !o.has_seen {
		return .accepted
	}
	if seq < o.horizon {
		return .too_old
	}
	if seq in o.seen {
		return .duplicate
	}
	return .accepted
}

fn (mut o RefSeqDedupOracle) push_unseen(x u64) {
	if o.max_exc == 0 {
		o.exception_evictions++
		if x + 1 > o.horizon {
			o.horizon = x + 1
		}
		return
	}
	if o.unseen_lo.len >= o.max_exc {
		ev := o.unseen_lo[0]
		for i := 0; i + 1 < o.unseen_lo.len; i++ {
			o.unseen_lo[i] = o.unseen_lo[i + 1]
		}
		unsafe {
			o.unseen_lo.len = o.unseen_lo.len - 1
		}
		o.exception_evictions++
		if ev + 1 > o.horizon {
			o.horizon = ev + 1
		}
	}
	o.unseen_lo << x
}

fn (mut o RefSeqDedupOracle) check(seq u64) SeqDedupOutcome {
	if !o.has_seen {
		wf := if seq >= o.w_bits - 1 { seq - (o.w_bits - 1) } else { u64(0) }
		o.has_seen = true
		o.hi = seq
		o.horizon = wf
		o.seen[seq] = true
		o.accepted_count++
		return .accepted
	}
	if seq < o.horizon {
		o.too_old_count++
		return .too_old
	}
	if seq in o.seen {
		o.duplicate_count++
		return .duplicate
	}
	o.seen[seq] = true
	o.accepted_count++
	if seq > o.hi {
		old_hi := o.hi
		old_wf := if old_hi >= o.w_bits - 1 { old_hi - (o.w_bits - 1) } else { u64(0) }
		new_wf := if seq >= o.w_bits - 1 { seq - (o.w_bits - 1) } else { u64(0) }
		prev_horizon := o.horizon
		af := if o.max_late > 0 && new_wf > o.max_late { new_wf - o.max_late } else { u64(0) }

		// Track whether age cutoff strictly beats capacity-only cutoff on this step.
		if af > prev_horizon && new_wf > old_wf && new_wf - old_wf <= 100_000 {
			mut total_unseen_ge_prev := u64(o.unseen_lo.len)
			start_chk := if old_wf > prev_horizon { old_wf } else { prev_horizon }
			mut unseen_ge_af := u64(0)
			for i := 0; i < o.unseen_lo.len; i++ {
				if o.unseen_lo[i] >= af {
					unseen_ge_af++
				}
			}
			for x := start_chk; x < new_wf; x++ {
				if x !in o.seen {
					total_unseen_ge_prev++
					if x >= af {
						unseen_ge_af++
					}
				}
			}
			if unseen_ge_af < u64(o.max_exc) && total_unseen_ge_prev > unseen_ge_af {
				o.age_decisive_steps++
			}
		}

		if af > o.horizon {
			mut keep := 0
			for i := 0; i < o.unseen_lo.len; i++ {
				if o.unseen_lo[i] >= af {
					o.unseen_lo[keep] = o.unseen_lo[i]
					keep++
				} else {
					o.exception_evictions++
				}
			}
			unsafe {
				o.unseen_lo.len = keep
			}
			o.horizon = af
		}

		if new_wf > old_wf {
			if new_wf - old_wf <= 100_000 {
				// Naive element-by-element scan against unbounded `seen` map (no production shortcut).
				start := if old_wf > prev_horizon { old_wf } else { prev_horizon }
				for x := start; x < new_wf; x++ {
					if x !in o.seen {
						if x < o.horizon {
							o.exception_evictions++
						} else {
							o.push_unseen(x)
						}
					}
				}
			} else {
				// Astronomical jump (> 100_000): exact order-statistic over symbolic unseen interval.
				gap_start := old_hi + 1
				bm_start := if old_wf > prev_horizon { old_wf } else { prev_horizon }
				mut bm_unseen := u64(0)
				if bm_start < gap_start {
					for x := bm_start; x < gap_start; x++ {
						if x !in o.seen {
							bm_unseen++
						}
					}
				}
				cap_cut := if new_wf >= u64(o.max_exc) { new_wf - u64(o.max_exc) } else { u64(0) }
				eff := if cap_cut > o.horizon { cap_cut } else { o.horizon }
				gap_count_start := if gap_start > prev_horizon { gap_start } else { prev_horizon }
				gap_evicted := if eff > gap_count_start { eff - gap_count_start } else { u64(0) }
				o.exception_evictions = sat_add_u64(o.exception_evictions, u64(o.unseen_lo.len))
				o.exception_evictions = sat_add_u64(o.exception_evictions, bm_unseen)
				o.exception_evictions = sat_add_u64(o.exception_evictions, gap_evicted)
				unsafe {
					o.unseen_lo.len = 0
				}
				o.horizon = eff
				for x := eff; x < new_wf; x++ {
					assert x !in o.seen
					o.unseen_lo << x
				}
			}
		}
		o.hi = seq
	} else {
		wf := o.cur_window_floor()
		if seq < wf {
			o.far_late_accepted++
			mut found := -1
			for i := 0; i < o.unseen_lo.len; i++ {
				if o.unseen_lo[i] == seq {
					found = i
					break
				}
			}
			assert found >= 0
			for i := found; i + 1 < o.unseen_lo.len; i++ {
				o.unseen_lo[i] = o.unseen_lo[i + 1]
			}
			unsafe {
				o.unseen_lo.len = o.unseen_lo.len - 1
			}
		}
	}
	return .accepted
}

fn (o &RefSeqDedupOracle) confirmed_prefix() (u64, bool) {
	if !o.has_seen {
		return 0, false
	}
	if o.unseen_lo.len > 0 {
		if o.unseen_lo[0] == o.horizon {
			return 0, false
		}
		return o.unseen_lo[0] - 1, true
	}
	wf := o.cur_window_floor()
	mut x := wf
	for {
		if x !in o.seen {
			if x == o.horizon {
				return 0, false
			}
			return x - 1, true
		}
		if x == o.hi {
			return o.hi, true
		}
		x++
	}
	return o.hi, true
}

fn verify_seq_step(mut w SeqDedupWindow, mut oracle RefSeqDedupOracle, seq u64) ! {
	pk := w.peek(seq)!
	assert pk.outcome == oracle.peek(seq)
	got := w.check(seq)!
	exp := oracle.check(seq)
	assert got.outcome == exp
	assert got.highest_seq == oracle.hi
	assert got.window_floor == oracle.cur_window_floor()
	assert got.horizon_floor == oracle.horizon
	st := w.stats()
	assert st.active_exceptions == oracle.unseen_lo.len
	assert st.accepted_count == oracle.accepted_count
	assert st.duplicate_count == oracle.duplicate_count
	assert st.too_old_count == oracle.too_old_count
	assert st.far_late_accepted == oracle.far_late_accepted
	assert st.exception_evictions == oracle.exception_evictions
	ocp, ohas := oracle.confirmed_prefix()
	assert st.has_confirmed_prefix == ohas
	if ohas {
		assert st.confirmed_prefix == ocp
	}
}

// Section 8 Law 3: Sliding-Bitmap Sequence Deduplicator Differential Oracle Law.
// 50,000+ steps of exact verdict, peek, horizon, exception-count, confirmed-prefix,
// and all 5 cumulative statistics counters verified on EVERY step against an
// independent unbounded map[u64]bool + horizon reference across in-order,
// burst-reordered, duplicate, gap-jump, max_u64 boundary, and far-late exception sequences.
fn test_law_seq_dedup_differential_oracle_50000_steps() ! {
	win_bits := 256
	max_exc := 32
	mut w := new_seq_dedup_window(SeqDedupConfig{
		window_bits:    win_bits
		max_exceptions: max_exc
	})!
	defer {
		w.destroy()
	}
	mut oracle := new_ref_seq_oracle(win_bits, max_exc, 0)
	defer {
		oracle.destroy()
	}

	mut rng := u64(0xcafebabe12345678)
	mut cur := u64(0)
	mut steps := 0

	// Phase 1 (10,000 steps): in-order monotonic + random duplicates.
	for _ in 0 .. 10_000 {
		rng = rng * 6364136223846793005 + 1442695040888963407
		seq := if (rng >> 40) % 5 == 0 && cur > 0 {
			cur - 1 - ((rng >> 16) % if cur < 512 { cur } else { u64(512) })
		} else {
			s := cur
			cur++
			s
		}
		verify_seq_step(mut w, mut oracle, seq)!
		steps++
	}

	// Phase 2 (12,000 steps): burst-reordered blocks of 64 + duplicates.
	mut blk := []u64{len: 64, cap: 64}
	defer {
		unsafe { blk.free() }
	}
	for _ in 0 .. 150 {
		for j := 0; j < 64; j++ {
			blk[j] = cur + u64(j)
		}
		cur += 64
		for j := 63; j > 0; j-- {
			rng = rng * 6364136223846793005 + 1442695040888963407
			k := int((rng >> 33) % u64(j + 1))
			tmp := blk[j]
			blk[j] = blk[k]
			blk[k] = tmp
		}
		for j := 0; j < 64; j++ {
			verify_seq_step(mut w, mut oracle, blk[j])!
			steps++
			if j % 4 == 0 {
				verify_seq_step(mut w, mut oracle, blk[j / 2])!
				steps++
			}
		}
	}

	// Phase 3 (12,000 steps): far-late exception arrivals, replays, and exception evictions.
	mut holes_queue := []u64{cap: 256}
	unsafe { holes_queue.flags.set(.noslices) }
	defer {
		unsafe { holes_queue.free() }
	}
	mut hq_head := 0
	for _ in 0 .. 12_000 {
		rng = rng * 6364136223846793005 + 1442695040888963407
		r := (rng >> 40) % 100
		mut seq := u64(0)
		if r < 12 && hq_head < holes_queue.len && cur > holes_queue[hq_head] + u64(win_bits) + 8 {
			seq = holes_queue[hq_head]
			hq_head++
		} else if r < 24 && (holes_queue.len - hq_head) < 48 {
			if holes_queue.len == holes_queue.cap {
				rem := holes_queue.len - hq_head
				for k := 0; k < rem; k++ {
					holes_queue[k] = holes_queue[hq_head + k]
				}
				unsafe {
					holes_queue.len = rem
				}
				hq_head = 0
			}
			holes_queue << cur
			cur++
			seq = cur
			cur++
		} else if r < 34 && cur > 400 {
			back := u64(win_bits) + ((rng >> 16) % 200)
			seq = if cur > back { cur - back } else { u64(0) }
		} else {
			seq = cur
			cur++
		}
		verify_seq_step(mut w, mut oracle, seq)!
		steps++
	}

	// Phase 4 (8,000 steps): systematic gap jumps around W, W+E, W+E+1, and 50,000
	// (all verified against the naive element-by-element oracle scan!).
	jump_deltas := [u64(2), 63, 64, 65, 255, 256, 257, 287, 288, 289, 1024, 50_000]
	defer {
		unsafe { (&array(&jump_deltas)).free() }
	}
	for i := 0; i < 8_000; i++ {
		rng = rng * 6364136223846793005 + 1442695040888963407
		mut seq := u64(0)
		if i % 80 == 0 {
			d := jump_deltas[(i / 80) % jump_deltas.len]
			cur += d
			seq = cur
		} else if i % 5 == 0 {
			hf := oracle.horizon
			wf := oracle.cur_window_floor()
			pick := (rng >> 32) % 6
			seq = match pick {
				0 {
					if hf > 0 { hf - 1 } else { u64(0) }
				}
				1 { hf }
				2 {
					if hf < wf { hf + 1 } else { wf }
				}
				3 {
					if wf > 0 { wf - 1 } else { u64(0) }
				}
				4 { wf }
				else { oracle.hi }
			}
		} else {
			cur++
			seq = cur
		}
		verify_seq_step(mut w, mut oracle, seq)!
		steps++
	}

	// Phase 5 (8,000 steps): progressive near-max_u64 advancement from max_u64 - 4000
	// all the way up through max_u64 - 1 -> max_u64 with local reorders, duplicates,
	// and far-late holes (never jumping directly to max_u64 on step 1).
	base_hi := max_u64 - 4_000
	verify_seq_step(mut w, mut oracle, base_hi)!
	steps++
	mut hi_cur := base_hi
	for i := 0; i < 7_999; i++ {
		rng = rng * 6364136223846793005 + 1442695040888963407
		r := (rng >> 40) % 100
		mut seq := u64(0)
		if hi_cur < max_u64 - 1 && r < 55 {
			step_sz := ((rng >> 20) % 3) + 1
			rem_to_penult := (max_u64 - 1) - hi_cur
			hi_cur = if rem_to_penult >= step_sz { hi_cur + step_sz } else { max_u64 - 1 }
			seq = hi_cur
		} else if i == 7_900 {
			// Exercise exact +1 fast path from max_u64 - 1 -> max_u64.
			if hi_cur < max_u64 - 1 {
				verify_seq_step(mut w, mut oracle, max_u64 - 1)!
				hi_cur = max_u64 - 1
				steps++
			}
			hi_cur = max_u64
			seq = max_u64
		} else {
			back := (rng >> 16) % 350
			seq = if hi_cur >= back { hi_cur - back } else { u64(0) }
		}
		verify_seq_step(mut w, mut oracle, seq)!
		steps++
	}
	verify_seq_step(mut w, mut oracle, max_u64)!
	verify_seq_step(mut w, mut oracle, max_u64)!
	steps += 2
	assert steps >= 50_000
}

fn test_law_seq_dedup_differential_oracle_zero_exc_and_age_decisive() ! {
	// Deterministic eviction & age-cutoff counterexamples verified against oracle.
	// (a) W=64, E=4, 0 -> 68: new_wf=5, gap_start=1, gap_len=4 == E => 0 evictions, hf=0.
	{
		mut w := new_seq_dedup_window(SeqDedupConfig{
			window_bits:    64
			max_exceptions: 4
		})!
		defer {
			w.destroy()
		}
		mut o := new_ref_seq_oracle(64, 4, 0)
		defer {
			o.destroy()
		}
		verify_seq_step(mut w, mut o, 0)!
		verify_seq_step(mut w, mut o, 68)!
		assert w.stats().exception_evictions == 0 && w.stats().horizon_floor == 0
	}
	// (b) W=64, E=4, 0 -> 69: new_wf=6, gap_len=5 > E => 1 eviction, hf=2.
	{
		mut w := new_seq_dedup_window(SeqDedupConfig{
			window_bits:    64
			max_exceptions: 4
		})!
		defer {
			w.destroy()
		}
		mut o := new_ref_seq_oracle(64, 4, 0)
		defer {
			o.destroy()
		}
		verify_seq_step(mut w, mut o, 0)!
		verify_seq_step(mut w, mut o, 69)!
		assert w.stats().exception_evictions == 1 && w.stats().horizon_floor == 2
	}
	// (c) W=64, E=4, max_late_span=2, 0 -> 69: new_wf=6, age_floor=4 > cap_cut=2 => 3 evictions, hf=4, 2 holes {4,5}.
	{
		mut w := new_seq_dedup_window(SeqDedupConfig{
			window_bits:    64
			max_exceptions: 4
			max_late_span:  2
		})!
		defer {
			w.destroy()
		}
		mut o := new_ref_seq_oracle(64, 4, 2)
		defer {
			o.destroy()
		}
		verify_seq_step(mut w, mut o, 0)!
		verify_seq_step(mut w, mut o, 69)!
		assert w.stats().exception_evictions == 3
		assert w.stats().horizon_floor == 4
		assert w.stats().active_exceptions == 2
	}
	// (d) W=64, E=0, 0 -> 69: new_wf=6 => 5 evictions, hf=6.
	{
		mut w := new_seq_dedup_window(SeqDedupConfig{
			window_bits:    64
			max_exceptions: 0
		})!
		defer {
			w.destroy()
		}
		mut o := new_ref_seq_oracle(64, 0, 0)
		defer {
			o.destroy()
		}
		verify_seq_step(mut w, mut o, 0)!
		verify_seq_step(mut w, mut o, 69)!
		assert w.stats().exception_evictions == 5 && w.stats().horizon_floor == 6
	}

	// Regime A: W=64, E=0 (pure sliding bitmap without exception map), 10,000 steps.
	mut w0 := new_seq_dedup_window(SeqDedupConfig{
		window_bits:    64
		max_exceptions: 0
	})!
	defer {
		w0.destroy()
	}
	mut o0 := new_ref_seq_oracle(64, 0, 0)
	defer {
		o0.destroy()
	}
	mut rng := u64(0x13579bdf2468ace0)
	mut cur := u64(0)
	for _ in 0 .. 10_000 {
		rng = rng * 6364136223846793005 + 1442695040888963407
		r := (rng >> 40) % 100
		mut seq := u64(0)
		if r < 60 {
			cur += ((rng >> 20) % 3) + 1
			seq = cur
		} else if r < 85 {
			back := (rng >> 16) % 90
			seq = if cur >= back { cur - back } else { u64(0) }
		} else {
			cur += 100
			seq = cur
		}
		verify_seq_step(mut w0, mut o0, seq)!
	}

	// Regime B: Age-decisive regime (W=64, E=32, max_late_span=12 where span < E),
	// 10,000 steps with sparse holes and mixed jumps so age_floor strictly beats capacity
	// eviction hundreds of times across both departing bitmap bits and unseen gaps.
	mut wa := new_seq_dedup_window(SeqDedupConfig{
		window_bits:    64
		max_exceptions: 32
		max_late_span:  12
	})!
	defer {
		wa.destroy()
	}
	mut oa := new_ref_seq_oracle(64, 32, 12)
	defer {
		oa.destroy()
	}
	cur = 0
	for _ in 0 .. 10_000 {
		rng = rng * 6364136223846793005 + 1442695040888963407
		r := (rng >> 40) % 100
		mut seq := u64(0)
		if r < 70 {
			// Mostly contiguous +1 with occasional 1-2 skipped sparse holes.
			cur += if r < 58 { u64(1) } else { u64(2) }
			seq = cur
		} else if r < 92 {
			back := (rng >> 16) % 96
			seq = if cur >= back { cur - back } else { u64(0) }
		} else {
			// Gap jump triggering interaction between age_floor (12) and E (32).
			cur += 20 + ((rng >> 24) % 90)
			seq = cur
		}
		verify_seq_step(mut wa, mut oa, seq)!
	}
	assert oa.age_decisive_steps >= 500
}

fn verify_decoded_sdw_invariants(mut win SeqDedupWindow, input_frame []u8) ! {
	st := win.stats()
	assert st.window_bits >= min_seq_dedup_window_bits
	assert st.window_bits <= max_seq_dedup_window_bits
	assert (st.window_bits & (st.window_bits - 1)) == 0
	assert st.max_exceptions >= 0 && st.max_exceptions <= max_seq_dedup_exceptions
	assert st.active_exceptions >= 0 && st.active_exceptions <= st.max_exceptions
	assert st.far_late_accepted <= st.accepted_count
	if st.max_exceptions == 0 {
		assert st.far_late_accepted == 0
		assert st.active_exceptions == 0
	}
	if !st.has_seen {
		assert st.highest_seq == 0 && st.window_floor == 0 && st.horizon_floor == 0
		assert st.active_exceptions == 0
		assert !st.has_confirmed_prefix
		if st.epoch == 0 {
			assert st.accepted_count == 0 && st.duplicate_count == 0 && st.too_old_count == 0
				&& st.far_late_accepted == 0 && st.exception_evictions == 0
		}
	} else {
		assert st.accepted_count > 0
		assert st.horizon_floor <= st.window_floor
		assert st.window_floor <= st.highest_seq
		assert u64(st.active_exceptions) <= st.window_floor - st.horizon_floor
		assert win.peek(st.highest_seq)!.outcome == .duplicate
		if st.horizon_floor > 0 {
			assert win.peek(st.horizon_floor - 1)!.outcome == .too_old
		}
	}
	// Canonical re-encode must match the accepted input frame bit-for-bit!
	enc_len := win.snapshot_encoded_len()!
	mut buf1 := []u8{len: enc_len, cap: enc_len}
	mut buf2 := []u8{len: enc_len, cap: enc_len}
	defer {
		unsafe {
			buf1.free()
			buf2.free()
		}
	}
	n1 := win.encode_snapshot_into(mut buf1)!
	assert n1 == enc_len
	assert buf1 == input_frame
	mut re := decode_seq_dedup_window(buf1)!
	defer {
		re.destroy()
	}
	n2 := re.encode_snapshot_into(mut buf2)!
	assert n2 == enc_len
	assert buf2 == input_frame
	// Exercise post-decode check + advance_epoch safely (never crash/UB).
	if st.epoch < max_u64 {
		re.advance_epoch(st.epoch + 1)!
		assert re.check_epoch(st.epoch + 1, 0)!.outcome == .accepted
	}
}

// Section 8 Law 4: Untrusted SDW1 Snapshot Randomized Property Law.
// Generates valid seed snapshots across warm-up, populated, max_u64, and post-epoch-rollover
// regimes, then applies 400+ deterministic randomized structural & CRC-re-signed mutations to
// headers, flags, bitmaps, exception holes, counters, and frame lengths.
// Proves every untrusted input either fails closed with err_corrupt (0 leaks under LSan)
// OR satisfies all SeqDedupWindow invariants and bit-exact re-encode round-trip.
fn test_law_seq_dedup_untrusted_snapshot_randomized_property() ! {
	// Build 4 diverse seed snapshots: empty epoch 0, warm-up, populated with holes, max_u64 rollover.
	mut w_empty := new_seq_dedup_window(SeqDedupConfig{
		window_bits:    64
		max_exceptions: 4
		initial_epoch:  0
	})!
	defer {
		w_empty.destroy()
	}

	mut w_warm := new_seq_dedup_window(SeqDedupConfig{
		window_bits:    128
		max_exceptions: 8
		initial_epoch:  1
	})!
	defer {
		w_warm.destroy()
	}
	_ = w_warm.check(0)!
	_ = w_warm.check(5)!
	_ = w_warm.check(31)!

	mut w_holes := new_seq_dedup_window(SeqDedupConfig{
		window_bits:    64
		max_exceptions: 8
		max_late_span:  100
		initial_epoch:  3
	})!
	defer {
		w_holes.destroy()
	}
	for s := u64(0); s <= 150; s++ {
		if s == 20 || s == 40 || s == 60 || s == 120 {
			continue
		}
		_ = w_holes.check(s)!
	}
	_ = w_holes.check(40)! // far-late accept

	mut w_max := new_seq_dedup_window(SeqDedupConfig{
		window_bits:    64
		max_exceptions: 4
		initial_epoch:  7
	})!
	defer {
		w_max.destroy()
	}
	_ = w_max.check(0)!
	_ = w_max.check(max_u64)!
	_ = w_max.check(max_u64 - 66)!

	l0 := w_empty.snapshot_encoded_len()!
	l1 := w_warm.snapshot_encoded_len()!
	l2 := w_holes.snapshot_encoded_len()!
	l3 := w_max.snapshot_encoded_len()!
	mut s0 := []u8{len: l0, cap: l0}
	mut s1 := []u8{len: l1, cap: l1}
	mut s2 := []u8{len: l2, cap: l2}
	mut s3 := []u8{len: l3, cap: l3}
	defer {
		unsafe {
			s0.free()
			s1.free()
			s2.free()
			s3.free()
		}
	}
	_ = w_empty.encode_snapshot_into(mut s0)!
	_ = w_warm.encode_snapshot_into(mut s1)!
	_ = w_holes.encode_snapshot_into(mut s2)!
	_ = w_max.encode_snapshot_into(mut s3)!

	// Unchanged seed snapshots must ALL decode and round-trip bit-identically (non-vacuous baseline).
	mut dec_s0 := decode_seq_dedup_window(s0)!
	verify_decoded_sdw_invariants(mut dec_s0, s0)!
	dec_s0.destroy()
	mut dec_s1 := decode_seq_dedup_window(s1)!
	verify_decoded_sdw_invariants(mut dec_s1, s1)!
	dec_s1.destroy()
	mut dec_s2 := decode_seq_dedup_window(s2)!
	verify_decoded_sdw_invariants(mut dec_s2, s2)!
	dec_s2.destroy()
	mut dec_s3 := decode_seq_dedup_window(s3)!
	verify_decoded_sdw_invariants(mut dec_s3, s3)!
	dec_s3.destroy()

	mut max_p := l0
	if l1 > max_p {
		max_p = l1
	}
	if l2 > max_p {
		max_p = l2
	}
	if l3 > max_p {
		max_p = l3
	}
	mut mut_pay := []u8{len: max_p, cap: max_p}
	mut mut_frame := []u8{len: max_p + 16, cap: max_p + 16}
	defer {
		unsafe {
			mut_pay.free()
			mut_frame.free()
		}
	}
	lim := offline_codec_limits(u64(max_p) + 128)
	u64_offs := [16, 24, 32, 40, 48, 56, 64, 72, 80]
	u64_vals := [u64(0), 1, 63, 64, max_u64 - 64, max_u64 - 63, max_u64 - 1, max_u64]
	u32_offs := [8, 12, 88, 92]
	defer {
		unsafe {
			(&array(&u64_offs)).free()
			(&array(&u64_vals)).free()
			(&array(&u32_offs)).free()
		}
	}
	mut rng := u64(0xdeadbeef87654321)
	mut rejected_count := 0
	mut accepted_count := 0

	for trial := 0; trial < 400; trial++ {
		rng = rng * 6364136223846793005 + 1442695040888963407
		seed_pick := int((rng >> 56) % 4)
		src := match seed_pick {
			0 { s0 }
			1 { s1 }
			2 { s2 }
			else { s3 }
		}
		plen := src.len - seq_dedup_snap_frame_overhead
		unsafe { vmemcpy(mut_pay.data, &src[12], plen) }

		mode := int((rng >> 48) % 9)
		mut frame_len := src.len
		if mode == 0 {
			// Raw frame corruption (flip random byte without re-signing CRC).
			unsafe { vmemcpy(mut_frame.data, src.data, src.len) }
			pos := int((rng >> 16) % u64(src.len))
			mut_frame[pos] ^= u8(1 + ((rng >> 8) % 255))
		} else if mode == 1 {
			// Random truncation.
			cut := int((rng >> 16) % u64(src.len))
			unsafe { vmemcpy(mut_frame.data, src.data, cut) }
			frame_len = cut
		} else if mode == 2 {
			// CRC-valid single-byte header/payload mutation.
			pos := int((rng >> 16) % u64(plen))
			mut_pay[pos] ^= u8(1 + ((rng >> 8) % 255))
			frame_len = codec.encode_frame_into(mut mut_frame, mut_pay[..plen], .crc32c, lim)!
		} else if mode == 3 {
			// CRC-valid u64 field edge injection (0, 1, max_u64, max_u64-63, random).
			off := u64_offs[int((rng >> 16) % u64(u64_offs.len))]
			v_idx := int((rng >> 24) % u64(u64_vals.len + 1))
			v := if v_idx < u64_vals.len { u64_vals[v_idx] } else { rng }
			put_u64_le(mut mut_pay, off, v)
			frame_len = codec.encode_frame_into(mut mut_frame, mut_pay[..plen], .crc32c, lim)!
		} else if mode == 4 {
			// CRC-valid u32 config/count field corruption (window_bits, max_exceptions, exc_len, word_count).
			off := u32_offs[int((rng >> 16) % u64(u32_offs.len))]
			v := u32((rng >> 24) & u64(0xffffffff))
			put_u32_le_buf(mut mut_pay, off, v)
			frame_len = codec.encode_frame_into(mut mut_frame, mut_pay[..plen], .crc32c, lim)!
		} else if mode == 5 {
			// CRC-valid bitmap word mutation.
			w_off := seq_dedup_snap_header_len
			if w_off + 8 <= plen {
				put_u64_le(mut mut_pay, w_off, rng)
			}
			frame_len = codec.encode_frame_into(mut mut_frame, mut_pay[..plen], .crc32c, lim)!
		} else if mode == 6 {
			// CRC-valid exception hole mutation (if holes present).
			if plen > seq_dedup_snap_header_len + 8 {
				h_off := plen - 8
				put_u64_le(mut mut_pay, h_off, rng)
			} else {
				mut_pay[6] ^= u8(1)
			}
			frame_len = codec.encode_frame_into(mut mut_frame, mut_pay[..plen], .crc32c, lim)!
		} else if mode == 7 {
			// CRC-valid payload length mismatch (shrink or grow payload by 1..8 bytes).
			delta := int(1 + ((rng >> 16) % 8))
			if (rng & 1) == 0 && plen > delta {
				frame_len = codec.encode_frame_into(mut mut_frame, mut_pay[..plen - delta],
					.crc32c, lim)!
			} else if plen + delta <= mut_pay.len {
				for k := 0; k < delta; k++ {
					mut_pay[plen + k] = u8(0)
				}
				frame_len = codec.encode_frame_into(mut mut_frame, mut_pay[..plen + delta],
					.crc32c, lim)!
			} else {
				frame_len = codec.encode_frame_into(mut mut_frame, mut_pay[..plen - 1], .crc32c,
					lim)!
			}
		} else {
			// Completely random CRC-valid payload bytes.
			rlen := int(1 + ((rng >> 16) % u64(plen)))
			for k := 0; k < rlen; k++ {
				rng = rng * 6364136223846793005 + 1442695040888963407
				mut_pay[k] = u8(rng >> 56)
			}
			frame_len = codec.encode_frame_into(mut mut_frame, mut_pay[..rlen], .crc32c, lim)!
		}

		if mut dec := decode_seq_dedup_window(mut_frame[..frame_len]) {
			verify_decoded_sdw_invariants(mut dec, mut_frame[..frame_len])!
			dec.destroy()
			accepted_count++
		} else {
			assert errors.code_of(err) == err_corrupt
			assert errors.category_of(err) == .corrupt
			errors.destroy_error(err)
			rejected_count++
		}
	}
	assert accepted_count > 0
	assert rejected_count > 300
	assert accepted_count + rejected_count == 400
}
