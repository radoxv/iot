module offline

import base.clock
import base.context as bctx
import base.errors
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
