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

fn make_test_identity_into(tenant_id string, device_key string, mut out_ident identity.Identity) ! {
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
		jti:      'jti-01'
		nonce:    'n-01'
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
	mut claims := verifier.verify_hs256(tok, 'idp.acme.test', &hmac_key, 'n-01')!
	unsafe { tok.free() }
	out_ident = claims.to_identity()!
	claims.destroy()
	verifier.destroy()
	hmac_key.destroy()
	mc.destroy()
}

fn make_test_device_id_into(tenant_id string, device_key string, mut out_id iot.DeviceId) ! {
	mut ident := identity.Identity{}
	make_test_identity_into(tenant_id, device_key, mut ident)!
	out_id = iot.device_id_from_identity(&ident)!
	ident.destroy()
}

fn make_test_sample_time(sec i64, mono u64) !provenance.SampleTime {
	wall := clock.from_v_time(time.unix(sec), .manual)!
	return provenance.from_device_clock_with_wall(42, mono, wall)
}

fn make_test_cfg(tenant_id string, max_entries int, max_dedup int, max_retries u32, overflow OverflowPolicy) SpoolConfig {
	return SpoolConfig{
		tenant_id:         tenant_id
		max_entries:       max_entries
		max_payload_bytes: 1024
		max_dedup_keys:    max_dedup
		max_retries:       max_retries
		overflow:          overflow
		journal:           journal.JournalConfig{
			durability:       .buffered_write
			checksum:         .crc32c
			recovery:         .truncate_corrupt_tail
			max_record_bytes: 4096
			max_total_bytes:  65536
		}
	}
}

fn test_config_validation_and_loss_boundary() ! {
	assert !is_lossless_under_drop_oldest()
	if _ := open_memory(SpoolConfig{}) {
		assert false, 'zero config must fail'
	} else {
		assert errors.code_of(err) == err_invalid_config
		assert errors.category_of(err) == .invalid_input
		errors.destroy_error(err)
	}
	undersized := make_test_cfg('tenant-a', 4, 3, 2, .reject_new)
	if _ := open_memory(undersized) {
		assert false, 'max_dedup_keys < max_entries must fail'
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	zero_retry := make_test_cfg('tenant-a', 4, 4, 0, .reject_new)
	if _ := open_memory(zero_retry) {
		assert false, 'max_retries == 0 must fail'
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := open_file('', make_test_cfg('tenant-a', 4, 4, 2, .reject_new)) {
		assert false, 'empty path must fail'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
}

fn test_enqueue_auth_tenant_limits_and_dedup() ! {
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut s := open_memory(make_test_cfg('tenant-a', 4, 4, 3, .reject_new))!
	defer {
		s.destroy()
	}
	t0 := make_test_sample_time(1700000100, 1000)!
	q0 := quality.new_quality(.valid, .ok, 0x15)!

	mut unauth := iot.new_discovery_hint('tenant-a', 'dev-1', 'mdns')!
	defer {
		unauth.destroy()
	}
	mut pay := [u8(`a`), `b`, `c`]
	defer {
		unsafe { pay.free() }
	}
	if _ := s.enqueue(&ctx, &unauth, 'k1', pay, t0, q0) {
		assert false, 'unauthenticated device must be rejected'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	mut wrong_tenant := iot.DeviceId{}
	make_test_device_id_into('tenant-b', 'dev-1', mut wrong_tenant)!
	defer {
		wrong_tenant.destroy()
	}
	if _ := s.enqueue(&ctx, &wrong_tenant, 'k1', pay, t0, q0) {
		assert false, 'tenant mismatch must be rejected'
	} else {
		assert errors.code_of(err) == err_tenant_mismatch
		errors.destroy_error(err)
	}

	mut dev1 := iot.DeviceId{}
	make_test_device_id_into('tenant-a', 'dev-1', mut dev1)!
	defer {
		dev1.destroy()
	}
	mut dev2 := iot.DeviceId{}
	make_test_device_id_into('tenant-a', 'dev-2', mut dev2)!
	defer {
		dev2.destroy()
	}

	if _ := s.enqueue(&ctx, &dev1, '', pay, t0, q0) {
		assert false, 'empty dedup_key must fail'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	mut big := []u8{len: 1025, cap: 1025}
	defer {
		unsafe { big.free() }
	}
	if _ := s.enqueue(&ctx, &dev1, 'big', big, t0, q0) {
		assert false, 'oversized payload must fail'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	r1 := s.enqueue(&ctx, &dev1, 'k1', pay, t0, q0)!
	assert r1.seq == 1
	assert !r1.deduplicated
	assert !r1.dropped_oldest

	r1_dup := s.enqueue(&ctx, &dev1, 'k1', pay, t0, q0)!
	assert r1_dup.seq == 1
	assert r1_dup.deduplicated

	// Same dedup_key on a different device is NOT a duplicate.
	r2 := s.enqueue(&ctx, &dev2, 'k1', pay, t0, q0)!
	assert r2.seq == 2
	assert !r2.deduplicated

	st := s.stats()
	assert st.total_enqueued == 2
	assert st.deduplicated_count == 1
	assert st.pending_count == 2

	mut batch := s.pending(10)!
	defer {
		batch.destroy()
	}
	assert batch.len() == 2
	mut e0 := batch.at(0)!
	defer {
		e0.destroy()
	}
	assert e0.seq() == 1
	assert e0.tenant_id() == 'tenant-a'
	assert e0.device_key() == 'dev-1'
	assert e0.dedup_key() == 'k1'
	assert e0.payload_view() == pay
	assert e0.observed_at().monotonic_ns() or { u64(0) } == 1000
	assert e0.quality().flags() == 0x15
}

fn test_overflow_policies_reject_and_drop_oldest() ! {
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	t0 := make_test_sample_time(1700000100, 1000)!
	q0 := quality.valid()
	mut dev := iot.DeviceId{}
	make_test_device_id_into('tenant-a', 'dev-1', mut dev)!
	defer {
		dev.destroy()
	}
	mut p1 := [u8(`p`), `1`]
	defer {
		unsafe { p1.free() }
	}

	// reject_new
	mut s_rej := open_memory(make_test_cfg('tenant-a', 2, 2, 2, .reject_new))!
	defer {
		s_rej.destroy()
	}
	_ = s_rej.enqueue(&ctx, &dev, 'k1', p1, t0, q0)!
	_ = s_rej.enqueue(&ctx, &dev, 'k2', p1, t0, q0)!
	if _ := s_rej.enqueue(&ctx, &dev, 'k3', p1, t0, q0) {
		assert false, 'reject_new must fail when full'
	} else {
		assert errors.code_of(err) == err_full
		assert errors.category_of(err) == .limit_exceeded
		errors.destroy_error(err)
	}
	assert s_rej.stats().total_enqueued == 2

	// drop_oldest_unacked
	mut s_drop := open_memory(make_test_cfg('tenant-a', 2, 4, 2, .drop_oldest_unacked))!
	defer {
		s_drop.destroy()
	}
	_ = s_drop.enqueue(&ctx, &dev, 'k1', p1, t0, q0)!
	_ = s_drop.enqueue(&ctx, &dev, 'k2', p1, t0, q0)!
	r3 := s_drop.enqueue(&ctx, &dev, 'k3', p1, t0, q0)!
	assert r3.seq == 3
	assert r3.dropped_oldest
	st := s_drop.stats()
	assert st.dropped_count == 1
	assert st.pending_count == 2
	assert st.total_enqueued == 3

	// Seq 1 was dropped, so delivery_state(1) returns err_not_found and checkpoint advances to 1.
	if _ := s_drop.delivery_state(1) {
		assert false, 'dropped entry must be removed'
	} else {
		assert errors.code_of(err) == err_not_found
		errors.destroy_error(err)
	}
	ck := s_drop.checkpoint()!
	assert ck.is_valid()
	assert ck.committed_seq == 1
}

fn test_inflight_ack_retry_dead_letter_and_stale_attempt() ! {
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	t0 := make_test_sample_time(1700000100, 1000)!
	q0 := quality.valid()
	mut dev := iot.DeviceId{}
	make_test_device_id_into('tenant-a', 'dev-1', mut dev)!
	defer {
		dev.destroy()
	}
	mut p := [u8(`x`)]
	defer {
		unsafe { p.free() }
	}

	mut s := open_memory(make_test_cfg('tenant-a', 4, 4, 2, .reject_new))!
	defer {
		s.destroy()
	}
	_ = s.enqueue(&ctx, &dev, 'k1', p, t0, q0)!
	_ = s.enqueue(&ctx, &dev, 'k2', p, t0, q0)!

	// Out-of-order ack on seq 2 holds committed_seq at 0.
	d2 := s.mark_inflight(&ctx, 2, 5000)!
	assert d2.attempts == 1
	assert d2.attempt_id == 1
	ck_hold := s.ack(&ctx, 2, d2.attempt_id)!
	assert ck_hold.is_valid()
	assert ck_hold.committed_seq == 0
	assert ck_hold.acked_count == 1

	// Tampering with Checkpoint invalidates is_valid().
	bad_ck := Checkpoint{
		...ck_hold
		committed_seq: 99
	}
	assert !bad_ck.is_valid()

	// Retry seq 1 once -> retry_scheduled; stale attempt_id rejected.
	d1_a := s.mark_inflight(&ctx, 1, 6000)!
	assert d1_a.attempts == 1
	assert d1_a.attempt_id == 2
	r1 := s.record_retry(&ctx, 1, d1_a.attempt_id, -11, 7000)!
	assert r1.status == .retry_scheduled
	assert r1.last_error_code == -11

	d1_b := s.mark_inflight(&ctx, 1, 8000)!
	assert d1_b.attempts == 2
	assert d1_b.attempt_id == 3

	if _ := s.ack(&ctx, 1, d1_a.attempt_id) {
		assert false, 'stale attempt_id ack must fail'
	} else {
		assert errors.code_of(err) == err_stale_attempt
		errors.destroy_error(err)
	}
	if _ := s.record_retry(&ctx, 1, d1_a.attempt_id, -99, 8500) {
		assert false, 'stale attempt_id retry must fail'
	} else {
		assert errors.code_of(err) == err_stale_attempt
		errors.destroy_error(err)
	}

	// Second retry hits max_retries (2) -> dead_letter, advancing committed_seq to 2.
	dl := s.record_retry(&ctx, 1, d1_b.attempt_id, -12, 9000)!
	assert dl.status == .dead_letter
	ck_done := s.checkpoint()!
	assert ck_done.is_valid()
	assert ck_done.committed_seq == 2
	assert ck_done.acked_count == 1
	assert ck_done.dead_letter_count == 1

	mut dl_batch := s.dead_letter(10)!
	defer {
		dl_batch.destroy()
	}
	assert dl_batch.len() == 1
	mut dl_e := dl_batch.at(0)!
	defer {
		dl_e.destroy()
	}
	assert dl_e.seq() == 1
	assert dl_e.state().status == .dead_letter
}

fn test_file_backed_crash_recovery_and_close_lifecycle() ! {
	tdir := os.temp_dir()
	mut fname := 'iot_offline_unit_${os.getpid()}.jrnl'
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
	t1 := make_test_sample_time(1700000100, 1111)!
	t2 := make_test_sample_time(1700000200, 2222)!
	q1 := quality.new_quality(.valid, .ok, 0x01)!
	q2 := quality.new_quality(.uncertain, .clock_skew, 0x07)!
	mut dev := iot.DeviceId{}
	make_test_device_id_into('tenant-a', 'dev-crash', mut dev)!
	defer {
		dev.destroy()
	}
	mut p1 := [u8(`a`), `1`]
	mut p2 := [u8(`b`), `2`, `3`]
	defer {
		unsafe { p1.free() }
		unsafe { p2.free() }
	}

	cfg := make_test_cfg('tenant-a', 4, 8, 3, .reject_new)
	mut s1 := open_file(jpath, cfg)!
	_ = s1.enqueue(&ctx, &dev, 'd1', p1, t1, q1)!
	_ = s1.enqueue(&ctx, &dev, 'd2', p2, t2, q2)!
	st1 := s1.mark_inflight(&ctx, 1, 100)!
	_ = s1.ack(&ctx, 1, st1.attempt_id)!
	_ = s1.mark_inflight(&ctx, 2, 200)!
	s1.sync()!
	s1.close()!
	// Idempotent close and closed-error check.
	s1.close()!
	if _ := s1.checkpoint() {
		assert false, 'closed spool must reject checkpoint()'
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	s1.destroy()
	s1.destroy()

	mut s2 := open_file(jpath, cfg)!
	defer {
		s2.destroy()
	}
	ds2 := s2.delivery_state(2)!
	assert ds2.status == .retry_scheduled
	assert ds2.attempts == 1
	st_after := s2.stats()
	assert st_after.inflight_count == 0
	assert st_after.pending_count == 1
	assert st_after.acked_count == 1

	mut batch := s2.pending(10)!
	defer {
		batch.destroy()
	}
	assert batch.len() == 1
	mut e2 := batch.at(0)!
	defer {
		e2.destroy()
	}
	assert e2.seq() == 2
	assert e2.payload_view() == p2
	assert e2.observed_at().monotonic_ns() or { u64(0) } == 2222
	assert e2.quality().status() == .uncertain
	assert e2.quality().reason() == .clock_skew
	assert e2.quality().flags() == 0x07

	// Dedup key 'd1' survived reopen.
	dup := s2.enqueue(&ctx, &dev, 'd1', p1, t1, q1)!
	assert dup.seq == 1
	assert dup.deduplicated

	// Wrong tenant fails closed on reopen.
	wrong_cfg := make_test_cfg('tenant-wrong', 4, 8, 3, .reject_new)
	if _ := open_file(jpath, wrong_cfg) {
		assert false, 'tenant mismatch on reopen must fail'
	} else {
		assert errors.code_of(err) == err_corrupt
		errors.destroy_error(err)
	}
}

fn test_hardening_dedup_validation_eviction_and_preencode() ! {
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	t0 := make_test_sample_time(1700000300, 100)!
	q0 := quality.valid()
	mut dev := iot.DeviceId{}
	make_test_device_id_into('tenant-a', 'dev-hard', mut dev)!
	defer {
		dev.destroy()
	}
	mut p := [u8(1), 2, 3, 4]
	defer {
		unsafe { p.free() }
	}

	mut s := open_memory(make_test_cfg('tenant-a', 1, 4, 2, .drop_oldest_unacked))!
	defer {
		s.destroy()
	}
	r1 := s.enqueue(&ctx, &dev, 'k1', p, t0, q0)!
	assert r1.seq == 1

	// (a) 4097-byte dedup_key rejected without dropping k1.
	mut too_long_bytes := []u8{len: 4097, init: `a`}
	too_long := too_long_bytes.bytestr()
	unsafe { too_long_bytes.free() }
	if _ := s.enqueue(&ctx, &dev, too_long, p, t0, q0) {
		assert false, '4097-byte dedup_key must fail'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	unsafe { too_long.free() }
	assert s.delivery_state(1)!.status == .pending
	assert s.stats().dropped_count == 0

	// (a2) non-UTF-8 dedup_key rejected without dropping k1.
	mut bad_utf8_bytes := [u8(0xff), u8(0xfe), u8(`x`)]
	bad_utf8 := bad_utf8_bytes.bytestr()
	unsafe { bad_utf8_bytes.free() }
	if _ := s.enqueue(&ctx, &dev, bad_utf8, p, t0, q0) {
		assert false, 'non-UTF-8 dedup_key must fail'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	unsafe { bad_utf8.free() }
	assert s.delivery_state(1)!.status == .pending
	assert s.stats().dropped_count == 0

	// (b) Dropping k1 removes its dedup key so re-enqueueing k1 spools a fresh entry.
	r2 := s.enqueue(&ctx, &dev, 'k2', p, t0, q0)!
	assert r2.seq == 2
	assert r2.dropped_oldest
	assert !r2.deduplicated

	r1_again := s.enqueue(&ctx, &dev, 'k1', p, t0, q0)!
	assert !r1_again.deduplicated
	assert r1_again.dropped_oldest
	assert r1_again.seq == 3
}

fn test_hardening_128_byte_ids_and_payload_reclamation() ! {
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	t0 := make_test_sample_time(1700000400, 200)!
	q0 := quality.valid()

	mut t_bytes := []u8{len: 128, init: `t`}
	long_tenant := t_bytes.bytestr()
	unsafe { t_bytes.free() }
	defer {
		unsafe { long_tenant.free() }
	}
	mut d_bytes := []u8{len: 128, init: `d`}
	long_dev := d_bytes.bytestr()
	unsafe { d_bytes.free() }
	defer {
		unsafe { long_dev.free() }
	}

	mut dev := iot.DeviceId{}
	make_test_device_id_into(long_tenant, long_dev, mut dev)!
	defer {
		dev.destroy()
	}

	mut s := open_memory(SpoolConfig{
		tenant_id:         long_tenant
		max_entries:       4
		max_payload_bytes: 512
		max_dedup_keys:    8
		max_retries:       3
		overflow:          .reject_new
		journal:           journal.JournalConfig{
			durability:       .buffered_write
			checksum:         .crc32c
			recovery:         .truncate_corrupt_tail
			max_record_bytes: 4096
			max_total_bytes:  1048576
		}
	})!
	defer {
		s.destroy()
	}

	// (c) Full lifecycle with 128-byte tenant and device_key.
	mut pay := []u8{len: 256, init: 0x5a}
	defer {
		unsafe { pay.free() }
	}
	r1 := s.enqueue(&ctx, &dev, 'dk-128', pay, t0, q0)!
	ds1a := s.mark_inflight(&ctx, r1.seq, 10)!
	_ = s.record_retry(&ctx, r1.seq, ds1a.attempt_id, -7, 20)!
	ds1b := s.mark_inflight(&ctx, r1.seq, 30)!
	ck1 := s.ack(&ctx, r1.seq, ds1b.attempt_id)!
	assert ck1.is_valid()
	assert ck1.committed_seq == 1
	assert ck1.acked_count == 1
	assert s.delivery_state(r1.seq)!.status == .acked

	// (d) Repeated enqueue+ack loop reclaims committed payloads (0 leaks under LSan).
	mut dk_buf := [u8(`l`), `o`, `o`, `p`, `-`, `0`, `0`]
	defer {
		unsafe { dk_buf.free() }
	}
	for i := 0; i < 40; i++ {
		dk_buf[5] = u8(`0` + i / 10)
		dk_buf[6] = u8(`0` + i % 10)
		dk := unsafe { tos(dk_buf.data, dk_buf.len) }
		enq := s.enqueue(&ctx, &dev, dk, pay, t0, q0)!
		inf := s.mark_inflight(&ctx, enq.seq, u64(100 + i))!
		ck := s.ack(&ctx, enq.seq, inf.attempt_id)!
		assert ck.committed_seq == enq.seq
	}
	assert s.stats().acked_count == 41
	assert s.stats().pending_count == 0
	assert s.stats().inflight_count == 0
}
