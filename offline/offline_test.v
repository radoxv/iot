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
import sync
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

fn write_crash_fixture(path string, data []u8) ! {
	mut f := os.create(path)!
	defer {
		f.close()
	}
	if data.len > 0 {
		_ = f.write(data)!
	}
}

fn test_ack_persistence_boundaries_unclean_reopen_and_replay() ! {
	tdir := os.temp_dir()
	pid := os.getpid()
	jpath := '${tdir}/iot_offline_ack_live_${pid}.jrnl'
	pre_path := '${tdir}/iot_offline_ack_pre_${pid}.jrnl'
	pre2_path := '${tdir}/iot_offline_ack_pre2_${pid}.jrnl'
	torn_path := '${tdir}/iot_offline_ack_torn_${pid}.jrnl'
	post_path := '${tdir}/iot_offline_ack_post_${pid}.jrnl'
	ooo_path := '${tdir}/iot_offline_ack_ooo_${pid}.jrnl'
	full_path := '${tdir}/iot_offline_ack_full_${pid}.jrnl'
	unsafe { tdir.free() }
	paths := [jpath, pre_path, pre2_path, torn_path, post_path, ooo_path, full_path]
	for p in paths {
		if os.exists(p) {
			os.rm(p)!
		}
	}
	defer {
		for p in paths {
			if os.exists(p) {
				os.rm(p) or {}
			}
			unsafe { p.free() }
		}
		unsafe { (&array(&paths)).free() }
	}

	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	t1 := make_test_sample_time(1700000500, 1001)!
	t2 := make_test_sample_time(1700000600, 2002)!
	t3 := make_test_sample_time(1700000700, 3003)!
	q1 := quality.new_quality(.valid, .ok, 0x05)!
	mut dev := iot.DeviceId{}
	make_test_device_id_into('tenant-a', 'dev-ack-crash', mut dev)!
	defer {
		dev.destroy()
	}
	mut p1 := [u8(`p`), `a`, `y`, `-`, `1`]
	mut p2 := [u8(`p`), `a`, `y`, `-`, `2`]
	mut p3 := [u8(`p`), `a`, `y`, `-`, `3`]
	defer {
		unsafe {
			p1.free()
			p2.free()
			p3.free()
		}
	}

	cfg := make_test_cfg('tenant-a', 4, 8, 3, .reject_new)
	mut s1 := open_file(jpath, cfg)!
	defer {
		s1.destroy()
	}
	_ = s1.enqueue(&ctx, &dev, 'k1', p1, t1, q1)!
	_ = s1.enqueue(&ctx, &dev, 'k2', p2, t2, q1)!
	st1 := s1.mark_inflight(&ctx, 1, 100)!

	// Boundary 1: snapshot live file BEFORE ack() without calling close() or sync().
	pre_ack_bytes := os.read_bytes(jpath)!
	defer {
		unsafe { pre_ack_bytes.free() }
	}
	write_crash_fixture(pre_path, pre_ack_bytes)!
	mut s_pre := open_file(pre_path, cfg)!
	defer {
		s_pre.destroy()
	}
	ds1_pre := s_pre.delivery_state(1)!
	assert ds1_pre.status == .retry_scheduled
	assert ds1_pre.attempts == 1
	assert ds1_pre.attempt_id == st1.attempt_id
	assert s_pre.checkpoint()!.committed_seq == 0
	assert s_pre.stats().pending_count == 2
	assert s_pre.stats().inflight_count == 0
	assert s_pre.stats().acked_count == 0

	// Replaying pre-crash ACK before re-dispatch fails closed without mutating state.
	if _ := s_pre.ack(&ctx, 1, st1.attempt_id) {
		assert false, 'replaying ACK on recovered retry_scheduled entry must fail'
	} else {
		assert errors.code_of(err) == err_invalid_state
		errors.destroy_error(err)
	}

	// Re-dispatch after crash recovery gets a fresh attempt_id; stale pre-crash ACK fails.
	st1_retry := s_pre.mark_inflight(&ctx, 1, 200)!
	assert st1_retry.attempt_id > st1.attempt_id
	assert st1_retry.attempts == 2
	if _ := s_pre.ack(&ctx, 1, st1.attempt_id) {
		assert false, 'stale pre-crash attempt_id must fail after re-dispatch'
	} else {
		assert errors.code_of(err) == err_stale_attempt
		errors.destroy_error(err)
	}
	ck_pre := s_pre.ack(&ctx, 1, st1_retry.attempt_id)!
	assert ck_pre.is_valid()
	assert ck_pre.committed_seq == 1
	assert ck_pre.acked_count == 1

	// Reopening AGAIN without close() must replay consecutive post-crash mark_inflight + ack cleanly.
	pre2_bytes := os.read_bytes(pre_path)!
	defer {
		unsafe { pre2_bytes.free() }
	}
	write_crash_fixture(pre2_path, pre2_bytes)!
	mut s_pre2 := open_file(pre2_path, cfg)!
	defer {
		s_pre2.destroy()
	}
	assert s_pre2.delivery_state(1)!.status == .acked
	assert s_pre2.checkpoint()!.committed_seq == 1
	assert s_pre2.checkpoint()!.acked_count == 1
	if _ := s_pre2.ack(&ctx, 1, st1_retry.attempt_id) {
		assert false, 'replaying ACK after reopen of committed entry must fail'
	} else {
		assert errors.code_of(err) == err_invalid_state
		errors.destroy_error(err)
	}

	// Boundary 2: persist ack() on s1 WITHOUT close(), then sweep EVERY torn byte cut
	// across the newly appended rec_ack frame.
	ck_live := s1.ack(&ctx, 1, st1.attempt_id)!
	assert ck_live.is_valid()
	assert ck_live.committed_seq == 1
	post_ack_bytes := os.read_bytes(jpath)!
	defer {
		unsafe { post_ack_bytes.free() }
	}
	assert post_ack_bytes.len > pre_ack_bytes.len

	mid_cut := pre_ack_bytes.len + (post_ack_bytes.len - pre_ack_bytes.len) / 2
	for cut := pre_ack_bytes.len + 1; cut < post_ack_bytes.len; cut++ {
		write_crash_fixture(torn_path, unsafe { post_ack_bytes[..cut] })!
		mut s_torn := open_file(torn_path, cfg)!
		assert s_torn.delivery_state(1)!.status == .retry_scheduled
		assert s_torn.checkpoint()!.committed_seq == 0
		assert s_torn.checkpoint()!.acked_count == 0
		mut pb := s_torn.pending(4)!
		assert pb.len() == 2
		mut e1 := pb.at(0)!
		assert e1.seq() == 1 && e1.payload_view() == p1
		e1.destroy()
		pb.destroy()
		if _ := s_torn.ack(&ctx, 1, st1.attempt_id) {
			s_torn.destroy()
			assert false, 'pre-crash ACK replay on torn-ack recovery must fail'
		} else {
			assert errors.code_of(err) == err_invalid_state
			errors.destroy_error(err)
		}
		if cut == mid_cut {
			d_rec := s_torn.mark_inflight(&ctx, 1, 300)!
			ck_rec := s_torn.ack(&ctx, 1, d_rec.attempt_id)!
			assert ck_rec.committed_seq == 1 && ck_rec.acked_count == 1
			// Verify torn-tail truncation + subsequent append survives another reopen.
			s_torn.destroy()
			mut s_torn2 := open_file(torn_path, cfg)!
			assert s_torn2.delivery_state(1)!.status == .acked
			assert s_torn2.checkpoint()!.committed_seq == 1
			s_torn2.destroy()
		} else {
			s_torn.destroy()
		}
	}

	// Boundary 3a: unclean crash immediately AFTER full rec_ack persisted (contiguous/reclaimed).
	write_crash_fixture(post_path, post_ack_bytes)!
	mut s_post := open_file(post_path, cfg)!
	defer {
		s_post.destroy()
	}
	assert s_post.delivery_state(1)!.status == .acked
	assert s_post.checkpoint()!.committed_seq == 1
	assert s_post.checkpoint()!.acked_count == 1
	if _ := s_post.ack(&ctx, 1, st1.attempt_id) {
		assert false, 'replaying ACK for already-acked reclaimed seq must fail'
	} else {
		assert errors.code_of(err) == err_invalid_state
		errors.destroy_error(err)
	}
	if _ := s_post.mark_inflight(&ctx, 1, 400) {
		assert false, 'mark_inflight on already-acked reclaimed seq must fail'
	} else {
		assert errors.code_of(err) == err_invalid_state
		errors.destroy_error(err)
	}
	assert s_post.checkpoint()!.committed_seq == 1
	assert s_post.stats().acked_count == 1

	// Boundary 3b: unclean crash immediately AFTER out-of-order rec_ack persisted (not yet reclaimed).
	_ = s1.enqueue(&ctx, &dev, 'k3', p3, t3, q1)!
	st3 := s1.mark_inflight(&ctx, 3, 500)!
	ck_ooo := s1.ack(&ctx, 3, st3.attempt_id)!
	assert ck_ooo.committed_seq == 1
	assert ck_ooo.acked_count == 2
	ooo_bytes := os.read_bytes(jpath)!
	defer {
		unsafe { ooo_bytes.free() }
	}
	write_crash_fixture(ooo_path, ooo_bytes)!
	mut s_ooo := open_file(ooo_path, cfg)!
	defer {
		s_ooo.destroy()
	}
	assert s_ooo.delivery_state(3)!.status == .acked
	assert s_ooo.delivery_state(2)!.status == .pending
	assert s_ooo.checkpoint()!.committed_seq == 1
	assert s_ooo.checkpoint()!.acked_count == 2
	if _ := s_ooo.ack(&ctx, 3, st3.attempt_id) {
		assert false, 'replaying ACK for out-of-order acked seq must fail'
	} else {
		assert errors.code_of(err) == err_invalid_state
		errors.destroy_error(err)
	}
	st2 := s_ooo.mark_inflight(&ctx, 2, 600)!
	ck_ooo_done := s_ooo.ack(&ctx, 2, st2.attempt_id)!
	assert ck_ooo_done.is_valid()
	assert ck_ooo_done.committed_seq == 3
	assert ck_ooo_done.acked_count == 3

	// Boundary 4: append_journal_ack failure at max_total_bytes rolls back live state atomically
	// and preserves pre-ack payload on unclean reopen.
	ack_delta := u64(post_ack_bytes.len - pre_ack_bytes.len)
	mut probe_cfg := cfg
	probe_cfg = SpoolConfig{
		...cfg
		journal: journal.JournalConfig{
			...cfg.journal
			max_record_bytes: 256
			max_total_bytes:  65536
		}
	}
	mut s_tight_probe := open_file(full_path, probe_cfg)!
	_ = s_tight_probe.enqueue(&ctx, &dev, 'tf1', p1, t1, q1)!
	_ = s_tight_probe.enqueue(&ctx, &dev, 'tf2', p2, t2, q1)!
	_ = s_tight_probe.enqueue(&ctx, &dev, 'tf3', p3, t3, q1)!
	_ = s_tight_probe.mark_inflight(&ctx, 1, 700)!
	base_bytes := os.read_bytes(full_path)!
	base_len := u64(base_bytes.len)
	unsafe { base_bytes.free() }
	s_tight_probe.destroy()
	assert base_len >= 256

	// Recreate file with cap large enough for enqueue+mark_inflight, but strictly too small for ack.
	os.rm(full_path)!
	mut tight_cfg := probe_cfg
	tight_cfg = SpoolConfig{
		...probe_cfg
		journal: journal.JournalConfig{
			...probe_cfg.journal
			max_total_bytes: base_len + ack_delta - 1
		}
	}
	mut s_full := open_file(full_path, tight_cfg)!
	defer {
		s_full.destroy()
	}
	_ = s_full.enqueue(&ctx, &dev, 'tf1', p1, t1, q1)!
	_ = s_full.enqueue(&ctx, &dev, 'tf2', p2, t2, q1)!
	_ = s_full.enqueue(&ctx, &dev, 'tf3', p3, t3, q1)!
	st_full := s_full.mark_inflight(&ctx, 1, 700)!
	if _ := s_full.ack(&ctx, 1, st_full.attempt_id) {
		assert false, 'ack exceeding journal max_total_bytes must fail'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	// Live state rolled back atomically to .inflight; checkpoint and counters untouched.
	assert s_full.delivery_state(1)!.status == .inflight
	assert s_full.checkpoint()!.committed_seq == 0
	assert s_full.stats().acked_count == 0
	assert s_full.stats().inflight_count == 1

	// Reopening with ample quota recovers seq 1 cleanly as .retry_scheduled with payload intact.
	mut s_full_reopen := open_file(full_path, cfg)!
	defer {
		s_full_reopen.destroy()
	}
	assert s_full_reopen.delivery_state(1)!.status == .retry_scheduled
	mut fb := s_full_reopen.pending(4)!
	defer {
		fb.destroy()
	}
	assert fb.len() == 3
	mut fe1 := fb.at(0)!
	defer {
		fe1.destroy()
	}
	assert fe1.seq() == 1
	assert fe1.payload_view() == p1
}

fn test_drop_oldest_out_of_order_ack_retry_unclean_recovery() ! {
	tdir := os.temp_dir()
	pid := os.getpid()
	jpath := '${tdir}/iot_offline_drop_ooo_${pid}.jrnl'
	snap_path := '${tdir}/iot_offline_drop_ooo_snap_${pid}.jrnl'
	unsafe { tdir.free() }
	if os.exists(jpath) {
		os.rm(jpath)!
	}
	if os.exists(snap_path) {
		os.rm(snap_path)!
	}
	defer {
		if os.exists(jpath) {
			os.rm(jpath) or {}
		}
		if os.exists(snap_path) {
			os.rm(snap_path) or {}
		}
		unsafe {
			jpath.free()
			snap_path.free()
		}
	}

	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	t0 := make_test_sample_time(1700000900, 900)!
	q0 := quality.valid()
	mut dev := iot.DeviceId{}
	make_test_device_id_into('tenant-a', 'dev-drop-ooo', mut dev)!
	defer {
		dev.destroy()
	}
	mut p := [u8(`d`), `r`, `o`, `p`]
	defer {
		unsafe { p.free() }
	}

	cfg := make_test_cfg('tenant-a', 2, 6, 3, .drop_oldest_unacked)
	mut s1 := open_file(jpath, cfg)!
	defer {
		s1.destroy()
	}
	_ = s1.enqueue(&ctx, &dev, 'k1', p, t0, q0)!
	_ = s1.enqueue(&ctx, &dev, 'k2', p, t0, q0)!
	d2 := s1.mark_inflight(&ctx, 2, 100)!
	_ = s1.ack(&ctx, 2, d2.attempt_id)!
	_ = s1.enqueue(&ctx, &dev, 'k3', p, t0, q0)!
	r4 := s1.enqueue(&ctx, &dev, 'k4', p, t0, q0)!
	assert r4.dropped_oldest
	assert s1.checkpoint()!.committed_seq == 2
	d3 := s1.mark_inflight(&ctx, 3, 200)!
	_ = s1.record_retry(&ctx, 3, d3.attempt_id, -42, 250)!

	// Unclean snapshot without close(); replay must reconcile drop_oldest checkpoint progression
	// before verifying the subsequent non-terminal rec_retry checkpoint.
	snap_bytes := os.read_bytes(jpath)!
	defer {
		unsafe { snap_bytes.free() }
	}
	write_crash_fixture(snap_path, snap_bytes)!
	mut s2 := open_file(snap_path, cfg)!
	defer {
		s2.destroy()
	}
	ck2 := s2.checkpoint()!
	assert ck2.is_valid()
	assert ck2.committed_seq == 2
	assert ck2.acked_count == 1
	assert s2.stats().dropped_count == 1
	assert s2.delivery_state(2)!.status == .acked
	assert s2.delivery_state(3)!.status == .retry_scheduled
	assert s2.delivery_state(4)!.status == .pending
	if _ := s2.delivery_state(1) {
		assert false, 'dropped seq 1 must be absent after recovery'
	} else {
		assert errors.code_of(err) == err_not_found
		errors.destroy_error(err)
	}
	if _ := s2.ack(&ctx, 2, d2.attempt_id) {
		assert false, 'replaying ACK for reclaimed seq 2 after drop_oldest recovery must fail'
	} else {
		assert errors.code_of(err) == err_invalid_state
		errors.destroy_error(err)
	}
}

fn recover_inflight_for_test(st_ro &SpoolState) ! {
	mut st := unsafe { &SpoolState(st_ro) }
	recover_inflight_entries(mut st)!
}

fn make_test_dedup_key(idx int) string {
	mut raw := unsafe { malloc_noscan(6) }
	unsafe {
		raw[0] = `r`
		raw[1] = `e`
		raw[2] = `-`
		raw[3] = u8(`0` + (idx / 10) % 10)
		raw[4] = u8(`0` + idx % 10)
		raw[5] = 0
		return raw.vstring_with_len(5)
	}
}

fn run_saturated_recovery_writer(path string, cfg SpoolConfig, ctx &bctx.Context, dev &iot.DeviceId, pay []u8, ts provenance.SampleTime, q quality.Quality) !Checkpoint {
	mut s := &Spool{}
	defer {
		s.destroy()
		unsafe { free(s) }
	}
	s_val := open_file(path, cfg)!
	unsafe {
		*s = s_val
	}
	_ = s.enqueue(ctx, dev, 'k-sat-1', pay, ts, q)!
	_ = s.enqueue(ctx, dev, 'k-sat-2', pay, ts, q)!
	d1 := s.mark_inflight(ctx, 1, 100)!
	s.state.entries[0].state_val = DeliveryState{
		...d1
		attempts: max_u32
	}
	recover_inflight_for_test(s.state)!
	assert s.delivery_state(1)!.status == .dead_letter
	assert s.stats().dead_letter_count == 1
	assert s.stats().retry_count == 1
	assert s.stats().pending_count == 1
	assert s.stats().inflight_count == 0
	ck1 := s.checkpoint()!
	assert ck1.is_valid()
	assert ck1.committed_seq == 1
	assert ck1.dead_letter_count == 1

	d2 := s.mark_inflight(ctx, 2, 200)!
	ck2 := s.ack(ctx, 2, d2.attempt_id)!
	assert ck2.is_valid()
	assert ck2.committed_seq == 2
	assert ck2.acked_count == 1
	assert ck2.dead_letter_count == 1
	s.close()!
	return ck2
}

fn test_sample_time_reopen_repersist_and_crash_max_retries() ! {
	tdir := os.temp_dir()
	sep := os.path_separator
	pid := os.getpid()
	p_spool1 := '${tdir}${sep}iot_offline_st_s1_${pid}.jrnl'
	p_spool2 := '${tdir}${sep}iot_offline_st_s2_${pid}.jrnl'
	p_retry1 := '${tdir}${sep}iot_offline_retry1_${pid}.jrnl'
	p_retry2 := '${tdir}${sep}iot_offline_retry2_${pid}.jrnl'
	p_sat := '${tdir}${sep}iot_offline_sat_${pid}.jrnl'
	p_sat2 := '${tdir}${sep}iot_offline_sat2_${pid}.jrnl'
	unsafe { tdir.free() }
	paths := [p_spool1, p_spool2, p_retry1, p_retry2, p_sat, p_sat2]
	defer {
		for p in paths {
			if os.exists(p) {
				os.rm(p) or {}
			}
			unsafe { p.free() }
		}
		unsafe { (&array(&paths)).free() }
	}
	for p in paths {
		if os.exists(p) {
			os.rm(p)!
		}
	}

	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut dev := iot.DeviceId{}
	make_test_device_id_into('tenant-a', 'dev-st-persist', mut dev)!
	defer {
		dev.destroy()
	}
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700001000), .manual)!,
		777_000)!
	defer {
		mc.destroy()
	}
	wall := clock.from_v_time(time.unix(1700001000), .manual)!
	t_wall := provenance.from_wall(wall)!
	t_ml := provenance.from_instant(clock.monotonic_now())!
	t_mm := provenance.from_instant_with_wall(mc.monotonic_now()!, wall)!
	t_ext_low := provenance.from_device_clock(42, 1000)!
	t_ext_hi62 := provenance.from_device_clock(u64(1) << 62, 123)!
	t_ext_max := provenance.from_device_clock_with_wall(max_u64, 456, wall)!
	q0 := quality.valid()
	mut pay := [u8(`o`), `k`]
	defer {
		unsafe { pay.free() }
	}

	// 1. Every accepted SampleTime survives close -> reopen -> re-enqueue into 2nd spool -> close -> reopen.
	cfg := make_test_cfg('tenant-a', 8, 16, 3, .reject_new)
	{
		mut s1 := open_file(p_spool1, cfg)!
		defer {
			s1.destroy()
		}
		_ = s1.enqueue(&ctx, &dev, 'k-wall', pay, t_wall, q0)!
		_ = s1.enqueue(&ctx, &dev, 'k-ml', pay, t_ml, q0)!
		_ = s1.enqueue(&ctx, &dev, 'k-mm', pay, t_mm, q0)!
		_ = s1.enqueue(&ctx, &dev, 'k-low', pay, t_ext_low, q0)!
		_ = s1.enqueue(&ctx, &dev, 'k-hi62', pay, t_ext_hi62, q0)!
		_ = s1.enqueue(&ctx, &dev, 'k-max', pay, t_ext_max, q0)!
		s1.close()!
	}

	mut s1_re := open_file(p_spool1, cfg)!
	defer {
		s1_re.destroy()
	}
	mut b1 := s1_re.pending(8)!
	defer {
		b1.destroy()
	}
	assert b1.len() == 6

	{
		mut s2 := open_file(p_spool2, cfg)!
		defer {
			s2.destroy()
		}
		for i := 0; i < b1.len(); i++ {
			mut e := b1.at(i)!
			defer {
				e.destroy()
			}
			mut dk := make_test_dedup_key(i)
			defer {
				unsafe { dk.free() }
			}
			_ = s2.enqueue(&ctx, &dev, dk, e.payload_view(), e.observed_at(), e.quality())!
		}
		s2.close()!
	}

	mut s2_re := open_file(p_spool2, cfg)!
	defer {
		s2_re.destroy()
	}
	mut b2 := s2_re.pending(8)!
	defer {
		b2.destroy()
	}
	assert b2.len() == 6
	for i := 0; i < b2.len(); i++ {
		mut e1 := b1.at(i)!
		defer {
			e1.destroy()
		}
		mut e2 := b2.at(i)!
		defer {
			e2.destroy()
		}
		assert e2.observed_at().same_domain(e1.observed_at())
		assert (e2.observed_at().monotonic_ns() or { u64(0) }) == (e1.observed_at().monotonic_ns() or {
			u64(0)
		})
	}

	// 2. Crash-recovery max_retries semantics:
	// (a) max_retries=2: 1 crash-interrupted inflight counts toward attempts, so the next failed
	//     record_retry (attempts == 2 >= max_retries) transitions directly to .dead_letter.
	cfg_r2 := make_test_cfg('tenant-a', 4, 8, 2, .reject_new)
	{
		mut sr2 := open_file(p_retry2, cfg_r2)!
		defer {
			sr2.destroy() // simulate crash before ack/record_retry
		}
		_ = sr2.enqueue(&ctx, &dev, 'k-r2', pay, t_ext_low, q0)!
		_ = sr2.mark_inflight(&ctx, 1, 100)!
	}

	mut sr2_re := open_file(p_retry2, cfg_r2)!
	defer {
		sr2_re.destroy()
	}
	assert sr2_re.delivery_state(1)!.status == .retry_scheduled
	assert sr2_re.delivery_state(1)!.attempts == 1
	d_r2 := sr2_re.mark_inflight(&ctx, 1, 200)!
	assert d_r2.attempts == 2
	dl_r2 := sr2_re.record_retry(&ctx, 1, d_r2.attempt_id, -9, 250)!
	assert dl_r2.status == .dead_letter

	// (b) max_retries=1: crash while inflight at attempts == max_retries recovers to
	//     .retry_scheduled (unknown outcome, not auto-dead-lettered); post-crash ack still commits.
	cfg_r1 := make_test_cfg('tenant-a', 4, 8, 1, .reject_new)
	{
		mut sr1 := open_file(p_retry1, cfg_r1)!
		defer {
			sr1.destroy() // simulate crash at attempts == max_retries
		}
		_ = sr1.enqueue(&ctx, &dev, 'k-r1', pay, t_ext_hi62, q0)!
		_ = sr1.mark_inflight(&ctx, 1, 100)!
	}

	mut sr1_re := open_file(p_retry1, cfg_r1)!
	defer {
		sr1_re.destroy()
	}
	assert sr1_re.delivery_state(1)!.status == .retry_scheduled
	assert sr1_re.delivery_state(1)!.attempts == 1
	d_r1 := sr1_re.mark_inflight(&ctx, 1, 200)!
	assert d_r1.attempts == 2
	ck_r1 := sr1_re.ack(&ctx, 1, d_r1.attempt_id)!
	assert ck_r1.committed_seq == 1
	assert sr1_re.delivery_state(1)!.status == .acked

	// (c) Saturated u32 attempt counter: live mark_inflight rejects with err_limit_exceeded,
	//     and crash recovery with inflight attempts == max_u32 transitions to .dead_letter
	//     so checkpoint advancement never stalls.
	{
		mut s_sat := open_file(p_sat, cfg_r1)!
		defer {
			s_sat.destroy()
		}
		_ = s_sat.enqueue(&ctx, &dev, 'k-sat', pay, t_ext_low, q0)!
		// Live guard when attempts == max_u32 on a .retry_scheduled entry.
		s_sat.state.entries[0].state_val = DeliveryState{
			seq:        1
			attempt_id: 1
			status:     .retry_scheduled
			attempts:   max_u32
		}
		if _ := s_sat.mark_inflight(&ctx, 1, 300) {
			assert false, 'saturated attempts must fail with err_limit_exceeded'
		} else {
			assert errors.code_of(err) == err_limit_exceeded
			errors.destroy_error(err)
		}
		// Simulate crash recovery of an inflight entry whose attempts reached max_u32.
		s_sat.state.entries[0].state_val = DeliveryState{
			seq:        1
			attempt_id: 1
			status:     .retry_scheduled
			attempts:   max_u32 - 1
		}
		d_sat := s_sat.mark_inflight(&ctx, 1, 400)!
		assert d_sat.attempts == max_u32
		// Verify replay_journal_into_state rejects a crafted wraparound (attempts == 0 after max_u32),
		// while a valid crash at attempts == max_u32 transitions to .dead_letter and advances ckpt.
	}
	// Construct a file-backed spool with entry 1 inflight at attempts == max_u32 and entry 2 pending:
	// verify recover_inflight_entries durably appends a .dead_letter rec_retry for entry 1,
	// subsequent mark_inflight+ack on entry 2 advances checkpoint to seq 2, and a real file-backed
	// reopen reconciles the full journal and checkpoint bit-for-bit without err_corrupt.
	expected_sat_ckpt := run_saturated_recovery_writer(p_sat2, cfg_r1, &ctx, &dev, pay,
		t_ext_low, q0)!

	mut s_sat2_re := open_file(p_sat2, cfg_r1)!
	defer {
		s_sat2_re.destroy()
	}
	ck_sat_re := s_sat2_re.checkpoint()!
	assert ck_sat_re.is_valid()
	assert ck_sat_re.committed_seq == 2
	assert ck_sat_re.acked_count == 1
	assert ck_sat_re.dead_letter_count == 1
	assert ck_sat_re.checksum == expected_sat_ckpt.checksum
	assert s_sat2_re.delivery_state(1)!.status == .dead_letter
	assert s_sat2_re.delivery_state(2)!.status == .acked
	assert s_sat2_re.stats().retry_count == 1

	// Also confirm replay rejects a crafted jump (0 -> max_u32) in p_sat as err_corrupt.
	if mut s_sat_f := open_file(p_sat, cfg_r1) {
		s_sat_f.destroy()
		assert false, 'crafted attempts jump must fail replay as err_corrupt'
	} else {
		assert errors.code_of(err) == err_corrupt
		errors.destroy_error(err)
	}
}

struct OfflineTsanGate {
mut:
	mtx    sync.Mutex
	ready  int
	go     bool
	stop   bool
	failed bool
}

fn (mut g OfflineTsanGate) mark_ready_and_wait() {
	g.mtx.lock()
	g.ready++
	g.mtx.unlock()
	for {
		g.mtx.lock()
		start := g.go || g.stop
		g.mtx.unlock()
		if start {
			return
		}
		time.sleep(1 * time.millisecond)
	}
}

fn (mut g OfflineTsanGate) wait_all_ready_and_go(expected int, timeout time.Duration) bool {
	sw := time.new_stopwatch()
	for {
		g.mtx.lock()
		if g.ready >= expected {
			g.go = true
			g.mtx.unlock()
			return true
		}
		if g.failed || sw.elapsed() >= timeout {
			g.go = true
			g.stop = true
			g.mtx.unlock()
			return false
		}
		g.mtx.unlock()
		time.sleep(1 * time.millisecond)
	}
}

fn (mut g OfflineTsanGate) mark_failed() {
	g.mtx.lock()
	g.failed = true
	g.mtx.unlock()
}

fn (mut g OfflineTsanGate) is_failed() bool {
	g.mtx.lock()
	f := g.failed
	g.mtx.unlock()
	return f
}

fn (mut g OfflineTsanGate) is_stopped() bool {
	g.mtx.lock()
	s := g.stop
	g.mtx.unlock()
	return s
}

fn (mut g OfflineTsanGate) signal_stop() {
	g.mtx.lock()
	g.go = true
	g.stop = true
	g.mtx.unlock()
}

struct OfflineEnqWorkerArgs {
mut:
	gate           &OfflineTsanGate
	spool          &Spool
	dev_id         &iot.DeviceId
	keys           []string
	obs_at         provenance.SampleTime
	enqueued       int
	deduped        int
	unexpected_err int
}

fn offline_enq_worker(args &OfflineEnqWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut pay := [u8(`o`), `f`, `f`, `l`]
	defer {
		unsafe { pay.free() }
	}
	q := quality.valid()
	a.gate.mark_ready_and_wait()
	for i := 0; i < a.keys.len; i++ {
		res := a.spool.enqueue(&ctx, a.dev_id, a.keys[i], pay, a.obs_at, q) or {
			a.unexpected_err = errors.code_of(err)
			errors.destroy_error(err)
			a.gate.mark_failed()
			return
		}
		if res.deduplicated {
			a.deduped++
		} else {
			a.enqueued++
		}
	}
}

struct OfflineDrainWorkerArgs {
mut:
	gate           &OfflineTsanGate
	spool          &Spool
	acked          int
	retried        int
	unexpected_err int
}

fn offline_drain_worker(args &OfflineDrainWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
		if a.unexpected_err != 0 {
			a.gate.mark_failed()
		}
	}
	a.gate.mark_ready_and_wait()
	for !a.gate.is_stopped() {
		mut batch := a.spool.pending(8) or {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == err_closed {
				return
			}
			a.unexpected_err = code
			return
		}
		n := batch.len()
		for i := 0; i < n; i++ {
			mut entry := batch.at(i) or {
				a.unexpected_err = errors.code_of(err)
				errors.destroy_error(err)
				batch.destroy()
				return
			}
			seq := entry.seq()
			entry.destroy()
			ds := a.spool.mark_inflight(&ctx, seq, 1000 + seq) or {
				code := errors.code_of(err)
				errors.destroy_error(err)
				if code == err_invalid_state || code == err_not_found || code == err_closed {
					continue
				}
				a.unexpected_err = code
				batch.destroy()
				return
			}
			if ds.attempts == 1 && seq % 2 == 0 {
				_ = a.spool.record_retry(&ctx, seq, ds.attempt_id, 503, 2000 + seq) or {
					a.unexpected_err = errors.code_of(err)
					errors.destroy_error(err)
					batch.destroy()
					return
				}
				a.retried++
			} else {
				_ = a.spool.ack(&ctx, seq, ds.attempt_id) or {
					a.unexpected_err = errors.code_of(err)
					errors.destroy_error(err)
					batch.destroy()
					return
				}
				a.acked++
			}
			if _ := a.spool.delivery_state(seq) {
			} else {
				code := errors.code_of(err)
				errors.destroy_error(err)
				if code != err_not_found && code != err_closed {
					a.unexpected_err = code
					batch.destroy()
					return
				}
			}
		}
		batch.destroy()
		if _ := a.spool.checkpoint() {
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code != err_closed {
				a.unexpected_err = code
				return
			}
		}
		if mut dl := a.spool.dead_letter(4) {
			dl.destroy()
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code != err_closed {
				a.unexpected_err = code
				return
			}
		}
		_ = a.spool.stats()
		if n == 0 {
			time.sleep(1 * time.millisecond)
		}
	}
}

fn test_concurrent_offline_spool_file_backed_tsan() ! {
	tdir := os.temp_dir()
	sep := os.path_separator
	pid := os.getpid()
	jpath := '${tdir}${sep}iot_offline_tsan_${pid}.jrnl'
	unsafe { tdir.free() }
	if os.exists(jpath) {
		os.rm(jpath)!
	}
	defer {
		if os.exists(jpath) {
			os.rm(jpath) or { errors.destroy_error(err) }
		}
		unsafe { jpath.free() }
	}

	cfg := SpoolConfig{
		tenant_id:         'tenant-a'
		max_entries:       64
		max_payload_bytes: 1024
		max_dedup_keys:    64
		max_retries:       3
		overflow:          .reject_new
		journal:           journal.JournalConfig{
			durability:       .buffered_write
			checksum:         .crc32c
			recovery:         .truncate_corrupt_tail
			max_record_bytes: 4096
			max_total_bytes:  262144
		}
	}
	spool_val := open_file(jpath, cfg)!
	mut spool := &Spool{}
	unsafe {
		*spool = spool_val
	}
	defer {
		spool.destroy()
		unsafe { free(spool) }
	}

	mut dev1 := iot.DeviceId{}
	make_test_device_id_into('tenant-a', 'dev-off-1', mut dev1)!
	defer {
		dev1.destroy()
	}
	mut dev2 := iot.DeviceId{}
	make_test_device_id_into('tenant-a', 'dev-off-2', mut dev2)!
	defer {
		dev2.destroy()
	}
	t0 := make_test_sample_time(1700000200, 2000)!

	keys1 := ['k1-00', 'k1-01', 'k1-02', 'k1-03', 'k1-04', 'k1-05', 'k1-06', 'k1-07', 'k1-08',
		'k1-09', 'k1-10', 'k1-11', 'k1-00', 'k1-01', 'k1-02']
	keys2 := ['k2-00', 'k2-01', 'k2-02', 'k2-03', 'k2-04', 'k2-05', 'k2-06', 'k2-07', 'k2-08',
		'k2-09', 'k2-10', 'k2-11']
	defer {
		unsafe {
			(&array(&keys1)).free()
			(&array(&keys2)).free()
		}
	}

	mut gate := &OfflineTsanGate{}
	gate.mtx.init()
	defer {
		gate.mtx.destroy()
		unsafe { free(gate) }
	}
	mut w_e1 := &OfflineEnqWorkerArgs{
		gate:   gate
		spool:  spool
		dev_id: &dev1
		keys:   keys1
		obs_at: t0
	}
	mut w_e2 := &OfflineEnqWorkerArgs{
		gate:   gate
		spool:  spool
		dev_id: &dev2
		keys:   keys2
		obs_at: t0
	}
	mut w_d1 := &OfflineDrainWorkerArgs{
		gate:  gate
		spool: spool
	}
	mut w_d2 := &OfflineDrainWorkerArgs{
		gate:  gate
		spool: spool
	}
	defer {
		unsafe {
			free(w_e1)
			free(w_e2)
			free(w_d1)
			free(w_d2)
		}
	}

	mut e1_joined := false
	mut e2_joined := false
	mut d1_joined := false
	mut d2_joined := false
	t_e1 := spawn offline_enq_worker(w_e1)
	t_e2 := spawn offline_enq_worker(w_e2)
	t_d1 := spawn offline_drain_worker(w_d1)
	t_d2 := spawn offline_drain_worker(w_d2)
	defer {
		gate.signal_stop()
		if !e1_joined {
			t_e1.wait()
		}
		if !e2_joined {
			t_e2.wait()
		}
		if !d1_joined {
			t_d1.wait()
		}
		if !d2_joined {
			t_d2.wait()
		}
	}

	if !gate.wait_all_ready_and_go(4, 5 * time.second) {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'offline tsan workers failed to become ready')
	}
	t_e1.wait()
	e1_joined = true
	t_e2.wait()
	e2_joined = true

	sw_drain := time.new_stopwatch()
	mut drained := false
	for sw_drain.elapsed() < 10 * time.second {
		if spool.stats().acked_count == 24 {
			drained = true
			break
		}
		if gate.is_failed() {
			break
		}
		time.sleep(1 * time.millisecond)
	}
	spool.sync()!
	gate.signal_stop()
	t_d1.wait()
	d1_joined = true
	t_d2.wait()
	d2_joined = true

	assert w_e1.unexpected_err == 0
	assert w_e1.enqueued == 12
	assert w_e1.deduped == 3
	assert w_e2.unexpected_err == 0
	assert w_e2.enqueued == 12
	assert w_e2.deduped == 0
	assert w_d1.unexpected_err == 0
	assert w_d2.unexpected_err == 0
	assert drained
	assert w_d1.acked + w_d2.acked == 24
	assert w_d1.retried + w_d2.retried == 12

	spool.close()!

	mut reopened := open_file(jpath, cfg)!
	defer {
		reopened.destroy()
	}
	ck := reopened.checkpoint()!
	assert ck.is_valid()
	assert ck.acked_count == 24
	assert ck.committed_seq == 24
	st := reopened.stats()
	assert st.total_enqueued == 24
	assert st.acked_count == 24
	assert st.retry_count == 12
	assert st.pending_count == 0
	assert st.inflight_count == 0
}
