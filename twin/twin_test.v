module twin

import base.clock as base_clock
import base.errors
import iot
import math
import observations.provenance
import observations.quality
import observe
import security.identity
import security.primitives
import syncdata.clock
import time

fn make_test_device_id_into(tenant_id string, device_key string, mut out_id iot.DeviceId) ! {
	mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000000),
		.manual)!, 1_000_000)!
	clk := observe.manual_clock_ref(mc) or {
		mc.destroy()
		return err
	}
	mut key_bytes := [u8(`k`), `e`, `y`, `-`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`,
		`a`, `b`, `c`, `d`, `e`, `f`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`, `b`]
	mut hmac_key := primitives.new_key(primitives.KeyConfig{
		key_id:      'idp-k1'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, key_bytes) or {
		unsafe { key_bytes.free() }
		mc.destroy()
		return err
	}
	unsafe { key_bytes.free() }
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
	}, &hmac_key, 2048) or {
		hmac_key.destroy()
		mc.destroy()
		return err
	}
	mut issuers := []string{cap: 1}
	unsafe { issuers.flags.set(.noslices) }
	issuers << 'idp.acme.test'.clone()
	mut algs := []identity.TokenAlg{cap: 1}
	unsafe { algs.flags.set(.noslices) }
	algs << identity.TokenAlg.hs256
	mut verifier := identity.new_token_verifier(identity.VerifierConfig{
		allowed_issuers:    issuers
		expected_audience:  'iot.control'
		allowed_algs:       algs
		max_clock_skew_sec: 30
		max_token_bytes:    2048
		require_nonce:      true
		require_jti:        true
		clock:              clk
	}) or {
		unsafe {
			issuers.free()
			algs.free()
			tok.free()
		}
		hmac_key.destroy()
		mc.destroy()
		return err
	}
	unsafe {
		issuers.free()
		algs.free()
	}
	mut claims := verifier.verify_hs256(tok, 'idp.acme.test', &hmac_key, 'n-01') or {
		unsafe { tok.free() }
		verifier.destroy()
		hmac_key.destroy()
		mc.destroy()
		return err
	}
	unsafe { tok.free() }
	mut ident := claims.to_identity() or {
		claims.destroy()
		verifier.destroy()
		hmac_key.destroy()
		mc.destroy()
		return err
	}
	claims.destroy()
	verifier.destroy()
	hmac_key.destroy()
	mc.destroy()
	out_id = iot.device_id_from_identity(&ident) or {
		ident.destroy()
		return err
	}
	ident.destroy()
}

fn make_test_twin(tenant_id string, device_key string, replica_num u64, policy ConflictPolicy) !Twin {
	mut dev_id := iot.DeviceId{}
	make_test_device_id_into(tenant_id, device_key, mut dev_id)!
	rep := clock.new_replica_id(replica_num) or {
		dev_id.destroy()
		return err
	}
	tw := new_twin(TwinConfig{
		device_id:       dev_id
		local_replica:   rep
		conflict_policy: policy
		max_properties:  16
		max_key_bytes:   64
		max_value_bytes: 128
		max_age:         30 * time.second
		vector_clock:    clock.VectorClockConfig{
			max_replicas: 8
			max_counter:  1000
		}
	}) or {
		dev_id.destroy()
		return err
	}
	dev_id.destroy()
	return tw
}

fn test_property_value_validation_and_equality() ! {
	assert !has_implicit_physical_side_effects()

	b1 := new_bool_value(true)
	b2 := new_bool_value(false)
	assert b1.is_valid()
	assert b1.kind() == .bool_val
	assert b1.bool_value() or { false }
	assert !b1.equals(&b2)

	i1 := new_i64_value(42)
	assert i1.kind() == .int_val
	assert i1.i64_value() or { 0 } == 42
	assert !i1.equals(&b1)

	f_pos := new_f64_value(0.0)!
	f_neg := new_f64_value(-0.0)!
	assert f_pos.equals(&f_neg)
	assert f_pos.f64_value() or { 1.0 } == 0.0

	if _ := new_f64_value(math.nan()) {
		assert false, 'NaN should fail'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	if _ := new_f64_value(math.inf(1)) {
		assert false, '+Inf should fail'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	if _ := new_f64_value(math.inf(-1)) {
		assert false, '-Inf should fail'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	mut s1 := new_string_value('hello', 16)!
	defer {
		s1.destroy()
	}
	mut s1_clone := s1.clone()
	defer {
		s1_clone.destroy()
	}
	assert s1.equals(&s1_clone)
	assert s1.string_value() or { '' } == 'hello'

	if _ := new_string_value('toolong', 3) {
		assert false, 'oversized string should fail'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if _ := new_string_value('a', 0) {
		assert false, 'zero max_bytes should fail'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
}

fn test_twin_config_validation_and_destroy_idempotent() ! {
	mut hint := iot.new_discovery_hint('tenant-a', 'dev-1', 'mdns')!
	defer {
		hint.destroy()
	}
	rep := clock.new_replica_id(1)!
	if mut tw := new_twin(TwinConfig{
		device_id:       hint
		local_replica:   rep
		conflict_policy: .reject_concurrent
		max_properties:  8
		max_key_bytes:   32
		max_value_bytes: 64
		max_age:         10 * time.second
		vector_clock:    clock.VectorClockConfig{
			max_replicas: 4
			max_counter:  100
		}
	}) {
		tw.destroy()
		assert false, 'unauthenticated hint should fail'
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut tw := make_test_twin('tenant-a', 'dev-1', 1, .reject_concurrent)!
	mut cloned_id := tw.device_id_clone()!
	assert tw.matches_device(&cloned_id)
	cloned_id.destroy()
	tw.destroy()
	tw.destroy()
}

fn test_desired_cas_remove_and_capacity() ! {
	mut tw := make_test_twin('tenant-a', 'dev-1', 1, .reject_concurrent)!
	defer {
		tw.destroy()
	}
	v1 := new_i64_value(10)
	v2 := new_i64_value(20)
	r1 := tw.set_desired('target_rpm', &v1, 0)!
	assert r1 == 1
	assert tw.desired_count() == 1
	assert tw.desired_key_at(0) or { '' } == 'target_rpm'

	// Stale expected_local_rev fails atomically
	if _ := tw.set_desired('target_rpm', &v2, 0) {
		assert false, 'stale CAS should fail'
	} else {
		assert errors.code_of(err) == err_conflict
		errors.destroy_error(err)
	}
	mut got := tw.desired_get('target_rpm')!
	defer {
		got.destroy()
	}
	got_val := got.value_clone()
	assert got_val.i64_value() or { 0 } == 10

	r2 := tw.remove_desired('target_rpm', r1)!
	assert r2 == 2
	assert tw.desired_count() == 0
}

fn test_reported_monotonicity_absent_and_diff_at() ! {
	mut tw := make_test_twin('tenant-a', 'dev-1', 1, .reject_concurrent)!
	defer {
		tw.destroy()
	}
	mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000000),
		.manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	mut src := provenance.new_source('sensor-1')!
	defer {
		src.destroy()
	}

	t0 := provenance.from_instant(mc.monotonic_now()!)!
	mc.advance(10 * time.second)!
	t1 := provenance.from_instant(mc.monotonic_now()!)!

	v0 := new_i64_value(0)
	v5 := new_i64_value(5)
	_ = tw.set_desired('valve', &v5, 0)!

	// Newer observation at t1
	rep_rev1 := tw.report_observed('valve', &v5, t1, quality.valid(), src)!
	assert rep_rev1 == 1

	// Out-of-order older observation at t0 rejected atomically
	if _ := tw.report_observed('valve', &v0, t0, quality.valid(), src) {
		assert false, 'older observation should fail'
	} else {
		assert errors.code_of(err) == err_stale_observation
		errors.destroy_error(err)
	}
	mut rp := tw.reported_get('valve')!
	defer {
		rp.destroy()
	}
	rp_v := rp.value_clone() or { new_i64_value(-1) }
	assert rp_v.i64_value() or { -1 } == 5

	// Cross-domain rejected
	t_ext := provenance.from_device_clock(7, 100)!
	if _ := tw.diff_at(t_ext) {
		assert false, 'cross-domain diff_at should fail'
	} else {
		assert errors.code_of(err) == err_clock_domain_mismatch
		errors.destroy_error(err)
	}

	// Fresh at t1 -> converged
	mut d_fresh := tw.diff_at(t1)!
	assert d_fresh.is_converged()
	assert d_fresh.blocking_delta_count() == 0
	d_fresh.destroy()

	// Stale at t1 + 31s
	mc.advance(31 * time.second)!
	t_stale := provenance.from_instant(mc.monotonic_now()!)!
	mut d_stale := tw.diff_at(t_stale)!
	assert !d_stale.is_converged()
	assert d_stale.blocking_delta_count() == 1
	mut delta0 := d_stale.at(0)!
	assert delta0.kind() == .reported_stale
	delta0.destroy()
	d_stale.destroy()

	// Absent observation is distinct from numeric zero
	_ = tw.set_desired('zero_key', &v0, tw.desired_revision())!
	_ = tw.report_absent('zero_key', t_stale, quality.unknown(.comm_loss)!, src)!
	mut d_abs := tw.diff_at(t_stale)!
	assert !d_abs.is_converged()
	mut found_unknown := false
	for idx in 0 .. d_abs.len() {
		mut dl := d_abs.at(idx)!
		if dl.key() == 'zero_key' && dl.kind() == .reported_unknown {
			found_unknown = true
		}
		dl.destroy()
	}
	assert found_unknown
	d_abs.destroy()
}

fn test_merge_device_mismatch_and_conflict_resolution() ! {
	mut tw1 := make_test_twin('tenant-a', 'dev-1', 1, .record_pending)!
	defer {
		tw1.destroy()
	}
	mut tw2 := make_test_twin('tenant-a', 'dev-1', 2, .record_pending)!
	defer {
		tw2.destroy()
	}
	mut tw_other := make_test_twin('tenant-a', 'dev-2', 3, .record_pending)!
	defer {
		tw_other.destroy()
	}

	v1 := new_i64_value(10)
	v2 := new_i64_value(20)
	_ = tw1.set_desired('mode', &v1, 0)!
	_ = tw2.set_desired('mode', &v2, 0)!

	mut u2 := tw2.export_desired_update('mode')!
	defer {
		u2.destroy()
	}
	if _ := tw_other.merge_remote_desired(&u2) {
		assert false, 'device mismatch should fail'
	} else {
		assert errors.code_of(err) == err_device_mismatch
		errors.destroy_error(err)
	}

	ord := tw1.merge_remote_desired(&u2)!
	assert ord == .concurrent
	assert tw1.pending_conflict_count() == 1
	mut pc := tw1.pending_conflict_at(0)!
	assert pc.key() == 'mode'
	assert pc.local_value_clone().i64_value() or { 0 } == 10
	assert pc.remote_value_clone().i64_value() or { 0 } == 20
	pc.destroy()

	_ = tw1.resolve_conflict('mode', true)!
	assert tw1.pending_conflict_count() == 0
	mut resolved := tw1.desired_get('mode')!
	assert resolved.value_clone().i64_value() or { 0 } == 20
	resolved.destroy()
}

fn test_borrowed_key_uaf_safety() ! {
	mut tw := make_test_twin('tenant-a', 'dev-1', 1, .record_pending)!
	defer {
		tw.destroy()
	}
	mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000000),
		.manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	mut src := provenance.new_source('sensor-1')!
	defer {
		src.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	mc.advance(1 * time.second)!
	t1 := provenance.from_instant(mc.monotonic_now()!)!
	mc.advance(1 * time.second)!
	t2 := provenance.from_instant(mc.monotonic_now()!)!

	v1 := new_i64_value(10)
	v2 := new_i64_value(20)
	_ = tw.set_desired('alpha', &v1, 0)!
	k_des := tw.desired_key_at(0) or { return error('missing desired key') }
	_ = tw.set_desired(k_des, &v2, tw.desired_revision())!
	k_des2 := tw.desired_key_at(0) or { return error('missing desired key 2') }
	_ = tw.remove_desired(k_des2, tw.desired_revision())!
	assert tw.desired_count() == 0

	_ = tw.report_observed('beta', &v1, t0, quality.valid(), src)!
	k_rep := tw.reported_key_at(0) or { return error('missing reported key') }
	_ = tw.report_observed(k_rep, &v2, t1, quality.valid(), src)!
	k_rep2 := tw.reported_key_at(0) or { return error('missing reported key 2') }
	_ = tw.report_absent(k_rep2, t2, quality.unknown(.comm_loss)!, src)!

	// Also exercise resolve_conflict with borrowed desired_key_at(0)
	mut tw2 := make_test_twin('tenant-a', 'dev-1', 2, .record_pending)!
	defer {
		tw2.destroy()
	}
	_ = tw.set_desired('gamma', &v1, tw.desired_revision())!
	_ = tw2.set_desired('gamma', &v2, 0)!
	mut u2 := tw2.export_desired_update('gamma')!
	defer {
		u2.destroy()
	}
	_ = tw.merge_remote_desired(&u2)!
	k_conf := tw.desired_key_at(0) or { return error('missing conflict key') }
	_ = tw.resolve_conflict(k_conf, true)!
	assert tw.pending_conflict_count() == 0
}

fn run_three_write_perm(u_high &DesiredUpdate, u_mid &DesiredUpdate, u_low &DesiredUpdate, p0 int, p1 int, p2 int, id u64, mut out_rev Revision) ! {
	mut sink := make_test_twin('tenant-a', 'dev-1', id, .prefer_higher_replica)!
	defer {
		sink.destroy()
	}
	if p0 == 0 {
		_ = sink.merge_remote_desired(u_high)!
	} else if p0 == 1 {
		_ = sink.merge_remote_desired(u_mid)!
	} else {
		_ = sink.merge_remote_desired(u_low)!
	}
	if p1 == 0 {
		_ = sink.merge_remote_desired(u_high)!
	} else if p1 == 1 {
		_ = sink.merge_remote_desired(u_mid)!
	} else {
		_ = sink.merge_remote_desired(u_low)!
	}
	if p2 == 0 {
		_ = sink.merge_remote_desired(u_high)!
	} else if p2 == 1 {
		_ = sink.merge_remote_desired(u_mid)!
	} else {
		_ = sink.merge_remote_desired(u_low)!
	}
	mut prop := sink.desired_get('speed')!
	assert prop.value_clone().i64_value() or { -1 } == 200
	assert prop.writer().value() == 2
	prop.destroy()
	out_rev = sink.desired_revision_clone()!
}

fn test_three_write_causal_convergence_all_permutations() ! {
	mut r_low := make_test_twin('tenant-a', 'dev-1', 1, .prefer_higher_replica)!
	mut r_mid := make_test_twin('tenant-a', 'dev-1', 2, .prefer_higher_replica)!
	mut r_high := make_test_twin('tenant-a', 'dev-1', 3, .prefer_higher_replica)!
	defer {
		r_low.destroy()
		r_mid.destroy()
		r_high.destroy()
	}

	v_high := new_i64_value(300)
	v_mid := new_i64_value(200)
	v_low := new_i64_value(100)

	_ = r_high.set_desired('speed', &v_high, 0)!
	mut u_high := r_high.export_desired_update('speed')!
	defer {
		u_high.destroy()
	}

	// low observes high, then writes v_low (so low causally supersedes high)
	_ = r_low.merge_remote_desired(&u_high)!
	_ = r_low.set_desired('speed', &v_low, r_low.desired_revision())!
	mut u_low := r_low.export_desired_update('speed')!
	defer {
		u_low.destroy()
	}

	// mid writes concurrently with both high and low
	_ = r_mid.set_desired('speed', &v_mid, 0)!
	mut u_mid := r_mid.export_desired_update('speed')!
	defer {
		u_mid.destroy()
	}

	orders := [
		[0, 1, 2],
		[0, 2, 1],
		[1, 0, 2],
		[1, 2, 0],
		[2, 0, 1],
		[2, 1, 0],
	]
	defer {
		for ord_row in orders {
			unsafe { ord_row.free() }
		}
		unsafe { orders.free() }
	}
	mut ref_rev := Revision{}
	mut has_ref := false
	defer {
		ref_rev.destroy()
	}

	for ord_idx, perm in orders {
		mut crev := Revision{}
		run_three_write_perm(&u_high, &u_mid, &u_low, perm[0], perm[1], perm[2], u64(10 + ord_idx),
			mut crev)!
		if !has_ref {
			ref_rev = crev
			has_ref = true
		} else {
			assert ref_rev.compare(&crev)! == .equal
			assert ref_rev.local_seq() == crev.local_seq()
			crev.destroy()
		}
	}
}

fn test_tombstone_prevents_resurrection_and_re_set_dominates() ! {
	mut tw1 := make_test_twin('tenant-a', 'dev-1', 1, .prefer_higher_replica)!
	mut tw2 := make_test_twin('tenant-a', 'dev-1', 2, .prefer_higher_replica)!
	defer {
		tw1.destroy()
		tw2.destroy()
	}

	v1 := new_i64_value(11)
	v2 := new_i64_value(22)
	_ = tw1.set_desired('k', &v1, 0)!
	mut u_old := tw1.export_desired_update('k')!
	defer {
		u_old.destroy()
	}

	// Replicate to tw2, then tw1 updates and deletes k
	_ = tw2.merge_remote_desired(&u_old)!
	_ = tw1.set_desired('k', &v2, tw1.desired_revision())!
	mut u_newer := tw1.export_desired_update('k')!
	defer {
		u_newer.destroy()
	}
	_ = tw1.remove_desired('k', tw1.desired_revision())!
	assert tw1.desired_count() == 0

	// Delayed older update must NOT resurrect k
	ord_old := tw1.merge_remote_desired(&u_old)!
	assert ord_old == .happens_after
	assert tw1.desired_count() == 0

	// Re-setting k must causally dominate the deletion and older updates
	_ = tw1.set_desired('k', &v2, tw1.desired_revision())!
	assert tw1.desired_count() == 1
	mut u_reset := tw1.export_desired_update('k')!
	defer {
		u_reset.destroy()
	}
	assert u_old.key() == 'k'
	ord_tw2 := tw2.merge_remote_desired(&u_reset)!
	assert ord_tw2 == .happens_before
	mut p2 := tw2.desired_get('k')!
	assert p2.value_clone().i64_value() or { 0 } == 22
	p2.destroy()
}

fn test_remote_merge_invalidates_stale_cas_token() ! {
	mut tw1 := make_test_twin('tenant-a', 'dev-1', 1, .prefer_higher_replica)!
	mut tw2 := make_test_twin('tenant-a', 'dev-1', 2, .prefer_higher_replica)!
	defer {
		tw1.destroy()
		tw2.destroy()
	}

	v1 := new_i64_value(1)
	v2 := new_i64_value(2)
	v3 := new_i64_value(3)
	// Advance tw1 twice so local_seq is 2
	_ = tw1.set_desired('a', &v1, 0)!
	stale_cas := tw1.set_desired('a', &v2, 1)!
	assert stale_cas == 2

	// tw2 has smaller local_seq (1)
	_ = tw2.set_desired('b', &v3, 0)!
	mut u2 := tw2.export_desired_update('b')!
	defer {
		u2.destroy()
	}
	_ = tw1.merge_remote_desired(&u2)!
	assert tw1.desired_revision() > stale_cas

	// Stale CAS token must be rejected!
	if _ := tw1.set_desired('a', &v3, stale_cas) {
		assert false, 'stale CAS token should be rejected after remote merge'
	} else {
		assert errors.code_of(err) == err_conflict
		errors.destroy_error(err)
	}
}

fn test_twin_concurrent_merge_and_resolve_vc_limit_atomicity() ! {
	mut dev_id := iot.DeviceId{}
	make_test_device_id_into('tenant-lim', 'dev-lim', mut dev_id)!
	defer {
		dev_id.destroy()
	}
	r1 := clock.new_replica_id(1)!
	r2 := clock.new_replica_id(2)!
	r3 := clock.new_replica_id(3)!

	// 1. prefer_higher_replica with max_replicas == 2: merging 3rd concurrent replica fails cleanly
	//    with err_limit_exceeded and preserves full causal revision, branches, and winning value,
	//    while allowing subsequent valid merges from existing replicas.
	mut tw1 := new_twin(TwinConfig{
		device_id:       dev_id
		local_replica:   r1
		conflict_policy: .prefer_higher_replica
		max_properties:  4
		max_key_bytes:   32
		max_value_bytes: 32
		max_age:         10 * time.second
		vector_clock:    clock.VectorClockConfig{
			max_replicas: 2
			max_counter:  10
		}
	})!
	defer {
		tw1.destroy()
	}
	mut tw2 := new_twin(TwinConfig{
		device_id:       dev_id
		local_replica:   r2
		conflict_policy: .prefer_higher_replica
		max_properties:  4
		max_key_bytes:   32
		max_value_bytes: 32
		max_age:         10 * time.second
		vector_clock:    clock.VectorClockConfig{
			max_replicas: 2
			max_counter:  10
		}
	})!
	defer {
		tw2.destroy()
	}
	mut tw3 := new_twin(TwinConfig{
		device_id:       dev_id
		local_replica:   r3
		conflict_policy: .prefer_higher_replica
		max_properties:  4
		max_key_bytes:   32
		max_value_bytes: 32
		max_age:         10 * time.second
		vector_clock:    clock.VectorClockConfig{
			max_replicas: 2
			max_counter:  10
		}
	})!
	defer {
		tw3.destroy()
	}
	v1 := new_i64_value(10)
	v2 := new_i64_value(20)
	v3 := new_i64_value(30)
	v4 := new_i64_value(40)
	_ = tw1.set_desired('k', &v1, 0)!
	_ = tw2.set_desired('k', &v2, 0)!
	_ = tw3.set_desired('k', &v3, 0)!
	mut u2 := tw2.export_desired_update('k')!
	defer {
		u2.destroy()
	}
	mut u3 := tw3.export_desired_update('k')!
	defer {
		u3.destroy()
	}
	assert tw1.merge_remote_desired(&u2)! == .concurrent
	rev_before := tw1.desired_revision()
	mut causal_before := tw1.desired_revision_clone()!
	defer {
		causal_before.destroy()
	}
	if _ := tw1.merge_remote_desired(&u3) {
		assert false, 'merging 3rd replica into max_replicas=2 twin must fail'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		assert errors.category_of(err) == .limit_exceeded
		errors.destroy_error(err)
	}
	assert tw1.desired_revision() == rev_before
	mut causal_after := tw1.desired_revision_clone()!
	defer {
		causal_after.destroy()
	}
	assert causal_before.compare(&causal_after)! == .equal
	mut got_k := tw1.desired_get('k')!
	defer {
		got_k.destroy()
	}
	got_v := got_k.value_clone()
	assert got_v.i64_value() or { 0 } == 20
	// Subsequent valid update from replica 2 still merges cleanly.
	_ = tw2.set_desired('k', &v4, tw2.desired_revision())!
	mut u2_next := tw2.export_desired_update('k')!
	defer {
		u2_next.destroy()
	}
	assert tw1.merge_remote_desired(&u2_next)! == .concurrent
	mut got_k2 := tw1.desired_get('k')!
	defer {
		got_k2.destroy()
	}
	got_v2 := got_k2.value_clone()
	assert got_v2.i64_value() or { 0 } == 40

	// 2. record_pending + resolve_conflict when max_counter is saturated: fails atomically
	//    without corrupting desired state, causal revision, or pending conflict!
	mut tw_p := new_twin(TwinConfig{
		device_id:       dev_id
		local_replica:   r1
		conflict_policy: .record_pending
		max_properties:  4
		max_key_bytes:   32
		max_value_bytes: 32
		max_age:         10 * time.second
		vector_clock:    clock.VectorClockConfig{
			max_replicas: 2
			max_counter:  1
		}
	})!
	defer {
		tw_p.destroy()
	}
	_ = tw_p.set_desired('k', &v1, 0)!
	assert tw_p.merge_remote_desired(&u2)! == .concurrent
	assert tw_p.pending_conflict_count() == 1
	mut pc_rev_before := tw_p.desired_revision_clone()!
	defer {
		pc_rev_before.destroy()
	}
	if _ := tw_p.resolve_conflict('k', true) {
		assert false, 'resolve_conflict exceeding max_counter must fail atomically'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		assert errors.category_of(err) == .limit_exceeded
		errors.destroy_error(err)
	}
	assert tw_p.pending_conflict_count() == 1
	mut pc_rev_after := tw_p.desired_revision_clone()!
	defer {
		pc_rev_after.destroy()
	}
	assert pc_rev_before.compare(&pc_rev_after)! == .equal
	mut got_p := tw_p.desired_get('k')!
	defer {
		got_p.destroy()
	}
	pv := got_p.value_clone()
	assert pv.i64_value() or { 0 } == 10
}

fn test_default_initialized_twin_planes_destroy_idempotently() {
	mut d := DesiredState{}
	d.destroy()
	d.destroy()

	mut r := ReportedState{}
	r.destroy()
	r.destroy()

	mut t := Twin{}
	t.destroy()
	t.destroy()
}
