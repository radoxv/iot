module main

import base.clock as base_clock
import base.errors
import drift_v
import iot
import iot.twin
import math
import observations.provenance
import observations.quality
import observe
import security.identity
import security.primitives
import syncdata.clock
import time
import x.json2

fn make_twin_drift_identity(tenant_id string, device_key string) !identity.Identity {
	mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000000),
		.manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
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
	defer {
		hmac_key.destroy()
	}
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
	defer {
		unsafe { tok.free() }
	}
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
	defer {
		verifier.destroy()
	}
	mut claims := verifier.verify_hs256(tok, 'idp.acme.test', &hmac_key, 'n-01')!
	defer {
		claims.destroy()
	}
	return claims.to_identity()
}

fn make_drift_twin(replica_num u64, policy twin.ConflictPolicy) !twin.Twin {
	mut ident := make_twin_drift_identity('tenant-acme', 'pump-01')!
	defer {
		ident.destroy()
	}
	mut dev_id := iot.device_id_from_identity(&ident)!
	defer {
		dev_id.destroy()
	}
	rep := clock.new_replica_id(replica_num)!
	return twin.new_twin(twin.TwinConfig{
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
	})
}

fn delta_kind_str(k twin.DeltaKind) string {
	return match k {
		.unset { 'unset' }
		.missing_reported { 'missing_reported' }
		.value_mismatch { 'value_mismatch' }
		.reported_stale { 'reported_stale' }
		.reported_unknown { 'reported_unknown' }
		.reported_extra { 'reported_extra' }
	}
}

fn run_iot_twin_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut bool_sec := false
	observed_writes := []string{}

	match op {
		'twin_planes_orthogonal' {
			mut tw := make_drift_twin(1, .reject_concurrent)!
			defer {
				tw.destroy()
			}
			v1 := twin.new_i64_value(42)
			_ = tw.set_desired('rpm', &v1, 0)!
			int_out = i64(tw.desired_count())
			int_sec = i64(tw.reported_count())
			bool_out = twin.has_implicit_physical_side_effects()
		}
		'twin_diff_converged' {
			mut tw := make_drift_twin(1, .reject_concurrent)!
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
			v1 := twin.new_i64_value(42)
			_ = tw.set_desired('rpm', &v1, 0)!
			_ = tw.report_observed('rpm', &v1, t0, quality.valid(), src)!
			mut d := tw.diff_at(t0)!
			defer {
				d.destroy()
			}
			int_out = i64(d.blocking_delta_count())
			bool_out = d.is_converged()
		}
		'twin_diff_reported_extra' {
			mut tw := make_drift_twin(1, .reject_concurrent)!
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
			v1 := twin.new_i64_value(42)
			v2 := twin.new_i64_value(99)
			_ = tw.set_desired('rpm', &v1, 0)!
			_ = tw.report_observed('rpm', &v1, t0, quality.valid(), src)!
			_ = tw.report_observed('uptime', &v2, t0, quality.valid(), src)!
			mut d := tw.diff_at(t0)!
			defer {
				d.destroy()
			}
			int_out = i64(d.blocking_delta_count())
			int_sec = i64(d.extra_count())
			bool_out = d.is_converged()
		}
		'twin_diff_reported_stale' {
			mut tw := make_drift_twin(1, .reject_concurrent)!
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
			v1 := twin.new_i64_value(42)
			_ = tw.set_desired('rpm', &v1, 0)!
			_ = tw.report_observed('rpm', &v1, t0, quality.valid(), src)!
			mc.advance(45 * time.second)!
			t_now := provenance.from_instant(mc.monotonic_now()!)!
			mut d := tw.diff_at(t_now)!
			defer {
				d.destroy()
			}
			int_out = i64(d.blocking_delta_count())
			bool_out = d.is_converged()
			mut dl := d.at(0)!
			status = delta_kind_str(dl.kind())
			dl.destroy()
		}
		'twin_reported_absent' {
			mut tw := make_drift_twin(1, .reject_concurrent)!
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
			v0 := twin.new_i64_value(0)
			_ = tw.set_desired('rpm', &v0, 0)!
			_ = tw.report_absent('rpm', t0, quality.unknown(.comm_loss)!, src)!
			mut d := tw.diff_at(t0)!
			defer {
				d.destroy()
			}
			int_out = i64(d.blocking_delta_count())
			mut dl := d.at(0)!
			status = delta_kind_str(dl.kind())
			dl.destroy()
		}
		'twin_desired_cas_conflict' {
			mut tw := make_drift_twin(1, .reject_concurrent)!
			defer {
				tw.destroy()
			}
			v1 := twin.new_i64_value(10)
			v2 := twin.new_i64_value(20)
			_ = tw.set_desired('rpm', &v1, 0)!
			if _ := tw.set_desired('rpm', &v2, 0) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(tw.desired_revision())
		}
		'twin_concurrent_reject' {
			mut tw1 := make_drift_twin(1, .reject_concurrent)!
			defer {
				tw1.destroy()
			}
			mut tw2 := make_drift_twin(2, .reject_concurrent)!
			defer {
				tw2.destroy()
			}
			v1 := twin.new_i64_value(10)
			v2 := twin.new_i64_value(20)
			_ = tw1.set_desired('rpm', &v1, 0)!
			_ = tw2.set_desired('rpm', &v2, 0)!
			mut u2 := tw2.export_desired_update('rpm')!
			defer {
				u2.destroy()
			}
			if _ := tw1.merge_remote_desired(&u2) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'twin_concurrent_record_and_resolve' {
			mut tw1 := make_drift_twin(1, .record_pending)!
			defer {
				tw1.destroy()
			}
			mut tw2 := make_drift_twin(2, .record_pending)!
			defer {
				tw2.destroy()
			}
			v1 := twin.new_i64_value(10)
			v2 := twin.new_i64_value(99)
			_ = tw1.set_desired('rpm', &v1, 0)!
			_ = tw2.set_desired('rpm', &v2, 0)!
			mut u2 := tw2.export_desired_update('rpm')!
			defer {
				u2.destroy()
			}
			ord := tw1.merge_remote_desired(&u2)!
			status = if ord == .concurrent { 'concurrent' } else { 'other' }
			_ = tw1.resolve_conflict('rpm', true)!
			int_out = i64(tw1.pending_conflict_count())
			mut prop := tw1.desired_get('rpm')!
			int_sec = prop.value_clone().i64_value() or { 0 }
			prop.destroy()
		}
		'twin_reversed_merge_convergence' {
			mut tw_a := make_drift_twin(1, .prefer_higher_replica)!
			mut tw_b := make_drift_twin(2, .prefer_higher_replica)!
			mut tw_c := make_drift_twin(3, .prefer_higher_replica)!
			mut tw_d := make_drift_twin(4, .prefer_higher_replica)!
			defer {
				tw_a.destroy()
				tw_b.destroy()
				tw_c.destroy()
				tw_d.destroy()
			}
			va := twin.new_i64_value(11)
			vb := twin.new_i64_value(22)
			_ = tw_a.set_desired('rpm', &va, 0)!
			_ = tw_b.set_desired('rpm', &vb, 0)!
			mut ua := tw_a.export_desired_update('rpm')!
			mut ub := tw_b.export_desired_update('rpm')!
			defer {
				ua.destroy()
				ub.destroy()
			}
			_ = tw_c.merge_remote_desired(&ua)!
			_ = tw_c.merge_remote_desired(&ub)!
			_ = tw_d.merge_remote_desired(&ub)!
			_ = tw_d.merge_remote_desired(&ua)!
			mut pc := tw_c.desired_get('rpm')!
			mut pd := tw_d.desired_get('rpm')!
			defer {
				pc.destroy()
				pd.destroy()
			}
			vc := pc.value_clone()
			vd := pd.value_clone()
			bool_out = vc.equals(&vd)
			mut rc := tw_c.desired_revision_clone()!
			mut rd := tw_d.desired_revision_clone()!
			defer {
				rc.destroy()
				rd.destroy()
			}
			bool_sec = rc.compare(&rd)! == .equal && rc.local_seq() == rd.local_seq()
		}
		'twin_nan_and_stale_rejected' {
			if _ := twin.new_f64_value(math.nan()) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut tw := make_drift_twin(1, .reject_concurrent)!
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
			mc.advance(5 * time.second)!
			t1 := provenance.from_instant(mc.monotonic_now()!)!
			v1 := twin.new_i64_value(42)
			_ = tw.report_observed('rpm', &v1, t1, quality.valid(), src)!
			if _ := tw.report_observed('rpm', &v1, t0, quality.valid(), src) {
				int_out = 0
			} else {
				int_out = i64(errors.code_of(err))
				errors.destroy_error(err)
			}
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['status'] = json2.Any(status)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_iot_twin_contract() ! {
	cases := [
		'desired-and-reported-planes-remain-orthogonal',
		'diff-converges-when-desired-matches-fresh-reported',
		'reported-extra-informational-does-not-block-convergence',
		'diff-flags-stale-reported-value',
		'absent-reported-distinct-from-zero',
		'set-desired-cas-conflict-atomic',
		'concurrent-remote-rejected-under-reject-policy',
		'concurrent-remote-recorded-and-resolved',
		'export-and-merge-converges-under-reversed-order',
		'nan-and-stale-observation-rejected',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'iot-twin'
		test:     'tools.drift.tests.iot_twin_drift_test#test_iot_twin_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_iot_twin_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
