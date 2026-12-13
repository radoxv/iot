module main

import base.clock as base_clock
import base.context as bctx
import base.errors
import drift_v
import inspect
import iot
import iot.firmware
import iot.fleet
import iot.health
import iot.registry
import observations.provenance
import observations.quality
import observe
import security
import security.capabilities
import security.identity
import security.primitives
import security.updates
import time
import x.json2

struct DriftPolicyState {
mut:
	allow       bool = true
	last_rev    u64
	last_digest inspect.Digest
}

fn drift_approve_fn(self voidptr, mut ctx bctx.Context, actor security.Principal, tenant_id string, group_id string, group_revision u64, mem_digest inspect.Digest, target &firmware.FirmwareRef, device_count int, policy fleet.RolloutPolicy) ! {
	_ = ctx
	_ = actor
	_ = tenant_id
	_ = group_id
	_ = target
	_ = device_count
	_ = policy
	mut st := unsafe { &DriftPolicyState(self) }
	st.last_rev = group_revision
	st.last_digest = mem_digest
	if !st.allow {
		return error('denied by drift policy')
	}
}

struct DriftExecState {
mut:
	calls     int
	fail_keys []string
}

fn (mut e DriftExecState) destroy() {
	unsafe { e.fail_keys.free() }
	e = DriftExecState{}
}

fn drift_apply_fn(self voidptr, mut ctx bctx.Context, device_id &iot.DeviceId, target &firmware.FirmwareRef) ! {
	_ = ctx
	_ = target
	mut st := unsafe { &DriftExecState(self) }
	st.calls++
	key := device_id.device_key()
	for i := 0; i < st.fail_keys.len; i++ {
		if st.fail_keys[i] == key {
			return errors.new_literal(140599, .unavailable, 'drift device apply failed')
		}
	}
}

fn make_fleet_drift_device_id(clk observe.ClockRef, tenant_id string, device_key string) !iot.DeviceId {
	mut key_bytes := [u8(`k`), `e`, `y`, `-`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`,
		`a`, `b`, `c`, `d`, `e`, `f`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`, `b`]
	defer {
		unsafe { key_bytes.free() }
	}
	mut hmac_key := &primitives.Key{}
	unsafe {
		*hmac_key = primitives.new_key(primitives.KeyConfig{
			key_id:      'idp-k1'
			algorithm:   .hmac_sha256
			usage:       .hmac_auth
			policy_mode: .standard_approved_only
		}, key_bytes) or {
			free(hmac_key)
			return err
		}
	}
	defer {
		hmac_key.destroy()
		unsafe { free(hmac_key) }
	}
	mut tok := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'idp-k1'
		sub:      device_key
		iss:      'idp.acme.test'
		aud:      'iot.control'
		tenant:   tenant_id
		jti:      'jti-fd'
		nonce:    'n-fd'
		exp_unix: 1700003600
		has_nbf:  true
		nbf_unix: 1700000000
		has_iat:  true
		iat_unix: 1700000000
	}, hmac_key, 2048)!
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
	mut verifier := &identity.TokenVerifier{}
	unsafe {
		*verifier = identity.new_token_verifier(identity.VerifierConfig{
			allowed_issuers:    issuers
			expected_audience:  'iot.control'
			allowed_algs:       algs
			max_clock_skew_sec: 30
			max_token_bytes:    2048
			require_nonce:      true
			require_jti:        true
			clock:              clk
		}) or {
			free(verifier)
			return err
		}
	}
	defer {
		verifier.destroy()
		unsafe { free(verifier) }
	}
	mut claims := &identity.Claims{}
	unsafe {
		*claims = verifier.verify_hs256(tok, 'idp.acme.test', hmac_key, 'n-fd') or {
			free(claims)
			return err
		}
	}
	defer {
		claims.destroy()
		unsafe { free(claims) }
	}
	mut ident := &identity.Identity{}
	unsafe {
		*ident = claims.to_identity() or {
			free(ident)
			return err
		}
	}
	defer {
		ident.destroy()
		unsafe { free(ident) }
	}
	return iot.device_id_from_identity(ident)
}

fn make_fleet_drift_fw() !firmware.FirmwareRef {
	ver := updates.SemVer{
		major: 2
		minor: 0
		patch: 0
	}
	mut art := [u8(1), 2, 3, 4]
	defer {
		unsafe { art.free() }
	}
	dig := inspect.sha256_bytes(art)
	mut sig := [u8(5), 6, 7, 8]
	defer {
		unsafe { sig.free() }
	}
	return firmware.new_firmware_ref(ver, 1, 'board-a', dig, sig)
}

fn make_fleet_drift_redactor() !observe.Redactor {
	mut keys := []string{cap: 1}
	unsafe { keys.flags.set(.noslices) }
	keys << 'secret'.clone()
	defer {
		unsafe { keys.free() }
	}
	mut subs := []string{cap: 1}
	unsafe { subs.flags.set(.noslices) }
	subs << 'tok_'.clone()
	defer {
		unsafe { subs.free() }
	}
	return observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              64
		max_value_bytes:            128
		max_input_bytes:            512
		value_overflow:             .truncate
	})
}

fn rollout_status_str(s fleet.RolloutStatus) string {
	return match s {
		.unset { 'unset' }
		.completed { 'completed' }
		.halted_failure_rate { 'halted_failure_rate' }
		.halted_rate_limit { 'halted_rate_limit' }
		.canceled { 'canceled' }
		.dry_run_completed { 'dry_run_completed' }
	}
}

fn register_drift_dev(mut reg registry.Registry, ctx &bctx.Context, actor security.Principal, tok capabilities.CapabilityToken, clk observe.ClockRef, tenant_id string, key string, now provenance.SampleTime) ! {
	mut dev_id := make_fleet_drift_device_id(clk, tenant_id, key)!
	defer {
		dev_id.destroy()
	}
	mut prof := iot.new_device_profile(iot.DeviceProfileConfig{
		profile_version:  1
		model:            'sensor-x1'
		hardware_rev:     'rev-a'
		firmware:         iot.FirmwareVersion{
			semver:         updates.SemVer{
				major: 1
				minor: 0
				patch: 0
			}
			security_epoch: 1
		}
		max_capabilities: 4
	})!
	defer {
		prof.destroy()
	}
	stat := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     now
		max_age:         30 * time.second
		status_revision: 1
	})!
	mut dev := iot.new_device(&dev_id, &prof, stat)!
	defer {
		dev.destroy()
	}
	_ = reg.insert(ctx, actor, tok, &dev, 'drift', now)!
}

fn run_iot_fleet_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	observed_writes := []string{}

	mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000000),
		.manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	mut op_ctx := bctx.background()
	defer {
		op_ctx.destroy()
	}
	actor := security.Principal{
		subject:   'ops-drift'
		issuer:    'idp.acme.test'
		tenant_id: 'tenant-acme'
	}
	mut cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     16
		max_delegation_depth: 4
		clock:                clk
	})!
	defer {
		cap_reg.destroy()
	}
	mut reg := registry.open_memory(registry.RegistryConfig{
		tenant_id:             'tenant-acme'
		persistence:           .memory_only
		max_devices:           16
		max_groups:            8
		max_members_per_group: 16
		max_page_size:         16
	}, mut cap_reg)!
	defer {
		reg.destroy()
	}
	mut reg_scope := registry.scope_for_tenant('tenant-acme')!
	defer {
		unsafe { reg_scope.free() }
	}
	reg_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           reg_scope
		tenant_id:       'tenant-acme'
		rights:          registry.right_read | registry.right_write
		expires_at_unix: 1700003600
	})!
	mut flt_scope := fleet.scope_for_tenant('tenant-acme')!
	defer {
		unsafe { flt_scope.free() }
	}
	flt_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           flt_scope
		tenant_id:       'tenant-acme'
		rights:          fleet.right_read | fleet.right_write
		expires_at_unix: 1700003600
	})!

	register_drift_dev(mut reg, &op_ctx, actor, reg_tok, clk, 'tenant-acme', 'd1', t0)!
	register_drift_dev(mut reg, &op_ctx, actor, reg_tok, clk, 'tenant-acme', 'd2', t0)!
	register_drift_dev(mut reg, &op_ctx, actor, reg_tok, clk, 'tenant-acme', 'd3', t0)!
	register_drift_dev(mut reg, &op_ctx, actor, reg_tok, clk, 'tenant-acme', 'd4', t0)!

	mut m3 := []string{cap: 3}
	unsafe { m3.flags.set(.noslices) }
	m3 << 'd1'.clone()
	m3 << 'd2'.clone()
	m3 << 'd3'.clone()
	defer {
		unsafe { m3.free() }
	}
	mut grp3 := reg.set_group(&op_ctx, actor, reg_tok, 'grp-3', m3, 0)!
	defer {
		grp3.destroy()
	}
	mut fw := make_fleet_drift_fw()!
	defer {
		fw.destroy()
	}
	mut pol_state := DriftPolicyState{
		allow: true
	}
	mut exec_state := DriftExecState{
		fail_keys: []string{cap: 4}
	}
	unsafe { exec_state.fail_keys.flags.set(.noslices) }
	defer {
		exec_state.destroy()
	}

	mut red := make_fleet_drift_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!
	rate_lim := if op == 'fleet_cross_rollout_rate_limit' { 3 } else { 10 }
	mut flt := fleet.new_fleet(fleet.FleetConfig{
		tenant_id:             'tenant-acme'
		max_rollout_devices:   8
		rate_limit_per_window: rate_lim
		rate_window:           10 * time.second
		clock:                 clk
		audit_log:             security.AuditConfig{
			max_entries:          32
			max_identifier_bytes: 128
			max_detail_bytes:     256
			redactor:             red_ref
			clock:                clk
		}
	}, fleet.ChangePolicyRef{
		self:       &pol_state
		name:       'drift-policy'
		approve_fn: drift_approve_fn
	}, fleet.RolloutExecutorRef{
		self:     &exec_state
		name:     'drift-exec'
		apply_fn: drift_apply_fn
	}, mut cap_reg, mut reg)!
	defer {
		flt.destroy()
	}

	match op {
		'fleet_approved_rollout' {
			mut rep := flt.execute_rollout(mut op_ctx, actor, flt_tok, &grp3, &fw, fleet.RolloutPolicy{
				approval:                .require_independent_approval
				max_failure_rate_ppm:    250_000
				min_samples_before_halt: 2
			})!
			defer {
				rep.destroy()
			}
			status = rollout_status_str(rep.status())
			int_out = i64(rep.succeeded_count())
			int_sec = i64(rep.failed_count())
			flt.verify_audit_chain()!
			bool_out = pol_state.last_digest.is_valid() && pol_state.last_rev == grp3.revision()
				&& !fleet.executes_unapproved_changes() && flt.audit_len() == 1
		}
		'fleet_change_policy_denied' {
			pol_state.allow = false
			if mut rep := flt.execute_rollout(mut op_ctx, actor, flt_tok, &grp3, &fw,
				fleet.RolloutPolicy{
					approval:                .require_independent_approval
					max_failure_rate_ppm:    250_000
					min_samples_before_halt: 2
				})
			{
				rep.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(exec_state.calls)
		}
		'fleet_dry_run_only' {
			mut rep := flt.execute_rollout(mut op_ctx, actor, flt_tok, &grp3, &fw, fleet.RolloutPolicy{
				approval:                .dry_run_only
				max_failure_rate_ppm:    250_000
				min_samples_before_halt: 2
			})!
			defer {
				rep.destroy()
			}
			status = rollout_status_str(rep.status())
			int_out = i64(exec_state.calls)
			int_sec = i64(rep.outcome_count())
		}
		'fleet_failure_circuit_breaker' {
			mut m4 := []string{cap: 4}
			unsafe { m4.flags.set(.noslices) }
			m4 << 'd1'.clone()
			m4 << 'd2'.clone()
			m4 << 'd3'.clone()
			m4 << 'd4'.clone()
			defer {
				unsafe { m4.free() }
			}
			mut grp4 := reg.set_group(&op_ctx, actor, reg_tok, 'grp-4', m4, 0)!
			defer {
				grp4.destroy()
			}
			exec_state.fail_keys << 'd1'.clone()
			exec_state.fail_keys << 'd2'.clone()
			mut rep := flt.execute_rollout(mut op_ctx, actor, flt_tok, &grp4, &fw, fleet.RolloutPolicy{
				approval:                .require_independent_approval
				max_failure_rate_ppm:    250_000
				min_samples_before_halt: 2
			})!
			defer {
				rep.destroy()
			}
			status = rollout_status_str(rep.status())
			int_out = i64(rep.failed_count())
			int_sec = i64(rep.skipped_count())
		}
		'fleet_cross_rollout_rate_limit' {
			mut m2 := []string{cap: 2}
			unsafe { m2.flags.set(.noslices) }
			m2 << 'd1'.clone()
			m2 << 'd2'.clone()
			defer {
				unsafe { m2.free() }
			}
			mut grp2 := reg.set_group(&op_ctx, actor, reg_tok, 'grp-2', m2, 0)!
			defer {
				grp2.destroy()
			}
			mut r1 := flt.execute_rollout(mut op_ctx, actor, flt_tok, &grp2, &fw, fleet.RolloutPolicy{
				approval:                .require_independent_approval
				max_failure_rate_ppm:    500_000
				min_samples_before_halt: 2
			})!
			r1.destroy()
			mut r2 := flt.execute_rollout(mut op_ctx, actor, flt_tok, &grp2, &fw, fleet.RolloutPolicy{
				approval:                .require_independent_approval
				max_failure_rate_ppm:    500_000
				min_samples_before_halt: 2
			})!
			defer {
				r2.destroy()
			}
			status = rollout_status_str(r2.status())
			int_out = i64(r2.succeeded_count())
			int_sec = i64(r2.skipped_count())
		}
		'fleet_cross_tenant_group' {
			mut other_reg := registry.open_memory(registry.RegistryConfig{
				tenant_id:             'tenant-other'
				persistence:           .memory_only
				max_devices:           8
				max_groups:            4
				max_members_per_group: 8
				max_page_size:         8
			}, mut cap_reg)!
			defer {
				other_reg.destroy()
			}
			other_actor := security.Principal{
				subject:   'ops-other'
				issuer:    'idp.acme.test'
				tenant_id: 'tenant-other'
			}
			mut other_scope := registry.scope_for_tenant('tenant-other')!
			defer {
				unsafe { other_scope.free() }
			}
			other_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
				scope:           other_scope
				tenant_id:       'tenant-other'
				rights:          registry.right_read | registry.right_write
				expires_at_unix: 1700003600
			})!
			register_drift_dev(mut other_reg, &op_ctx, other_actor, other_tok, clk,
				'tenant-other', 'x1', t0)!
			mut om := []string{cap: 1}
			unsafe { om.flags.set(.noslices) }
			om << 'x1'.clone()
			defer {
				unsafe { om.free() }
			}
			mut ogrp := other_reg.set_group(&op_ctx, other_actor, other_tok, 'grp-other',
				om, 0)!
			defer {
				ogrp.destroy()
			}
			if mut rep := flt.execute_rollout(mut op_ctx, actor, flt_tok, &ogrp, &fw,
				fleet.RolloutPolicy{
					approval:                .require_independent_approval
					max_failure_rate_ppm:    250_000
					min_samples_before_halt: 1
				})
			{
				rep.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'fleet_unauthorized' {
			cap_reg.revoke(flt_tok)!
			if mut rep := flt.execute_rollout(mut op_ctx, actor, flt_tok, &grp3, &fw,
				fleet.RolloutPolicy{
					approval:                .require_independent_approval
					max_failure_rate_ppm:    250_000
					min_samples_before_halt: 1
				})
			{
				rep.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'fleet_health_partition' {
			mut mon := health.new_health_monitor(health.HealthConfig{
				tenant_id:                  'tenant-acme'
				max_devices:                8
				max_diagnostics_per_device: 4
				max_maintenance_events:     4
				max_identifier_bytes:       64
				max_detail_bytes:           128
				overflow:                   .reject_new
				redactor:                   red_ref
			})!
			defer {
				mon.destroy()
			}
			mut d1 := make_fleet_drift_device_id(clk, 'tenant-acme', 'd1')!
			defer {
				d1.destroy()
			}
			mut d2 := make_fleet_drift_device_id(clk, 'tenant-acme', 'd2')!
			defer {
				d2.destroy()
			}
			// d2 recorded at t0 with max_age 5s -> stale at t1 (+6s).
			mon.record_status(&d2, iot.new_device_status(iot.DeviceStatusConfig{
				connectivity:    .online
				quality:         quality.valid()
				observed_at:     t0
				max_age:         5 * time.second
				status_revision: 1
			})!)!
			mc.advance(6 * time.second)!
			t1 := provenance.from_instant(mc.monotonic_now()!)!
			// d1 recorded at t1 with max_age 30s -> healthy at t1; d3 absent -> unknown.
			mon.record_status(&d1, iot.new_device_status(iot.DeviceStatusConfig{
				connectivity:    .online
				quality:         quality.valid()
				observed_at:     t1
				max_age:         30 * time.second
				status_revision: 1
			})!)!
			mut hrep := flt.health(mut op_ctx, actor, flt_tok, &grp3, mut mon, t1)!
			defer {
				hrep.destroy()
			}
			int_out = i64(hrep.healthy_count())
			int_sec = i64(hrep.stale_count() + hrep.unknown_count())
			bool_out = hrep.healthy_count() == hrep.total_devices()
		}
		'fleet_canceled_context' {
			mut cctx, mut cancel := bctx.with_cancel_bounded(mut op_ctx, 8, 8)!
			defer {
				cancel.close()
				cctx.destroy()
			}
			cancel.cancel()
			if mut rep := flt.execute_rollout(mut cctx, actor, flt_tok, &grp3, &fw, fleet.RolloutPolicy{
				approval:                .require_independent_approval
				max_failure_rate_ppm:    250_000
				min_samples_before_halt: 1
			})
			{
				rep.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'fleet_invalid_ppm_policy' {
			if mut rep := flt.execute_rollout(mut op_ctx, actor, flt_tok, &grp3, &fw,
				fleet.RolloutPolicy{
					approval:                .require_independent_approval
					max_failure_rate_ppm:    1_000_001
					min_samples_before_halt: 1
				})
			{
				rep.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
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

fn test_iot_fleet_contract() ! {
	cases := [
		'approved-rollout-completes-with-digest-and-audit-chain',
		'denied-change-policy-blocks-all-executions',
		'dry-run-plans-without-calling-executor',
		'failure-rate-ppm-circuit-breaker-halts-wave',
		'cross-rollout-shared-rate-limit-skips-excess',
		'cross-tenant-group-rejected',
		'revoked-capability-rejected',
		'health-report-partitions-stale-and-unknown',
		'canceled-context-aborts-rollout-cleanly',
		'invalid-ppm-policy-rejected',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'iot-fleet'
		test:     'tools.drift.tests.iot_fleet_drift_test#test_iot_fleet_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_iot_fleet_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
