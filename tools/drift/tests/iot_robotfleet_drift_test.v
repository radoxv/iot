module main

import base.clock as base_clock
import base.context as bctx
import base.errors
import drift_v
import iot
import iot.registry
import iot.robotfleet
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

struct DriftSafetyState {
mut:
	allow          bool = true
	expected_task  string
	max_valid_unix i64 = 1700003600
	used           map[string]bool
	calls          int
}

fn (mut s DriftSafetyState) destroy() {
	unsafe { s.used.free() }
}

fn drift_rf_verify_and_consume(self voidptr, mut _ctx bctx.Context, tenant_id string, fleet_name string, robot &robotfleet.RobotRef, task_id string, clearance_token string, now_unix i64) ! {
	mut st := unsafe { &DriftSafetyState(self) }
	st.calls++
	if !st.allow || tenant_id == '' || fleet_name == '' || !robot.is_valid() {
		return errors.new_literal(robotfleet.err_safety_clearance_required, .conflict,
			'safety denied')
	}
	if st.expected_task != '' && task_id != st.expected_task {
		return errors.new_literal(robotfleet.err_safety_clearance_required, .conflict,
			'wrong task')
	}
	if now_unix > st.max_valid_unix {
		return errors.new_literal(robotfleet.err_safety_clearance_required, .conflict,
			'clearance expired')
	}
	if clearance_token in st.used {
		return errors.new_literal(robotfleet.err_safety_clearance_required, .conflict,
			'clearance replay')
	}
	st.used[clearance_token] = true
}

struct DriftFleetProvider {
mut:
	mode          robotfleet.OperationalMode = .idle
	obs_at        provenance.SampleTime
	handoff_calls int
}

fn drift_rf_fetch(self voidptr, mut _ctx bctx.Context, robot &robotfleet.RobotRef) !robotfleet.RobotSnapshot {
	st := unsafe { &DriftFleetProvider(self) }
	return robotfleet.new_robot_snapshot(robot, st.mode, 90, st.obs_at, quality.valid(),
		'task-1')
}

fn drift_rf_handoff(self voidptr, mut _ctx bctx.Context, _robot &robotfleet.RobotRef, _task_id string, _clearance_token string) ! {
	mut st := unsafe { &DriftFleetProvider(self) }
	st.handoff_calls++
}

fn drift_rf_device_id(clk observe.ClockRef, tenant_id string, device_key string) !iot.DeviceId {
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
		jti:      'jti-rf'
		nonce:    'n-rf'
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
		*claims = verifier.verify_hs256(tok, 'idp.acme.test', hmac_key, 'n-rf') or {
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

fn service_state_str(s robotfleet.ServiceState) string {
	return match s {
		.unset { 'unset' }
		.available { 'available' }
		.degraded { 'degraded' }
		.stale { 'stale' }
		.offline { 'offline' }
		.unavailable { 'unavailable' }
	}
}

fn setup_drift_rf_env(register_dev bool) !(&base_clock.ManualClock, &capabilities.CapabilityRegistry, &registry.Registry, &security.Principal, capabilities.CapabilityToken, &bctx.Context, &DriftFleetProvider, &DriftSafetyState, &robotfleet.RobotFleetAdapter, provenance.SampleTime) {
	mut mc := &base_clock.ManualClock{}
	unsafe {
		*mc = base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000100),
			.manual) or {
			free(mc)
			return err
		}, 1_000_000)!
	}
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := &capabilities.CapabilityRegistry{}
	unsafe {
		*cap_reg = capabilities.new_registry(capabilities.RegistryConfig{
			max_capabilities:     32
			max_delegation_depth: 4
			clock:                clk
		})!
	}
	mut reg := &registry.Registry{}
	unsafe {
		*reg = registry.open_memory(registry.RegistryConfig{
			tenant_id:             'tenant-acme'
			persistence:           .memory_only
			max_devices:           16
			max_groups:            4
			max_members_per_group: 8
			max_page_size:         8
		}, mut cap_reg)!
	}
	roles := ['operator']
	mut actor := &security.Principal{}
	unsafe {
		*actor = security.new_owned_principal('op-1', 'idp.acme.test', 'tenant-acme',
			roles)!
	}
	unsafe { (&array(&roles)).free() }

	reg_scope := registry.scope_for_tenant('tenant-acme')!
	reg_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           reg_scope
		tenant_id:       'tenant-acme'
		rights:          registry.right_read | registry.right_write
		expires_at_unix: 1700003600
	})!
	unsafe { reg_scope.free() }

	rf_scope := robotfleet.scope_for_fleet('tenant-acme', 'warehouse-1')!
	rf_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           rf_scope
		tenant_id:       'tenant-acme'
		rights:          robotfleet.right_read | robotfleet.right_write | robotfleet.right_exec
		expires_at_unix: 1700003600
	})!
	unsafe { rf_scope.free() }

	t0 := provenance.from_instant(mc.monotonic_now()!)!
	mut ctx := &bctx.Context{}
	unsafe {
		*ctx = bctx.background()
	}

	if register_dev {
		mut dev_id := &iot.DeviceId{}
		unsafe {
			*dev_id = drift_rf_device_id(clk, 'tenant-acme', 'amr-01')!
		}
		mut caps := []iot.CapabilitySpec{cap: 1}
		unsafe { caps.flags.set(.noslices) }
		caps << iot.CapabilitySpec{
			name:  'rmf'
			major: 1
			minor: 0
		}
		mut prof := &iot.DeviceProfile{}
		unsafe {
			*prof = iot.new_device_profile(iot.DeviceProfileConfig{
				profile_version:  1
				model:            'amr-x1'
				hardware_rev:     'rev-a'
				firmware:         iot.FirmwareVersion{
					semver:         updates.SemVer{
						major: 1
						minor: 0
						patch: 0
					}
					security_epoch: 1
				}
				capabilities:     caps
				max_capabilities: 4
			})!
		}
		unsafe { caps.free() }
		stat := iot.new_device_status(iot.DeviceStatusConfig{
			connectivity:    .online
			quality:         quality.valid()
			observed_at:     t0
			max_age:         30 * time.second
			status_revision: 1
		})!
		mut dev := &iot.Device{}
		unsafe {
			*dev = iot.new_device(dev_id, prof, stat)!
		}
		_ = reg.insert(ctx, *actor, reg_tok, dev, 'drift-seed', t0)!
		dev.destroy()
		prof.destroy()
		dev_id.destroy()
		unsafe {
			free(dev)
			free(prof)
			free(dev_id)
		}
	}

	mut pctx := &DriftFleetProvider{
		obs_at: t0
	}
	mut sctx := &DriftSafetyState{
		used: map[string]bool{}
	}
	mut adapter := &robotfleet.RobotFleetAdapter{}
	unsafe {
		*adapter = robotfleet.new_robot_fleet_adapter(robotfleet.RobotFleetConfig{
			tenant_id:        'tenant-acme'
			fleet_name:       'warehouse-1'
			max_robots:       8
			max_snapshot_age: 10 * time.second
			clock:            clk
		}, robotfleet.RobotFleetProviderRef{
			self:              pctx
			name:              'drift-rmf'
			fetch_snapshot_fn: drift_rf_fetch
			handoff_fn:        drift_rf_handoff
		}, robotfleet.SafetyAuthorityRef{
			self:                  sctx
			name:                  'drift-safety'
			verify_and_consume_fn: drift_rf_verify_and_consume
		}, mut cap_reg, mut reg)!
	}

	return mc, cap_reg, reg, actor, rf_tok, ctx, pctx, sctx, adapter, t0
}

fn teardown_drift_rf_env(mut mc &base_clock.ManualClock, mut cap_reg &capabilities.CapabilityRegistry, mut reg &registry.Registry, mut actor &security.Principal, mut ctx &bctx.Context, mut pctx &DriftFleetProvider, mut sctx &DriftSafetyState, mut adapter &robotfleet.RobotFleetAdapter) {
	adapter.destroy()
	sctx.destroy()
	ctx.destroy()
	actor.destroy()
	reg.destroy()
	cap_reg.destroy()
	mc.destroy()
	unsafe {
		free(adapter)
		free(sctx)
		free(pctx)
		free(ctx)
		free(actor)
		free(reg)
		free(cap_reg)
		free(mc)
	}
}

fn run_iot_robotfleet_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut text_out := ''
	mut int_out := i64(0)
	mut bool_out := false
	observed_writes := []string{}

	match op {
		'robotfleet_view_available' {
			mut mc, mut cap_reg, mut reg, mut actor, rf_tok, mut bctx_p, mut pctx, mut sctx, mut adapter, t0 := setup_drift_rf_env(true)!
			defer {
				teardown_drift_rf_env(mut mc, mut cap_reg, mut reg, mut actor, mut bctx_p, mut
					pctx, mut sctx, mut adapter)
			}
			clk := observe.manual_clock_ref(mc)!
			mut did := drift_rf_device_id(clk, 'tenant-acme', 'amr-01')!
			mut rref := robotfleet.new_robot_ref(&did, 'warehouse-1', 'amr')!
			adapter.register_robot(bctx_p, *actor, rf_tok, &rref)!
			rref.destroy()
			did.destroy()

			mut fv := adapter.fleet_view(mut bctx_p, *actor, rf_tok, t0)!
			mut st := fv.service_status()
			status = service_state_str(st.state())
			st.destroy()
			mut snap := fv.robot_at(0)!
			text_out = snap.device_key().clone()
			snap.destroy()
			mut hr := fv.to_fleet_health_report()!
			int_out = i64(hr.healthy_count())
			hr.destroy()
			fv.destroy()
			bool_out = robotfleet.enforces_physical_safety()
		}
		'robotfleet_view_stale' {
			mut mc, mut cap_reg, mut reg, mut actor, rf_tok, mut bctx_p, mut pctx, mut sctx, mut adapter, t0 := setup_drift_rf_env(true)!
			defer {
				teardown_drift_rf_env(mut mc, mut cap_reg, mut reg, mut actor, mut bctx_p, mut
					pctx, mut sctx, mut adapter)
			}
			clk := observe.manual_clock_ref(mc)!
			mut did := drift_rf_device_id(clk, 'tenant-acme', 'amr-01')!
			mut rref := robotfleet.new_robot_ref(&did, 'warehouse-1', 'amr')!
			adapter.register_robot(bctx_p, *actor, rf_tok, &rref)!
			rref.destroy()
			did.destroy()

			mc.advance(15 * time.second)!
			t_late := provenance.from_instant(mc.monotonic_now()!)!
			mut st := adapter.status(mut bctx_p, *actor, rf_tok, t_late)!
			status = service_state_str(st.state())
			int_out = i64(st.stale_robots())
			st.destroy()
		}
		'robotfleet_estop_degrades' {
			mut mc, mut cap_reg, mut reg, mut actor, rf_tok, mut bctx_p, mut pctx, mut sctx, mut adapter, t0 := setup_drift_rf_env(true)!
			defer {
				teardown_drift_rf_env(mut mc, mut cap_reg, mut reg, mut actor, mut bctx_p, mut
					pctx, mut sctx, mut adapter)
			}
			clk := observe.manual_clock_ref(mc)!
			mut did := drift_rf_device_id(clk, 'tenant-acme', 'amr-01')!
			mut rref := robotfleet.new_robot_ref(&did, 'warehouse-1', 'amr')!
			adapter.register_robot(bctx_p, *actor, rf_tok, &rref)!
			rref.destroy()
			did.destroy()

			pctx.mode = .emergency_stopped
			mut st := adapter.status(mut bctx_p, *actor, rf_tok, t0)!
			status = service_state_str(st.state())
			int_out = i64(st.fault_robots())
			st.destroy()
		}
		'robotfleet_unauthenticated_robot' {
			mut hint := iot.new_discovery_hint('tenant-acme', 'amr-01', 'mdns')!
			defer {
				hint.destroy()
			}
			if mut r := robotfleet.new_robot_ref(&hint, 'warehouse-1', 'amr') {
				r.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'robotfleet_unregistered_rejected' {
			mut mc, mut cap_reg, mut reg, mut actor, rf_tok, mut bctx_p, mut pctx, mut sctx, mut adapter, _t0 := setup_drift_rf_env(false)!
			defer {
				teardown_drift_rf_env(mut mc, mut cap_reg, mut reg, mut actor, mut bctx_p, mut
					pctx, mut sctx, mut adapter)
			}
			clk := observe.manual_clock_ref(mc)!
			mut did := drift_rf_device_id(clk, 'tenant-acme', 'amr-01')!
			mut rref := robotfleet.new_robot_ref(&did, 'warehouse-1', 'amr')!
			defer {
				rref.destroy()
				did.destroy()
			}
			if _ := adapter.register_robot(bctx_p, *actor, rf_tok, &rref) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'robotfleet_handoff_single_use' {
			mut mc, mut cap_reg, mut reg, mut actor, rf_tok, mut bctx_p, mut pctx, mut sctx, mut adapter, _t0 := setup_drift_rf_env(true)!
			defer {
				teardown_drift_rf_env(mut mc, mut cap_reg, mut reg, mut actor, mut bctx_p, mut
					pctx, mut sctx, mut adapter)
			}
			clk := observe.manual_clock_ref(mc)!
			mut did := drift_rf_device_id(clk, 'tenant-acme', 'amr-01')!
			mut rref := robotfleet.new_robot_ref(&did, 'warehouse-1', 'amr')!
			adapter.register_robot(bctx_p, *actor, rf_tok, &rref)!
			rref.destroy()
			did.destroy()

			adapter.request_task_handoff(mut bctx_p, *actor, rf_tok, 'amr-01', 'task-1',
				'clr-once')!
			if _ := adapter.request_task_handoff(mut bctx_p, *actor, rf_tok, 'amr-01',
				'task-1', 'clr-once')
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(pctx.handoff_calls)
		}
		'robotfleet_handoff_safety_denied' {
			mut mc, mut cap_reg, mut reg, mut actor, rf_tok, mut bctx_p, mut pctx, mut sctx, mut adapter, _t0 := setup_drift_rf_env(true)!
			defer {
				teardown_drift_rf_env(mut mc, mut cap_reg, mut reg, mut actor, mut bctx_p, mut
					pctx, mut sctx, mut adapter)
			}
			clk := observe.manual_clock_ref(mc)!
			mut did := drift_rf_device_id(clk, 'tenant-acme', 'amr-01')!
			mut rref := robotfleet.new_robot_ref(&did, 'warehouse-1', 'amr')!
			adapter.register_robot(bctx_p, *actor, rf_tok, &rref)!
			rref.destroy()
			did.destroy()

			sctx.allow = false
			if _ := adapter.request_task_handoff(mut bctx_p, *actor, rf_tok, 'amr-01',
				'task-1', 'clr-denied')
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(pctx.handoff_calls)
		}
		'robotfleet_handoff_wrong_task_or_expired' {
			mut mc, mut cap_reg, mut reg, mut actor, rf_tok, mut bctx_p, mut pctx, mut sctx, mut adapter, _t0 := setup_drift_rf_env(true)!
			defer {
				teardown_drift_rf_env(mut mc, mut cap_reg, mut reg, mut actor, mut bctx_p, mut
					pctx, mut sctx, mut adapter)
			}
			clk := observe.manual_clock_ref(mc)!
			mut did := drift_rf_device_id(clk, 'tenant-acme', 'amr-01')!
			mut rref := robotfleet.new_robot_ref(&did, 'warehouse-1', 'amr')!
			adapter.register_robot(bctx_p, *actor, rf_tok, &rref)!
			rref.destroy()
			did.destroy()

			sctx.expected_task = 'task-expected'
			if _ := adapter.request_task_handoff(mut bctx_p, *actor, rf_tok, 'amr-01',
				'task-wrong', 'clr-wt')
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(pctx.handoff_calls)
		}
		'robotfleet_cross_tenant_denied' {
			mut mc, mut cap_reg, mut reg, mut actor, rf_tok, mut bctx_p, mut pctx, mut sctx, mut adapter, _t0 := setup_drift_rf_env(true)!
			defer {
				teardown_drift_rf_env(mut mc, mut cap_reg, mut reg, mut actor, mut bctx_p, mut
					pctx, mut sctx, mut adapter)
			}
			clk := observe.manual_clock_ref(mc)!
			mut did := drift_rf_device_id(clk, 'tenant-acme', 'amr-01')!
			mut rref := robotfleet.new_robot_ref(&did, 'warehouse-1', 'amr')!
			defer {
				rref.destroy()
				did.destroy()
			}
			roles := ['operator']
			mut other_actor := security.new_owned_principal('op-2', 'idp.other.test',
				'tenant-other', roles)!
			unsafe { (&array(&roles)).free() }
			defer {
				other_actor.destroy()
			}
			if _ := adapter.register_robot(bctx_p, other_actor, rf_tok, &rref) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'robotfleet_invalid_battery_and_boundary' {
			mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000100),
				.manual)!, 1_000_000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			t0 := provenance.from_instant(mc.monotonic_now()!)!
			mut did := drift_rf_device_id(clk, 'tenant-acme', 'amr-01')!
			mut rref := robotfleet.new_robot_ref(&did, 'warehouse-1', 'amr')!
			defer {
				rref.destroy()
				did.destroy()
			}
			if mut snap := robotfleet.new_robot_snapshot(&rref, .idle, 101, t0, quality.valid(),
				'')
			{
				snap.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = robotfleet.has_motion_actuation_authority()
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
	obs_map['text_output'] = json2.Any(text_out)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
			if text_out != '' {
				text_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_iot_robotfleet_contract() ! {
	cases := [
		'register-fleet-view-and-health-projection-available',
		'stale-robot-snapshot-degrades-service-status',
		'estop-robot-reports-fault-and-degrades-service',
		'unauthenticated-device-rejected-by-robot-ref',
		'unregistered-robot-rejected-by-register',
		'task-handoff-succeeds-once-and-rejects-replay',
		'task-handoff-rejected-when-safety-authority-denies',
		'task-handoff-rejected-for-wrong-task-or-expired-clock',
		'cross-tenant-actor-rejected',
		'honest-actuation-boundary-and-invalid-battery',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'iot-robotfleet'
		test:     'tools.drift.tests.iot_robotfleet_drift_test#test_iot_robotfleet_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_iot_robotfleet_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
