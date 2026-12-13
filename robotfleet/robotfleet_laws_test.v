module robotfleet

import base.clock as base_clock
import base.context as bctx
import base.errors
import iot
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

struct LawSafetyState {
mut:
	used        map[string]bool
	allow       bool
	min_unix    i64
	max_unix    i64
	allow_count int
	deny_count  int
}

fn (mut s LawSafetyState) destroy() {
	unsafe { s.used.free() }
}

fn law_verify_and_consume(self voidptr, mut _ctx bctx.Context, tenant_id string, fleet_name string, robot &RobotRef, task_id string, clearance_token string, now_unix i64) ! {
	mut st := unsafe { &LawSafetyState(self) }
	if !st.allow || tenant_id == '' || fleet_name == '' || !robot.is_valid() || task_id == '' {
		st.deny_count++
		return errors.new_literal(err_safety_clearance_required, .conflict, 'denied')
	}
	if now_unix < st.min_unix || now_unix > st.max_unix {
		st.deny_count++
		return errors.new_literal(err_safety_clearance_required, .conflict, 'expired')
	}
	if clearance_token in st.used {
		st.deny_count++
		return errors.new_literal(err_safety_clearance_required, .conflict, 'replay')
	}
	st.used[clearance_token] = true
	st.allow_count++
}

struct LawRobotSample {
	mode   OperationalMode
	qual   quality.Quality
	obs_at provenance.SampleTime
}

struct LawProviderState {
mut:
	samples       map[string]LawRobotSample
	handoff_calls int
}

fn (mut p LawProviderState) destroy() {
	unsafe { p.samples.free() }
}

fn law_fetch_snapshot(self voidptr, mut _ctx bctx.Context, robot &RobotRef) !RobotSnapshot {
	mut st := unsafe { &LawProviderState(self) }
	k := robot.device_key()
	s := st.samples[k]
	return new_robot_snapshot(robot, s.mode, 75, s.obs_at, s.qual, '')
}

fn law_handoff(self voidptr, mut _ctx bctx.Context, _robot &RobotRef, _task_id string, _clearance_token string) ! {
	mut st := unsafe { &LawProviderState(self) }
	st.handoff_calls++
}

fn make_law_device_id(clk observe.ClockRef, tenant_id string, device_key string) !iot.DeviceId {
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
		jti:      'jti-law'
		nonce:    'n-law'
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
		*claims = verifier.verify_hs256(tok, 'idp.acme.test', hmac_key, 'n-law') or {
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

fn reg_law_device(mut reg registry.Registry, ctx &bctx.Context, actor security.Principal, reg_tok capabilities.CapabilityToken, dev_id &iot.DeviceId, obs_at provenance.SampleTime) ! {
	mut caps := []iot.CapabilitySpec{cap: 1}
	unsafe { caps.flags.set(.noslices) }
	defer {
		unsafe { caps.free() }
	}
	caps << iot.CapabilitySpec{
		name:  'rmf'
		major: 1
		minor: 0
	}
	mut prof := iot.new_device_profile(iot.DeviceProfileConfig{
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
	defer {
		prof.destroy()
	}
	stat := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     obs_at
		max_age:         30 * time.second
		status_revision: 1
	})!
	mut dev := iot.new_device(dev_id, &prof, stat)!
	defer {
		dev.destroy()
	}
	_ = reg.insert(ctx, actor, reg_tok, &dev, 'law-seed', obs_at)!
}

fn lcg_next(state u64) u64 {
	return state * 6364136223846793005 + 1442695040888963407
}

fn test_law_safety_authority_dominance_and_freshness_partition() {
	mut mc := &base_clock.ManualClock{}
	unsafe {
		*mc = base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000100),
			.manual) or {
			free(mc)
			assert false
			return
		}, 1_000_000) or {
			free(mc)
			assert false
			return
		}
	}
	defer {
		mc.destroy()
		unsafe { free(mc) }
	}
	clk := observe.manual_clock_ref(mc) or {
		assert false
		return
	}
	t0 := provenance.from_instant(mc.monotonic_now() or {
		assert false
		return
	}) or {
		assert false
		return
	}
	mc.advance(20 * time.second) or {
		assert false
		return
	}
	t_now := provenance.from_instant(mc.monotonic_now() or {
		assert false
		return
	}) or {
		assert false
		return
	}

	mut cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     32
		max_delegation_depth: 4
		clock:                clk
	}) or {
		assert false
		return
	}
	defer {
		cap_reg.destroy()
	}

	mut reg := registry.open_memory(registry.RegistryConfig{
		tenant_id:             'tenant-acme'
		persistence:           .memory_only
		max_devices:           16
		max_groups:            4
		max_members_per_group: 8
		max_page_size:         8
	}, mut cap_reg) or {
		assert false
		return
	}
	defer {
		reg.destroy()
	}

	roles := ['operator']
	mut actor := security.new_owned_principal('op-1', 'idp.acme.test', 'tenant-acme',
		roles) or {
		assert false
		return
	}
	unsafe { (&array(&roles)).free() }
	defer {
		actor.destroy()
	}

	reg_scope := registry.scope_for_tenant('tenant-acme') or {
		assert false
		return
	}
	reg_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           reg_scope
		tenant_id:       'tenant-acme'
		rights:          registry.right_read | registry.right_write
		expires_at_unix: 1700003600
	}) or {
		assert false
		return
	}
	unsafe { reg_scope.free() }

	rf_scope := scope_for_fleet('tenant-acme', 'zone-a') or {
		assert false
		return
	}
	rf_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           rf_scope
		tenant_id:       'tenant-acme'
		rights:          right_read | right_write | right_exec
		expires_at_unix: 1700003600
	}) or {
		assert false
		return
	}
	unsafe { rf_scope.free() }

	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}

	mut pstate := LawProviderState{
		samples: map[string]LawRobotSample{}
	}
	defer {
		pstate.destroy()
	}
	mut sstate := LawSafetyState{
		used:     map[string]bool{}
		allow:    true
		min_unix: 1700000000
		max_unix: 1700003600
	}
	defer {
		sstate.destroy()
	}

	mut adapter := new_robot_fleet_adapter(RobotFleetConfig{
		tenant_id:        'tenant-acme'
		fleet_name:       'zone-a'
		max_robots:       8
		max_snapshot_age: 10 * time.second
		clock:            clk
	}, RobotFleetProviderRef{
		self:              &pstate
		name:              'law-rmf'
		fetch_snapshot_fn: law_fetch_snapshot
		handoff_fn:        law_handoff
	}, SafetyAuthorityRef{
		self:                  &sstate
		name:                  'law-safety'
		verify_and_consume_fn: law_verify_and_consume
	}, mut cap_reg, mut reg) or {
		assert false
		return
	}
	defer {
		adapter.destroy()
	}

	keys := ['amr-03', 'amr-01', 'amr-04', 'amr-02']
	for k in keys {
		mut did := make_law_device_id(clk, 'tenant-acme', k) or {
			assert false
			return
		}
		reg_law_device(mut reg, &ctx, actor, reg_tok, &did, t0) or {
			did.destroy()
			assert false
			return
		}
		mut rref := new_robot_ref(&did, 'zone-a', 'amr') or {
			did.destroy()
			assert false
			return
		}
		adapter.register_robot(&ctx, actor, rf_tok, &rref) or {
			rref.destroy()
			did.destroy()
			assert false
			return
		}
		rref.destroy()
		did.destroy()
	}

	// Randomized freshness partition & FleetHealthReport conservation law
	mut seed := u64(0x9e3779b97f4a7c15)
	modes := [OperationalMode.idle, .executing_task, .charging, .docked, .emergency_stopped, .fault,
		.unknown]
	q_valid := quality.valid()
	q_uncertain := quality.uncertain(.sensor_fault) or {
		assert false
		return
	}
	q_unknown := quality.unknown(.no_data) or {
		assert false
		return
	}
	q_bad := quality.bad(.sensor_fault) or {
		assert false
		return
	}
	quals := [q_valid, q_uncertain, q_unknown, q_bad]
	for round := 0; round < 32; round++ {
		for k in keys {
			seed = lcg_next(seed)
			m := modes[int(seed % u64(modes.len))]
			seed = lcg_next(seed)
			q := quals[int(seed % u64(quals.len))]
			seed = lcg_next(seed)
			is_fresh := (seed & 1) == 0
			obs := if is_fresh { t_now } else { t0 }
			sample := LawRobotSample{
				mode:   m
				qual:   q
				obs_at: obs
			}
			pstate.samples[k] = sample
		}
		mut fv := adapter.fleet_view(mut ctx, actor, rf_tok, t_now) or {
			assert false
			return
		}
		assert fv.len() == keys.len
		// Verify canonical sorted ordering
		for i := 1; i < fv.len(); i++ {
			mut prev := fv.robot_at(i - 1) or {
				assert false
				return
			}
			mut curr := fv.robot_at(i) or {
				prev.destroy()
				assert false
				return
			}
			assert prev.device_key() < curr.device_key()
			prev.destroy()
			curr.destroy()
		}
		mut st := fv.service_status()
		assert st.available_robots() + st.stale_robots() + st.fault_robots() <= fv.len()
		if st.stale_robots() > 0 && st.fault_robots() == 0 {
			assert st.state() == .stale
		} else if st.fault_robots() > 0 {
			assert st.state() == .degraded
		}

		mut hr := fv.to_fleet_health_report() or {
			st.destroy()
			fv.destroy()
			assert false
			return
		}
		assert st.available_robots() == hr.healthy_count()
		assert st.stale_robots() == hr.stale_count()
		assert st.fault_robots() == hr.faulty_count()
		assert hr.healthy_count() + hr.degraded_count() + hr.stale_count() + hr.unknown_count() + hr.faulty_count() == hr.total_devices()
		assert hr.total_devices() == fv.len()
		hr.destroy()
		st.destroy()
		fv.destroy()
	}

	// Exhaustive matrix: (fresh, stale) x (valid, uncertain, unknown, bad) x (idle, emergency_stopped, fault)
	fresh_opts := [true, false]
	matrix_modes := [OperationalMode.idle, .emergency_stopped, .fault]
	for is_fresh in fresh_opts {
		obs := if is_fresh { t_now } else { t0 }
		for q in quals {
			for m in matrix_modes {
				for k in keys {
					pstate.samples[k] = LawRobotSample{
						mode:   m
						qual:   q
						obs_at: obs
					}
				}
				mut fv := adapter.fleet_view(mut ctx, actor, rf_tok, t_now) or {
					assert false
					return
				}
				mut st := fv.service_status()
				mut hr := fv.to_fleet_health_report() or {
					st.destroy()
					fv.destroy()
					assert false
					return
				}
				n := keys.len
				assert hr.total_devices() == n
				if q.is_bad() {
					assert st.state() == .degraded
					assert st.fault_robots() == n
					assert st.stale_robots() == 0
					assert st.available_robots() == 0
					assert hr.faulty_count() == n
					assert hr.stale_count() == 0
					assert hr.healthy_count() == 0
					assert hr.degraded_count() == 0
					assert hr.unknown_count() == 0
				} else if !is_fresh && !q.is_unknown() {
					assert st.state() == .stale
					assert st.stale_robots() == n
					assert st.fault_robots() == 0
					assert st.available_robots() == 0
					assert hr.stale_count() == n
					assert hr.faulty_count() == 0
					assert hr.healthy_count() == 0
					assert hr.degraded_count() == 0
					assert hr.unknown_count() == 0
				} else if m == .emergency_stopped || m == .fault {
					assert st.state() == .degraded
					assert st.fault_robots() == n
					assert st.stale_robots() == 0
					assert st.available_robots() == 0
					assert hr.faulty_count() == n
					assert hr.stale_count() == 0
					assert hr.healthy_count() == 0
					assert hr.degraded_count() == 0
					assert hr.unknown_count() == 0
				} else if q.is_unknown() {
					assert st.state() == .degraded
					assert st.fault_robots() == 0
					assert st.stale_robots() == 0
					assert st.available_robots() == 0
					assert hr.unknown_count() == n
					assert hr.faulty_count() == 0
					assert hr.stale_count() == 0
					assert hr.healthy_count() == 0
					assert hr.degraded_count() == 0
				} else if q.is_uncertain() {
					assert st.state() == .degraded
					assert st.fault_robots() == 0
					assert st.stale_robots() == 0
					assert st.available_robots() == 0
					assert hr.degraded_count() == n
					assert hr.faulty_count() == 0
					assert hr.stale_count() == 0
					assert hr.healthy_count() == 0
					assert hr.unknown_count() == 0
				} else {
					assert st.state() == .available
					assert st.available_robots() == n
					assert st.stale_robots() == 0
					assert st.fault_robots() == 0
					assert hr.healthy_count() == n
					assert hr.degraded_count() == 0
					assert hr.stale_count() == 0
					assert hr.unknown_count() == 0
					assert hr.faulty_count() == 0
				}
				hr.destroy()
				st.destroy()
				fv.destroy()
			}
		}
	}
	unsafe {
		(&array(&matrix_modes)).free()
		(&array(&fresh_opts)).free()
		(&array(&quals)).free()
		(&array(&modes)).free()
		(&array(&keys)).free()
	}

	// Safety authority dominance law over randomized allow/deny/replay attempts
	tokens := ['tok-a', 'tok-b', 'tok-c', 'tok-a', 'tok-d', 'tok-b']
	for i := 0; i < tokens.len; i++ {
		seed = lcg_next(seed)
		sstate.allow = (seed & 1) == 0
		if _ := adapter.request_task_handoff(mut ctx, actor, rf_tok, 'amr-01', 'task-x',
			tokens[i])
		{
			// Must only succeed when safety authority incremented allow_count
		} else {
			errors.destroy_error(err)
		}
		assert pstate.handoff_calls == sstate.allow_count
	}
	unsafe { (&array(&tokens)).free() }
}
