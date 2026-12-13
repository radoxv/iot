module fleet

import base.clock as base_clock
import base.context as bctx
import base.errors
import inspect
import iot
import iot.firmware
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

struct LawPolicyState {
mut:
	allow bool = true
}

fn law_approve_fn(self voidptr, mut ctx bctx.Context, actor security.Principal, tenant_id string, group_id string, group_revision u64, mem_digest inspect.Digest, target &firmware.FirmwareRef, device_count int, policy RolloutPolicy) ! {
	_ = ctx
	_ = actor
	_ = tenant_id
	_ = group_id
	_ = group_revision
	_ = mem_digest
	_ = target
	_ = device_count
	_ = policy
	st := unsafe { &LawPolicyState(self) }
	if !st.allow {
		return error('denied by law policy')
	}
}

struct LawExecState {
mut:
	calls     int
	fail_mask u64
	idx_map   map[string]int
}

fn (mut e LawExecState) destroy() {
	unsafe { e.idx_map.free() }
	e.calls = 0
	e.fail_mask = 0
}

fn law_apply_fn(self voidptr, mut ctx bctx.Context, device_id &iot.DeviceId, target &firmware.FirmwareRef) ! {
	_ = ctx
	_ = target
	mut st := unsafe { &LawExecState(self) }
	st.calls++
	idx := st.idx_map[device_id.device_key()] or { -1 }
	if idx >= 0 && ((st.fail_mask >> u64(idx)) & u64(1)) != 0 {
		return errors.new_literal(140598, .unavailable, 'injected failure')
	}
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

fn make_law_redactor() !observe.Redactor {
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

fn test_law_circuit_breaker_and_conservation() ! {
	mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000000),
		.manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	actor := security.Principal{
		subject:   'ops-law'
		issuer:    'idp.acme.test'
		tenant_id: 'tenant-law'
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
		tenant_id:             'tenant-law'
		persistence:           .memory_only
		max_devices:           16
		max_groups:            4
		max_members_per_group: 16
		max_page_size:         16
	}, mut cap_reg)!
	defer {
		reg.destroy()
	}
	mut reg_scope := registry.scope_for_tenant('tenant-law')!
	defer {
		unsafe { reg_scope.free() }
	}
	reg_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           reg_scope
		tenant_id:       'tenant-law'
		rights:          registry.right_read | registry.right_write
		expires_at_unix: 1700003600
	})!
	mut flt_scope := scope_for_tenant('tenant-law')!
	defer {
		unsafe { flt_scope.free() }
	}
	flt_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           flt_scope
		tenant_id:       'tenant-law'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!

	mut exec_state := LawExecState{
		idx_map: map[string]int{}
	}
	defer {
		exec_state.destroy()
	}
	mut members := []string{cap: 6}
	unsafe { members.flags.set(.noslices) }
	defer {
		unsafe { members.free() }
	}
	for i := 0; i < 6; i++ {
		key := 'dev-0' + i.str()
		mut dev_id := make_law_device_id(clk, 'tenant-law', key)!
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
		stat := iot.new_device_status(iot.DeviceStatusConfig{
			connectivity:    .online
			quality:         quality.valid()
			observed_at:     t0
			max_age:         60 * time.second
			status_revision: 1
		})!
		mut dev := iot.new_device(&dev_id, &prof, stat)!
		_ = reg.insert(&ctx, actor, reg_tok, &dev, 'law', t0)!
		dev.destroy()
		prof.destroy()
		dev_id.destroy()
		exec_state.idx_map[key] = i
		members << key
	}
	mut grp := reg.set_group(&ctx, actor, reg_tok, 'grp-law', members, 0)!
	defer {
		grp.destroy()
	}

	ver := updates.SemVer{
		major: 1
		minor: 2
		patch: 3
	}
	mut art := [u8(9), 8, 7, 6]
	defer {
		unsafe { art.free() }
	}
	dig := inspect.sha256_bytes(art)
	mut sig := [u8(5), 4, 3, 2]
	defer {
		unsafe { sig.free() }
	}
	mut fw := firmware.new_firmware_ref(ver, 2, 'board-law', dig, sig)!
	defer {
		fw.destroy()
	}

	mut red := make_law_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!
	mut pol_state := LawPolicyState{
		allow: true
	}
	mut flt := new_fleet(FleetConfig{
		tenant_id:             'tenant-law'
		max_rollout_devices:   8
		rate_limit_per_window: 100
		rate_window:           1 * time.second
		clock:                 clk
		audit_log:             security.AuditConfig{
			max_entries:          128
			max_identifier_bytes: 128
			max_detail_bytes:     256
			redactor:             red_ref
			clock:                clk
		}
	}, ChangePolicyRef{
		self:       &pol_state
		name:       'law-policy'
		approve_fn: law_approve_fn
	}, RolloutExecutorRef{
		self:     &exec_state
		name:     'law-exec'
		apply_fn: law_apply_fn
	}, mut cap_reg, mut reg)!
	defer {
		flt.destroy()
	}

	// Deterministic PRNG sweep over failure masks & thresholds.
	mut seed := u64(0x9e3779b97f4a7c15)
	for iter := 0; iter < 16; iter++ {
		seed = seed * u64(6364136223846793005) + u64(1442695040888963407)
		exec_state.fail_mask = seed & u64(0x3f)
		ppm := u32((seed >> 16) % u64(1_000_001))
		min_s := int((seed >> 8) % u64(8)) + 1

		// Independent oracle prediction.
		eff_min := if min_s < 6 { min_s } else { 6 }
		mut o_ok := 0
		mut o_fail := 0
		mut o_skip := 0
		mut o_att := 0
		mut o_halted := false
		for i := 0; i < 6; i++ {
			if o_halted {
				o_skip++
				continue
			}
			if ((exec_state.fail_mask >> u64(i)) & u64(1)) != 0 {
				o_fail++
			} else {
				o_ok++
			}
			o_att++
			if o_att >= eff_min && u64(o_fail) * u64(1_000_000) > u64(o_att) * u64(ppm) {
				o_halted = true
			}
		}

		mc.advance(2 * time.second)!
		mut rep := flt.execute_rollout(mut ctx, actor, flt_tok, &grp, &fw, RolloutPolicy{
			approval:                .require_independent_approval
			max_failure_rate_ppm:    ppm
			min_samples_before_halt: min_s
		})!
		assert rep.succeeded_count() == o_ok
		assert rep.failed_count() == o_fail
		assert rep.skipped_count() == o_skip
		assert rep.succeeded_count() + rep.failed_count() + rep.skipped_count() == grp.len()
		assert (rep.status() == .halted_failure_rate) == o_halted
		rep.destroy()
	}

	// Approval denial conservation: 0 executor calls.
	prev_calls := exec_state.calls
	pol_state.allow = false
	if _ := flt.execute_rollout(mut ctx, actor, flt_tok, &grp, &fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    500_000
		min_samples_before_halt: 2
	})
	{
		assert false
	} else {
		errors.destroy_error(err)
	}
	assert exec_state.calls == prev_calls
	flt.verify_audit_chain()!
}

fn test_law_cross_rollout_rate_limit_and_health_partition() ! {
	mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000000),
		.manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	actor := security.Principal{
		subject:   'ops-rate'
		issuer:    'idp.acme.test'
		tenant_id: 'tenant-rate'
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
		tenant_id:             'tenant-rate'
		persistence:           .memory_only
		max_devices:           16
		max_groups:            4
		max_members_per_group: 16
		max_page_size:         16
	}, mut cap_reg)!
	defer {
		reg.destroy()
	}
	mut reg_scope := registry.scope_for_tenant('tenant-rate')!
	defer {
		unsafe { reg_scope.free() }
	}
	reg_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           reg_scope
		tenant_id:       'tenant-rate'
		rights:          registry.right_read | registry.right_write
		expires_at_unix: 1700003600
	})!
	mut flt_scope := scope_for_tenant('tenant-rate')!
	defer {
		unsafe { flt_scope.free() }
	}
	flt_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           flt_scope
		tenant_id:       'tenant-rate'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!

	mut exec_state := LawExecState{
		idx_map: map[string]int{}
	}
	defer {
		exec_state.destroy()
	}
	mut members := []string{cap: 3}
	unsafe { members.flags.set(.noslices) }
	defer {
		unsafe { members.free() }
	}
	for i := 0; i < 3; i++ {
		key := 'rdev-' + i.str()
		mut dev_id := make_law_device_id(clk, 'tenant-rate', key)!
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
		stat := iot.new_device_status(iot.DeviceStatusConfig{
			connectivity:    .online
			quality:         quality.valid()
			observed_at:     t0
			max_age:         10 * time.second
			status_revision: 1
		})!
		mut dev := iot.new_device(&dev_id, &prof, stat)!
		_ = reg.insert(&ctx, actor, reg_tok, &dev, 'law', t0)!
		dev.destroy()
		prof.destroy()
		dev_id.destroy()
		exec_state.idx_map[key] = i
		members << key
	}
	mut grp := reg.set_group(&ctx, actor, reg_tok, 'grp-rate', members, 0)!
	defer {
		grp.destroy()
	}
	ver := updates.SemVer{
		major: 1
		minor: 0
		patch: 0
	}
	mut art := [u8(1), 2, 3]
	defer {
		unsafe { art.free() }
	}
	dig := inspect.sha256_bytes(art)
	mut sig := [u8(4), 5, 6]
	defer {
		unsafe { sig.free() }
	}
	mut fw := firmware.new_firmware_ref(ver, 1, 'board-r', dig, sig)!
	defer {
		fw.destroy()
	}

	mut red := make_law_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!
	mut pol_state := LawPolicyState{
		allow: true
	}
	mut flt := new_fleet(FleetConfig{
		tenant_id:             'tenant-rate'
		max_rollout_devices:   8
		rate_limit_per_window: 4
		rate_window:           10 * time.second
		clock:                 clk
		audit_log:             security.AuditConfig{
			max_entries:          32
			max_identifier_bytes: 128
			max_detail_bytes:     256
			redactor:             red_ref
			clock:                clk
		}
	}, ChangePolicyRef{
		self:       &pol_state
		name:       'rate-policy'
		approve_fn: law_approve_fn
	}, RolloutExecutorRef{
		self:     &exec_state
		name:     'rate-exec'
		apply_fn: law_apply_fn
	}, mut cap_reg, mut reg)!
	defer {
		flt.destroy()
	}

	mut r1 := flt.execute_rollout(mut ctx, actor, flt_tok, &grp, &fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    500_000
		min_samples_before_halt: 2
	})!
	assert r1.succeeded_count() == 3
	r1.destroy()

	mut r2 := flt.execute_rollout(mut ctx, actor, flt_tok, &grp, &fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    500_000
		min_samples_before_halt: 2
	})!
	assert r2.status() == .halted_rate_limit
	assert r2.succeeded_count() == 1
	assert r2.skipped_count() == 2
	r2.destroy()
	assert exec_state.calls == 4

	// Health partition law.
	mut mon := health.new_health_monitor(health.HealthConfig{
		tenant_id:                  'tenant-rate'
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
	mut d0 := make_law_device_id(clk, 'tenant-rate', 'rdev-0')!
	defer {
		d0.destroy()
	}
	mon.record_status(&d0, iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         5 * time.second
		status_revision: 1
	})!)!
	mc.advance(6 * time.second)!
	t1 := provenance.from_instant(mc.monotonic_now()!)!
	mut hrep := flt.health(mut ctx, actor, flt_tok, &grp, mut mon, t1)!
	defer {
		hrep.destroy()
	}
	assert hrep.healthy_count() + hrep.degraded_count() + hrep.stale_count() +
		hrep.unknown_count() + hrep.faulty_count() == hrep.total_devices()
	assert hrep.stale_count() == 1
	assert hrep.unknown_count() == 2
}
