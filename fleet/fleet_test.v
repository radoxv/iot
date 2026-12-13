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

struct MockPolicyState {
mut:
	calls       int
	allow       bool = true
	last_tenant string
	last_group  string
	last_rev    u64
	last_digest inspect.Digest
	last_count  int
	last_policy RolloutPolicy
}

fn (mut m MockPolicyState) destroy() {
	if m.last_tenant.len > 0 {
		unsafe { m.last_tenant.free() }
	}
	if m.last_group.len > 0 {
		unsafe { m.last_group.free() }
	}
	m = MockPolicyState{}
}

fn mock_approve_fn(self voidptr, mut ctx bctx.Context, actor security.Principal, tenant_id string, group_id string, group_revision u64, mem_digest inspect.Digest, target &firmware.FirmwareRef, device_count int, policy RolloutPolicy) ! {
	_ = ctx
	_ = actor
	_ = target
	mut st := unsafe { &MockPolicyState(self) }
	st.calls++
	if st.last_tenant.len > 0 {
		unsafe { st.last_tenant.free() }
	}
	if st.last_group.len > 0 {
		unsafe { st.last_group.free() }
	}
	st.last_tenant = tenant_id.clone()
	st.last_group = group_id.clone()
	st.last_rev = group_revision
	st.last_digest = mem_digest
	st.last_count = device_count
	st.last_policy = policy
	if !st.allow {
		return error('change policy denied')
	}
}

struct MockExecState {
mut:
	calls     int
	fail_keys []string
	seen_keys []string
}

fn (mut m MockExecState) destroy() {
	unsafe {
		m.fail_keys.free()
		m.seen_keys.free()
	}
	m = MockExecState{}
}

fn mock_apply_fn(self voidptr, mut ctx bctx.Context, device_id &iot.DeviceId, target &firmware.FirmwareRef) ! {
	_ = ctx
	_ = target
	mut st := unsafe { &MockExecState(self) }
	st.calls++
	key := device_id.device_key()
	if st.seen_keys.len < st.seen_keys.cap {
		st.seen_keys << key.clone()
	}
	for i := 0; i < st.fail_keys.len; i++ {
		if st.fail_keys[i] == key {
			return errors.new_literal(140599, .unavailable, 'device apply failed')
		}
	}
}

fn make_test_device_id(clk observe.ClockRef, tenant_id string, device_key string) !iot.DeviceId {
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
		jti:      'jti-01'
		nonce:    'n-01'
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
		*claims = verifier.verify_hs256(tok, 'idp.acme.test', hmac_key, 'n-01') or {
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

fn make_test_firmware(board string) !firmware.FirmwareRef {
	ver := updates.SemVer{
		major: 2
		minor: 1
		patch: 0
	}
	mut art := [u8(`f`), `w`, `-`, `i`, `m`, `g`]
	defer {
		unsafe { art.free() }
	}
	dig := inspect.sha256_bytes(art)
	mut sig := [u8(1), 2, 3, 4]
	defer {
		unsafe { sig.free() }
	}
	return firmware.new_firmware_ref(ver, 5, board, dig, sig)
}

fn make_test_redactor() !observe.Redactor {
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

fn register_test_device(mut reg registry.Registry, ctx &bctx.Context, actor security.Principal, reg_tok capabilities.CapabilityToken, clk observe.ClockRef, tenant_id string, key string, now provenance.SampleTime) ! {
	mut dev_id := make_test_device_id(clk, tenant_id, key)!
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
		max_age:         60 * time.second
		status_revision: 1
	})!
	mut dev := iot.new_device(&dev_id, &prof, stat)!
	defer {
		dev.destroy()
	}
	_ = reg.insert(ctx, actor, reg_tok, &dev, 'test', now)!
}

fn test_scope_and_health_report_basics() ! {
	assert !executes_unapproved_changes()
	mut sc := scope_for_tenant('tenant-acme')!
	assert sc == '/iot/fleet/tenant-acme'
	unsafe { sc.free() }
	if _ := scope_for_tenant('') {
		assert false
	} else {
		errors.destroy_error(err)
	}
	if _ := scope_for_tenant('bad..tenant') {
		assert false
	} else {
		errors.destroy_error(err)
	}
	if _ := new_fleet_health_report('', 'g1', 1, 0, 0, 0, 0) {
		assert false
	} else {
		errors.destroy_error(err)
	}
	if _ := new_fleet_health_report('t1', 'g1', -1, 0, 0, 0, 0) {
		assert false
	} else {
		errors.destroy_error(err)
	}
	mut rep := new_fleet_health_report('tenant-acme', 'grp-1', 2, 1, 3, 4, 1)!
	defer {
		rep.destroy()
	}
	assert rep.tenant_id() == 'tenant-acme'
	assert rep.group_id() == 'grp-1'
	assert rep.total_devices() == 11
	assert rep.healthy_count() == 2
	assert rep.degraded_count() == 1
	assert rep.stale_count() == 3
	assert rep.unknown_count() == 4
	assert rep.faulty_count() == 1
	rep.destroy()
	rep.destroy()
}

fn test_fleet_rollout_approval_dry_run_circuit_breaker_rate_limit_and_health() ! {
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
		subject:   'ops-1'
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
	mut fleet_scope := scope_for_tenant('tenant-acme')!
	defer {
		unsafe { fleet_scope.free() }
	}
	fleet_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           fleet_scope
		tenant_id:       'tenant-acme'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!

	register_test_device(mut reg, &ctx, actor, reg_tok, clk, 'tenant-acme', 'dev-1', t0)!
	register_test_device(mut reg, &ctx, actor, reg_tok, clk, 'tenant-acme', 'dev-2', t0)!
	register_test_device(mut reg, &ctx, actor, reg_tok, clk, 'tenant-acme', 'dev-3', t0)!
	register_test_device(mut reg, &ctx, actor, reg_tok, clk, 'tenant-acme', 'dev-4', t0)!

	mut members := []string{cap: 4}
	unsafe { members.flags.set(.noslices) }
	members << 'dev-1'.clone()
	members << 'dev-2'.clone()
	members << 'dev-3'.clone()
	members << 'dev-4'.clone()
	defer {
		unsafe { members.free() }
	}
	mut grp := reg.set_group(&ctx, actor, reg_tok, 'grp-alpha', members, 0)!
	defer {
		grp.destroy()
	}
	mut fw := make_test_firmware('board-x')!
	defer {
		fw.destroy()
	}

	mut pol_state := MockPolicyState{
		allow: true
	}
	defer {
		pol_state.destroy()
	}
	mut exec_state := MockExecState{
		seen_keys: []string{cap: 16}
		fail_keys: []string{cap: 4}
	}
	unsafe {
		exec_state.seen_keys.flags.set(.noslices)
		exec_state.fail_keys.flags.set(.noslices)
	}
	defer {
		exec_state.destroy()
	}
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!
	mut flt := new_fleet(FleetConfig{
		tenant_id:             'tenant-acme'
		max_rollout_devices:   8
		rate_limit_per_window: 5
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
		name:       'mock-policy'
		approve_fn: mock_approve_fn
	}, RolloutExecutorRef{
		self:     &exec_state
		name:     'mock-exec'
		apply_fn: mock_apply_fn
	}, mut cap_reg, mut reg)!
	defer {
		flt.destroy()
	}

	// 1. Dry-run never calls executor.
	mut dry_rep := flt.execute_rollout(mut ctx, actor, fleet_tok, &grp, &fw, RolloutPolicy{
		approval:                .dry_run_only
		max_failure_rate_ppm:    250_000
		min_samples_before_halt: 2
	})!
	defer {
		dry_rep.destroy()
	}
	assert dry_rep.status() == .dry_run_completed
	assert dry_rep.outcome_count() == 4
	assert exec_state.calls == 0
	mut o0 := dry_rep.outcome_at(0)!
	assert o0.outcome() == .dry_run_planned
	o0.destroy()

	// 2. Denied change policy blocks execution.
	pol_state.allow = false
	if _ := flt.execute_rollout(mut ctx, actor, fleet_tok, &grp, &fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    250_000
		min_samples_before_halt: 2
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_approval_required
		errors.destroy_error(err)
	}
	assert exec_state.calls == 0

	// 3. Approved rollout completes & verifies membership digest + audit chain.
	pol_state.allow = true
	mut ok_rep := flt.execute_rollout(mut ctx, actor, fleet_tok, &grp, &fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    250_000
		min_samples_before_halt: 2
	})!
	defer {
		ok_rep.destroy()
	}
	assert ok_rep.status() == .completed
	assert ok_rep.succeeded_count() == 4
	assert ok_rep.failed_count() == 0
	assert ok_rep.skipped_count() == 0
	assert pol_state.last_rev == grp.revision()
	assert pol_state.last_digest.is_valid()
	assert exec_state.calls == 4
	flt.verify_audit_chain()!
	assert flt.audit_len() == 3
	assert flt.audit_head_digest().is_valid()

	// 4. Cross-rollout shared rate limit (5 per 10s, 4 already used -> 1 allowed, 3 skipped).
	mut rate_rep := flt.execute_rollout(mut ctx, actor, fleet_tok, &grp, &fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    500_000
		min_samples_before_halt: 2
	})!
	defer {
		rate_rep.destroy()
	}
	assert rate_rep.status() == .halted_rate_limit
	assert rate_rep.succeeded_count() == 1
	assert rate_rep.skipped_count() == 3

	// 5. Advance past rate window -> failure circuit breaker halts after 2 failures (100% > 25%).
	mc.advance(11 * time.second)!
	exec_state.fail_keys << 'dev-1'.clone()
	exec_state.fail_keys << 'dev-2'.clone()
	mut fail_rep := flt.execute_rollout(mut ctx, actor, fleet_tok, &grp, &fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    250_000
		min_samples_before_halt: 2
	})!
	defer {
		fail_rep.destroy()
	}
	assert fail_rep.status() == .halted_failure_rate
	assert fail_rep.failed_count() == 2
	assert fail_rep.skipped_count() == 2

	// 6. Health aggregation across healthy + unknown.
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
	mut d1 := make_test_device_id(clk, 'tenant-acme', 'dev-1')!
	defer {
		d1.destroy()
	}
	mon.record_status(&d1, iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         60 * time.second
		status_revision: 1
	})!)!
	mut hrep := flt.health(mut ctx, actor, fleet_tok, &grp, mut mon, t0)!
	defer {
		hrep.destroy()
	}
	assert hrep.total_devices() == 4
	assert hrep.healthy_count() == 1
	assert hrep.unknown_count() == 3

	// 7. Close rejects further calls.
	flt.close()
	flt.close()
	if _ := flt.health(mut ctx, actor, fleet_tok, &grp, mut mon, t0) {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
}

struct ReentrantPolicyState {
mut:
	flt        &Fleet = unsafe { nil }
	saw_len    int    = -1
	saw_digest bool
}

fn reentrant_approve_fn(self voidptr, mut ctx bctx.Context, actor security.Principal, tenant_id string, group_id string, group_revision u64, mem_digest inspect.Digest, target &firmware.FirmwareRef, device_count int, policy RolloutPolicy) ! {
	_ = ctx
	_ = actor
	_ = tenant_id
	_ = group_id
	_ = group_revision
	_ = mem_digest
	_ = target
	_ = device_count
	_ = policy
	mut st := unsafe { &ReentrantPolicyState(self) }
	st.saw_len = st.flt.audit_len()
	st.saw_digest = st.flt.audit_head_digest().is_valid()
}

struct ReentrantExecState {
mut:
	flt        &Fleet = unsafe { nil }
	calls      int
	saw_len    int = -1
	saw_digest bool
}

fn reentrant_apply_fn(self voidptr, mut ctx bctx.Context, device_id &iot.DeviceId, target &firmware.FirmwareRef) ! {
	_ = ctx
	_ = device_id
	_ = target
	mut st := unsafe { &ReentrantExecState(self) }
	st.calls++
	st.saw_len = st.flt.audit_len()
	st.saw_digest = st.flt.audit_head_digest().is_valid()
}

fn test_fleet_reentrant_callbacks_do_not_deadlock() ! {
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
		subject:   'ops-reent'
		issuer:    'idp.acme.test'
		tenant_id: 'tenant-reent'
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
		tenant_id:             'tenant-reent'
		persistence:           .memory_only
		max_devices:           8
		max_groups:            4
		max_members_per_group: 8
		max_page_size:         8
	}, mut cap_reg)!
	defer {
		reg.destroy()
	}
	mut reg_scope := registry.scope_for_tenant('tenant-reent')!
	defer {
		unsafe { reg_scope.free() }
	}
	reg_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           reg_scope
		tenant_id:       'tenant-reent'
		rights:          registry.right_read | registry.right_write
		expires_at_unix: 1700003600
	})!
	mut fleet_scope := scope_for_tenant('tenant-reent')!
	defer {
		unsafe { fleet_scope.free() }
	}
	fleet_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           fleet_scope
		tenant_id:       'tenant-reent'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!

	register_test_device(mut reg, &ctx, actor, reg_tok, clk, 'tenant-reent', 'dev-1', t0)!
	register_test_device(mut reg, &ctx, actor, reg_tok, clk, 'tenant-reent', 'dev-2', t0)!

	mut members := []string{cap: 2}
	unsafe { members.flags.set(.noslices) }
	members << 'dev-1'.clone()
	members << 'dev-2'.clone()
	defer {
		unsafe { members.free() }
	}
	mut grp := reg.set_group(&ctx, actor, reg_tok, 'grp-reent', members, 0)!
	defer {
		grp.destroy()
	}
	mut fw := make_test_firmware('board-x')!
	defer {
		fw.destroy()
	}
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!

	mut pol_state := &ReentrantPolicyState{}
	defer {
		unsafe { free(pol_state) }
	}
	mut exec_state := &ReentrantExecState{}
	defer {
		unsafe { free(exec_state) }
	}
	mut flt := &Fleet{}
	unsafe {
		*flt = new_fleet(FleetConfig{
			tenant_id:             'tenant-reent'
			max_rollout_devices:   8
			rate_limit_per_window: 8
			rate_window:           10 * time.second
			clock:                 clk
			audit_log:             security.AuditConfig{
				max_entries:          16
				max_identifier_bytes: 128
				max_detail_bytes:     256
				redactor:             red_ref
				clock:                clk
			}
		}, ChangePolicyRef{
			self:       pol_state
			name:       'reent-policy'
			approve_fn: reentrant_approve_fn
		}, RolloutExecutorRef{
			self:     exec_state
			name:     'reent-exec'
			apply_fn: reentrant_apply_fn
		}, mut cap_reg, mut reg) or {
			free(flt)
			return err
		}
	}
	defer {
		flt.destroy()
		unsafe { free(flt) }
	}
	pol_state.flt = flt
	exec_state.flt = flt

	mut rep := flt.execute_rollout(mut ctx, actor, fleet_tok, &grp, &fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    250_000
		min_samples_before_halt: 2
	})!
	defer {
		rep.destroy()
	}
	assert rep.status() == .completed
	assert rep.succeeded_count() == 2
	assert pol_state.saw_len == 0
	assert pol_state.saw_digest
	assert exec_state.calls == 2
	assert exec_state.saw_len == 0
	assert exec_state.saw_digest
	assert flt.audit_len() == 1
	flt.verify_audit_chain()!
}

struct MidCancelExecState {
mut:
	calls  int
	cancel &bctx.Cancel = unsafe { nil }
}

fn mid_cancel_apply_fn(self voidptr, mut ctx bctx.Context, device_id &iot.DeviceId, target &firmware.FirmwareRef) ! {
	_ = ctx
	_ = device_id
	_ = target
	mut st := unsafe { &MidCancelExecState(self) }
	st.calls++
	if st.calls == 1 && st.cancel != unsafe { nil } {
		st.cancel.cancel()
	}
}

fn test_fleet_mid_rollout_cancel_preserves_partial_report_and_audit() ! {
	mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000000),
		.manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	mut bg := bctx.background()
	defer {
		bg.destroy()
	}
	mut cctx, mut cancel := bctx.with_cancel_bounded(mut bg, 8, 8)!
	defer {
		cancel.close()
		cctx.destroy()
	}
	actor := security.Principal{
		subject:   'ops-cancel'
		issuer:    'idp.acme.test'
		tenant_id: 'tenant-cancel'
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
		tenant_id:             'tenant-cancel'
		persistence:           .memory_only
		max_devices:           8
		max_groups:            4
		max_members_per_group: 8
		max_page_size:         8
	}, mut cap_reg)!
	defer {
		reg.destroy()
	}
	mut reg_scope := registry.scope_for_tenant('tenant-cancel')!
	defer {
		unsafe { reg_scope.free() }
	}
	reg_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           reg_scope
		tenant_id:       'tenant-cancel'
		rights:          registry.right_read | registry.right_write
		expires_at_unix: 1700003600
	})!
	mut fleet_scope := scope_for_tenant('tenant-cancel')!
	defer {
		unsafe { fleet_scope.free() }
	}
	fleet_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           fleet_scope
		tenant_id:       'tenant-cancel'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!

	register_test_device(mut reg, &bg, actor, reg_tok, clk, 'tenant-cancel', 'dev-1', t0)!
	register_test_device(mut reg, &bg, actor, reg_tok, clk, 'tenant-cancel', 'dev-2', t0)!
	register_test_device(mut reg, &bg, actor, reg_tok, clk, 'tenant-cancel', 'dev-3', t0)!

	mut members := []string{cap: 3}
	unsafe { members.flags.set(.noslices) }
	members << 'dev-1'.clone()
	members << 'dev-2'.clone()
	members << 'dev-3'.clone()
	defer {
		unsafe { members.free() }
	}
	mut grp := reg.set_group(&bg, actor, reg_tok, 'grp-cancel', members, 0)!
	defer {
		grp.destroy()
	}
	mut fw := make_test_firmware('board-x')!
	defer {
		fw.destroy()
	}
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!

	mut pol_state := MockPolicyState{
		allow: true
	}
	defer {
		pol_state.destroy()
	}
	mut exec_state := &MidCancelExecState{
		cancel: &cancel
	}
	defer {
		unsafe { free(exec_state) }
	}
	mut flt := new_fleet(FleetConfig{
		tenant_id:             'tenant-cancel'
		max_rollout_devices:   8
		rate_limit_per_window: 8
		rate_window:           10 * time.second
		clock:                 clk
		audit_log:             security.AuditConfig{
			max_entries:          16
			max_identifier_bytes: 128
			max_detail_bytes:     256
			redactor:             red_ref
			clock:                clk
		}
	}, ChangePolicyRef{
		self:       &pol_state
		name:       'cancel-policy'
		approve_fn: mock_approve_fn
	}, RolloutExecutorRef{
		self:     exec_state
		name:     'cancel-exec'
		apply_fn: mid_cancel_apply_fn
	}, mut cap_reg, mut reg)!
	defer {
		flt.destroy()
	}

	mut rep := flt.execute_rollout(mut cctx, actor, fleet_tok, &grp, &fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    250_000
		min_samples_before_halt: 2
	})!
	defer {
		rep.destroy()
	}
	assert rep.status() == .canceled
	assert rep.succeeded_count() == 1
	assert rep.failed_count() == 0
	assert rep.skipped_count() == 2
	assert rep.outcome_count() == 3
	assert exec_state.calls == 1
	mut o0 := rep.outcome_at(0)!
	assert o0.outcome() == .succeeded
	o0.destroy()
	mut o1 := rep.outcome_at(1)!
	assert o1.outcome() == .skipped_halted
	o1.destroy()
	mut o2 := rep.outcome_at(2)!
	assert o2.outcome() == .skipped_halted
	o2.destroy()

	assert flt.audit_len() == 1
	flt.verify_audit_chain()!
	mut ae := flt.audit_entry_at(0)!
	assert ae.detail == 'canceled'
	ae.destroy()
}

struct RegressClockState {
mut:
	wall_unix i64
	mono_ns   u64
}

fn regress_wall_fn(data voidptr) !base_clock.Timestamp {
	st := unsafe { &RegressClockState(data) }
	return base_clock.from_v_time(time.unix(st.wall_unix), .manual)
}

fn regress_mono_fn(data voidptr) u64 {
	st := unsafe { &RegressClockState(data) }
	return st.mono_ns
}

fn test_fleet_monotonic_clock_regression_fails_closed_preserving_rate_window() ! {
	mut rclk_state := RegressClockState{
		wall_unix: 1700000000
		mono_ns:   100_000_000_000
	}
	mono_src := bctx.new_monotonic_source(regress_mono_fn, &rclk_state, 42)!
	clk := observe.custom_clock_ref(regress_wall_fn, &rclk_state, mono_src)!
	t0 := provenance.from_instant(base_clock.monotonic_now())!
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	actor := security.Principal{
		subject:   'ops-clk'
		issuer:    'idp.acme.test'
		tenant_id: 'tenant-clk'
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
		tenant_id:             'tenant-clk'
		persistence:           .memory_only
		max_devices:           8
		max_groups:            4
		max_members_per_group: 8
		max_page_size:         8
	}, mut cap_reg)!
	defer {
		reg.destroy()
	}
	mut reg_scope := registry.scope_for_tenant('tenant-clk')!
	defer {
		unsafe { reg_scope.free() }
	}
	reg_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           reg_scope
		tenant_id:       'tenant-clk'
		rights:          registry.right_read | registry.right_write
		expires_at_unix: 1700003600
	})!
	mut fleet_scope := scope_for_tenant('tenant-clk')!
	defer {
		unsafe { fleet_scope.free() }
	}
	fleet_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           fleet_scope
		tenant_id:       'tenant-clk'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!

	register_test_device(mut reg, &ctx, actor, reg_tok, clk, 'tenant-clk', 'dev-1', t0)!
	register_test_device(mut reg, &ctx, actor, reg_tok, clk, 'tenant-clk', 'dev-2', t0)!

	mut members := []string{cap: 2}
	unsafe { members.flags.set(.noslices) }
	members << 'dev-1'.clone()
	members << 'dev-2'.clone()
	defer {
		unsafe { members.free() }
	}
	mut grp := reg.set_group(&ctx, actor, reg_tok, 'grp-clk', members, 0)!
	defer {
		grp.destroy()
	}
	mut fw := make_test_firmware('board-x')!
	defer {
		fw.destroy()
	}
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!

	mut pol_state := MockPolicyState{
		allow: true
	}
	defer {
		pol_state.destroy()
	}
	mut exec_state := MockExecState{
		seen_keys: []string{cap: 8}
		fail_keys: []string{cap: 4}
	}
	unsafe {
		exec_state.seen_keys.flags.set(.noslices)
		exec_state.fail_keys.flags.set(.noslices)
	}
	defer {
		exec_state.destroy()
	}

	mut flt := new_fleet(FleetConfig{
		tenant_id:             'tenant-clk'
		max_rollout_devices:   8
		rate_limit_per_window: 2
		rate_window:           10 * time.second
		clock:                 clk
		audit_log:             security.AuditConfig{
			max_entries:          16
			max_identifier_bytes: 128
			max_detail_bytes:     256
			redactor:             red_ref
			clock:                clk
		}
	}, ChangePolicyRef{
		self:       &pol_state
		name:       'clk-policy'
		approve_fn: mock_approve_fn
	}, RolloutExecutorRef{
		self:     &exec_state
		name:     'clk-exec'
		apply_fn: mock_apply_fn
	}, mut cap_reg, mut reg)!
	defer {
		flt.destroy()
	}

	// 1. Fill rate-limit window (2 of 2) at t = 100s.
	mut r1 := flt.execute_rollout(mut ctx, actor, fleet_tok, &grp, &fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    500_000
		min_samples_before_halt: 2
	})!
	assert r1.status() == .completed
	assert r1.succeeded_count() == 2
	r1.destroy()
	assert exec_state.calls == 2

	// 2. Clock steps backward -> must fail closed without clearing rate-limit window.
	rclk_state.mono_ns = 50_000_000_000
	if mut r2 := flt.execute_rollout(mut ctx, actor, fleet_tok, &grp, &fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    500_000
		min_samples_before_halt: 2
	})
	{
		r2.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	assert exec_state.calls == 2

	// 3. Clock resumes at t = 101s (still inside 10s window of t = 100s) -> must still be rate-limited!
	rclk_state.mono_ns = 101_000_000_000
	mut r3 := flt.execute_rollout(mut ctx, actor, fleet_tok, &grp, &fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    500_000
		min_samples_before_halt: 2
	})!
	defer {
		r3.destroy()
	}
	assert r3.status() == .halted_rate_limit
	assert r3.succeeded_count() == 0
	assert r3.skipped_count() == 2
	assert exec_state.calls == 2
}
