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
import sync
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

struct FleetTsanGate {
mut:
	mtx          sync.Mutex
	ready        int
	go           bool
	stop         bool
	progress     int
	closed_seen  int
	primary_done bool
	failed       bool
}

fn (mut g FleetTsanGate) mark_ready_and_wait() {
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

fn (mut g FleetTsanGate) wait_all_ready_and_go(expected int, timeout time.Duration) bool {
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

fn (mut g FleetTsanGate) mark_progress() {
	g.mtx.lock()
	g.progress++
	g.mtx.unlock()
}

fn (mut g FleetTsanGate) progress_count() int {
	g.mtx.lock()
	p := g.progress
	g.mtx.unlock()
	return p
}

fn (mut g FleetTsanGate) wait_progress(target int, timeout time.Duration) bool {
	sw := time.new_stopwatch()
	for {
		g.mtx.lock()
		if g.progress >= target {
			g.mtx.unlock()
			return true
		}
		if g.failed || sw.elapsed() >= timeout {
			g.mtx.unlock()
			return false
		}
		g.mtx.unlock()
		time.sleep(1 * time.millisecond)
	}
}

fn (mut g FleetTsanGate) mark_closed_seen() {
	g.mtx.lock()
	g.closed_seen++
	g.mtx.unlock()
}

fn (mut g FleetTsanGate) wait_closed_seen(timeout time.Duration) bool {
	sw := time.new_stopwatch()
	for {
		g.mtx.lock()
		if g.closed_seen > 0 {
			g.mtx.unlock()
			return true
		}
		if g.failed || sw.elapsed() >= timeout {
			g.mtx.unlock()
			return false
		}
		g.mtx.unlock()
		time.sleep(1 * time.millisecond)
	}
}

fn (mut g FleetTsanGate) mark_primary_done() {
	g.mtx.lock()
	g.primary_done = true
	g.mtx.unlock()
}

fn (mut g FleetTsanGate) is_primary_done() bool {
	g.mtx.lock()
	d := g.primary_done
	g.mtx.unlock()
	return d
}

fn (mut g FleetTsanGate) mark_failed() {
	g.mtx.lock()
	g.failed = true
	g.mtx.unlock()
}

fn (mut g FleetTsanGate) is_stopped() bool {
	g.mtx.lock()
	s := g.stop
	g.mtx.unlock()
	return s
}

fn (mut g FleetTsanGate) signal_stop() {
	g.mtx.lock()
	g.go = true
	g.stop = true
	g.mtx.unlock()
}

struct SyncPolicyState {
mut:
	mtx   sync.Mutex
	calls int
}

fn sync_approve_fn(self voidptr, mut _ctx bctx.Context, _actor security.Principal, _tenant_id string, _group_id string, _group_revision u64, _mem_digest inspect.Digest, _target &firmware.FirmwareRef, _device_count int, _policy RolloutPolicy) ! {
	mut st := unsafe { &SyncPolicyState(self) }
	st.mtx.lock()
	st.calls++
	st.mtx.unlock()
}

struct SyncExecState {
mut:
	mtx           sync.Mutex
	calls         int
	pause_first   bool
	in_apply      bool
	release_apply bool
}

fn (mut s SyncExecState) is_in_apply() bool {
	s.mtx.lock()
	v := s.in_apply
	s.mtx.unlock()
	return v
}

fn (mut s SyncExecState) release() {
	s.mtx.lock()
	s.release_apply = true
	s.mtx.unlock()
}

fn (mut s SyncExecState) call_count() int {
	s.mtx.lock()
	c := s.calls
	s.mtx.unlock()
	return c
}

fn sync_apply_fn(self voidptr, mut _ctx bctx.Context, _device_id &iot.DeviceId, _target &firmware.FirmwareRef) ! {
	mut st := unsafe { &SyncExecState(self) }
	st.mtx.lock()
	st.calls++
	should_pause := st.pause_first && st.calls == 1
	if should_pause {
		st.in_apply = true
	}
	st.mtx.unlock()
	if should_pause {
		for {
			st.mtx.lock()
			rel := st.release_apply
			st.mtx.unlock()
			if rel {
				break
			}
			time.sleep(1 * time.millisecond)
		}
	}
}

struct FleetRolloutWorkerArgs {
mut:
	gate      &FleetTsanGate
	flt       &Fleet
	actor     security.Principal
	tok       capabilities.CapabilityToken
	grp       &registry.DeviceGroup
	fw        &firmware.FirmwareRef
	err_code  int
	status    RolloutStatus
	succeeded int
}

fn fleet_rollout_worker(args &FleetRolloutWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
		a.gate.mark_primary_done()
	}
	a.gate.mark_ready_and_wait()
	mut rep := a.flt.execute_rollout(mut ctx, a.actor, a.tok, a.grp, a.fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    500_000
		min_samples_before_halt: 2
	}) or {
		a.err_code = errors.code_of(err)
		errors.destroy_error(err)
		a.gate.mark_failed()
		return
	}
	a.status = rep.status()
	a.succeeded = rep.succeeded_count()
	rep.destroy()
}

struct FleetObserverWorkerArgs {
mut:
	gate           &FleetTsanGate
	flt            &Fleet
	actor          security.Principal
	tok            capabilities.CapabilityToken
	grp            &registry.DeviceGroup
	mon            &health.HealthMonitor
	now            provenance.SampleTime
	polls          int
	saw_closed     bool
	unexpected_err int
}

fn fleet_observer_worker(args &FleetObserverWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	a.gate.mark_ready_and_wait()
	for !a.gate.is_stopped() {
		if mut hrep := a.flt.health(mut ctx, a.actor, a.tok, a.grp, mut a.mon, a.now) {
			if hrep.total_devices() != 3 {
				hrep.destroy()
				a.unexpected_err = -1
				a.gate.mark_failed()
				return
			}
			hrep.destroy()
			a.polls++
			a.gate.mark_progress()
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == err_closed {
				a.saw_closed = true
				a.gate.mark_closed_seen()
			} else {
				a.unexpected_err = code
				a.gate.mark_failed()
				return
			}
		}
		n_aud := a.flt.audit_len()
		_ = a.flt.audit_head_digest()
		if n_aud > 0 {
			if mut entry := a.flt.audit_entry_at(0) {
				entry.destroy()
			} else {
				a.unexpected_err = errors.code_of(err)
				errors.destroy_error(err)
				a.gate.mark_failed()
				return
			}
		}
		a.flt.verify_audit_chain() or {
			a.unexpected_err = errors.code_of(err)
			errors.destroy_error(err)
			a.gate.mark_failed()
			return
		}
	}
}

fn test_concurrent_fleet_rollout_health_audit_and_close_tsan() ! {
	mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000100),
		.manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	now := provenance.from_instant(mc.monotonic_now()!)!
	mut red := make_test_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!
	mut cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     32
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
		max_groups:            4
		max_members_per_group: 8
		max_page_size:         8
	}, mut cap_reg)!
	defer {
		reg.destroy()
	}
	mut roles := []string{cap: 1}
	unsafe { roles.flags.set(.noslices) }
	roles << 'operator'.clone()
	defer {
		unsafe { roles.free() }
	}
	mut actor := security.new_owned_principal('op-tsan', 'idp.acme.test', 'tenant-acme',
		roles)!
	defer {
		actor.destroy()
	}
	reg_scope := registry.scope_for_tenant('tenant-acme')!
	defer {
		unsafe { reg_scope.free() }
	}
	reg_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           reg_scope
		tenant_id:       'tenant-acme'
		rights:          registry.right_read | registry.right_write
		expires_at_unix: 1700003600
	})!
	flt_scope := scope_for_tenant('tenant-acme')!
	defer {
		unsafe { flt_scope.free() }
	}
	flt_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           flt_scope
		tenant_id:       'tenant-acme'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	register_test_device(mut reg, &ctx, actor, reg_tok, clk, 'tenant-acme', 'dev-1', now)!
	register_test_device(mut reg, &ctx, actor, reg_tok, clk, 'tenant-acme', 'dev-2', now)!
	register_test_device(mut reg, &ctx, actor, reg_tok, clk, 'tenant-acme', 'dev-3', now)!

	mut members := []string{cap: 3}
	unsafe { members.flags.set(.noslices) }
	members << 'dev-1'.clone()
	members << 'dev-2'.clone()
	members << 'dev-3'.clone()
	defer {
		unsafe { members.free() }
	}
	mut grp := reg.set_group(&ctx, actor, reg_tok, 'grp-tsan', members, 0)!
	defer {
		grp.destroy()
	}

	mon_val := health.new_health_monitor(health.HealthConfig{
		tenant_id:                  'tenant-acme'
		max_devices:                8
		max_diagnostics_per_device: 4
		max_maintenance_events:     4
		max_identifier_bytes:       64
		max_detail_bytes:           128
		overflow:                   .drop_oldest
		redactor:                   red_ref
	})!
	mut mon := &health.HealthMonitor{}
	unsafe {
		*mon = mon_val
	}
	defer {
		mon.destroy()
		unsafe { free(mon) }
	}

	mut pol_st := &SyncPolicyState{}
	pol_st.mtx.init()
	defer {
		pol_st.mtx.destroy()
		unsafe { free(pol_st) }
	}
	mut exec_st := &SyncExecState{
		pause_first: true
	}
	exec_st.mtx.init()
	defer {
		exec_st.mtx.destroy()
		unsafe { free(exec_st) }
	}

	flt_val := new_fleet(FleetConfig{
		tenant_id:             'tenant-acme'
		max_rollout_devices:   8
		rate_limit_per_window: 16
		rate_window:           10 * time.second
		clock:                 clk
		audit_log:             security.AuditConfig{
			max_entries:          32
			max_identifier_bytes: 64
			max_detail_bytes:     128
			redactor:             red_ref
			clock:                clk
		}
	}, ChangePolicyRef{
		self:       voidptr(pol_st)
		name:       'sync-policy'
		approve_fn: sync_approve_fn
	}, RolloutExecutorRef{
		self:     voidptr(exec_st)
		name:     'sync-exec'
		apply_fn: sync_apply_fn
	}, mut cap_reg, mut reg)!
	mut flt := &Fleet{}
	unsafe {
		*flt = flt_val
	}
	defer {
		flt.destroy()
		unsafe { free(flt) }
	}

	mut fw := make_test_firmware('board-tsan')!
	defer {
		fw.destroy()
	}

	mut gate := &FleetTsanGate{}
	gate.mtx.init()
	defer {
		gate.mtx.destroy()
		unsafe { free(gate) }
	}
	mut w_rollout := &FleetRolloutWorkerArgs{
		gate:  gate
		flt:   flt
		actor: actor
		tok:   flt_tok
		grp:   &grp
		fw:    &fw
	}
	mut w_obs := &FleetObserverWorkerArgs{
		gate:  gate
		flt:   flt
		actor: actor
		tok:   flt_tok
		grp:   &grp
		mon:   mon
		now:   now
	}
	defer {
		unsafe {
			free(w_rollout)
			free(w_obs)
		}
	}

	mut rollout_joined := false
	mut obs_joined := false
	t_rollout := spawn fleet_rollout_worker(w_rollout)
	t_obs := spawn fleet_observer_worker(w_obs)
	defer {
		gate.signal_stop()
		exec_st.release()
		if !rollout_joined {
			t_rollout.wait()
		}
		if !obs_joined {
			t_obs.wait()
		}
	}

	if !gate.wait_all_ready_and_go(2, 5 * time.second) {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'fleet tsan workers failed to become ready')
	}
	sw_apply := time.new_stopwatch()
	for !exec_st.is_in_apply() && !gate.is_primary_done() && sw_apply.elapsed() < 5 * time.second {
		time.sleep(1 * time.millisecond)
	}
	if !exec_st.is_in_apply() {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'rollout worker exited or timed out before apply_fn')
	}
	prog_before_pause := gate.progress_count()
	if !gate.wait_progress(prog_before_pause + 1, 5 * time.second) {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'fleet observer made no progress during paused rollout')
	}

	// While rollout is active outside st.mtx, concurrent execute_rollout must reject with err_limit_exceeded.
	mut dup_rollout_code := 0
	if mut dup := flt.execute_rollout(mut ctx, actor, flt_tok, &grp, &fw, RolloutPolicy{
		approval:                .require_independent_approval
		max_failure_rate_ppm:    500_000
		min_samples_before_halt: 2
	}) {
		dup.destroy()
		return errors.new_literal(err_invalid_input, .conflict, 'concurrent execute_rollout unexpectedly succeeded')
	} else {
		dup_rollout_code = errors.code_of(err)
		errors.destroy_error(err)
	}

	mut hmain := flt.health(mut ctx, actor, flt_tok, &grp, mut mon, now)!
	hmain_total := hmain.total_devices()
	hmain.destroy()

	exec_st.release()
	t_rollout.wait()
	rollout_joined = true

	prog_after_rollout := gate.progress_count()
	if !gate.wait_progress(prog_after_rollout + 1, 5 * time.second) {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'fleet observer made no progress after rollout completion')
	}

	flt.close()
	closed_ack := gate.wait_closed_seen(5 * time.second)
	gate.signal_stop()
	t_obs.wait()
	obs_joined = true

	assert dup_rollout_code == err_limit_exceeded
	assert hmain_total == 3
	assert w_rollout.err_code == 0
	assert w_rollout.status == .completed
	assert w_rollout.succeeded == 3
	assert exec_st.call_count() == 3
	assert closed_ack
	assert w_obs.unexpected_err == 0
	assert w_obs.polls > 0
	assert w_obs.saw_closed
	assert flt.audit_len() == 1
	flt.verify_audit_chain()!
}
