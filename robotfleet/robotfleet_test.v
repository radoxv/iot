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

struct MockSafetyAuthority {
mut:
	allow          bool = true
	expected_task  string
	min_valid_unix i64
	max_valid_unix i64 = 1700003600
	used_tokens    map[string]bool
	calls          int
}

fn (mut s MockSafetyAuthority) destroy() {
	unsafe { s.used_tokens.free() }
}

fn mock_verify_and_consume(self voidptr, mut _ctx bctx.Context, tenant_id string, fleet_name string, robot &RobotRef, task_id string, clearance_token string, now_unix i64) ! {
	mut st := unsafe { &MockSafetyAuthority(self) }
	st.calls++
	if !st.allow || tenant_id == '' || fleet_name == '' || !robot.is_valid() {
		return errors.new_literal(err_safety_clearance_required, .conflict, 'safety denied')
	}
	if st.expected_task != '' && task_id != st.expected_task {
		return errors.new_literal(err_safety_clearance_required, .conflict, 'wrong task')
	}
	if now_unix < st.min_valid_unix || now_unix > st.max_valid_unix {
		return errors.new_literal(err_safety_clearance_required, .conflict, 'clearance expired')
	}
	if clearance_token in st.used_tokens {
		return errors.new_literal(err_safety_clearance_required, .conflict, 'clearance replay')
	}
	st.used_tokens[clearance_token] = true
}

struct MockFleetProvider {
mut:
	fail_fetch     bool
	fail_handoff   bool
	fleet_override string
	mode_by_key    map[string]OperationalMode
	obs_at         provenance.SampleTime
	qual_override  ?quality.Quality
	handoff_calls  int
}

fn (mut p MockFleetProvider) destroy() {
	unsafe { p.mode_by_key.free() }
}

fn mock_fetch_snapshot(self voidptr, mut _ctx bctx.Context, robot &RobotRef) !RobotSnapshot {
	mut st := unsafe { &MockFleetProvider(self) }
	if st.fail_fetch {
		return errors.new_literal(err_provider_failed, .unavailable, 'mock fetch failed')
	}
	k := robot.device_key()
	mut mode := OperationalMode.idle
	if mode_val := st.mode_by_key[k] {
		mode = mode_val
	}
	qual := st.qual_override or { quality.valid() }
	if st.fleet_override != '' {
		mut did := &iot.DeviceId{}
		unsafe {
			*did = robot.device_id_clone()
		}
		mut wrong_ref := &RobotRef{}
		unsafe {
			*wrong_ref = new_robot_ref(did, st.fleet_override, robot.robot_class()) or {
				free(wrong_ref)
				did.destroy()
				free(did)
				return err
			}
		}
		snap := new_robot_snapshot(wrong_ref, mode, 85, st.obs_at, qual, 'task-1') or {
			wrong_ref.destroy()
			did.destroy()
			unsafe {
				free(wrong_ref)
				free(did)
			}
			return err
		}
		wrong_ref.destroy()
		did.destroy()
		unsafe {
			free(wrong_ref)
			free(did)
		}
		return snap
	}
	return new_robot_snapshot(robot, mode, 85, st.obs_at, qual, 'task-1')
}

fn mock_handoff(self voidptr, mut _ctx bctx.Context, _robot &RobotRef, _task_id string, _clearance_token string) ! {
	mut st := unsafe { &MockFleetProvider(self) }
	if st.fail_handoff {
		return errors.new_literal(err_provider_failed, .unavailable, 'mock handoff failed')
	}
	st.handoff_calls++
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

fn register_dev_in_reg(mut reg registry.Registry, ctx &bctx.Context, actor security.Principal, reg_tok capabilities.CapabilityToken, dev_id &iot.DeviceId, obs_at provenance.SampleTime) ! {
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
	_ = reg.insert(ctx, actor, reg_tok, &dev, 'seed', obs_at)!
}

fn test_honest_boundaries_and_scope() {
	assert !enforces_physical_safety()
	assert !has_motion_actuation_authority()

	s := scope_for_fleet('tenant-acme', 'warehouse-1') or {
		assert false
		return
	}
	assert s == '/iot/robotfleet/tenant-acme/warehouse-1'
	unsafe { s.free() }

	bad_scopes := ['', 'a/b', 'a b', 'a..b', 'a\nb']
	for bad in bad_scopes {
		if sc := scope_for_fleet(bad, 'warehouse-1') {
			unsafe { sc.free() }
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_input
			errors.destroy_error(err)
		}
	}
	unsafe { (&array(&bad_scopes)).free() }
}

fn test_robot_ref_and_snapshot_validation() {
	mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000100),
		.manual) or {
		assert false
		return
	}, 1_000_000) or {
		assert false
		return
	}
	defer {
		mc.destroy()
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

	mut hint := iot.new_discovery_hint('tenant-acme', 'amr-01', 'mdns') or {
		assert false
		return
	}
	defer {
		hint.destroy()
	}
	if mut r := new_robot_ref(&hint, 'warehouse-1', 'amr') {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == iot.err_unauthenticated_identity
		errors.destroy_error(err)
	}

	mut dev_id := make_test_device_id(clk, 'tenant-acme', 'amr-01') or {
		assert false
		return
	}
	defer {
		dev_id.destroy()
	}
	mut rref := new_robot_ref(&dev_id, 'warehouse-1', 'amr') or {
		assert false
		return
	}
	defer {
		rref.destroy()
	}
	assert rref.is_valid()
	assert rref.tenant_id() == 'tenant-acme'
	assert rref.device_key() == 'amr-01'
	assert rref.fleet_name() == 'warehouse-1'
	assert rref.robot_class() == 'amr'

	mut rclone := rref.clone()
	rclone.destroy()
	rclone.destroy()

	// Battery out of range fails closed
	bad_bats := [i16(-2), i16(101)]
	for bad_bat in bad_bats {
		if mut snap := new_robot_snapshot(&rref, .idle, bad_bat, t0, quality.valid(),
			't1')
		{
			snap.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_input
			errors.destroy_error(err)
		}
	}
	unsafe { (&array(&bad_bats)).free() }

	mut snap := new_robot_snapshot(&rref, .executing_task, -1, t0, quality.valid(), 'task-99') or {
		assert false
		return
	}
	defer {
		snap.destroy()
	}
	assert snap.battery_pct() == -1
	assert snap.active_task_id() == 'task-99'
	assert snap.health_state() == .healthy
}

fn test_adapter_register_view_health_and_handoff() {
	mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000100),
		.manual) or {
		assert false
		return
	}, 1_000_000) or {
		assert false
		return
	}
	defer {
		mc.destroy()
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

	mut other_actor := security.new_owned_principal('op-2', 'idp.other.test', 'tenant-other',
		roles) or {
		assert false
		return
	}
	defer {
		other_actor.destroy()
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

	rf_scope := scope_for_fleet('tenant-acme', 'warehouse-1') or {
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
	ro_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           rf_scope
		tenant_id:       'tenant-acme'
		rights:          right_read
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

	mut dev1 := make_test_device_id(clk, 'tenant-acme', 'amr-01') or {
		assert false
		return
	}
	defer {
		dev1.destroy()
	}
	mut dev2 := make_test_device_id(clk, 'tenant-acme', 'amr-02') or {
		assert false
		return
	}
	defer {
		dev2.destroy()
	}
	register_dev_in_reg(mut reg, &ctx, actor, reg_tok, &dev1, t0) or {
		assert false
		return
	}

	mut pstate := MockFleetProvider{
		mode_by_key: map[string]OperationalMode{}
		obs_at:      t0
	}
	defer {
		pstate.destroy()
	}
	mut sstate := MockSafetyAuthority{
		expected_task: 'move-pallet-1'
		used_tokens:   map[string]bool{}
	}
	defer {
		sstate.destroy()
	}

	mut adapter := new_robot_fleet_adapter(RobotFleetConfig{
		tenant_id:        'tenant-acme'
		fleet_name:       'warehouse-1'
		max_robots:       4
		max_snapshot_age: 10 * time.second
		clock:            clk
	}, RobotFleetProviderRef{
		self:              &pstate
		name:              'mock-rmf'
		fetch_snapshot_fn: mock_fetch_snapshot
		handoff_fn:        mock_handoff
	}, SafetyAuthorityRef{
		self:                  &sstate
		name:                  'mock-safety'
		verify_and_consume_fn: mock_verify_and_consume
	}, mut cap_reg, mut reg) or {
		assert false
		return
	}
	defer {
		adapter.destroy()
	}

	// Empty fleet -> unavailable
	mut empty_view := adapter.fleet_view(mut ctx, actor, rf_tok, t0) or {
		assert false
		return
	}
	mut empty_st := empty_view.service_status()
	assert empty_st.state() == .unavailable
	empty_st.destroy()
	empty_view.destroy()

	// Unregistered device rejected with err_not_found
	mut r_unreg := new_robot_ref(&dev2, 'warehouse-1', 'amr') or {
		assert false
		return
	}
	defer {
		r_unreg.destroy()
	}
	if _ := adapter.register_robot(&ctx, actor, rf_tok, &r_unreg) {
		assert false
	} else {
		assert errors.code_of(err) == err_not_found
		errors.destroy_error(err)
	}

	// Cross-tenant actor rejected
	mut r1 := new_robot_ref(&dev1, 'warehouse-1', 'amr') or {
		assert false
		return
	}
	defer {
		r1.destroy()
	}
	if _ := adapter.register_robot(&ctx, other_actor, rf_tok, &r1) {
		assert false
	} else {
		assert errors.code_of(err) == err_tenant_mismatch
		errors.destroy_error(err)
	}

	// Missing right_write rejected
	if _ := adapter.register_robot(&ctx, actor, ro_tok, &r1) {
		assert false
	} else {
		assert errors.code_of(err) == err_unauthorized
		errors.destroy_error(err)
	}

	// Register r1 succeeds
	adapter.register_robot(&ctx, actor, rf_tok, &r1) or {
		assert false
		return
	}

	// Available view & FleetHealthReport projection
	mut fv1 := adapter.fleet_view(mut ctx, actor, rf_tok, t0) or {
		assert false
		return
	}
	assert fv1.len() == 1
	mut st1 := fv1.service_status()
	assert st1.state() == .available
	assert st1.available_robots() == 1
	st1.destroy()
	mut hr1 := fv1.to_fleet_health_report() or {
		assert false
		return
	}
	assert hr1.healthy_count() == 1
	assert hr1.total_devices() == 1
	hr1.destroy()
	fv1.destroy()

	// Stale evaluation when now advances past max_snapshot_age
	mc.advance(15 * time.second) or {
		assert false
		return
	}
	t_late := provenance.from_instant(mc.monotonic_now() or {
		assert false
		return
	}) or {
		assert false
		return
	}
	mut st_stale := adapter.status(mut ctx, actor, rf_tok, t_late) or {
		assert false
		return
	}
	assert st_stale.state() == .stale
	assert st_stale.stale_robots() == 1
	st_stale.destroy()

	// E-stop degrades service
	pstate.obs_at = t_late
	pstate.mode_by_key['amr-01'] = .emergency_stopped
	mut st_estop := adapter.status(mut ctx, actor, rf_tok, t_late) or {
		assert false
		return
	}
	assert st_estop.state() == .degraded
	assert st_estop.fault_robots() == 1
	st_estop.destroy()

	// Handoff: single-use clearance succeeds once, rejects replay
	adapter.request_task_handoff(mut ctx, actor, rf_tok, 'amr-01', 'move-pallet-1', 'clr-001') or {
		assert false
		return
	}
	assert pstate.handoff_calls == 1
	if _ := adapter.request_task_handoff(mut ctx, actor, rf_tok, 'amr-01', 'move-pallet-1',
		'clr-001')
	{
		assert false
	} else {
		assert errors.code_of(err) == err_safety_clearance_required
		errors.destroy_error(err)
	}
	assert pstate.handoff_calls == 1

	// Wrong task rejected before provider
	if _ := adapter.request_task_handoff(mut ctx, actor, rf_tok, 'amr-01', 'wrong-task',
		'clr-002')
	{
		assert false
	} else {
		assert errors.code_of(err) == err_safety_clearance_required
		errors.destroy_error(err)
	}
	assert pstate.handoff_calls == 1

	// Cross-fleet provider snapshot rejected with err_provider_failed
	pstate.fleet_override = 'other-fleet'
	if mut fv_cf := adapter.fleet_view(mut ctx, actor, rf_tok, t_late) {
		fv_cf.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_provider_failed
		errors.destroy_error(err)
	}
	pstate.fleet_override = ''

	// Expired .bad-quality snapshot retains .bad quality and counts in fault_robots
	pstate.obs_at = t0
	pstate.mode_by_key['amr-01'] = .idle
	pstate.qual_override = quality.bad(.sensor_fault) or {
		assert false
		return
	}
	mut fv_bad := adapter.fleet_view(mut ctx, actor, rf_tok, t_late) or {
		assert false
		return
	}
	mut st_bad := fv_bad.service_status()
	assert st_bad.state() == .degraded
	assert st_bad.fault_robots() == 1
	assert st_bad.stale_robots() == 0
	assert st_bad.available_robots() == 0
	st_bad.destroy()
	mut snap_bad := fv_bad.robot_at(0) or {
		fv_bad.destroy()
		assert false
		return
	}
	assert snap_bad.quality().is_bad()
	assert !snap_bad.quality().is_stale()
	assert snap_bad.health_state() == .faulty
	snap_bad.destroy()
	mut hr_bad := fv_bad.to_fleet_health_report() or {
		fv_bad.destroy()
		assert false
		return
	}
	assert hr_bad.faulty_count() == 1
	assert hr_bad.stale_count() == 0
	hr_bad.destroy()
	fv_bad.destroy()
	pstate.qual_override = none

	// Device removed from Registry after register_robot fails handoff with err_not_found and 0 safety/provider calls
	reg.remove(&ctx, actor, reg_tok, &dev1, 1) or {
		assert false
		return
	}
	prev_safety_calls := sstate.calls
	prev_handoff_calls := pstate.handoff_calls
	if _ := adapter.request_task_handoff(mut ctx, actor, rf_tok, 'amr-01', 'move-pallet-1',
		'clr-003')
	{
		assert false
	} else {
		assert errors.code_of(err) == err_not_found
		errors.destroy_error(err)
	}
	assert sstate.calls == prev_safety_calls
	assert pstate.handoff_calls == prev_handoff_calls

	// Close blocks further operations
	adapter.close()
	if mut fv_closed := adapter.fleet_view(mut ctx, actor, rf_tok, t_late) {
		fv_closed.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	adapter.destroy()
	adapter.destroy()
}
