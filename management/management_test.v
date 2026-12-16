module management

import base.clock as base_clock
import base.context as bctx
import base.errors
import iot
import iot.provision
import iot.registry
import iot.twin
import observations.provenance
import observations.quality
import observe
import security
import security.attestation
import security.capabilities
import security.identity
import security.primitives
import security.secrets
import security.updates
import sync
import syncdata.clock as sclock
import time

struct MockProviderCtx {
mut:
	calls        int
	fail_next    bool
	status_val   ReportStatus = .ok
	payload      []u8
	obs_at       provenance.SampleTime
	qual         quality.Quality
	err_code     int
	last_op      ManagementOp
	last_obj     ObjectRef
	last_payload []u8
}

fn (mut m MockProviderCtx) destroy() {
	if m.payload.cap > 0 {
		unsafe { m.payload.free() }
	}
	if m.last_payload.cap > 0 {
		unsafe { m.last_payload.free() }
	}
	m = MockProviderCtx{}
}

fn mock_execute_fn(self voidptr, mut _ctx bctx.Context, _dev &iot.DeviceId, obj ObjectRef, op ManagementOp, write_payload []u8) !ProviderResponse {
	mut m := unsafe { &MockProviderCtx(self) }
	m.calls++
	m.last_op = op
	m.last_obj = obj
	if m.last_payload.cap > 0 {
		unsafe { m.last_payload.free() }
	}
	m.last_payload = clone_bytes_noslices(write_payload)
	if m.fail_next {
		return error('mock provider failure')
	}
	return new_provider_response(m.status_val, m.payload, m.obs_at, m.qual, m.err_code)
}

fn make_test_identity(tenant_id string, device_key string) !identity.Identity {
	mut mc := &base_clock.ManualClock{}
	unsafe {
		*mc = base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000100),
			.manual) or {
			free(mc)
			return err
		}, 1_000_000) or {
			free(mc)
			return err
		}
	}
	defer {
		mc.destroy()
		unsafe { free(mc) }
	}
	clk := observe.manual_clock_ref(mc)!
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
	return claims.to_identity()
}

fn make_test_device_id(tenant_id string, device_key string) !iot.DeviceId {
	mut ident := &identity.Identity{}
	unsafe {
		*ident = make_test_identity(tenant_id, device_key) or {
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

fn make_test_device(id &iot.DeviceId, t0 provenance.SampleTime) !iot.Device {
	mut caps := []iot.CapabilitySpec{cap: 1}
	unsafe { caps.flags.set(.noslices) }
	caps << iot.CapabilitySpec{
		name:  'lwm2m'
		major: 1
		minor: 0
	}
	defer {
		unsafe { caps.free() }
	}
	mut prof := &iot.DeviceProfile{}
	unsafe {
		*prof = iot.new_device_profile(iot.DeviceProfileConfig{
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
			capabilities:     caps
			max_capabilities: 8
		}) or {
			free(prof)
			return err
		}
	}
	defer {
		prof.destroy()
		unsafe { free(prof) }
	}
	stat := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 1
	})!
	return iot.new_device(id, prof, stat)
}

fn prov_verify_preshared(_self voidptr, mut _ctx bctx.Context, tenant_id string, device_key string, _ev []u8) !provision.VerifiedBootstrap {
	mut ident := make_test_identity(tenant_id, device_key)!
	mut ok := false
	defer {
		if !ok {
			ident.destroy()
		}
	}
	vb := provision.new_verified_bootstrap(ident, false, attestation.AttestationResult{})!
	ok = true
	return vb
}

fn prov_mint(_self voidptr, mut _ctx bctx.Context, _tenant_id string, _device_key string, version u64, mut dst []u8) !int {
	if dst.len < 16 {
		return error('dst too small')
	}
	for i := 0; i < 16; i++ {
		dst[i] = u8(0x20 + u8(version) + u8(i))
	}
	return 16
}

struct MgmtTestHarness {
mut:
	mc       base_clock.ManualClock
	red      observe.Redactor
	cap_reg  capabilities.CapabilityRegistry
	reg      registry.Registry
	prov     provision.Provisioner
	actor    security.Principal
	reg_tok  capabilities.CapabilityToken
	prov_tok capabilities.CapabilityToken
	obj_tok  capabilities.CapabilityToken
	pctx     &MockProviderCtx = unsafe { nil }
	ctx      bctx.Context
	t0       provenance.SampleTime
}

fn (mut h MgmtTestHarness) destroy() {
	h.ctx.destroy()
	h.actor.destroy()
	h.prov.destroy()
	h.reg.destroy()
	h.cap_reg.destroy()
	h.red.destroy()
	h.mc.destroy()
	if h.pctx != unsafe { nil } {
		h.pctx.destroy()
		unsafe { free(h.pctx) }
		h.pctx = unsafe { nil }
	}
}

fn new_harness(tenant_id string, enroll_device bool, register_device bool) !&MgmtTestHarness {
	mut mc_ptr := &base_clock.ManualClock{}
	unsafe {
		*mc_ptr = base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000100),
			.manual) or {
			free(mc_ptr)
			return err
		}, 1_000_000) or {
			free(mc_ptr)
			return err
		}
	}
	clk := observe.manual_clock_ref(mc_ptr)!
	mut ok := false
	keys := ['secret', 'token']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	mut red := observe.new_redactor(observe.RedactionConfig{
		policy:          errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		max_key_bytes:   64
		max_value_bytes: 256
		max_input_bytes: 1024
		value_overflow:  .truncate
	})!
	defer {
		if !ok {
			red.destroy()
		}
	}
	mut cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     64
		max_delegation_depth: 4
		clock:                clk
	})!
	defer {
		if !ok {
			cap_reg.destroy()
		}
	}
	red_ref := red.ref()!
	roles := ['operator']
	defer {
		unsafe { (&array(&roles)).free() }
	}
	mut actor := security.new_owned_principal('op-1', 'idp.acme.test', tenant_id, roles)!
	defer {
		if !ok {
			actor.destroy()
		}
	}
	t0 := provenance.from_instant(mc_ptr.monotonic_now()!)!
	mut ctx := bctx.background()
	defer {
		if !ok {
			ctx.destroy()
		}
	}
	mut h := &MgmtTestHarness{
		mc:      *mc_ptr
		red:     red
		cap_reg: cap_reg
		actor:   actor
		ctx:     ctx
		t0:      t0
	}
	unsafe { free(mc_ptr) }
	mut reg := registry.open_memory(registry.RegistryConfig{
		tenant_id:             tenant_id
		persistence:           .memory_only
		max_devices:           32
		max_groups:            8
		max_members_per_group: 16
		max_page_size:         16
	}, mut h.cap_reg)!
	h.reg = reg
	mut prov := provision.new_provisioner(provision.ProvisionerConfig{
		tenant_id:            tenant_id
		bootstrap_mode:       .preshared_token_provider
		max_enrollments:      32
		max_idempotency_keys: 32
		max_credential_bytes: 64
		max_evidence_bytes:   64
		max_ttl_sec:          3600
		clock:                clk
		secret_store:         secrets.SecretStoreConfig{
			max_secrets:             32
			max_versions_per_secret: 4
			max_secret_bytes:        64
			rollback_policy:         .forbid_rollback
			allowed_tenant:          tenant_id
			clock:                   clk
			redactor:                red_ref
		}
		audit_log:            security.AuditConfig{
			max_entries:          32
			max_identifier_bytes: 128
			max_detail_bytes:     256
			redactor:             red_ref
			clock:                clk
		}
	}, provision.TrustProviderRef{
		name:      'mock-trust'
		verify_fn: prov_verify_preshared
		mint_fn:   prov_mint
	}, mut h.cap_reg)!
	h.prov = prov

	reg_scope := registry.scope_for_tenant(tenant_id)!
	defer {
		unsafe { reg_scope.free() }
	}
	h.reg_tok = h.cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           reg_scope
		tenant_id:       tenant_id
		rights:          registry.right_read | registry.right_write
		expires_at_unix: 1700003600
	})!
	prov_scope := provision.scope_for_tenant(tenant_id)!
	defer {
		unsafe { prov_scope.free() }
	}
	h.prov_tok = h.cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           prov_scope
		tenant_id:       tenant_id
		rights:          provision.right_read | provision.right_write
		expires_at_unix: 1700003600
	})!
	obj_scope := scope_for_object(tenant_id, 3303)!
	defer {
		unsafe { obj_scope.free() }
	}
	h.obj_tok = h.cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           obj_scope
		tenant_id:       tenant_id
		rights:          right_read | right_write | right_exec
		expires_at_unix: 1700003600
	})!

	if register_device {
		mut dev_id := make_test_device_id(tenant_id, 'sensor-01')!
		defer {
			dev_id.destroy()
		}
		mut dev := make_test_device(&dev_id, t0)!
		defer {
			dev.destroy()
		}
		_ = h.reg.insert(&h.ctx, h.actor, h.reg_tok, &dev, 'reg-seed', t0)!
	}

	if enroll_device {
		ev := [u8(`t`), `o`, `k`, `-`, `1`]
		defer {
			unsafe { (&array(&ev)).free() }
		}
		mut pres := h.prov.enroll(mut h.ctx, h.actor, h.prov_tok, provision.EnrollmentRequest{
			device_key:           'sensor-01'
			idempotency_key:      'idemp-1'
			attestation_evidence: ev
			ttl_sec:              600
		})!
		pres.destroy()
	}

	p_42 := [u8(`4`), `2`]
	h.pctx = &MockProviderCtx{
		status_val: .ok
		payload:    clone_bytes_noslices(p_42)
		obs_at:     t0
		qual:       quality.valid()
	}
	unsafe { (&array(&p_42)).free() }
	ok = true
	return h
}

fn make_twin(tenant_id string, device_key string) !twin.Twin {
	mut dev_id := make_test_device_id(tenant_id, device_key)!
	defer {
		dev_id.destroy()
	}
	rep := sclock.new_replica_id(1)!
	return twin.new_twin(twin.TwinConfig{
		device_id:       dev_id
		local_replica:   rep
		conflict_policy: .reject_concurrent
		max_properties:  16
		max_key_bytes:   64
		max_value_bytes: 32
		max_age:         30 * time.second
		vector_clock:    sclock.VectorClockConfig{
			max_replicas: 4
			max_counter:  1000
		}
	})
}

fn test_scope_and_stack_boundary() ! {
	assert !has_builtin_lwm2m_stack()
	s := scope_for_object('tenant-acme', 3303)!
	defer {
		unsafe { s.free() }
	}
	assert s == '/iot/management/tenant-acme/3303'

	for bad in ['', 'bad..tenant', 'bad/tenant'] {
		if _ := scope_for_object(bad, 3303) {
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_input
			errors.destroy_error(err)
		}
	}
}

fn test_object_ref_parse_validate_format() ! {
	o2 := parse_object_ref('/3303/0', 1)!
	assert o2.object_id == 3303 && o2.instance_id == 0 && o2.resource_id == 0
		&& !o2.has_resource && o2.schema_version == 1

	o3 := parse_object_ref('/3303/0/5700', 2)!
	assert o3.object_id == 3303 && o3.instance_id == 0 && o3.resource_id == 5700
		&& o3.has_resource && o3.schema_version == 2

	o_zero := parse_object_ref('/0/0/0', 1)!
	assert o_zero.object_id == 0 && o_zero.instance_id == 0 && o_zero.resource_id == 0

	o_max := parse_object_ref('/65535/65535/65535', 1)!
	assert o_max.object_id == 65535 && o_max.instance_id == 65535 && o_max.resource_id == 65535

	bad_paths := ['', '3303/0', '/3303', '/3303/0/', '/03/0/1', '/3303/00/1', '/3303/0/5700/1',
		'/65536/0', '//0/1', '/3303/a/1']
	defer {
		unsafe { (&array(&bad_paths)).free() }
	}
	for bp in bad_paths {
		if _ := parse_object_ref(bp, 1) {
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_object_ref
			errors.destroy_error(err)
		}
	}
	if _ := parse_object_ref('/3303/0', 0) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_object_ref
		errors.destroy_error(err)
	}

	mut dst := [u8(0xAA), 0xBB, 0xCC]
	defer {
		unsafe { dst.free() }
	}
	if _ := o3.format_into(mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	assert dst[0] == 0xAA && dst[1] == 0xBB && dst[2] == 0xCC

	mut big := []u8{len: 16, cap: 16}
	defer {
		unsafe { big.free() }
	}
	n := o3.format_into(mut big)!
	assert n == 12
	exp_path := [u8(`/`), `3`, `3`, `0`, `3`, `/`, `0`, `/`, `5`, `7`, `0`, `0`]
	defer {
		unsafe { (&array(&exp_path)).free() }
	}
	assert big[..n] == exp_path
}

fn test_client_gates_and_freshness() ! {
	mut h := new_harness('tenant-acme', true, true)!
	defer {
		h.destroy()
		unsafe { free(h) }
	}
	prov_ref := ManagementProviderRef{
		self:       h.pctx
		name:       'mock-lwm2m'
		execute_fn: mock_execute_fn
	}
	cfg := ManagementConfig{
		tenant_id:         'tenant-acme'
		max_payload_bytes: 64
		max_report_age:    10 * time.second
		credential_policy: .require_active_enrollment
	}
	mut client := new_management_client(cfg, prov_ref, mut h.cap_reg, mut h.reg, mut
		h.prov)!
	defer {
		client.destroy()
	}

	mut dev_id := make_test_device_id('tenant-acme', 'sensor-01')!
	defer {
		dev_id.destroy()
	}
	obj := parse_object_ref('/3303/0/5700', 1)!

	// 1. Authorized fresh read
	mut rep := client.read(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, h.t0)!
	defer {
		rep.destroy()
	}
	assert rep.status() == .ok && rep.op() == .read && rep.matches_device(&dev_id)
	expected_42 := [u8(`4`), `2`]
	defer {
		unsafe { (&array(&expected_42)).free() }
	}
	assert rep.payload_view() == expected_42
	assert h.pctx.calls == 1
	rep.destroy()
	rep.destroy() // idempotent

	// 2. Write and Execute
	w_payload := [u8(`9`), `9`]
	defer {
		unsafe { (&array(&w_payload)).free() }
	}
	mut wrep := client.write(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, w_payload,
		h.t0)!
	defer {
		wrep.destroy()
	}
	assert wrep.op() == .write && h.pctx.last_payload == w_payload
	wrep.destroy()

	exec_args := [u8(`g`), `o`]
	defer {
		unsafe { (&array(&exec_args)).free() }
	}
	mut erep := client.execute(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, exec_args,
		h.t0)!
	assert erep.op() == .execute
	erep.destroy()

	// 3. Wrong-object capability rejected before provider
	wrong_scope := scope_for_object('tenant-acme', 3304)!
	defer {
		unsafe { wrong_scope.free() }
	}
	mut wrong_tok := h.cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           wrong_scope
		tenant_id:       'tenant-acme'
		rights:          right_read
		expires_at_unix: 1700003600
	})!
	calls_before := h.pctx.calls
	if _ := client.read(mut h.ctx, h.actor, wrong_tok, &dev_id, obj, h.t0) {
		assert false
	} else {
		assert errors.code_of(err) == err_unauthorized
		errors.destroy_error(err)
	}
	assert h.pctx.calls == calls_before

	// 4. Stale observation classified .stale with stale quality
	h.mc.advance(15 * time.second)!
	t_late := provenance.from_instant(h.mc.monotonic_now()!)!
	mut srep := client.read(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, t_late)!
	assert srep.status() == .stale && srep.quality().is_stale()
	srep.destroy()

	// 5. Revoked credential rejected before provider
	_ = h.prov.revoke(mut h.ctx, h.actor, h.prov_tok, 'sensor-01', 'compromised')!
	calls_before_rev := h.pctx.calls
	if _ := client.read(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, h.t0) {
		assert false
	} else {
		assert errors.code_of(err) == err_credential_inactive
		errors.destroy_error(err)
	}
	assert h.pctx.calls == calls_before_rev

	// 6. Canceled context rejected
	mut cctx, mut cancel := bctx.with_cancel_bounded(mut h.ctx, 8, 8)!
	defer {
		cancel.close()
		cctx.destroy()
	}
	cancel.cancel()
	if _ := client.read(mut cctx, h.actor, h.obj_tok, &dev_id, obj, h.t0) {
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}

	// 7. Closed client rejected
	client.close()
	client.close()
	if _ := client.read(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, h.t0) {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
}

fn test_unregistered_and_skip_provisioner_policy() ! {
	mut h := new_harness('tenant-acme', false, false)!
	defer {
		h.destroy()
		unsafe { free(h) }
	}
	prov_ref := ManagementProviderRef{
		self:       h.pctx
		name:       'mock-lwm2m'
		execute_fn: mock_execute_fn
	}
	cfg := ManagementConfig{
		tenant_id:         'tenant-acme'
		max_payload_bytes: 64
		max_report_age:    10 * time.second
		credential_policy: .skip_provisioner_check
	}
	mut client := new_management_client(cfg, prov_ref, mut h.cap_reg, mut h.reg, mut
		h.prov)!
	defer {
		client.destroy()
	}

	mut dev_id := make_test_device_id('tenant-acme', 'sensor-01')!
	defer {
		dev_id.destroy()
	}
	obj := parse_object_ref('/3303/0/5700', 1)!

	// Unregistered device blocked before provider
	if _ := client.read(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, h.t0) {
		assert false
	} else {
		assert errors.code_of(err) == err_device_not_registered
		errors.destroy_error(err)
	}
	assert h.pctx.calls == 0

	// Register device -> succeeds under skip_provisioner_check without enrollment
	mut dev := make_test_device(&dev_id, h.t0)!
	defer {
		dev.destroy()
	}
	_ = h.reg.insert(&h.ctx, h.actor, h.reg_tok, &dev, 'reg-seed', h.t0)!
	mut rep := client.read(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, h.t0)!
	assert rep.status() == .ok
	rep.destroy()
}

fn test_sync_report_to_twin_all_kinds_and_rejects() ! {
	mut h := new_harness('tenant-acme', true, true)!
	defer {
		h.destroy()
		unsafe { free(h) }
	}
	prov_ref := ManagementProviderRef{
		self:       h.pctx
		name:       'mock-lwm2m'
		execute_fn: mock_execute_fn
	}
	cfg := ManagementConfig{
		tenant_id:         'tenant-acme'
		max_payload_bytes: 64
		max_report_age:    10 * time.second
		credential_policy: .require_active_enrollment
	}
	mut client := new_management_client(cfg, prov_ref, mut h.cap_reg, mut h.reg, mut
		h.prov)!
	defer {
		client.destroy()
	}
	mut dev_id := make_test_device_id('tenant-acme', 'sensor-01')!
	defer {
		dev_id.destroy()
	}
	obj := parse_object_ref('/3303/0/5700', 1)!
	mut tw := make_twin('tenant-acme', 'sensor-01')!
	defer {
		tw.destroy()
	}
	mut tw_other := make_twin('tenant-acme', 'sensor-99')!
	defer {
		tw_other.destroy()
	}
	mut src := provenance.new_source('lwm2m-gw')!
	defer {
		src.destroy()
	}

	// Int sync
	mut r_int := client.read(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, h.t0)!
	defer {
		r_int.destroy()
	}
	_ = sync_report_to_twin(&r_int, mut tw, 'temp_i', .int_val, src)!
	assert tw.desired_count() == 0 && tw.reported_count() == 1

	// Wrong device rejected
	if _ := sync_report_to_twin(&r_int, mut tw_other, 'temp_i', .int_val, src) {
		assert false
	} else {
		assert errors.code_of(err) == err_device_mismatch
		errors.destroy_error(err)
	}

	// Bool sync
	unsafe { h.pctx.payload.free() }
	p_bool := [u8(`t`), `r`, `u`, `e`]
	h.pctx.payload = clone_bytes_noslices(p_bool)
	unsafe { (&array(&p_bool)).free() }
	mut r_bool := client.read(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, h.t0)!
	defer {
		r_bool.destroy()
	}
	_ = sync_report_to_twin(&r_bool, mut tw, 'enabled', .bool_val, src)!

	// Float sync
	unsafe { h.pctx.payload.free() }
	p_flt := [u8(`2`), `3`, `.`, `5`]
	h.pctx.payload = clone_bytes_noslices(p_flt)
	unsafe { (&array(&p_flt)).free() }
	mut r_flt := client.read(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, h.t0)!
	defer {
		r_flt.destroy()
	}
	_ = sync_report_to_twin(&r_flt, mut tw, 'temp_f', .float_val, src)!

	// String sync
	unsafe { h.pctx.payload.free() }
	p_str := [u8(`o`), `k`]
	h.pctx.payload = clone_bytes_noslices(p_str)
	unsafe { (&array(&p_str)).free() }
	mut r_str := client.read(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, h.t0)!
	defer {
		r_str.destroy()
	}
	_ = sync_report_to_twin(&r_str, mut tw, 'mode', .string_val, src)!
	assert tw.reported_count() == 4 && tw.desired_count() == 0

	// Write report rejected
	w_one := [u8(`1`)]
	defer {
		unsafe { (&array(&w_one)).free() }
	}
	mut r_wr := client.write(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, w_one, h.t0)!
	defer {
		r_wr.destroy()
	}
	if _ := sync_report_to_twin(&r_wr, mut tw, 'mode', .string_val, src) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
}

fn check_sync_float_exact(mut client ManagementClient, mut h MgmtTestHarness, dev_id &iot.DeviceId, obj ObjectRef, mut tw twin.Twin, src provenance.Source, key string, raw_s string, expected f64) ! {
	unsafe { h.pctx.payload.free() }
	raw_bytes := raw_s.bytes()
	h.pctx.payload = clone_bytes_noslices(raw_bytes)
	unsafe { raw_bytes.free() }
	mut rep := client.read(mut h.ctx, h.actor, h.obj_tok, dev_id, obj, h.t0)!
	defer {
		rep.destroy()
	}
	_ = sync_report_to_twin(&rep, mut tw, key, .float_val, src)!
	mut rp := tw.reported_get(key)!
	defer {
		rp.destroy()
	}
	mut pv := rp.value_clone() or { return error('missing reported float value') }
	defer {
		pv.destroy()
	}
	got := pv.f64_value() or { return error('expected float value') }
	assert got == expected
}

fn check_sync_rejected(mut client ManagementClient, mut h MgmtTestHarness, dev_id &iot.DeviceId, obj ObjectRef, mut tw twin.Twin, src provenance.Source, key string, raw []u8, kind twin.ValueKind) ! {
	unsafe { h.pctx.payload.free() }
	h.pctx.payload = clone_bytes_noslices(raw)
	mut rep := client.read(mut h.ctx, h.actor, h.obj_tok, dev_id, obj, h.t0)!
	defer {
		rep.destroy()
	}
	rev_before := tw.reported_revision()
	if _ := sync_report_to_twin(&rep, mut tw, key, kind, src) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	assert tw.reported_revision() == rev_before
}

fn test_sync_float_exact_and_rejections() ! {
	mut h := new_harness('tenant-acme', true, true)!
	defer {
		h.destroy()
		unsafe { free(h) }
	}
	prov_ref := ManagementProviderRef{
		self:       h.pctx
		name:       'mock-lwm2m'
		execute_fn: mock_execute_fn
	}
	cfg := ManagementConfig{
		tenant_id:         'tenant-acme'
		max_payload_bytes: 64
		max_report_age:    10 * time.second
		credential_policy: .require_active_enrollment
	}
	mut client := new_management_client(cfg, prov_ref, mut h.cap_reg, mut h.reg, mut
		h.prov)!
	defer {
		client.destroy()
	}
	mut dev_id := make_test_device_id('tenant-acme', 'sensor-01')!
	defer {
		dev_id.destroy()
	}
	obj := parse_object_ref('/3303/0/5700', 1)!
	mut tw := make_twin('tenant-acme', 'sensor-01')!
	defer {
		tw.destroy()
	}
	mut src := provenance.new_source('lwm2m-gw')!
	defer {
		src.destroy()
	}

	check_sync_float_exact(mut client, mut h, &dev_id, obj, mut tw, src, 'f_015', '0.15',
		0.15)!
	check_sync_float_exact(mut client, mut h, &dev_id, obj, mut tw, src, 'f_03', '0.3',
		0.3)!
	check_sync_float_exact(mut client, mut h, &dev_id, obj, mut tw, src, 'f_1e_7', '1e-7',
		1e-7)!
	check_sync_float_exact(mut client, mut h, &dev_id, obj, mut tw, src, 'f_sub', '10000000000e-310',
		1e-300)!

	b1 := '1e500'.bytes()
	defer {
		unsafe { b1.free() }
	}
	check_sync_rejected(mut client, mut h, &dev_id, obj, mut tw, src, 'bad_f', b1, .float_val)!

	b2 := 'NaN'.bytes()
	defer {
		unsafe { b2.free() }
	}
	check_sync_rejected(mut client, mut h, &dev_id, obj, mut tw, src, 'bad_f', b2, .float_val)!

	b3 := 'inf'.bytes()
	defer {
		unsafe { b3.free() }
	}
	check_sync_rejected(mut client, mut h, &dev_id, obj, mut tw, src, 'bad_f', b3, .float_val)!

	b4 := '1.2x'.bytes()
	defer {
		unsafe { b4.free() }
	}
	check_sync_rejected(mut client, mut h, &dev_id, obj, mut tw, src, 'bad_f', b4, .float_val)!

	b5 := ' 1.5'.bytes()
	defer {
		unsafe { b5.free() }
	}
	check_sync_rejected(mut client, mut h, &dev_id, obj, mut tw, src, 'bad_f', b5, .float_val)!
}

fn test_sync_utf8_validation_and_rejections() ! {
	mut h := new_harness('tenant-acme', true, true)!
	defer {
		h.destroy()
		unsafe { free(h) }
	}
	prov_ref := ManagementProviderRef{
		self:       h.pctx
		name:       'mock-lwm2m'
		execute_fn: mock_execute_fn
	}
	cfg := ManagementConfig{
		tenant_id:         'tenant-acme'
		max_payload_bytes: 64
		max_report_age:    10 * time.second
		credential_policy: .require_active_enrollment
	}
	mut client := new_management_client(cfg, prov_ref, mut h.cap_reg, mut h.reg, mut
		h.prov)!
	defer {
		client.destroy()
	}
	mut dev_id := make_test_device_id('tenant-acme', 'sensor-01')!
	defer {
		dev_id.destroy()
	}
	obj := parse_object_ref('/3303/0/5700', 1)!
	mut tw := make_twin('tenant-acme', 'sensor-01')!
	defer {
		tw.destroy()
	}
	mut src := provenance.new_source('lwm2m-gw')!
	defer {
		src.destroy()
	}

	// Valid multi-byte UTF-8 ("é😀")
	valid_u := [u8(0xc3), 0xa9, 0xf0, 0x9f, 0x98, 0x80]
	defer {
		unsafe { (&array(&valid_u)).free() }
	}
	unsafe { h.pctx.payload.free() }
	h.pctx.payload = clone_bytes_noslices(valid_u)
	mut r_ok := client.read(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, h.t0)!
	defer {
		r_ok.destroy()
	}
	_ = sync_report_to_twin(&r_ok, mut tw, 'utf8_ok', .string_val, src)!

	// Invalid BOM / 0xff 0xfe
	u1 := [u8(0xff), 0xfe]
	defer {
		unsafe { (&array(&u1)).free() }
	}
	check_sync_rejected(mut client, mut h, &dev_id, obj, mut tw, src, 'bad_u', u1, .string_val)!

	// Lone continuation 0x80
	u2 := [u8(0x80)]
	defer {
		unsafe { (&array(&u2)).free() }
	}
	check_sync_rejected(mut client, mut h, &dev_id, obj, mut tw, src, 'bad_u', u2, .string_val)!

	// Overlong [0xc0, 0xaf]
	u3 := [u8(0xc0), 0xaf]
	defer {
		unsafe { (&array(&u3)).free() }
	}
	check_sync_rejected(mut client, mut h, &dev_id, obj, mut tw, src, 'bad_u', u3, .string_val)!

	// Overlong 3-byte [0xe0, 0x80, 0xaf]
	u4 := [u8(0xe0), 0x80, 0xaf]
	defer {
		unsafe { (&array(&u4)).free() }
	}
	check_sync_rejected(mut client, mut h, &dev_id, obj, mut tw, src, 'bad_u', u4, .string_val)!

	// UTF-16 surrogate U+D800 [0xed, 0xa0, 0x80]
	u5 := [u8(0xed), 0xa0, 0x80]
	defer {
		unsafe { (&array(&u5)).free() }
	}
	check_sync_rejected(mut client, mut h, &dev_id, obj, mut tw, src, 'bad_u', u5, .string_val)!

	// Out-of-range codepoint > U+10FFFF [0xf4, 0x90, 0x80, 0x80]
	u6 := [u8(0xf4), 0x90, 0x80, 0x80]
	defer {
		unsafe { (&array(&u6)).free() }
	}
	check_sync_rejected(mut client, mut h, &dev_id, obj, mut tw, src, 'bad_u', u6, .string_val)!
}

struct MgmtTsanGate {
mut:
	mtx         sync.Mutex
	ready       int
	go          bool
	stop        bool
	progress    int
	closed_seen int
	failed      bool
}

fn (mut g MgmtTsanGate) mark_ready_and_wait() {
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

fn (mut g MgmtTsanGate) wait_all_ready_and_go(expected int, timeout time.Duration) bool {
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

fn (mut g MgmtTsanGate) mark_progress() {
	g.mtx.lock()
	g.progress++
	g.mtx.unlock()
}

fn (mut g MgmtTsanGate) wait_progress(target int, timeout time.Duration) bool {
	sw := time.new_stopwatch()
	for {
		g.mtx.lock()
		if g.progress >= target {
			g.mtx.unlock()
			return true
		}
		if g.failed || g.stop || sw.elapsed() >= timeout {
			g.mtx.unlock()
			return false
		}
		g.mtx.unlock()
		time.sleep(1 * time.millisecond)
	}
}

fn (mut g MgmtTsanGate) mark_closed_seen() {
	g.mtx.lock()
	g.closed_seen++
	g.mtx.unlock()
}

fn (mut g MgmtTsanGate) wait_closed_seen(timeout time.Duration) bool {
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

fn (mut g MgmtTsanGate) mark_failed() {
	g.mtx.lock()
	g.failed = true
	g.mtx.unlock()
}

fn (mut g MgmtTsanGate) is_stopped() bool {
	g.mtx.lock()
	s := g.stop
	g.mtx.unlock()
	return s
}

fn (mut g MgmtTsanGate) signal_stop() {
	g.mtx.lock()
	g.go = true
	g.stop = true
	g.mtx.unlock()
}

struct SyncMgmtProvider {
mut:
	mtx     sync.Mutex
	calls   int
	obs_at  provenance.SampleTime
	payload []u8
}

fn (mut p SyncMgmtProvider) call_count() int {
	p.mtx.lock()
	c := p.calls
	p.mtx.unlock()
	return c
}

fn sync_mgmt_execute_fn(self voidptr, mut _ctx bctx.Context, _dev &iot.DeviceId, _obj ObjectRef, _op ManagementOp, _write_payload []u8) !ProviderResponse {
	mut m := unsafe { &SyncMgmtProvider(self) }
	m.mtx.lock()
	m.calls++
	obs := m.obs_at
	pay := m.payload
	m.mtx.unlock()
	return new_provider_response(.ok, pay, obs, quality.valid(), 0)
}

struct MgmtOpWorkerArgs {
mut:
	gate           &MgmtTsanGate
	client         &ManagementClient
	actor          security.Principal
	tok            capabilities.CapabilityToken
	dev_id         &iot.DeviceId
	obj            ObjectRef
	now            provenance.SampleTime
	do_write_exec  bool
	iters          int
	ok_calls       int
	unexpected_err int
}

fn mgmt_op_worker(args &MgmtOpWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut body := [u8(`2`), `5`]
	defer {
		unsafe { body.free() }
	}
	a.gate.mark_ready_and_wait()
	for i := 0; i < a.iters; i++ {
		if i == a.iters / 2 {
			if !a.gate.wait_progress(1, 5 * time.second) {
				a.unexpected_err = -10
				a.gate.mark_failed()
				return
			}
		}
		if !a.do_write_exec {
			mut rep := a.client.read(mut ctx, a.actor, a.tok, a.dev_id, a.obj, a.now) or {
				a.unexpected_err = errors.code_of(err)
				errors.destroy_error(err)
				a.gate.mark_failed()
				return
			}
			if rep.status() != .ok {
				rep.destroy()
				a.unexpected_err = -1
				a.gate.mark_failed()
				return
			}
			rep.destroy()
			a.ok_calls++
		} else if i % 2 == 0 {
			mut rep := a.client.write(mut ctx, a.actor, a.tok, a.dev_id, a.obj, body,
				a.now) or {
				a.unexpected_err = errors.code_of(err)
				errors.destroy_error(err)
				a.gate.mark_failed()
				return
			}
			rep.destroy()
			a.ok_calls++
		} else {
			mut rep := a.client.execute(mut ctx, a.actor, a.tok, a.dev_id, a.obj, body,
				a.now) or {
				a.unexpected_err = errors.code_of(err)
				errors.destroy_error(err)
				a.gate.mark_failed()
				return
			}
			rep.destroy()
			a.ok_calls++
		}
	}
}

struct MgmtPollWorkerArgs {
mut:
	gate           &MgmtTsanGate
	client         &ManagementClient
	actor          security.Principal
	tok            capabilities.CapabilityToken
	dev_id         &iot.DeviceId
	obj            ObjectRef
	now            provenance.SampleTime
	polls          int
	saw_closed     bool
	unexpected_err int
}

fn mgmt_poll_worker(args &MgmtPollWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	a.gate.mark_ready_and_wait()
	for !a.gate.is_stopped() {
		if mut rep := a.client.read(mut ctx, a.actor, a.tok, a.dev_id, a.obj, a.now) {
			rep.destroy()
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
	}
}

fn test_concurrent_management_ops_and_close_tsan() ! {
	mut h := new_harness('tenant-acme', true, true)!
	defer {
		h.destroy()
		unsafe { free(h) }
	}
	mut dev_id := make_test_device_id('tenant-acme', 'sensor-01')!
	defer {
		dev_id.destroy()
	}
	obj := parse_object_ref('/3303/0/5700', 1)!
	mut pay := [u8(`4`), `2`]
	defer {
		unsafe { pay.free() }
	}
	mut pctx := &SyncMgmtProvider{
		obs_at:  h.t0
		payload: pay
	}
	pctx.mtx.init()
	defer {
		pctx.mtx.destroy()
		unsafe { free(pctx) }
	}

	client_val := new_management_client(ManagementConfig{
		tenant_id:         'tenant-acme'
		max_payload_bytes: 64
		max_report_age:    30 * time.second
		credential_policy: .require_active_enrollment
	}, ManagementProviderRef{
		self:       voidptr(pctx)
		name:       'sync-mgmt'
		execute_fn: sync_mgmt_execute_fn
	}, mut h.cap_reg, mut h.reg, mut h.prov)!
	mut client := &ManagementClient{}
	unsafe {
		*client = client_val
	}
	defer {
		client.destroy()
		unsafe { free(client) }
	}

	mut gate := &MgmtTsanGate{}
	gate.mtx.init()
	defer {
		gate.mtx.destroy()
		unsafe { free(gate) }
	}
	mut w_r := &MgmtOpWorkerArgs{
		gate:          gate
		client:        client
		actor:         h.actor
		tok:           h.obj_tok
		dev_id:        &dev_id
		obj:           obj
		now:           h.t0
		do_write_exec: false
		iters:         20
	}
	mut w_we := &MgmtOpWorkerArgs{
		gate:          gate
		client:        client
		actor:         h.actor
		tok:           h.obj_tok
		dev_id:        &dev_id
		obj:           obj
		now:           h.t0
		do_write_exec: true
		iters:         20
	}
	mut w_poll := &MgmtPollWorkerArgs{
		gate:   gate
		client: client
		actor:  h.actor
		tok:    h.obj_tok
		dev_id: &dev_id
		obj:    obj
		now:    h.t0
	}
	defer {
		unsafe {
			free(w_r)
			free(w_we)
			free(w_poll)
		}
	}

	mut r_joined := false
	mut we_joined := false
	mut poll_joined := false
	t_r := spawn mgmt_op_worker(w_r)
	t_we := spawn mgmt_op_worker(w_we)
	t_poll := spawn mgmt_poll_worker(w_poll)
	defer {
		gate.signal_stop()
		if !r_joined {
			t_r.wait()
		}
		if !we_joined {
			t_we.wait()
		}
		if !poll_joined {
			t_poll.wait()
		}
	}

	if !gate.wait_all_ready_and_go(3, 5 * time.second) {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'management tsan workers failed to become ready')
	}
	t_r.wait()
	r_joined = true
	t_we.wait()
	we_joined = true
	prog_ack := gate.wait_progress(1, 5 * time.second)

	client.close()
	closed_ack := gate.wait_closed_seen(5 * time.second)
	gate.signal_stop()
	t_poll.wait()
	poll_joined = true

	assert prog_ack
	assert closed_ack
	assert pctx.call_count() >= 40
	assert w_r.unexpected_err == 0
	assert w_r.ok_calls == 20
	assert w_we.unexpected_err == 0
	assert w_we.ok_calls == 20
	assert w_poll.unexpected_err == 0
	assert w_poll.polls > 0
	assert w_poll.saw_closed

	if mut after_rep := client.read(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, h.t0) {
		after_rep.destroy()
		assert false, 'read after close must fail'
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
}

fn test_lwm2m_parser_limits_integer_float_and_twin_value_bounds() ! {
	// 1. ObjectRef exact max length (18 bytes: /65535/65535/65535) vs oversized untrusted paths.
	max_obj := parse_object_ref('/65535/65535/65535', 1)!
	assert max_obj.object_id == 65535 && max_obj.instance_id == 65535
		&& max_obj.resource_id == 65535 && max_obj.has_resource
	mut fmt_buf := []u8{len: 18, cap: 18}
	defer {
		unsafe { fmt_buf.free() }
	}
	assert max_obj.format_into(mut fmt_buf)! == 18

	mut huge_path_buf := []u8{len: 1024, cap: 1024, init: u8(`1`)}
	huge_path_buf[0] = u8(`/`)
	huge_path := huge_path_buf.bytestr()
	unsafe { huge_path_buf.free() }
	defer {
		unsafe { huge_path.free() }
	}
	bad_paths := [huge_path, '/65536/0/0', '/0/65536/0', '/0/0/65536', '/01/0/0', '/1/00/0', '/1/0/01',
		'/1/0/0/', '/1//0', '/1/0/0/0', '/1/0\x00/0']
	defer {
		unsafe { (&array(&bad_paths)).free() }
	}
	for bp in bad_paths {
		if _ := parse_object_ref(bp, 1) {
			assert false, 'malformed object ref must fail'
		} else {
			assert errors.code_of(err) == err_invalid_object_ref
			errors.destroy_error(err)
		}
	}

	// 2. Integer and float ASCII parser boundary tests (min_i64, max_i64, overflows, extreme exponents).
	b_max_i64 := '9223372036854775807'.bytes()
	b_min_i64 := '-9223372036854775808'.bytes()
	b_neg_zero_i := '-0'.bytes()
	defer {
		unsafe {
			b_max_i64.free()
			b_min_i64.free()
			b_neg_zero_i.free()
		}
	}
	assert parse_i64_ascii(b_max_i64)! == i64(9223372036854775807)
	assert parse_i64_ascii(b_min_i64)! == i64(-9223372036854775807 - 1)
	assert parse_i64_ascii(b_neg_zero_i)! == i64(0)
	bad_ints := ['9223372036854775808', '-9223372036854775809', '+1', '-', '', '12a', ' 1']
	defer {
		unsafe { (&array(&bad_ints)).free() }
	}
	for bi in bad_ints {
		mut raw := bi.bytes()
		if _ := parse_i64_ascii(raw) {
			unsafe { raw.free() }
			assert false, 'invalid integer payload must fail'
		} else {
			assert errors.code_of(err) == err_invalid_input
			errors.destroy_error(err)
		}
		unsafe { raw.free() }
	}

	b_underflow := '1e-999999999'.bytes()
	b_neg_zero_f := '-0.0'.bytes()
	defer {
		unsafe {
			b_underflow.free()
			b_neg_zero_f.free()
		}
	}
	assert parse_f64_ascii(b_underflow)! == 0.0
	assert parse_f64_ascii(b_neg_zero_f)! == 0.0
	bad_floats := ['1e999999999', '-1e999999999', '1e309', '.', '-.', '1e', '1e+', '1e-', '']
	defer {
		unsafe { (&array(&bad_floats)).free() }
	}
	for bf in bad_floats {
		mut raw := bf.bytes()
		if _ := parse_f64_ascii(raw) {
			unsafe { raw.free() }
			assert false, 'invalid float payload must fail'
		} else {
			assert errors.code_of(err) == err_invalid_input
			errors.destroy_error(err)
		}
		unsafe { raw.free() }
	}

	// 3. String payload exceeding Twin.max_value_bytes fails closed without mutating Twin.
	mut h := new_harness('tenant-acme', true, true)!
	defer {
		h.destroy()
		unsafe { free(h) }
	}
	prov_ref := ManagementProviderRef{
		self:       h.pctx
		name:       'mock-lwm2m'
		execute_fn: mock_execute_fn
	}
	mut client := new_management_client(ManagementConfig{
		tenant_id:         'tenant-acme'
		max_payload_bytes: 128
		max_report_age:    10 * time.second
		credential_policy: .require_active_enrollment
	}, prov_ref, mut h.cap_reg, mut h.reg, mut h.prov)!
	defer {
		client.destroy()
	}
	mut dev_id := make_test_device_id('tenant-acme', 'sensor-01')!
	defer {
		dev_id.destroy()
	}
	mut tw := make_twin('tenant-acme', 'sensor-01')!
	defer {
		tw.destroy()
	}
	mut src := provenance.new_source('lwm2m-gw')!
	defer {
		src.destroy()
	}
	mut over_val := []u8{len: 100, cap: 100, init: u8(`z`)} // make_twin uses max_value_bytes=64
	defer {
		unsafe { over_val.free() }
	}
	unsafe { h.pctx.payload.free() }
	h.pctx.payload = clone_bytes_noslices(over_val)
	obj := parse_object_ref('/3303/0/5700', 1)!
	mut rep := client.read(mut h.ctx, h.actor, h.obj_tok, &dev_id, obj, h.t0)!
	defer {
		rep.destroy()
	}
	if _ := sync_report_to_twin(&rep, mut tw, 'too_long', .string_val, src) {
		assert false, 'payload exceeding twin max_value_bytes must fail'
	} else {
		assert errors.code_of(err) == twin.err_limit_exceeded
		errors.destroy_error(err)
	}
	assert tw.reported_count() == 0
}
