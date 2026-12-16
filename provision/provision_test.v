module provision

import base.clock
import base.context as bctx
import base.errors
import inspect
import observe
import security
import security.attestation
import security.capabilities
import security.identity
import security.primitives
import security.secrets
import sync
import time

struct TestProviderCtx {
mut:
	reject_verify bool
	wrong_subject bool
	secret_byte   u8
}

fn prov_att_selftest(_ voidptr) ! {
	return
}

fn prov_att_verify(_ voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn make_test_sig_provider(alg primitives.AlgorithmId) !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'prov-test-sig'
		algorithm:    alg
		verify_fn:    prov_att_verify
		self_test_fn: prov_att_selftest
	})
}

fn sign_test_hmac(key []u8, payload []u8) ![]u8 {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			unsafe { mac.free() }
		}
	}
	_ = primitives.hmac_sha256_into(key, payload, mut mac)!
	ok = true
	return mac
}

fn make_test_identity(tenant_id string, device_key string) !identity.Identity {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	key_bytes := [u8(`k`), `e`, `y`, `-`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`,
		`b`, `c`, `d`, `e`, `f`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`, `b`]
	defer {
		unsafe { key_bytes.free() }
	}
	hk_val := primitives.new_key(primitives.KeyConfig{
		key_id:      'idp-k1'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, key_bytes)!
	mut hk := &primitives.Key{}
	unsafe {
		*hk = hk_val
	}
	defer {
		hk.destroy()
		unsafe { free(hk) }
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
	}, hk, 2048)!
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
	ver_val := identity.new_token_verifier(identity.VerifierConfig{
		allowed_issuers:    issuers
		expected_audience:  'iot.control'
		allowed_algs:       algs
		max_clock_skew_sec: 30
		max_token_bytes:    2048
		require_nonce:      true
		require_jti:        true
		clock:              clk
	})!
	mut verifier := &identity.TokenVerifier{}
	unsafe {
		*verifier = ver_val
	}
	defer {
		verifier.destroy()
		unsafe { free(verifier) }
	}
	claims_val := verifier.verify_hs256(tok, 'idp.acme.test', hk, 'n-01')!
	mut cp := &identity.Claims{}
	unsafe {
		*cp = claims_val
	}
	defer {
		cp.destroy()
		unsafe { free(cp) }
	}
	return cp.to_identity()
}

fn make_test_attestation(trusted bool) !attestation.AttestationResult {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	root_prov := make_test_sig_provider(.ecdsa_p256)!
	ev_prov := make_test_sig_provider(.ed25519)!

	mut root_pub := []u8{len: 32, cap: 32, init: u8(0x11)}
	mut en_pub := []u8{len: 32, cap: 32, init: u8(0x22)}
	mut nonce := []u8{len: 16, cap: 16, init: u8(0x33)}
	mut sess_raw := []u8{len: 4, cap: 4, init: u8(0x44)}
	mut pcr0 := []u8{len: 32, cap: 32, init: u8(0x55)}
	mut pcr0_bad := []u8{len: 32, cap: 32, init: u8(0x99)}
	defer {
		unsafe {
			root_pub.free()
			en_pub.free()
			nonce.free()
			sess_raw.free()
			pcr0.free()
			pcr0_bad.free()
		}
	}
	sess := inspect.sha256_bytes(sess_raw)

	mut en_unsigned := attestation.Endorsement{
		id:               'en-1'
		root_id:          'root-1'
		issuer:           'acme-hw-ca'
		platform:         .tpm2
		key_algorithm:    .ed25519
		public_key:       en_pub
		valid_from_unix:  1700000000
		valid_until_unix: 1700010000
		issuer_signature: [u8(1)]
	}
	defer {
		unsafe { en_unsigned.issuer_signature.free() }
	}
	mut en_payload := en_unsigned.canonical_payload()!
	defer {
		unsafe { en_payload.free() }
	}
	mut en_sig := sign_test_hmac(root_pub, en_payload)!
	defer {
		unsafe { en_sig.free() }
	}
	en := attestation.Endorsement{
		id:               'en-1'
		root_id:          'root-1'
		issuer:           'acme-hw-ca'
		platform:         .tpm2
		key_algorithm:    .ed25519
		public_key:       en_pub
		valid_from_unix:  1700000000
		valid_until_unix: 1700010000
		issuer_signature: en_sig
	}

	mut ev_meas := []attestation.Measurement{cap: 1}
	unsafe { ev_meas.flags.set(.noslices) }
	ev_meas << attestation.Measurement{
		register_name: 'PCR0'
		alg:           .sha256
		digest_bytes:  if trusted { pcr0 } else { pcr0_bad }
	}
	defer {
		unsafe { ev_meas.free() }
	}

	mut ev_unsigned := attestation.AttestationEvidence{
		platform:        .tpm2
		measurements:    ev_meas
		nonce:           nonce
		session_binding: sess
		issued_at_unix:  1700000050
		endorsement_id:  'en-1'
		signature:       [u8(1)]
	}
	defer {
		unsafe { ev_unsigned.signature.free() }
	}
	mut ev_payload := ev_unsigned.canonical_payload()!
	defer {
		unsafe { ev_payload.free() }
	}
	mut ev_sig := sign_test_hmac(en_pub, ev_payload)!
	defer {
		unsafe { ev_sig.free() }
	}
	ev := attestation.AttestationEvidence{
		platform:        .tpm2
		measurements:    ev_meas
		nonce:           nonce
		session_binding: sess
		issued_at_unix:  1700000050
		endorsement_id:  'en-1'
		signature:       ev_sig
	}

	mut exp_meas := []attestation.Measurement{cap: 1}
	unsafe { exp_meas.flags.set(.noslices) }
	exp_meas << attestation.Measurement{
		register_name: 'PCR0'
		alg:           .sha256
		digest_bytes:  pcr0
	}
	defer {
		unsafe { exp_meas.free() }
	}
	refs := attestation.ReferenceValues{
		policy_version: 'v1'
		platform:       .tpm2
		expected:       exp_meas
	}
	mut roots := []attestation.TrustedEndorsementRoot{cap: 1}
	unsafe { roots.flags.set(.noslices) }
	roots << attestation.TrustedEndorsementRoot{
		id:         'root-1'
		issuer:     'acme-hw-ca'
		platform:   .tpm2
		algorithm:  .ecdsa_p256
		public_key: root_pub
	}
	defer {
		unsafe { roots.free() }
	}
	mut platforms := []attestation.TeePlatform{cap: 1}
	unsafe { platforms.flags.set(.noslices) }
	platforms << attestation.TeePlatform.tpm2
	defer {
		unsafe { platforms.free() }
	}
	policy := attestation.AppraisalPolicy{
		policy_version:      'v1'
		allowed_platforms:   platforms
		endorsement_roots:   roots
		expected_nonce:      nonce
		expected_session:    sess
		max_age_sec:         300
		max_future_skew_sec: 10
		clock:               clk
	}
	mut ends := []attestation.Endorsement{cap: 1}
	unsafe { ends.flags.set(.noslices) }
	ends << en
	defer {
		unsafe { ends.free() }
	}
	return attestation.appraise(ev, ends, refs, policy, root_prov, ev_prov)
}

fn provider_verify_attested(self voidptr, mut _ctx bctx.Context, tenant_id string, device_key string, _ev []u8) !VerifiedBootstrap {
	pctx := unsafe { &TestProviderCtx(self) }
	if pctx.reject_verify {
		return error('attestation rejected')
	}
	subj := if pctx.wrong_subject { 'wrong-device' } else { device_key }
	mut ident := make_test_identity(tenant_id, subj)!
	mut ok := false
	defer {
		if !ok {
			ident.destroy()
		}
	}
	mut att := make_test_attestation(true)!
	defer {
		if !ok {
			att.destroy()
		}
	}
	vb := new_verified_bootstrap(ident, true, att)!
	ok = true
	return vb
}

fn provider_verify_preshared(self voidptr, mut _ctx bctx.Context, tenant_id string, device_key string, _ev []u8) !VerifiedBootstrap {
	pctx := unsafe { &TestProviderCtx(self) }
	if pctx.reject_verify {
		return error('preshared token rejected')
	}
	mut ident := make_test_identity(tenant_id, device_key)!
	mut ok := false
	defer {
		if !ok {
			ident.destroy()
		}
	}
	vb := new_verified_bootstrap(ident, false, attestation.AttestationResult{})!
	ok = true
	return vb
}

fn provider_mint(self voidptr, mut _ctx bctx.Context, _tenant_id string, _device_key string, version u64, mut dst []u8) !int {
	pctx := unsafe { &TestProviderCtx(self) }
	if dst.len < 16 {
		return error('dst too small')
	}
	for i := 0; i < 16; i++ {
		dst[i] = u8(pctx.secret_byte + u8(version) + u8(i))
	}
	return 16
}

struct TestEnv {
mut:
	mc      clock.ManualClock
	red     observe.Redactor
	cap_reg capabilities.CapabilityRegistry
	cap_rw  capabilities.CapabilityToken
	cap_ro  capabilities.CapabilityToken
	actor   security.Principal
	pctx    &TestProviderCtx = unsafe { nil }
	prov    Provisioner
	ctx     bctx.Context
}

fn make_test_env(tenant_id string) !&TestEnv {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!,
		1_000_000)!
	mut mc_ok := false
	defer {
		if !mc_ok {
			mc.destroy()
		}
	}
	clk := observe.manual_clock_ref(mc)!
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
	mut red_ok := false
	defer {
		if !red_ok {
			red.destroy()
		}
	}
	cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     16
		max_delegation_depth: 4
		clock:                clk
	})!
	mut env := &TestEnv{
		mc:      mc
		red:     red
		cap_reg: cap_reg
		pctx:    &TestProviderCtx{
			secret_byte: 0x30
		}
		ctx:     bctx.background()
	}
	mc_ok = true
	red_ok = true
	mut env_ok := false
	defer {
		if !env_ok {
			env.destroy()
		}
	}
	scope := scope_for_tenant(tenant_id)!
	defer {
		unsafe { scope.free() }
	}
	cap_rw := env.cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           scope
		tenant_id:       tenant_id
		rights:          right_read | right_write
		expires_at_unix: 1700010000
	})!
	cap_ro := env.cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           scope
		tenant_id:       tenant_id
		rights:          right_read
		expires_at_unix: 1700010000
	})!
	actor := security.new_owned_principal('prov-admin', 'idp.acme.test', tenant_id, []string{})!
	env.cap_rw = cap_rw
	env.cap_ro = cap_ro
	env.actor = actor
	env_ok = true
	return env
}

fn (mut e TestEnv) destroy() {
	e.prov.destroy()
	if e.pctx != unsafe { nil } {
		unsafe { free(e.pctx) }
		e.pctx = unsafe { nil }
	}
	e.actor.destroy()
	e.cap_reg.destroy()
	e.red.destroy()
	e.mc.destroy()
	unsafe { free(e) }
}

fn make_prov_cfg(mut e TestEnv, tenant_id string, mode BootstrapMode) !ProvisionerConfig {
	clk := observe.manual_clock_ref(e.mc)!
	red_ref := e.red.ref()!
	return ProvisionerConfig{
		tenant_id:            tenant_id
		bootstrap_mode:       mode
		max_enrollments:      8
		max_idempotency_keys: 8
		max_credential_bytes: 64
		max_evidence_bytes:   64
		max_ttl_sec:          3600
		clock:                clk
		secret_store:         secrets.SecretStoreConfig{
			max_secrets:             8
			max_versions_per_secret: 4
			max_secret_bytes:        64
			rollback_policy:         .forbid_rollback
			allowed_tenant:          tenant_id
			clock:                   clk
			redactor:                red_ref
		}
		audit_log:            security.AuditConfig{
			max_entries:          16
			max_identifier_bytes: 128
			max_detail_bytes:     256
			redactor:             red_ref
			clock:                clk
		}
	}
}

fn test_boundaries_and_validation() ! {
	assert !exposes_raw_credentials()
	assert !has_builtin_ca()

	s := scope_for_tenant('tenant-acme')!
	assert s == '/iot/provision/tenant-acme'
	unsafe { s.free() }

	if bad := scope_for_tenant('../bad') {
		unsafe { bad.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	if _ := (ProvisionerConfig{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := (TrustProviderRef{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := new_verified_bootstrap(identity.Identity{}, false, attestation.AttestationResult{}) {
		assert false
	} else {
		assert errors.code_of(err) == err_attestation_failed
		errors.destroy_error(err)
	}

	mut ident := make_test_identity('tenant-acme', 'pump-01')!
	mut untrusted := make_test_attestation(false)!
	if mut vb := new_verified_bootstrap(ident, true, untrusted) {
		vb.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_attestation_failed
		errors.destroy_error(err)
		ident.destroy()
		untrusted.destroy()
	}
}

fn assert_verify_bg(mut p Provisioner, actor security.Principal, cap capabilities.CapabilityToken, dkey string, sec []u8, expected bool) ! {
	mut ctx_ptr := &bctx.Context{}
	unsafe {
		*ctx_ptr = bctx.background()
	}
	res := p.verify_credential(ctx_ptr, actor, cap, dkey, sec) or {
		unsafe { free(ctx_ptr) }
		return err
	}
	unsafe { free(ctx_ptr) }
	assert res == expected
}

fn assert_revoke_eq(mut p Provisioner, mut ctx bctx.Context, actor security.Principal, cap capabilities.CapabilityToken, dkey string, reason string, expected_seq u64) ! {
	seq := p.revoke(mut ctx, actor, cap, dkey, reason)!
	assert seq == expected_seq
}

fn status_bg(mut p Provisioner, actor security.Principal, cap capabilities.CapabilityToken, dkey string) !Enrollment {
	mut ctx_ptr := &bctx.Context{}
	unsafe {
		*ctx_ptr = bctx.background()
	}
	res := p.status(ctx_ptr, actor, cap, dkey) or {
		unsafe { free(ctx_ptr) }
		return err
	}
	unsafe { free(ctx_ptr) }
	return res
}

fn check_status_bg(mut p Provisioner, actor security.Principal, cap capabilities.CapabilityToken, dkey string, expected_state EnrollmentState, expected_rot u64) ! {
	mut st := status_bg(mut p, actor, cap, dkey)!
	assert st.state() == expected_state
	assert st.rotation_count() == expected_rot
	st.destroy()
}

fn test_enroll_idempotency_verify_rotate_revoke_expiry_and_audit() ! {
	mut env := make_test_env('tenant-acme')!
	cfg := make_prov_cfg(mut env, 'tenant-acme', .attested_provider)!
	prov_ref := TrustProviderRef{
		self:      voidptr(env.pctx)
		name:      'test-attested'
		verify_fn: provider_verify_attested
		mint_fn:   provider_mint
	}
	env.prov = new_provisioner(cfg, prov_ref, mut env.cap_reg)!

	mut ev := []u8{len: 8, cap: 8, init: u8(0xaa)}
	mut ev2 := []u8{len: 8, cap: 8, init: u8(0xbb)}
	defer {
		unsafe {
			ev.free()
			ev2.free()
		}
	}

	req := EnrollmentRequest{
		device_key:           'pump-01'
		idempotency_key:      'idem-1'
		attestation_evidence: ev
		ttl_sec:              120
	}
	assert req.str() == '[ENROLLMENT_REQUEST REDACTED]'

	mut r1 := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, req)!
	assert r1.is_valid()
	assert r1.state() == .provisioned
	assert !r1.idempotent_replay()
	assert r1.audit_seq() == 1
	mut did := r1.device_id_clone()
	assert did.is_authenticated()
	assert did.trust() == .attested_hardware
	did.destroy()
	mut c1 := r1.credential_clone()
	assert c1.str() == '[CREDENTIAL_REF REDACTED]'
	assert c1.version() == 1
	assert !c1.is_revoked()
	c1.destroy()
	r1.destroy()

	mut good_sec := []u8{len: 16, cap: 16}
	mut bad_sec := []u8{len: 16, cap: 16, init: u8(0xff)}
	defer {
		unsafe {
			good_sec.free()
			bad_sec.free()
		}
	}
	for i := 0; i < 16; i++ {
		good_sec[i] = u8(0x30 + 1 + u8(i))
	}
	assert_verify_bg(mut env.prov, env.actor, env.cap_ro, 'pump-01', good_sec, true)!
	assert_verify_bg(mut env.prov, env.actor, env.cap_ro, 'pump-01', bad_sec, false)!
	assert env.prov.has_active_enrollment('tenant-acme', 'pump-01')!
	assert env.prov.is_credential_version_active('tenant-acme', 'pump-01', 1)!
	assert !env.prov.is_credential_version_active('tenant-acme', 'pump-01', 2)!

	// Idempotent replay
	mut r_rep := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, req)!
	assert r_rep.idempotent_replay()
	mut c_rep := r_rep.credential_clone()
	assert c_rep.version() == 1
	c_rep.destroy()
	r_rep.destroy()

	// Idempotency key conflict
	if mut r_conf := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, EnrollmentRequest{
		device_key:           'pump-01'
		idempotency_key:      'idem-1'
		attestation_evidence: ev2
		ttl_sec:              120
	}) {
		r_conf.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_conflict
		errors.destroy_error(err)
	}

	// Rotate
	mut r_rot := env.prov.rotate(mut env.ctx, env.actor, env.cap_rw, 'pump-01', 300)!
	assert r_rot.state() == .rotated
	mut c2 := r_rot.credential_clone()
	assert c2.version() == 2
	c2.destroy()
	r_rot.destroy()

	mut new_sec := []u8{len: 16, cap: 16}
	defer {
		unsafe { new_sec.free() }
	}
	for i := 0; i < 16; i++ {
		new_sec[i] = u8(0x30 + 2 + u8(i))
	}
	assert_verify_bg(mut env.prov, env.actor, env.cap_ro, 'pump-01', new_sec, true)!
	assert_verify_bg(mut env.prov, env.actor, env.cap_ro, 'pump-01', good_sec, false)!
	assert !env.prov.is_credential_version_active('tenant-acme', 'pump-01', 1)!
	assert env.prov.is_credential_version_active('tenant-acme', 'pump-01', 2)!

	check_status_bg(mut env.prov, env.actor, env.cap_ro, 'pump-01', .rotated, 1)!

	// Revoke
	assert_revoke_eq(mut env.prov, mut env.ctx, env.actor, env.cap_rw, 'pump-01', 'compromised',
		3)!
	assert !env.prov.has_active_enrollment('tenant-acme', 'pump-01')!
	assert !env.prov.is_credential_version_active('tenant-acme', 'pump-01', 2)!
	assert_verify_bg(mut env.prov, env.actor, env.cap_ro, 'pump-01', new_sec, false)!

	if mut r_after := env.prov.rotate(mut env.ctx, env.actor, env.cap_rw, 'pump-01', 100) {
		r_after.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_revoked
		errors.destroy_error(err)
	}

	assert env.prov.audit_len() == 3
	env.prov.verify_audit_chain()!
	assert env.prov.audit_head_digest().is_valid()
	mut ae := env.prov.audit_entry_at(0)!
	assert ae.action == 'enroll'
	ae.destroy()

	env.destroy()
}

fn test_authz_attestation_abort_expiry_and_closed() ! {
	mut env := make_test_env('tenant-acme')!
	cfg := make_prov_cfg(mut env, 'tenant-acme', .preshared_token_provider)!
	prov_ref := TrustProviderRef{
		self:      voidptr(env.pctx)
		name:      'test-preshared'
		verify_fn: provider_verify_preshared
		mint_fn:   provider_mint
	}
	env.prov = new_provisioner(cfg, prov_ref, mut env.cap_reg)!

	mut ev := []u8{len: 8, cap: 8, init: u8(0x55)}
	defer {
		unsafe { ev.free() }
	}

	// Attestation rejection aborts atomically
	env.pctx.reject_verify = true
	if mut r := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, EnrollmentRequest{
		device_key:           'sensor-01'
		idempotency_key:      'idem-fail'
		attestation_evidence: ev
		ttl_sec:              60
	}) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_attestation_failed
		errors.destroy_error(err)
	}
	assert !env.prov.has_active_enrollment('tenant-acme', 'sensor-01')!
	assert env.prov.audit_len() == 0

	// Cross-tenant denied
	env.pctx.reject_verify = false
	other_val := security.new_owned_principal('other', 'idp.acme.test', 'tenant-other',
		[]string{})!
	mut other_actor := &security.Principal{}
	unsafe {
		*other_actor = other_val
	}
	if mut r := env.prov.enroll(mut env.ctx, *other_actor, env.cap_rw, EnrollmentRequest{
		device_key:           'sensor-01'
		idempotency_key:      'idem-xt'
		attestation_evidence: ev
		ttl_sec:              60
	}) {
		r.destroy()
		other_actor.destroy()
		unsafe { free(other_actor) }
		assert false
	} else {
		assert errors.code_of(err) == err_tenant_mismatch
		errors.destroy_error(err)
	}
	other_actor.destroy()
	unsafe { free(other_actor) }

	// Insufficient capability right
	if mut r := env.prov.enroll(mut env.ctx, env.actor, env.cap_ro, EnrollmentRequest{
		device_key:           'sensor-01'
		idempotency_key:      'idem-ro'
		attestation_evidence: ev
		ttl_sec:              60
	}) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unauthorized
		errors.destroy_error(err)
	}

	// Enroll then expire
	mut r_ok := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, EnrollmentRequest{
		device_key:           'sensor-01'
		idempotency_key:      'idem-ok'
		attestation_evidence: ev
		ttl_sec:              60
	})!
	r_ok.destroy()
	env.mc.advance(61 * time.second)!
	check_status_bg(mut env.prov, env.actor, env.cap_ro, 'sensor-01', .expired, 0)!
	assert !env.prov.has_active_enrollment('tenant-acme', 'sensor-01')!

	// Close blocks subsequent calls
	env.prov.close()
	if _ := env.prov.has_active_enrollment('tenant-acme', 'sensor-01') {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}

	env.destroy()
}

fn test_idempotent_replay_respects_rotate_and_revoke() ! {
	mut env := make_test_env('tenant-acme')!
	cfg := make_prov_cfg(mut env, 'tenant-acme', .preshared_token_provider)!
	prov_ref := TrustProviderRef{
		self:      voidptr(env.pctx)
		name:      'test-preshared'
		verify_fn: provider_verify_preshared
		mint_fn:   provider_mint
	}
	env.prov = new_provisioner(cfg, prov_ref, mut env.cap_reg)!

	mut ev := []u8{len: 8, cap: 8, init: u8(0x21)}
	defer {
		unsafe { ev.free() }
	}
	req := EnrollmentRequest{
		device_key:           'dev-idem'
		idempotency_key:      'idem-rev-1'
		attestation_evidence: ev
		ttl_sec:              120
	}
	mut r1 := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, req)!
	mut c1 := r1.credential_clone()
	assert c1.version() == 1
	c1.destroy()
	r1.destroy()

	// Rotate to version 2; idempotent replay must reflect rotated state and version 2.
	mut r_rot := env.prov.rotate(mut env.ctx, env.actor, env.cap_rw, 'dev-idem', 240)!
	r_rot.destroy()

	mut r_rep := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, req)!
	assert r_rep.idempotent_replay()
	assert r_rep.state() == .rotated
	mut c_rep := r_rep.credential_clone()
	assert c_rep.version() == 2
	c_rep.destroy()
	r_rep.destroy()

	// Revoke; idempotent replay must fail closed with err_revoked.
	_ = env.prov.revoke(mut env.ctx, env.actor, env.cap_rw, 'dev-idem', 'compromised')!
	if mut r_after := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, req) {
		r_after.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_revoked
		errors.destroy_error(err)
	}

	env.destroy()
}

fn test_oversized_audit_reason_fails_atomically_before_revoke() ! {
	mut env := make_test_env('tenant-acme')!
	cfg := make_prov_cfg(mut env, 'tenant-acme', .preshared_token_provider)!
	prov_ref := TrustProviderRef{
		self:      voidptr(env.pctx)
		name:      'test-preshared'
		verify_fn: provider_verify_preshared
		mint_fn:   provider_mint
	}
	env.prov = new_provisioner(cfg, prov_ref, mut env.cap_reg)!

	mut ev := []u8{len: 8, cap: 8, init: u8(0x31)}
	defer {
		unsafe { ev.free() }
	}
	mut r1 := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, EnrollmentRequest{
		device_key:           'dev-atom'
		idempotency_key:      'idem-atom-1'
		attestation_evidence: ev
		ttl_sec:              120
	})!
	r1.destroy()

	mut reason_buf := []u8{len: cfg.audit_log.max_detail_bytes + 1, cap: cfg.audit_log.max_detail_bytes + 1, init: u8(`x`)}
	defer {
		unsafe { reason_buf.free() }
	}
	long_reason := unsafe { tos(reason_buf.data, reason_buf.len) }
	if _ := env.prov.revoke(mut env.ctx, env.actor, env.cap_rw, 'dev-atom', long_reason) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Secret and enrollment must remain active because audit pre-validation failed before store mutation.
	assert env.prov.has_active_enrollment('tenant-acme', 'dev-atom')!
	assert env.prov.is_credential_version_active('tenant-acme', 'dev-atom', 1)!
	mut expected_sec := []u8{len: 16, cap: 16}
	for i := 0; i < 16; i++ {
		expected_sec[i] = u8(env.pctx.secret_byte + u8(1) + u8(i))
	}
	defer {
		unsafe { expected_sec.free() }
	}
	assert_verify_bg(mut env.prov, env.actor, env.cap_ro, 'dev-atom', expected_sec, true)!
	assert env.prov.audit_len() == 1

	env.destroy()
}

struct ReentrantProvCtx {
mut:
	prov             &Provisioner = unsafe { nil }
	saw_verify       bool
	saw_mint         bool
	verify_audit_len int
	mint_audit_len   int
}

fn reentrant_verify(self voidptr, mut _ctx bctx.Context, tenant_id string, device_key string, _ev []u8) !VerifiedBootstrap {
	mut c := unsafe { &ReentrantProvCtx(self) }
	c.verify_audit_len = c.prov.audit_len()
	_ = c.prov.audit_head_digest()
	c.saw_verify = true
	mut ident := make_test_identity(tenant_id, device_key)!
	mut ok := false
	defer {
		if !ok {
			ident.destroy()
		}
	}
	vb := new_verified_bootstrap(ident, false, attestation.AttestationResult{})!
	ok = true
	return vb
}

fn reentrant_mint(self voidptr, mut _ctx bctx.Context, _tenant_id string, _device_key string, version u64, mut dst []u8) !int {
	mut c := unsafe { &ReentrantProvCtx(self) }
	c.mint_audit_len = c.prov.audit_len()
	_ = c.prov.audit_head_digest()
	c.saw_mint = true
	if dst.len < 16 {
		return error('dst too small')
	}
	for i := 0; i < 16; i++ {
		dst[i] = u8(0x70 ^ u8(version) ^ u8(i))
	}
	return 16
}

fn test_provider_callbacks_do_not_deadlock_on_provisioner_queries() ! {
	mut env := make_test_env('tenant-acme')!
	cfg := make_prov_cfg(mut env, 'tenant-acme', .preshared_token_provider)!
	mut rctx := &ReentrantProvCtx{}
	defer {
		unsafe { free(rctx) }
	}
	prov_ref := TrustProviderRef{
		self:      voidptr(rctx)
		name:      'reentrant-prov'
		verify_fn: reentrant_verify
		mint_fn:   reentrant_mint
	}
	env.prov = new_provisioner(cfg, prov_ref, mut env.cap_reg)!
	rctx.prov = &env.prov

	mut ev := []u8{len: 8, cap: 8, init: u8(0x44)}
	defer {
		unsafe { ev.free() }
	}
	mut r1 := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, EnrollmentRequest{
		device_key:           'dev-reent'
		idempotency_key:      'idem-reent-1'
		attestation_evidence: ev
		ttl_sec:              120
	})!
	r1.destroy()
	assert rctx.saw_verify
	assert rctx.saw_mint
	assert rctx.verify_audit_len == 0
	assert rctx.mint_audit_len == 0

	rctx.saw_mint = false
	mut r2 := env.prov.rotate(mut env.ctx, env.actor, env.cap_rw, 'dev-reent', 120)!
	r2.destroy()
	assert rctx.saw_mint
	assert rctx.mint_audit_len == 1

	env.destroy()
}

struct ProvTsanGate {
mut:
	mtx         sync.Mutex
	ready       int
	go          bool
	stop        bool
	progress    int
	closed_seen int
	failed      bool
}

fn (mut g ProvTsanGate) mark_ready_and_wait() {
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

fn (mut g ProvTsanGate) wait_all_ready_and_go(expected int, timeout time.Duration) bool {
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

fn (mut g ProvTsanGate) mark_progress() {
	g.mtx.lock()
	g.progress++
	g.mtx.unlock()
}

fn (mut g ProvTsanGate) wait_progress(target int, timeout time.Duration) bool {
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

fn (mut g ProvTsanGate) mark_closed_seen() {
	g.mtx.lock()
	g.closed_seen++
	g.mtx.unlock()
}

fn (mut g ProvTsanGate) wait_closed_seen(timeout time.Duration) bool {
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

fn (mut g ProvTsanGate) mark_failed() {
	g.mtx.lock()
	g.failed = true
	g.mtx.unlock()
}

fn (mut g ProvTsanGate) is_stopped() bool {
	g.mtx.lock()
	s := g.stop
	g.mtx.unlock()
	return s
}

fn (mut g ProvTsanGate) signal_stop() {
	g.mtx.lock()
	g.go = true
	g.stop = true
	g.mtx.unlock()
}

struct SyncProvProviderCtx {
mut:
	mtx          sync.Mutex
	verify_calls int
	mint_calls   int
	secret_byte  u8
}

fn sync_prov_verify(self voidptr, mut _ctx bctx.Context, tenant_id string, device_key string, _ev []u8) !VerifiedBootstrap {
	mut c := unsafe { &SyncProvProviderCtx(self) }
	c.mtx.lock()
	c.verify_calls++
	c.mtx.unlock()
	mut ident := make_test_identity(tenant_id, device_key)!
	mut ok := false
	defer {
		if !ok {
			ident.destroy()
		}
	}
	vb := new_verified_bootstrap(ident, false, attestation.AttestationResult{})!
	ok = true
	return vb
}

fn sync_prov_mint(self voidptr, mut _ctx bctx.Context, _tenant_id string, _device_key string, version u64, mut dst []u8) !int {
	mut c := unsafe { &SyncProvProviderCtx(self) }
	c.mtx.lock()
	c.mint_calls++
	base := c.secret_byte
	c.mtx.unlock()
	if dst.len < 16 {
		return error('dst too small')
	}
	for i := 0; i < 16; i++ {
		dst[i] = u8(base + u8(version) + u8(i))
	}
	return 16
}

struct ProvEnrollWorkerArgs {
mut:
	gate           &ProvTsanGate
	prov           &Provisioner
	actor          security.Principal
	cap_rw         capabilities.CapabilityToken
	dev_keys       []string
	idem_keys      []string
	enrolled       int
	shared_replay  bool
	unexpected_err int
}

fn prov_enroll_worker(args &ProvEnrollWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut ev := []u8{len: 8, cap: 8, init: u8(0x5a)}
	defer {
		unsafe { ev.free() }
	}
	a.gate.mark_ready_and_wait()
	// Race on shared idempotency key first so both workers contend directly.
	mut shared_res := a.prov.enroll(mut ctx, a.actor, a.cap_rw, EnrollmentRequest{
		device_key:           'dev-shared'
		idempotency_key:      'idem-shared'
		attestation_evidence: ev
		ttl_sec:              300
	}) or {
		a.unexpected_err = errors.code_of(err)
		errors.destroy_error(err)
		return
	}
	a.shared_replay = shared_res.idempotent_replay()
	shared_res.destroy()

	for i := 0; i < a.dev_keys.len; i++ {
		if i == 2 {
			if !a.gate.wait_progress(1, 5 * time.second) {
				a.unexpected_err = -10
				a.gate.mark_failed()
				return
			}
		}
		mut res := a.prov.enroll(mut ctx, a.actor, a.cap_rw, EnrollmentRequest{
			device_key:           a.dev_keys[i]
			idempotency_key:      a.idem_keys[i]
			attestation_evidence: ev
			ttl_sec:              300
		}) or {
			a.unexpected_err = errors.code_of(err)
			errors.destroy_error(err)
			a.gate.mark_failed()
			return
		}
		res.destroy()
		a.enrolled++
	}
}

struct ProvRotateVerifyWorkerArgs {
mut:
	gate           &ProvTsanGate
	prov           &Provisioner
	actor          security.Principal
	cap_rw         capabilities.CapabilityToken
	cap_ro         capabilities.CapabilityToken
	secret_byte    u8
	rotations_done int
	verified_cnt   int
	unexpected_err int
}

fn prov_rotate_verify_worker(args &ProvRotateVerifyWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut presented := []u8{len: 16, cap: 16}
	unsafe { presented.flags.set(.noslices) }
	defer {
		unsafe { presented.free() }
	}
	a.gate.mark_ready_and_wait()
	for r := 0; r < 3; r++ {
		mut rot := a.prov.rotate(mut ctx, a.actor, a.cap_rw, 'dev-rot', 300) or {
			a.unexpected_err = errors.code_of(err)
			errors.destroy_error(err)
			return
		}
		mut cred := rot.credential_clone()
		ver := cred.version()
		cred.destroy()
		rot.destroy()
		a.rotations_done++

		for i := 0; i < 16; i++ {
			presented[i] = u8(a.secret_byte + u8(ver) + u8(i))
		}
		if matched := a.prov.verify_credential(&ctx, a.actor, a.cap_ro, 'dev-rot', presented) {
			if !matched {
				a.unexpected_err = -1
				return
			}
			a.verified_cnt++
		} else {
			a.unexpected_err = errors.code_of(err)
			errors.destroy_error(err)
			return
		}
		if active := a.prov.has_active_enrollment('tenant-acme', 'dev-rot') {
			if !active {
				a.unexpected_err = -2
				return
			}
		} else {
			a.unexpected_err = errors.code_of(err)
			errors.destroy_error(err)
			return
		}
		if ver_active := a.prov.is_credential_version_active('tenant-acme', 'dev-rot',
			ver)
		{
			if !ver_active {
				a.unexpected_err = -3
				return
			}
		} else {
			a.unexpected_err = errors.code_of(err)
			errors.destroy_error(err)
			return
		}
		mut st := a.prov.status(&ctx, a.actor, a.cap_ro, 'dev-rot') or {
			a.unexpected_err = errors.code_of(err)
			errors.destroy_error(err)
			return
		}
		st.destroy()
	}
}

struct ProvAuditWorkerArgs {
mut:
	gate           &ProvTsanGate
	prov           &Provisioner
	polls          int
	saw_closed     bool
	unexpected_err int
}

fn prov_audit_worker(args &ProvAuditWorkerArgs) {
	mut a := unsafe { args }
	a.gate.mark_ready_and_wait()
	for !a.gate.is_stopped() {
		n := a.prov.audit_len()
		_ = a.prov.audit_head_digest()
		a.prov.verify_audit_chain() or {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == err_closed {
				a.saw_closed = true
				a.gate.mark_closed_seen()
				continue
			}
			a.unexpected_err = code
			a.gate.mark_failed()
			return
		}
		if n > 0 {
			if mut entry := a.prov.audit_entry_at(0) {
				entry.destroy()
			} else {
				code := errors.code_of(err)
				errors.destroy_error(err)
				if code == err_closed {
					a.saw_closed = true
					a.gate.mark_closed_seen()
					continue
				}
				a.unexpected_err = code
				a.gate.mark_failed()
				return
			}
		}
		a.polls++
		a.gate.mark_progress()
	}
}

fn test_concurrent_provision_enroll_rotate_verify_and_audit_tsan() ! {
	// Allocate callback backing fixture before TestEnv so LIFO teardown destroys Provisioner first.
	mut sctx := &SyncProvProviderCtx{
		secret_byte: 0x30
	}
	sctx.mtx.init()
	defer {
		sctx.mtx.destroy()
		unsafe { free(sctx) }
	}
	mut env := make_test_env('tenant-acme')!
	defer {
		env.destroy()
	}
	clk := observe.manual_clock_ref(env.mc)!
	red_ref := env.red.ref()!
	cfg := ProvisionerConfig{
		tenant_id:            'tenant-acme'
		bootstrap_mode:       .preshared_token_provider
		max_enrollments:      32
		max_idempotency_keys: 32
		max_credential_bytes: 64
		max_evidence_bytes:   64
		max_ttl_sec:          3600
		clock:                clk
		secret_store:         secrets.SecretStoreConfig{
			max_secrets:             32
			max_versions_per_secret: 8
			max_secret_bytes:        64
			rollback_policy:         .forbid_rollback
			allowed_tenant:          'tenant-acme'
			clock:                   clk
			redactor:                red_ref
		}
		audit_log:            security.AuditConfig{
			max_entries:          64
			max_identifier_bytes: 128
			max_detail_bytes:     256
			redactor:             red_ref
			clock:                clk
		}
	}
	env.prov = new_provisioner(cfg, TrustProviderRef{
		self:      voidptr(sctx)
		name:      'sync-prov'
		verify_fn: sync_prov_verify
		mint_fn:   sync_prov_mint
	}, mut env.cap_reg)!

	mut init_ev := []u8{len: 8, cap: 8, init: u8(0x22)}
	defer {
		unsafe { init_ev.free() }
	}
	mut init_res := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, EnrollmentRequest{
		device_key:           'dev-rot'
		idempotency_key:      'idem-rot-0'
		attestation_evidence: init_ev
		ttl_sec:              300
	})!
	init_res.destroy()

	dkeys1 := ['dev-w1-0', 'dev-w1-1', 'dev-w1-2', 'dev-w1-3', 'dev-w1-4']
	ikeys1 := ['idem-w1-0', 'idem-w1-1', 'idem-w1-2', 'idem-w1-3', 'idem-w1-4']
	dkeys2 := ['dev-w2-0', 'dev-w2-1', 'dev-w2-2', 'dev-w2-3', 'dev-w2-4']
	ikeys2 := ['idem-w2-0', 'idem-w2-1', 'idem-w2-2', 'idem-w2-3', 'idem-w2-4']
	defer {
		unsafe {
			(&array(&dkeys1)).free()
			(&array(&ikeys1)).free()
			(&array(&dkeys2)).free()
			(&array(&ikeys2)).free()
		}
	}

	mut gate := &ProvTsanGate{}
	gate.mtx.init()
	defer {
		gate.mtx.destroy()
		unsafe { free(gate) }
	}
	mut w_e1 := &ProvEnrollWorkerArgs{
		gate:      gate
		prov:      &env.prov
		actor:     env.actor
		cap_rw:    env.cap_rw
		dev_keys:  dkeys1
		idem_keys: ikeys1
	}
	mut w_e2 := &ProvEnrollWorkerArgs{
		gate:      gate
		prov:      &env.prov
		actor:     env.actor
		cap_rw:    env.cap_rw
		dev_keys:  dkeys2
		idem_keys: ikeys2
	}
	mut w_rv := &ProvRotateVerifyWorkerArgs{
		gate:        gate
		prov:        &env.prov
		actor:       env.actor
		cap_rw:      env.cap_rw
		cap_ro:      env.cap_ro
		secret_byte: 0x30
	}
	mut w_aud := &ProvAuditWorkerArgs{
		gate: gate
		prov: &env.prov
	}
	defer {
		unsafe {
			free(w_e1)
			free(w_e2)
			free(w_rv)
			free(w_aud)
		}
	}

	mut e1_joined := false
	mut e2_joined := false
	mut rv_joined := false
	mut aud_joined := false
	t_e1 := spawn prov_enroll_worker(w_e1)
	t_e2 := spawn prov_enroll_worker(w_e2)
	t_rv := spawn prov_rotate_verify_worker(w_rv)
	t_aud := spawn prov_audit_worker(w_aud)
	defer {
		gate.signal_stop()
		if !e1_joined {
			t_e1.wait()
		}
		if !e2_joined {
			t_e2.wait()
		}
		if !rv_joined {
			t_rv.wait()
		}
		if !aud_joined {
			t_aud.wait()
		}
	}

	if !gate.wait_all_ready_and_go(4, 5 * time.second) {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'provision tsan workers failed to become ready')
	}
	t_e1.wait()
	e1_joined = true
	t_e2.wait()
	e2_joined = true
	t_rv.wait()
	rv_joined = true

	prog_ack := gate.wait_progress(1, 5 * time.second)
	_ = env.prov.revoke(mut env.ctx, env.actor, env.cap_rw, 'dev-rot', 'post-tsan-revoke')!
	env.prov.verify_audit_chain()!
	aud_len := env.prov.audit_len()

	env.prov.close()
	closed_ack := gate.wait_closed_seen(5 * time.second)
	gate.signal_stop()
	t_aud.wait()
	aud_joined = true

	assert prog_ack
	assert closed_ack
	assert w_e1.unexpected_err == 0
	assert w_e1.enrolled == 5
	assert w_e2.unexpected_err == 0
	assert w_e2.enrolled == 5
	assert w_e1.shared_replay != w_e2.shared_replay
	assert w_rv.unexpected_err == 0
	assert w_rv.rotations_done == 3
	assert w_rv.verified_cnt == 3
	assert aud_len == 16
	assert w_aud.unexpected_err == 0
	assert w_aud.polls > 0
	assert w_aud.saw_closed
}

struct ReentrantRotateCtx {
mut:
	prov         &Provisioner = unsafe { nil }
	actor        security.Principal
	cap_rw       capabilities.CapabilityToken
	trigger_once bool
	nested_ok    bool
}

fn reentrant_rot_verify(_self voidptr, mut _ctx bctx.Context, tenant_id string, device_key string, _ev []u8) !VerifiedBootstrap {
	mut ident := make_test_identity(tenant_id, device_key)!
	mut ok := false
	defer {
		if !ok {
			ident.destroy()
		}
	}
	vb := new_verified_bootstrap(ident, false, attestation.AttestationResult{})!
	ok = true
	return vb
}

fn reentrant_rot_mint(self voidptr, mut ctx bctx.Context, _tenant_id string, device_key string, version u64, mut dst []u8) !int {
	mut c := unsafe { &ReentrantRotateCtx(self) }
	if c.trigger_once && version == 2 {
		c.trigger_once = false
		mut nested := c.prov.rotate(mut ctx, c.actor, c.cap_rw, device_key, 300)!
		mut ncred := nested.credential_clone()
		c.nested_ok = ncred.version() == 2
		ncred.destroy()
		nested.destroy()
	}
	if dst.len < 16 {
		return error('dst too small')
	}
	for i := 0; i < 16; i++ {
		dst[i] = u8(0x40 + u8(version) + u8(i))
	}
	return 16
}

struct NegRotEnv {
mut:
	mc      clock.ManualClock
	red     observe.Redactor
	cap_reg capabilities.CapabilityRegistry
	actor   security.Principal
	prov    Provisioner
	ctx     bctx.Context
}

fn (mut e NegRotEnv) destroy() {
	e.prov.destroy()
	e.actor.destroy()
	e.cap_reg.destroy()
	e.red.destroy()
	e.mc.destroy()
	e.ctx.destroy()
	unsafe { free(e) }
}

fn test_provision_negative_wall_clock_concurrent_rotate_conflict_and_closed_audit_len() ! {
	// 1. Pre-1970 negative wall clock must NOT trigger signed integer overflow UB on ttl check!
	mut rctx := &ReentrantRotateCtx{}
	defer {
		unsafe { free(rctx) }
	}
	mut env := &NegRotEnv{
		mc:  clock.new_manual_clock(clock.from_v_time(time.unix(-100), .manual)!, 1_000_000)!
		ctx: bctx.background()
	}
	defer {
		env.destroy()
	}
	clk_neg := observe.manual_clock_ref(env.mc)!
	keys := ['secret', 'token']
	defer {
		unsafe { (&array(&keys)).free() }
	}
	env.red = observe.new_redactor(observe.RedactionConfig{
		policy:          errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		max_key_bytes:   64
		max_value_bytes: 256
		max_input_bytes: 1024
		value_overflow:  .truncate
	})!
	red_ref := env.red.ref()!
	env.cap_reg = capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     16
		max_delegation_depth: 4
		clock:                clk_neg
	})!
	mut scope := scope_for_tenant('tenant-neg')!
	defer {
		unsafe { scope.free() }
	}
	cap_rw := env.cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           scope
		tenant_id:       'tenant-neg'
		rights:          right_read | right_write
		expires_at_unix: 3600
	})!
	env.actor = security.new_owned_principal('op-neg', 'idp.acme.test', 'tenant-neg', []string{})!
	rctx.actor = env.actor
	rctx.cap_rw = cap_rw
	env.prov = new_provisioner(ProvisionerConfig{
		tenant_id:            'tenant-neg'
		bootstrap_mode:       .preshared_token_provider
		max_enrollments:      8
		max_idempotency_keys: 8
		max_credential_bytes: 32
		max_evidence_bytes:   32
		max_ttl_sec:          3600
		clock:                clk_neg
		secret_store:         secrets.SecretStoreConfig{
			max_secrets:             8
			max_versions_per_secret: 8
			max_secret_bytes:        32
			rollback_policy:         .forbid_rollback
			allowed_tenant:          'tenant-neg'
			clock:                   clk_neg
			redactor:                red_ref
		}
		audit_log:            security.AuditConfig{
			max_entries:          16
			max_identifier_bytes: 128
			max_detail_bytes:     256
			redactor:             red_ref
			clock:                clk_neg
		}
	}, TrustProviderRef{
		self:      voidptr(rctx)
		name:      'reentrant-rot-prov'
		verify_fn: reentrant_rot_verify
		mint_fn:   reentrant_rot_mint
	}, mut env.cap_reg)!
	rctx.prov = &env.prov

	mut ev := [u8(1), 2, 3, 4]
	defer {
		unsafe { ev.free() }
	}
	mut res := env.prov.enroll(mut env.ctx, env.actor, cap_rw, EnrollmentRequest{
		device_key:           'dev-neg-1'
		idempotency_key:      'idem-neg-1'
		attestation_evidence: ev
		ttl_sec:              600
	})!
	mut c1 := res.credential_clone()
	assert c1.expires_at_unix() == 500
	c1.destroy()
	res.destroy()

	// 2. Concurrent/interleaved rotate on same device_key while unlocked in mint_fn:
	//    outer rotate minted for version 2 while inner rotate already committed version 2,
	//    so outer rotate MUST fail closed with err_conflict rather than storing version-2 bytes as version 3!
	rctx.trigger_once = true
	if mut stale_rot := env.prov.rotate(mut env.ctx, env.actor, cap_rw, 'dev-neg-1', 600) {
		stale_rot.destroy()
		assert false, 'stale concurrent rotate must fail closed with err_conflict'
	} else {
		assert errors.code_of(err) == err_conflict
		errors.destroy_error(err)
	}
	assert rctx.nested_ok
	if v2_act := env.prov.is_credential_version_active('tenant-neg', 'dev-neg-1', 2) {
		assert v2_act
	} else {
		errors.destroy_error(err)
		assert false
	}
	if v3_act := env.prov.is_credential_version_active('tenant-neg', 'dev-neg-1', 3) {
		assert !v3_act
	} else {
		errors.destroy_error(err)
		assert false
	}
	assert env.prov.audit_len() == 2

	// 3. audit_len() returns 0 after close() consistently with audit_head_digest().
	env.prov.close()
	assert env.prov.audit_len() == 0
}
