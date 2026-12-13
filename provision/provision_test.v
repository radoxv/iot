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
