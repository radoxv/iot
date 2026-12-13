module provision

import base.clock
import base.context as bctx
import base.errors
import observe
import security
import security.attestation
import security.capabilities
import security.identity
import security.primitives
import security.secrets
import time

struct LawRng {
mut:
	state u64
}

fn (mut r LawRng) next() u64 {
	r.state = r.state * u64(6364136223846793005) + u64(1442695040888963407)
	return r.state
}

struct LawProvCtx {
	seed u8
}

fn law_make_identity(tenant_id string, device_key string) !identity.Identity {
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
		jti:      'jti-law'
		nonce:    'n-law'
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
	claims_val := verifier.verify_hs256(tok, 'idp.acme.test', hk, 'n-law')!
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

fn law_verify(_ voidptr, mut _ctx bctx.Context, tenant_id string, device_key string, _ev []u8) !VerifiedBootstrap {
	mut ident := law_make_identity(tenant_id, device_key)!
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

fn law_mint(self voidptr, mut _ctx bctx.Context, _tenant_id string, _device_key string, version u64, mut dst []u8) !int {
	p := unsafe { &LawProvCtx(self) }
	if dst.len < 16 {
		return error('dst too small')
	}
	for i := 0; i < 16; i++ {
		dst[i] = u8(p.seed ^ u8(version * 13) ^ u8(i))
	}
	return 16
}

struct LawEnv {
mut:
	mc      clock.ManualClock
	red     observe.Redactor
	cap_reg capabilities.CapabilityRegistry
	cap_rw  capabilities.CapabilityToken
	actor   security.Principal
	lctx    &LawProvCtx = unsafe { nil }
	prov    Provisioner
	ctx     bctx.Context
}

fn (mut e LawEnv) destroy() {
	e.prov.destroy()
	if e.lctx != unsafe { nil } {
		unsafe { free(e.lctx) }
		e.lctx = unsafe { nil }
	}
	e.actor.destroy()
	e.cap_reg.destroy()
	e.red.destroy()
	e.mc.destroy()
	unsafe { free(e) }
}

fn law_verify_cred(mut p Provisioner, actor security.Principal, cap capabilities.CapabilityToken, dkey string, sec []u8) !bool {
	mut ctx_ptr := &bctx.Context{}
	unsafe {
		*ctx_ptr = bctx.background()
	}
	res := p.verify_credential(ctx_ptr, actor, cap, dkey, sec) or {
		unsafe { free(ctx_ptr) }
		return err
	}
	unsafe { free(ctx_ptr) }
	return res
}

fn run_law_iteration(mut env LawEnv, ev_byte u8, dkey string, ikey string, mut expected_audit &int) ! {
	mut ev := []u8{len: 8, cap: 8, init: ev_byte}
	mut ev_alt := []u8{len: 8, cap: 8, init: u8(ev_byte ^ 0x01)}
	defer {
		unsafe {
			ev.free()
			ev_alt.free()
		}
	}

	req := EnrollmentRequest{
		device_key:           dkey
		idempotency_key:      ikey
		attestation_evidence: ev
		ttl_sec:              600
	}
	mut r1 := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, req)!
	unsafe {
		*expected_audit = *expected_audit + 1
	}
	assert !r1.idempotent_replay()

	// Replay always yields same version and replay == true without adding audit entries
	mut r_rep := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, req) or {
		r1.destroy()
		return err
	}
	assert r_rep.idempotent_replay()
	mut c1 := r1.credential_clone()
	mut c_rep := r_rep.credential_clone()
	assert c1.version() == c_rep.version()
	c1.destroy()
	c_rep.destroy()
	r1.destroy()
	r_rep.destroy()
	assert env.prov.audit_len() == *expected_audit

	// Mismatched evidence on same idempotency_key always conflicts without adding audit entries
	if mut r_bad := env.prov.enroll(mut env.ctx, env.actor, env.cap_rw, EnrollmentRequest{
		device_key:           dkey
		idempotency_key:      ikey
		attestation_evidence: ev_alt
		ttl_sec:              600
	}) {
		r_bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_conflict
		errors.destroy_error(err)
	}
	assert env.prov.audit_len() == *expected_audit

	// Rotate 2 times and verify monotonic version & single active version
	for step in u64(2) .. u64(4) {
		mut rr := env.prov.rotate(mut env.ctx, env.actor, env.cap_rw, dkey, 600)!
		unsafe {
			*expected_audit = *expected_audit + 1
		}
		mut cr := rr.credential_clone()
		assert cr.version() == step
		cr.destroy()
		rr.destroy()
		assert env.prov.is_credential_version_active('tenant-law', dkey, step)!
		assert !env.prov.is_credential_version_active('tenant-law', dkey, step - 1)!

		mut sec := []u8{len: 16, cap: 16}
		for j := 0; j < 16; j++ {
			sec[j] = u8(0x42 ^ u8(step * 13) ^ u8(j))
		}
		ok_ver := law_verify_cred(mut env.prov, env.actor, env.cap_rw, dkey, sec) or {
			unsafe { sec.free() }
			return err
		}
		unsafe { sec.free() }
		assert ok_ver
	}

	// Revoke is final
	_ = env.prov.revoke(mut env.ctx, env.actor, env.cap_rw, dkey, 'law-revoke')!
	unsafe {
		*expected_audit = *expected_audit + 1
	}
	assert !env.prov.has_active_enrollment('tenant-law', dkey)!
	if mut r_rev := env.prov.rotate(mut env.ctx, env.actor, env.cap_rw, dkey, 600) {
		r_rev.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_revoked
		errors.destroy_error(err)
	}
}

fn test_law_idempotency_rotation_and_audit_chain() ! {
	mut rng := LawRng{
		state: u64(0x5566778899aabbcc)
	}
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!,
		1_000_000)!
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
	red_ref := red.ref()!
	cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     8
		max_delegation_depth: 2
		clock:                clk
	})!
	mut env := &LawEnv{
		mc:      mc
		red:     red
		cap_reg: cap_reg
		lctx:    &LawProvCtx{
			seed: 0x42
		}
		ctx:     bctx.background()
	}
	defer {
		env.destroy()
	}
	scope := scope_for_tenant('tenant-law')!
	defer {
		unsafe { scope.free() }
	}
	env.cap_rw = env.cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           scope
		tenant_id:       'tenant-law'
		rights:          right_read | right_write
		expires_at_unix: 1700050000
	})!
	env.actor = security.new_owned_principal('law-op', 'idp.acme.test', 'tenant-law',
		[]string{})!

	cfg := ProvisionerConfig{
		tenant_id:            'tenant-law'
		bootstrap_mode:       .preshared_token_provider
		max_enrollments:      16
		max_idempotency_keys: 16
		max_credential_bytes: 64
		max_evidence_bytes:   64
		max_ttl_sec:          3600
		clock:                clk
		secret_store:         secrets.SecretStoreConfig{
			max_secrets:             16
			max_versions_per_secret: 8
			max_secret_bytes:        64
			rollback_policy:         .forbid_rollback
			allowed_tenant:          'tenant-law'
			clock:                   clk
			redactor:                red_ref
		}
		audit_log:            security.AuditConfig{
			max_entries:          128
			max_identifier_bytes: 128
			max_detail_bytes:     256
			redactor:             red_ref
			clock:                clk
		}
	}
	prov_ref := TrustProviderRef{
		self:      voidptr(env.lctx)
		name:      'law-prov'
		verify_fn: law_verify
		mint_fn:   law_mint
	}
	env.prov = new_provisioner(cfg, prov_ref, mut env.cap_reg)!
	mut expected_audit := 0

	dkeys := ['dev-0', 'dev-1', 'dev-2', 'dev-3', 'dev-4', 'dev-5']
	ikeys := ['idem-0', 'idem-1', 'idem-2', 'idem-3', 'idem-4', 'idem-5']
	defer {
		unsafe {
			(&array(&dkeys)).free()
			(&array(&ikeys)).free()
		}
	}
	for idx in 0 .. 6 {
		ev_byte := u8(rng.next() & 0xff)
		run_law_iteration(mut env, ev_byte, dkeys[idx], ikeys[idx], mut &expected_audit)!
	}

	assert env.prov.audit_len() == expected_audit
	env.prov.verify_audit_chain()!
}
