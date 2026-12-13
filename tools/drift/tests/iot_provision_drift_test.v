module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import inspect
import iot.provision
import observe
import security
import security.attestation
import security.capabilities
import security.identity
import security.primitives
import security.secrets
import time
import x.json2

struct DriftProvCtx {
mut:
	reject_verify bool
}

fn drift_prov_att_selftest(_ voidptr) ! {
	return
}

fn drift_prov_att_verify(_ voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn make_drift_prov_sig(alg primitives.AlgorithmId) !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'drift-prov-sig'
		algorithm:    alg
		verify_fn:    drift_prov_att_verify
		self_test_fn: drift_prov_att_selftest
	})
}

fn sign_drift_prov_hmac(key []u8, payload []u8) ![]u8 {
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

fn make_drift_prov_identity(tenant_id string, device_key string) !identity.Identity {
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
	mut hmac_key := primitives.new_key(primitives.KeyConfig{
		key_id:      'idp-k1'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, key_bytes)!
	defer {
		hmac_key.destroy()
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
	}, &hmac_key, 2048)!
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
	mut verifier := identity.new_token_verifier(identity.VerifierConfig{
		allowed_issuers:    issuers
		expected_audience:  'iot.control'
		allowed_algs:       algs
		max_clock_skew_sec: 30
		max_token_bytes:    2048
		require_nonce:      true
		require_jti:        true
		clock:              clk
	})!
	defer {
		verifier.destroy()
	}
	mut claims := verifier.verify_hs256(tok, 'idp.acme.test', &hmac_key, 'n-01')!
	defer {
		claims.destroy()
	}
	return claims.to_identity()
}

fn make_drift_prov_att() !attestation.AttestationResult {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	root_prov := make_drift_prov_sig(.ecdsa_p256)!
	ev_prov := make_drift_prov_sig(.ed25519)!

	mut root_pub := []u8{len: 32, cap: 32, init: u8(0x11)}
	mut en_pub := []u8{len: 32, cap: 32, init: u8(0x22)}
	mut nonce := []u8{len: 16, cap: 16, init: u8(0x33)}
	mut sess_raw := []u8{len: 4, cap: 4, init: u8(0x44)}
	mut pcr0 := []u8{len: 32, cap: 32, init: u8(0x55)}
	defer {
		unsafe {
			root_pub.free()
			en_pub.free()
			nonce.free()
			sess_raw.free()
			pcr0.free()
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
	mut en_sig := sign_drift_prov_hmac(root_pub, en_payload)!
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
		digest_bytes:  pcr0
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
	mut ev_sig := sign_drift_prov_hmac(en_pub, ev_payload)!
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

fn drift_prov_verify(self voidptr, mut _ctx bctx.Context, tenant_id string, device_key string, _ev []u8) !provision.VerifiedBootstrap {
	pctx := unsafe { &DriftProvCtx(self) }
	if pctx.reject_verify {
		return error('attestation failed')
	}
	mut ident := make_drift_prov_identity(tenant_id, device_key)!
	mut ok := false
	defer {
		if !ok {
			ident.destroy()
		}
	}
	mut att := make_drift_prov_att()!
	defer {
		if !ok {
			att.destroy()
		}
	}
	vb := provision.new_verified_bootstrap(ident, true, att)!
	ok = true
	return vb
}

fn drift_prov_mint(_ voidptr, mut _ctx bctx.Context, _tenant_id string, _device_key string, version u64, mut dst []u8) !int {
	if dst.len < 16 {
		return error('dst too small')
	}
	for i := 0; i < 16; i++ {
		dst[i] = u8(0x40 + u8(version) + u8(i))
	}
	return 16
}

struct DriftProvHarness {
mut:
	mc      clock.ManualClock
	red     observe.Redactor
	cap_reg capabilities.CapabilityRegistry
	cap_rw  capabilities.CapabilityToken
	actor   security.Principal
	pctx    DriftProvCtx
	prov    provision.Provisioner
}

fn make_drift_prov_harness(tenant_id string) !DriftProvHarness {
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
	red_ref := red.ref()!
	mut cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     8
		max_delegation_depth: 2
		clock:                clk
	})!
	mut cap_ok := false
	defer {
		if !cap_ok {
			cap_reg.destroy()
		}
	}
	scope := provision.scope_for_tenant(tenant_id)!
	defer {
		unsafe { scope.free() }
	}
	cap_rw := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           scope
		tenant_id:       tenant_id
		rights:          provision.right_read | provision.right_write
		expires_at_unix: 1700050000
	})!
	mut actor := security.new_owned_principal('drift-admin', 'idp.acme.test', tenant_id,
		[]string{})!
	mut act_ok := false
	defer {
		if !act_ok {
			actor.destroy()
		}
	}
	mut h := DriftProvHarness{
		mc:      mc
		red:     red
		cap_reg: cap_reg
		cap_rw:  cap_rw
		actor:   actor
		pctx:    DriftProvCtx{}
	}
	mc_ok = true
	red_ok = true
	cap_ok = true
	act_ok = true
	return h
}

fn (mut h DriftProvHarness) init_prov(tenant_id string) ! {
	clk := observe.manual_clock_ref(h.mc)!
	red_ref := h.red.ref()!
	cfg := provision.ProvisionerConfig{
		tenant_id:            tenant_id
		bootstrap_mode:       .attested_provider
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
	pref := provision.TrustProviderRef{
		self:      voidptr(&h.pctx)
		name:      'drift-attested'
		verify_fn: drift_prov_verify
		mint_fn:   drift_prov_mint
	}
	h.prov = provision.new_provisioner(cfg, pref, mut h.cap_reg)!
}

fn (mut h DriftProvHarness) destroy() {
	h.prov.destroy()
	h.actor.destroy()
	h.cap_reg.destroy()
	h.red.destroy()
	h.mc.destroy()
}

fn run_iot_provision_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	observed_writes := []string{}

	mut bctx_bg := bctx.background()
	mut ev := []u8{len: 8, cap: 8, init: u8(0xaa)}
	mut ev2 := []u8{len: 8, cap: 8, init: u8(0xbb)}
	mut sec1 := []u8{len: 16, cap: 16}
	mut sec2 := []u8{len: 16, cap: 16}
	mut bad_sec := []u8{len: 16, cap: 16, init: u8(0xee)}
	defer {
		unsafe {
			ev.free()
			ev2.free()
			sec1.free()
			sec2.free()
			bad_sec.free()
		}
	}
	for i := 0; i < 16; i++ {
		sec1[i] = u8(0x40 + 1 + u8(i))
		sec2[i] = u8(0x40 + 2 + u8(i))
	}

	match op {
		'provision_enroll_redacted_and_verify' {
			mut h := make_drift_prov_harness('tenant-acme')!
			defer {
				h.destroy()
			}
			h.init_prov('tenant-acme')!
			req := provision.EnrollmentRequest{
				device_key:           'pump-01'
				idempotency_key:      'idem-1'
				attestation_evidence: ev
				ttl_sec:              120
			}
			mut res := h.prov.enroll(mut bctx_bg, h.actor, h.cap_rw, req)!
			defer {
				res.destroy()
			}
			mut c := res.credential_clone()
			defer {
				c.destroy()
			}
			text_out = '${c.str()}|${req.str()}'
			int_out = i64(c.version())
			bool_out = h.prov.verify_credential(&bctx_bg, h.actor, h.cap_rw, 'pump-01',
				sec1)!
			bool_sec = h.prov.verify_credential(&bctx_bg, h.actor, h.cap_rw, 'pump-01',
				bad_sec)!
		}
		'provision_idempotent_replay' {
			mut h := make_drift_prov_harness('tenant-acme')!
			defer {
				h.destroy()
			}
			h.init_prov('tenant-acme')!
			req := provision.EnrollmentRequest{
				device_key:           'pump-01'
				idempotency_key:      'idem-1'
				attestation_evidence: ev
				ttl_sec:              120
			}
			mut r1 := h.prov.enroll(mut bctx_bg, h.actor, h.cap_rw, req)!
			defer {
				r1.destroy()
			}
			mut r2 := h.prov.enroll(mut bctx_bg, h.actor, h.cap_rw, req)!
			defer {
				r2.destroy()
			}
			mut c2 := r2.credential_clone()
			defer {
				c2.destroy()
			}
			int_out = i64(c2.version())
			bool_out = r2.idempotent_replay()
		}
		'provision_idempotency_conflict' {
			mut h := make_drift_prov_harness('tenant-acme')!
			defer {
				h.destroy()
			}
			h.init_prov('tenant-acme')!
			mut r1 := h.prov.enroll(mut bctx_bg, h.actor, h.cap_rw, provision.EnrollmentRequest{
				device_key:           'pump-01'
				idempotency_key:      'idem-1'
				attestation_evidence: ev
				ttl_sec:              120
			})!
			defer {
				r1.destroy()
			}
			if mut r2 := h.prov.enroll(mut bctx_bg, h.actor, h.cap_rw, provision.EnrollmentRequest{
				device_key:           'pump-01'
				idempotency_key:      'idem-1'
				attestation_evidence: ev2
				ttl_sec:              120
			}) {
				r2.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'provision_attestation_rejected' {
			mut h := make_drift_prov_harness('tenant-acme')!
			defer {
				h.destroy()
			}
			h.init_prov('tenant-acme')!
			h.pctx.reject_verify = true
			if mut r := h.prov.enroll(mut bctx_bg, h.actor, h.cap_rw, provision.EnrollmentRequest{
				device_key:           'pump-01'
				idempotency_key:      'idem-1'
				attestation_evidence: ev
				ttl_sec:              120
			}) {
				r.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = h.prov.has_active_enrollment('tenant-acme', 'pump-01')!
		}
		'provision_rotate_credential' {
			mut h := make_drift_prov_harness('tenant-acme')!
			defer {
				h.destroy()
			}
			h.init_prov('tenant-acme')!
			mut r1 := h.prov.enroll(mut bctx_bg, h.actor, h.cap_rw, provision.EnrollmentRequest{
				device_key:           'pump-01'
				idempotency_key:      'idem-1'
				attestation_evidence: ev
				ttl_sec:              120
			})!
			defer {
				r1.destroy()
			}
			mut r2 := h.prov.rotate(mut bctx_bg, h.actor, h.cap_rw, 'pump-01', 240)!
			defer {
				r2.destroy()
			}
			mut c2 := r2.credential_clone()
			defer {
				c2.destroy()
			}
			mut st := h.prov.status(&bctx_bg, h.actor, h.cap_rw, 'pump-01')!
			defer {
				st.destroy()
			}
			int_out = i64(c2.version())
			int_sec = i64(st.rotation_count())
			v_new := h.prov.verify_credential(&bctx_bg, h.actor, h.cap_rw, 'pump-01',
				sec2)!
			v_old := h.prov.verify_credential(&bctx_bg, h.actor, h.cap_rw, 'pump-01',
				sec1)!
			bool_out = v_new && !v_old
		}
		'provision_revoke_irreversible' {
			mut h := make_drift_prov_harness('tenant-acme')!
			defer {
				h.destroy()
			}
			h.init_prov('tenant-acme')!
			mut r1 := h.prov.enroll(mut bctx_bg, h.actor, h.cap_rw, provision.EnrollmentRequest{
				device_key:           'pump-01'
				idempotency_key:      'idem-1'
				attestation_evidence: ev
				ttl_sec:              120
			})!
			defer {
				r1.destroy()
			}
			_ = h.prov.revoke(mut bctx_bg, h.actor, h.cap_rw, 'pump-01', 'retired')!
			if mut r_rot := h.prov.rotate(mut bctx_bg, h.actor, h.cap_rw, 'pump-01',
				120)
			{
				r_rot.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = h.prov.has_active_enrollment('tenant-acme', 'pump-01')!
		}
		'provision_expired_status' {
			mut h := make_drift_prov_harness('tenant-acme')!
			defer {
				h.destroy()
			}
			h.init_prov('tenant-acme')!
			mut r1 := h.prov.enroll(mut bctx_bg, h.actor, h.cap_rw, provision.EnrollmentRequest{
				device_key:           'pump-01'
				idempotency_key:      'idem-1'
				attestation_evidence: ev
				ttl_sec:              60
			})!
			defer {
				r1.destroy()
			}
			h.mc.advance(61 * time.second)!
			mut st := h.prov.status(&bctx_bg, h.actor, h.cap_rw, 'pump-01')!
			defer {
				st.destroy()
			}
			status = if st.state() == .expired { 'expired' } else { 'other' }
			bool_out = h.prov.has_active_enrollment('tenant-acme', 'pump-01')!
		}
		'provision_audit_chain_verify' {
			mut h := make_drift_prov_harness('tenant-acme')!
			defer {
				h.destroy()
			}
			h.init_prov('tenant-acme')!
			mut r1 := h.prov.enroll(mut bctx_bg, h.actor, h.cap_rw, provision.EnrollmentRequest{
				device_key:           'pump-01'
				idempotency_key:      'idem-1'
				attestation_evidence: ev
				ttl_sec:              120
			})!
			defer {
				r1.destroy()
			}
			mut r2 := h.prov.rotate(mut bctx_bg, h.actor, h.cap_rw, 'pump-01', 240)!
			defer {
				r2.destroy()
			}
			_ = h.prov.revoke(mut bctx_bg, h.actor, h.cap_rw, 'pump-01', 'decommissioned')!
			h.prov.verify_audit_chain()!
			int_out = i64(h.prov.audit_len())
			bool_out = h.prov.audit_head_digest().is_valid()
		}
		'provision_cross_tenant_denied' {
			mut h := make_drift_prov_harness('tenant-acme')!
			defer {
				h.destroy()
			}
			h.init_prov('tenant-acme')!
			mut other := security.new_owned_principal('bad-op', 'idp.acme.test', 'tenant-other',
				[]string{})!
			defer {
				other.destroy()
			}
			if mut r := h.prov.enroll(mut bctx_bg, other, h.cap_rw, provision.EnrollmentRequest{
				device_key:           'pump-01'
				idempotency_key:      'idem-1'
				attestation_evidence: ev
				ttl_sec:              120
			}) {
				r.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'provision_zero_config_boundary' {
			if _ := (provision.ProvisionerConfig{}).validate() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = provision.has_builtin_ca() || provision.exposes_raw_credentials()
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
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs_map['text_output'] = json2.Any(text_out)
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

fn test_iot_provision_contract() ! {
	cases := [
		'enroll-verified-redacts-handles-and-verifies-secret',
		'enroll-idempotent-replay-returns-same-version',
		'enroll-idempotency-key-mismatch-conflict',
		'attestation-failure-aborts-atomically',
		'rotate-increments-version-and-verifies-new-secret',
		'revoke-is-irreversible-for-rotate-and-active',
		'expired-enrollment-reports-expired-and-inactive',
		'audit-chain-verifies-across-lifecycle',
		'cross-tenant-provision-denied',
		'zero-config-and-honest-ca-boundary',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'iot-provision'
		test:     'tools.drift.tests.iot_provision_drift_test#test_iot_provision_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_iot_provision_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
