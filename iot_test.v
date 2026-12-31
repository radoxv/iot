module iot

import base.clock
import base.errors
import inspect
import observations.provenance
import observations.quality
import observe
import security.attestation
import security.identity
import security.primitives
import security.updates
import time

fn att_selftest(_ voidptr) ! {
	return
}

fn att_verify(_ voidptr, pub_key []u8, message []u8, signature []u8) !bool {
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
		name:         'iot-test-sig'
		algorithm:    alg
		verify_fn:    att_verify
		self_test_fn: att_selftest
	})
}

fn sign_hmac_32(key []u8, payload []u8) ![]u8 {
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

fn make_test_hmac_key() !primitives.Key {
	key_bytes := [u8(`k`), `e`, `y`, `-`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`,
		`b`, `c`, `d`, `e`, `f`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`, `b`]
	defer {
		unsafe { key_bytes.free() }
	}
	return primitives.new_key(primitives.KeyConfig{
		key_id:      'idp-k1'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, key_bytes)
}

fn make_attestation_result(trusted bool) !attestation.AttestationResult {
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
	mut en_sig := sign_hmac_32(root_pub, en_payload)!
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
	mut ev_sig := sign_hmac_32(en_pub, ev_payload)!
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

fn make_test_profile(ver u32) !DeviceProfile {
	mut caps := []CapabilitySpec{cap: 2}
	unsafe { caps.flags.set(.noslices) }
	caps << CapabilitySpec{
		name:  'telemetry.temp'
		major: 1
		minor: 2
	}
	caps << CapabilitySpec{
		name:  'actuator.valve'
		major: 2
		minor: 0
	}
	defer {
		unsafe { caps.free() }
	}
	return new_device_profile(DeviceProfileConfig{
		profile_version:  ver
		model:            'pump-v2'
		hardware_rev:     'rev-b'
		firmware:         FirmwareVersion{
			semver:         updates.SemVer{
				major: 1
				minor: 4
				patch: 0
			}
			security_epoch: 5
		}
		capabilities:     caps
		max_capabilities: 8
	})
}

fn test_device_id_trust_and_validation() ! {
	assert !discovery_is_authenticated()

	mut hint := new_discovery_hint('tenant-acme', 'pump-01', 'mdns.local')!
	defer {
		hint.destroy()
	}
	assert hint.is_valid()
	assert !hint.is_authenticated()
	assert hint.trust() == .unverified_discovery_hint
	hint.require_authenticated() or {
		assert errors.code_of(err) == err_unauthenticated_identity
		errors.destroy_error(err)
	}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut hmac_key := make_test_hmac_key()!
	defer {
		hmac_key.destroy()
	}
	tok := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'idp-k1'
		sub:      'pump-01'
		iss:      'idp.acme.test'
		aud:      'iot.control'
		tenant:   'tenant-acme'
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
	issuers := ['idp.acme.test']
	algs := [identity.TokenAlg.hs256]
	defer {
		unsafe {
			(&array(&issuers)).free()
			(&array(&algs)).free()
		}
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
	mut ident := claims.to_identity()!
	defer {
		ident.destroy()
	}
	mut id := device_id_from_identity(&ident)!
	defer {
		id.destroy()
	}
	assert id.is_valid()
	assert id.is_authenticated()
	assert id.trust() == .authenticated_credential
	assert id.tenant_id() == 'tenant-acme'
	assert id.device_key() == 'pump-01'
	assert id.issuer() == 'idp.acme.test'
	id.require_authenticated()!
	id.require_tenant('tenant-acme')!

	assert id.same_device(&hint)
	assert !id.equals(&hint)

	id.require_tenant('tenant-other') or {
		assert errors.code_of(err) == err_tenant_mismatch
		errors.destroy_error(err)
	}

	mut att_ok := make_attestation_result(true)!
	defer {
		att_ok.destroy()
	}
	mut att_id := device_id_from_attestation(&ident, &att_ok)!
	defer {
		att_id.destroy()
	}
	assert att_id.is_authenticated()
	assert att_id.trust() == .attested_hardware

	mut att_bad := make_attestation_result(false)!
	defer {
		att_bad.destroy()
	}
	if mut bad_id := device_id_from_attestation(&ident, &att_bad) {
		bad_id.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unauthenticated_identity
		errors.destroy_error(err)
	}

	// Uninitialized identity rejected.
	empty_ident := identity.Identity{}
	if mut bad_id2 := device_id_from_identity(&empty_ident) {
		bad_id2.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	// Canonical ID rejections (traversal, wildcards, whitespace, slash, empty, >128B).
	bad_keys := ['', '../evil', 'a/b', 'a\\b', 'a*b', 'a+b', 'a#b', 'a b', 'a\nb', 'x'.repeat(129)]
	defer {
		unsafe { (&array(&bad_keys)).free() }
	}
	for bk in bad_keys {
		if mut h := new_discovery_hint('tenant-acme', bk, 'mdns.local') {
			h.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_input
			errors.destroy_error(err)
		}
	}

	// Canonical formatting & undersized buffer atomicity.
	mut small := []u8{len: 4, init: u8(0x5a)}
	defer {
		unsafe { small.free() }
	}
	if _ := id.format_canonical_into(mut small) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small {
		assert b == u8(0x5a)
	}

	mut exact := []u8{len: 'tenant-acme/pump-01'.len}
	defer {
		unsafe { exact.free() }
	}
	n := id.format_canonical_into(mut exact)!
	assert n == exact.len
	mut formatted := exact[..n].bytestr()
	defer {
		unsafe { formatted.free() }
	}
	assert formatted == 'tenant-acme/pump-01'

	// Idempotent destroy & uninitialized checks.
	mut cloned := id.clone()
	assert cloned.equals(&id)
	cloned.destroy()
	cloned.destroy()
	assert !cloned.is_valid()
	if _ := cloned.format_canonical_into(mut exact) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_firmware_version_and_profile() ! {
	v_new_low_epoch := FirmwareVersion{
		semver:         updates.SemVer{
			major: 2
			minor: 0
			patch: 0
		}
		security_epoch: 1
	}
	v_old_high_epoch := FirmwareVersion{
		semver:         updates.SemVer{
			major: 1
			minor: 0
			patch: 0
		}
		security_epoch: 5
	}
	v_new_low_epoch.validate()!
	v_old_high_epoch.validate()!
	assert v_new_low_epoch.compare_semver(v_old_high_epoch) > 0
	assert v_new_low_epoch.compare_security_epoch(v_old_high_epoch) < 0

	zero_epoch := FirmwareVersion{
		semver:         updates.SemVer{
			major: 1
			minor: 0
			patch: 0
		}
		security_epoch: 0
	}
	zero_epoch.validate() or {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	mut prof := make_test_profile(1)!
	defer {
		prof.destroy()
	}
	assert prof.is_valid()
	assert prof.profile_version() == 1
	assert prof.model() == 'pump-v2'
	assert prof.hardware_rev() == 'rev-b'
	assert prof.capability_count() == 2
	// Sorted lexicographically: actuator.valve < telemetry.temp
	c0 := prof.capability_at(0) or {
		assert false
		return
	}
	assert c0.name == 'actuator.valve'
	assert prof.capability_at(-1) == none
	assert prof.capability_at(2) == none
	assert prof.has_capability('actuator.valve', 2)
	assert !prof.has_capability('actuator.valve', 3)
	assert prof.has_capability('telemetry.temp', 1)
	assert !prof.has_capability('missing.cap', 1)

	mut prof_clone := prof.clone()
	assert prof_clone.has_capability('telemetry.temp', 1)
	prof_clone.destroy()
	prof_clone.destroy()
	assert !prof_clone.is_valid()

	// Duplicate capabilities rejected with err_conflict.
	mut dup_caps := []CapabilitySpec{cap: 2}
	unsafe { dup_caps.flags.set(.noslices) }
	dup_caps << CapabilitySpec{
		name:  'cap.a'
		major: 1
		minor: 0
	}
	dup_caps << CapabilitySpec{
		name:  'cap.a'
		major: 2
		minor: 0
	}
	defer {
		unsafe { dup_caps.free() }
	}
	if mut p_dup := new_device_profile(DeviceProfileConfig{
		profile_version:  1
		model:            'm1'
		hardware_rev:     'r1'
		firmware:         v_old_high_epoch
		capabilities:     dup_caps
		max_capabilities: 4
	})
	{
		p_dup.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_conflict
		errors.destroy_error(err)
	}

	// Exceeding max_capabilities rejected with err_limit_exceeded.
	if mut p_lim := new_device_profile(DeviceProfileConfig{
		profile_version:  1
		model:            'm1'
		hardware_rev:     'r1'
		firmware:         v_old_high_epoch
		capabilities:     dup_caps
		max_capabilities: 1
	})
	{
		p_lim.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_device_status() ! {
	t0 := provenance.from_device_clock(1, u64(1_000_000_000))!
	q_flagged := quality.valid_with_flags(quality.flag_filtered)!
	st := new_device_status(DeviceStatusConfig{
		connectivity:    .online
		quality:         q_flagged
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 1
	})!
	assert st.is_valid()
	assert st.connectivity() == .online
	assert st.status_revision() == 1

	// Exact boundary: age == max_age is fresh.
	t_edge := provenance.from_device_clock(1, u64(31_000_000_000))!
	assert st.is_fresh_at(t_edge)!
	eval_edge := st.evaluate_at(t_edge)!
	assert eval_edge.connectivity() == .online
	assert eval_edge.quality().is_nominal()

	// age == max_age + 1ns is stale:unknown and preserves flags.
	t_exp := provenance.from_device_clock(1, u64(31_000_000_001))!
	assert !st.is_fresh_at(t_exp)!
	eval_exp := st.evaluate_at(t_exp)!
	assert eval_exp.connectivity() == .unknown
	assert eval_exp.quality().is_stale()
	assert eval_exp.quality().reason() == .expired
	assert eval_exp.quality().has_flag(quality.flag_filtered)

	// Cross-domain rejected with err_clock_domain_mismatch.
	t_other := provenance.from_device_clock(7, 1000)!
	if _ := st.evaluate_at(t_other) {
		assert false
	} else {
		assert errors.code_of(err) == err_clock_domain_mismatch
		errors.destroy_error(err)
	}

	// Future sample rejected with err_invalid_input.
	st_future := new_device_status(DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t_exp
		max_age:         30 * time.second
		status_revision: 2
	})!
	if _ := st_future.is_fresh_at(t0) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
}

fn test_device_aggregate() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut hmac_key := make_test_hmac_key()!
	defer {
		hmac_key.destroy()
	}
	tok := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'idp-k1'
		sub:      'pump-01'
		iss:      'idp.acme.test'
		aud:      'iot.control'
		tenant:   'tenant-acme'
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
	issuers := ['idp.acme.test']
	algs := [identity.TokenAlg.hs256]
	defer {
		unsafe {
			(&array(&issuers)).free()
			(&array(&algs)).free()
		}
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
	mut ident := claims.to_identity()!
	defer {
		ident.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	st := new_device_status(DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 1
	})!
	st2 := new_device_status(DeviceStatusConfig{
		connectivity:    .degraded
		quality:         quality.uncertain(.comm_loss)!
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 2
	})!

	// Device composition & monotonic updates.
	mut id := device_id_from_identity(&ident)!
	defer {
		id.destroy()
	}
	mut prof1 := make_test_profile(1)!
	defer {
		prof1.destroy()
	}
	mut prof2 := make_test_profile(2)!
	defer {
		prof2.destroy()
	}
	mut dev := new_device(&id, &prof1, st)!
	defer {
		dev.destroy()
	}
	assert dev.is_valid()
	mut dev_id := dev.id_clone()!
	defer {
		dev_id.destroy()
	}
	assert dev_id.equals(&id)

	// Reject non-increasing profile_version atomically.
	dev.update_profile(&prof1) or {
		assert errors.code_of(err) == err_conflict
		errors.destroy_error(err)
	}
	dev.update_profile(&prof2)!
	mut p_cur := dev.profile()!
	defer {
		p_cur.destroy()
	}
	assert p_cur.profile_version() == 2

	// Reject non-increasing status_revision atomically.
	dev.update_status(st) or {
		assert errors.code_of(err) == err_conflict
		errors.destroy_error(err)
	}
	dev.update_status(st2)!
	s_cur := dev.status()!
	assert s_cur.status_revision() == 2

	dev.update_status(st) or {
		assert errors.code_of(err) == err_conflict
		errors.destroy_error(err)
	}
	s_after := dev.status()!
	assert s_after.status_revision() == 2
}

fn test_persisted_seal_and_domain_separation() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut hmac_key := make_test_hmac_key()!
	defer {
		hmac_key.destroy()
	}
	mut tok := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'idp-k1'
		sub:      'pump-01'
		iss:      'idp.acme.test'
		aud:      'iot.control'
		tenant:   'tenant-acme'
		jti:      'jti-seal'
		nonce:    'n-seal'
		exp_unix: 1700003600
		has_nbf:  true
		nbf_unix: 1700000000
		has_iat:  true
		iat_unix: 1700000000
	}, &hmac_key, 2048)!
	defer {
		unsafe { tok.free() }
	}
	issuers := ['idp.acme.test']
	algs := [identity.TokenAlg.hs256]
	defer {
		unsafe {
			(&array(&issuers)).free()
			(&array(&algs)).free()
		}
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
	mut claims := verifier.verify_hs256(tok, 'idp.acme.test', &hmac_key, 'n-seal')!
	defer {
		claims.destroy()
	}
	mut ident := claims.to_identity()!
	defer {
		ident.destroy()
	}
	mut did := device_id_from_identity(&ident)!
	defer {
		did.destroy()
	}
	raw_k1 := [u8(0x11), 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x66, 0x77, 0x88, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x11, 0x22, 0x33, 0x44,
		0x55, 0x66, 0x77, 0x88]
	defer {
		unsafe { raw_k1.free() }
	}
	raw_k2 := [u8(0x99), 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x66, 0x77, 0x88, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x11, 0x22, 0x33, 0x44,
		0x55, 0x66, 0x77, 0x88]
	defer {
		unsafe { raw_k2.free() }
	}
	mut k1 := primitives.new_key(primitives.KeyConfig{
		key_id:      'seal-1'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, raw_k1)!
	defer {
		k1.destroy()
	}
	mut k2 := primitives.new_key(primitives.KeyConfig{
		key_id:      'seal-2'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, raw_k2)!
	defer {
		k2.destroy()
	}

	mut buf := []u8{len: 256, cap: 256}
	unsafe { buf.flags.set(.noslices) }
	defer {
		unsafe { buf.free() }
	}
	for i in 0 .. buf.len {
		buf[i] = 0x5a
	}
	invalid_key := primitives.Key{}
	if _ := did.seal_persisted_into(&invalid_key, mut buf) {
		assert false, 'an uninitialized key must not seal a device id'
	} else {
		assert errors.code_of(err) == err_unauthenticated_identity
		errors.destroy_error(err)
	}
	for b in buf {
		assert b == 0x5a
	}
	n := did.seal_persisted_into(&k1, mut buf)!
	for i in n .. buf.len {
		assert buf[i] == 0x5a
	}
	mut restored, used := unseal_persisted_device_id(buf[..n], &k1)!
	defer {
		restored.destroy()
	}
	assert used == n
	assert restored.equals(&did)

	// Wrong key must fail closed.
	if mut bad_k, _ := unseal_persisted_device_id(buf[..n], &k2) {
		bad_k.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unauthenticated_identity
		errors.destroy_error(err)
	}

	// Tampering the trust byte (trying to forge .attested_hardware) must fail closed.
	buf[0] = u8(IdentityTrust.attested_hardware)
	if mut bad_t, _ := unseal_persisted_device_id(buf[..n], &k1) {
		bad_t.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unauthenticated_identity
		errors.destroy_error(err)
	}

	// SampleTime domain separation across persistence: monotonic_manual must not collide with external_device(1).
	t_mono := provenance.from_instant(mc.monotonic_now()!)!
	t_ext1 := provenance.from_device_clock(1, u64(1_000_000))!
	mut tbuf := []u8{len: 36, cap: 36}
	unsafe { tbuf.flags.set(.noslices) }
	defer {
		unsafe { tbuf.free() }
	}
	_ = encode_sample_time_into(t_mono, mut tbuf)!
	dec_mono, _ := decode_sample_time(tbuf)!
	assert !dec_mono.same_domain(t_ext1)
	_ = encode_sample_time_into(t_ext1, mut tbuf)!
	dec_ext1, _ := decode_sample_time(tbuf)!
	assert dec_ext1.same_domain(t_ext1)
	assert !dec_ext1.same_domain(dec_mono)
}

fn test_seal_persisted_into_preserves_caller_buffer_ownership() ! {
	mut id := new_discovery_hint('tenant', 'sensor', 'gateway')!
	defer {
		id.destroy()
	}
	mut key := make_test_hmac_key()!
	defer {
		key.destroy()
	}
	mut dst := []u8{len: 64, cap: 64}
	unsafe { dst.flags.set(.noslices) }
	defer {
		unsafe { dst.free() }
	}
	n := id.seal_persisted_into(&key, mut dst)!
	original_data := dst.data
	// A slice-marked buffer detaches on shrink even when no growth is needed.
	dst.trim(n)
	assert dst.data == original_data
	dst.ensure_cap(dst.cap + 1)
	mut restored, used := unseal_persisted_device_id(dst, &key)!
	defer {
		restored.destroy()
	}
	assert used == n
	assert restored.equals(&id)
}

fn test_sample_time_high_bit_and_repersistence_roundtrip() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		5_000_000)!
	defer {
		mc.destroy()
	}
	wall := clock.new_timestamp(1700000123, 456_789_000, 60, .fixed_offset, 0, .manual)!
	neg_wall := clock.new_timestamp(-1, 999_999_999, 0, .utc_z, 0, .manual)!

	mut tbuf := []u8{len: 36, cap: 36}
	unsafe { tbuf.flags.set(.noslices) }
	defer {
		unsafe { tbuf.free() }
	}

	// High-bit external_device clock IDs (bits 62..63 set) encode under v2 tag 5 and
	// survive both initial decode and re-persistence cleanly.
	high_ids := [
		u64(1) << 62,
		u64(1) << 63,
		(u64(3) << 62) | u64(42),
		max_u64,
	]
	defer {
		unsafe { high_ids.free() }
	}
	for cid in high_ids {
		t_hi := provenance.from_device_clock_with_wall(cid, u64(987_654), wall)!
		_ = encode_sample_time_into(t_hi, mut tbuf)!
		assert tbuf[0] == u8(5)
		d1, n1 := decode_sample_time(tbuf)!
		assert n1 == 36
		assert d1.domain() == .external_device
		assert d1.domain_id() == cid
		assert (d1.monotonic_ns() or { u64(0) }) == u64(987_654)
		assert (d1.wall() or { clock.Timestamp{} }).equals_instant(wall)
		// Re-persist decoded SampleTime.
		_ = encode_sample_time_into(d1, mut tbuf)!
		assert tbuf[0] == u8(5)
		d2, _ := decode_sample_time(tbuf)!
		assert d2.same_domain(d1)
		assert (d2.monotonic_ns() or { u64(0) }) == u64(987_654)
	}

	// Low-bit external_device stays canonical v1 tag 4.
	t_low := provenance.from_device_clock((u64(1) << 62) - 1, u64(77))!
	_ = encode_sample_time_into(t_low, mut tbuf)!
	assert tbuf[0] == u8(4)
	d_low, _ := decode_sample_time(tbuf)!
	assert d_low.same_domain(t_low)

	// Rehydrated monotonic_local and monotonic_manual re-persist cleanly under v2 tag 5
	// and remain disjoint from each other and from low-bit external_device.
	t_ml := provenance.from_instant(clock.monotonic_now())!
	_ = encode_sample_time_into(t_ml, mut tbuf)!
	assert tbuf[0] == u8(provenance.ClockDomain.monotonic_local)
	d_ml1, _ := decode_sample_time(tbuf)!
	assert d_ml1.domain() == .external_device
	assert d_ml1.domain_id() == persisted_monotonic_local_clock_id
	_ = encode_sample_time_into(d_ml1, mut tbuf)!
	assert tbuf[0] == u8(5)
	d_ml2, _ := decode_sample_time(tbuf)!
	assert d_ml2.same_domain(d_ml1)
	assert (d_ml2.monotonic_ns() or { u64(0) }) == (t_ml.monotonic_ns() or { u64(1) })

	t_mm := provenance.from_instant_with_wall(mc.monotonic_now()!, wall)!
	_ = encode_sample_time_into(t_mm, mut tbuf)!
	assert tbuf[0] == u8(provenance.ClockDomain.monotonic_manual)
	d_mm1, _ := decode_sample_time(tbuf)!
	assert d_mm1.domain() == .external_device
	assert !d_mm1.same_domain(d_ml1)
	assert !d_mm1.same_domain(d_low)
	_ = encode_sample_time_into(d_mm1, mut tbuf)!
	assert tbuf[0] == u8(5)
	d_mm2, _ := decode_sample_time(tbuf)!
	assert d_mm2.same_domain(d_mm1)
	assert (d_mm2.monotonic_ns() or { u64(0) }) == u64(5_000_000)

	// Wall UTC including pre-1970 negative seconds round-trips cleanly.
	t_w := provenance.from_wall(neg_wall)!
	_ = encode_sample_time_into(t_w, mut tbuf)!
	assert tbuf[0] == u8(provenance.ClockDomain.wall_utc)
	d_w, _ := decode_sample_time(tbuf)!
	assert d_w.domain() == .wall_utc
	assert (d_w.wall() or { clock.Timestamp{} }).equals_instant(neg_wall)

	// DeviceStatus persisted round-trip + re-persistence with high-bit clock ID.
	t_hi_status := provenance.from_device_clock(u64(1) << 62, u64(444))!
	st_hi := new_device_status(DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t_hi_status
		max_age:         10 * time.second
		status_revision: 3
	})!
	mut sbuf := []u8{len: 59, cap: 59}
	unsafe { sbuf.flags.set(.noslices) }
	defer {
		unsafe { sbuf.free() }
	}
	assert st_hi.encode_persisted_into(mut sbuf)! == 59
	st_dec1, _ := decode_persisted_device_status(sbuf)!
	assert st_dec1.observed_at().same_domain(t_hi_status)
	assert st_dec1.encode_persisted_into(mut sbuf)! == 59
	st_dec2, _ := decode_persisted_device_status(sbuf)!
	assert st_dec2.observed_at().same_domain(t_hi_status)

	// Non-canonical / corrupt wire encodings must fail closed with .corrupt.
	// 1. Tag 4 with high bit set.
	_ = encode_sample_time_into(t_hi_status, mut tbuf)!
	tbuf[0] = u8(provenance.ClockDomain.external_device)
	if _, _ := decode_sample_time(tbuf) {
		assert false, 'tag 4 with high-bit clock_id must fail'
	} else {
		assert errors.category_of(err) == .corrupt
		errors.destroy_error(err)
	}
	// 2. Tag 5 with low-bit clock_id.
	_ = encode_sample_time_into(t_low, mut tbuf)!
	tbuf[0] = u8(5)
	if _, _ := decode_sample_time(tbuf) {
		assert false, 'tag 5 with low-bit clock_id must fail'
	} else {
		assert errors.category_of(err) == .corrupt
		errors.destroy_error(err)
	}
	// 3. Invalid has_wall flag (> 1).
	_ = encode_sample_time_into(t_low, mut tbuf)!
	tbuf[17] = u8(2)
	if _, _ := decode_sample_time(tbuf) {
		assert false, 'invalid has_wall flag must fail'
	} else {
		assert errors.category_of(err) == .corrupt
		errors.destroy_error(err)
	}
	// 4. monotonic_local with non-zero dom_id.
	_ = encode_sample_time_into(t_ml, mut tbuf)!
	tbuf[1] = u8(1)
	if _, _ := decode_sample_time(tbuf) {
		assert false, 'monotonic_local with non-zero dom_id must fail'
	} else {
		assert errors.category_of(err) == .corrupt
		errors.destroy_error(err)
	}
	// 5. monotonic_manual with zero dom_id.
	_ = encode_sample_time_into(t_mm, mut tbuf)!
	for i := 1; i < 9; i++ {
		tbuf[i] = 0
	}
	if _, _ := decode_sample_time(tbuf) {
		assert false, 'monotonic_manual with zero dom_id must fail'
	} else {
		assert errors.category_of(err) == .corrupt
		errors.destroy_error(err)
	}
	// 6. Non-zero trailing wall bytes when has_wall == 0.
	_ = encode_sample_time_into(t_low, mut tbuf)!
	tbuf[20] = u8(0x01)
	if _, _ := decode_sample_time(tbuf) {
		assert false, 'non-zero absent-wall bytes must fail'
	} else {
		assert errors.category_of(err) == .corrupt
		errors.destroy_error(err)
	}
}

fn test_device_status_expired_does_not_upgrade_unknown_or_bad() ! {
	t0 := provenance.from_device_clock(1, u64(1_000_000_000))!
	t_exp := provenance.from_device_clock(1, u64(31_000_000_001))!

	// .unknown (severity 4, has_value == false) MUST NOT upgrade to .stale (severity 3) on expiry!
	q_unk := quality.unknown(.no_data)!.with_flags(quality.flag_filtered)!
	st_unk := new_device_status(DeviceStatusConfig{
		connectivity:    .unknown
		quality:         q_unk
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 1
	})!
	eval_unk := st_unk.evaluate_at(t_exp)!
	assert eval_unk.connectivity() == .unknown
	assert eval_unk.quality().is_unknown()
	assert !eval_unk.quality().is_stale()
	assert eval_unk.quality().has_flag(quality.flag_filtered)

	// .bad (severity 5) MUST remain .bad on expiry!
	q_bad := quality.bad(.sensor_fault)!.with_flags(quality.flag_clamped)!
	st_bad := new_device_status(DeviceStatusConfig{
		connectivity:    .degraded
		quality:         q_bad
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 2
	})!
	eval_bad := st_bad.evaluate_at(t_exp)!
	assert eval_bad.connectivity() == .unknown
	assert eval_bad.quality().is_bad()
	assert eval_bad.quality().has_flag(quality.flag_clamped)
}
