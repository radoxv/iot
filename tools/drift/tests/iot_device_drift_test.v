module main

import base.clock
import base.errors
import drift_v
import inspect
import iot
import observations.provenance
import observations.quality
import observe
import security.attestation
import security.identity
import security.primitives
import security.updates
import time
import x.json2

fn drift_att_selftest(_ voidptr) ! {
	return
}

fn drift_att_verify(_ voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn make_drift_sig_provider(alg primitives.AlgorithmId) !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'drift-att-sig'
		algorithm:    alg
		verify_fn:    drift_att_verify
		self_test_fn: drift_att_selftest
	})
}

fn sign_drift_hmac_32(key []u8, payload []u8) ![]u8 {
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

fn make_drift_identity(tenant_id string, device_key string) !identity.Identity {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut key_bytes := [u8(`k`), `e`, `y`, `-`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`,
		`a`, `b`, `c`, `d`, `e`, `f`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`, `b`]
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

fn make_drift_trusted_attestation() !attestation.AttestationResult {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	root_prov := make_drift_sig_provider(.ecdsa_p256)!
	ev_prov := make_drift_sig_provider(.ed25519)!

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
	mut en_sig := sign_drift_hmac_32(root_pub, en_payload)!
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
	mut ev_sig := sign_drift_hmac_32(en_pub, ev_payload)!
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

fn make_drift_profile(ver u32, cap_major u16) !iot.DeviceProfile {
	mut caps := []iot.CapabilitySpec{cap: 1}
	unsafe { caps.flags.set(.noslices) }
	caps << iot.CapabilitySpec{
		name:  'telemetry.pressure'
		major: cap_major
		minor: 0
	}
	defer {
		unsafe { caps.free() }
	}
	return iot.new_device_profile(iot.DeviceProfileConfig{
		profile_version:  ver
		model:            'pump-v2'
		hardware_rev:     'rev-b'
		firmware:         iot.FirmwareVersion{
			semver:         updates.SemVer{
				major: 1
				minor: 2
				patch: 0
			}
			security_epoch: 3
		}
		capabilities:     caps
		max_capabilities: 8
	})
}

fn run_iot_device_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	observed_writes := []string{}

	match op {
		'device_id_from_verified_identity' {
			tenant := ctx.when_str(case_id, 'text_arg')!
			dev_key := ctx.when_str(case_id, 'text_secondary')!
			mut ident := make_drift_identity(tenant, dev_key)!
			defer {
				ident.destroy()
			}
			mut id := iot.device_id_from_identity(&ident)!
			defer {
				id.destroy()
			}
			mut dst := []u8{len: 128}
			defer {
				unsafe { dst.free() }
			}
			n := id.format_canonical_into(mut dst)!
			text_out = dst[..n].bytestr()
			bool_out = id.is_authenticated()
			status = if id.trust() == .authenticated_credential {
				'authenticated_credential'
			} else {
				'other'
			}
		}
		'device_id_from_trusted_attestation' {
			mut ident := make_drift_identity('tenant-acme', 'pump-01')!
			defer {
				ident.destroy()
			}
			mut att := make_drift_trusted_attestation()!
			defer {
				att.destroy()
			}
			mut id := iot.device_id_from_attestation(&ident, &att)!
			defer {
				id.destroy()
			}
			bool_out = id.is_authenticated()
			status = if id.trust() == .attested_hardware { 'attested_hardware' } else { 'other' }
		}
		'device_discovery_hint_rejected' {
			mut hint := iot.new_discovery_hint('tenant-acme', 'pump-01', 'mdns.local')!
			defer {
				hint.destroy()
			}
			bool_out = hint.is_authenticated()
			mut prof := make_drift_profile(1, 2)!
			defer {
				prof.destroy()
			}
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1_000_000)!
			defer {
				mc.destroy()
			}
			t0 := provenance.from_instant(mc.monotonic_now()!)!
			st := iot.new_device_status(iot.DeviceStatusConfig{
				connectivity:    .online
				quality:         quality.valid()
				observed_at:     t0
				max_age:         30 * time.second
				status_revision: 1
			})!
			if mut dev := iot.new_device(&hint, &prof, st) {
				dev.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'device_id_invalid_key' {
			bad_key := ctx.when_str(case_id, 'text_arg')!
			if mut hint := iot.new_discovery_hint('tenant-acme', bad_key, 'mdns.local') {
				hint.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'device_id_format_too_small' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			mut ident := make_drift_identity('tenant-acme', 'pump-01')!
			defer {
				ident.destroy()
			}
			mut id := iot.device_id_from_identity(&ident)!
			defer {
				id.destroy()
			}
			mut dst := []u8{len: lim, init: u8(0x5a)}
			defer {
				unsafe { dst.free() }
			}
			if _ := id.format_canonical_into(mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut untouched := true
			for b in dst {
				if b != u8(0x5a) {
					untouched = false
					break
				}
			}
			bool_out = untouched
		}
		'device_require_tenant_mismatch' {
			other := ctx.when_str(case_id, 'text_arg')!
			mut ident := make_drift_identity('tenant-acme', 'pump-01')!
			defer {
				ident.destroy()
			}
			mut id := iot.device_id_from_identity(&ident)!
			defer {
				id.destroy()
			}
			if _ := id.require_tenant(other) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'device_profile_capability_check' {
			min_maj := u16(ctx.when_int(case_id, 'int_input')!)
			mut prof := make_drift_profile(1, min_maj)!
			defer {
				prof.destroy()
			}
			bool_out = prof.has_capability('telemetry.pressure', min_maj)
			bool_sec = prof.has_capability('telemetry.pressure', min_maj + 1)
		}
		'device_status_stale_transition' {
			elapsed_sec := i64(ctx.when_int(case_id, 'int_input')!)
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1_000_000)!
			defer {
				mc.destroy()
			}
			t0 := provenance.from_instant(mc.monotonic_now()!)!
			st := iot.new_device_status(iot.DeviceStatusConfig{
				connectivity:    .online
				quality:         quality.valid()
				observed_at:     t0
				max_age:         30 * time.second
				status_revision: 1
			})!
			mc.advance(elapsed_sec * time.second)!
			t1 := provenance.from_instant(mc.monotonic_now()!)!
			bool_out = st.is_fresh_at(t1)!
			eval := st.evaluate_at(t1)!
			status = if eval.quality().is_stale() && eval.connectivity() == .unknown {
				'stale:unknown'
			} else {
				'other'
			}
		}
		'device_status_cross_domain' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1_000_000)!
			defer {
				mc.destroy()
			}
			t0 := provenance.from_instant(mc.monotonic_now()!)!
			st := iot.new_device_status(iot.DeviceStatusConfig{
				connectivity:    .online
				quality:         quality.valid()
				observed_at:     t0
				max_age:         30 * time.second
				status_revision: 1
			})!
			t_ext := provenance.from_device_clock(77, 1000)!
			if _ := st.evaluate_at(t_ext) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'device_non_monotonic_update' {
			mut ident := make_drift_identity('tenant-acme', 'pump-01')!
			defer {
				ident.destroy()
			}
			mut id := iot.device_id_from_identity(&ident)!
			defer {
				id.destroy()
			}
			mut prof := make_drift_profile(1, 2)!
			defer {
				prof.destroy()
			}
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1_000_000)!
			defer {
				mc.destroy()
			}
			t0 := provenance.from_instant(mc.monotonic_now()!)!
			st1 := iot.new_device_status(iot.DeviceStatusConfig{
				connectivity:    .online
				quality:         quality.valid()
				observed_at:     t0
				max_age:         30 * time.second
				status_revision: 1
			})!
			st2 := iot.new_device_status(iot.DeviceStatusConfig{
				connectivity:    .degraded
				quality:         quality.uncertain(.comm_loss)!
				observed_at:     t0
				max_age:         30 * time.second
				status_revision: 2
			})!
			mut dev := iot.new_device(&id, &prof, st1)!
			defer {
				dev.destroy()
			}
			dev.update_status(st2)!
			if _ := dev.update_status(st1) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			cur := dev.status()!
			int_out = i64(cur.status_revision())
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

fn test_iot_device_contract() ! {
	cases := [
		'authenticated-device-id-from-verified-identity',
		'attested-hardware-id-requires-trusted-attestation',
		'discovery-hint-rejected-by-new-device',
		'device-id-rejects-traversal-and-wildcards',
		'canonical-format-too-small-dst-atomic',
		'tenant-mismatch-fails-closed',
		'profile-versioned-capabilities-lookup',
		'status-freshness-transitions-to-stale-and-unknown',
		'status-cross-clock-domain-rejected',
		'device-update-rejects-stale-revision-atomically',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'iot-device'
		test:     'tools.drift.tests.iot_device_drift_test#test_iot_device_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_iot_device_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
