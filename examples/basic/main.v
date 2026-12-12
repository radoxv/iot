module main

import base.clock
import base.errors
import iot
import observations.provenance
import observations.quality
import observe
import security.identity
import security.primitives
import security.updates
import time

fn run() ! {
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
	mut ident := claims.to_identity()!
	defer {
		ident.destroy()
	}
	mut id := iot.device_id_from_identity(&ident)!
	defer {
		id.destroy()
	}
	mut caps := []iot.CapabilitySpec{cap: 1}
	unsafe { caps.flags.set(.noslices) }
	caps << iot.CapabilitySpec{
		name:  'telemetry.pressure'
		major: 1
		minor: 0
	}
	defer {
		unsafe { caps.free() }
	}
	mut profile := iot.new_device_profile(iot.DeviceProfileConfig{
		profile_version:  1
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
	})!
	defer {
		profile.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	status := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 1
	})!
	mut dev := iot.new_device(&id, &profile, status)!
	defer {
		dev.destroy()
	}
	mut snap := dev.profile()!
	defer {
		snap.destroy()
	}
	if !snap.has_capability('telemetry.pressure', 1) {
		return errors.new_literal(iot.err_invalid_input, .invalid_input, 'missing capability')
	}
	println('iot basic ok')
}

fn main() {
	run() or {
		errors.destroy_error(err)
		exit(1)
	}
}
