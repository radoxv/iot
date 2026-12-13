module iot

import base.clock
import base.errors
import observations.provenance
import observations.quality
import observe
import security.identity
import security.primitives
import security.updates
import time

struct LawRng {
mut:
	state u64
}

fn (mut r LawRng) next() u64 {
	r.state = r.state * u64(6364136223846793005) + u64(1442695040888963407)
	return r.state
}

fn gen_canonical_token(mut rng LawRng, min_len int, max_len int) string {
	alphabet := 'abcdefghijklmnopqrstuvwxyz0123456789_-:'
	span := max_len - min_len + 1
	n := min_len + int(rng.next() % u64(span))
	mut buf := []u8{len: n}
	defer {
		unsafe { buf.free() }
	}
	for i := 0; i < n; i++ {
		buf[i] = alphabet[int(rng.next() % u64(alphabet.len))]
	}
	return buf.bytestr()
}

fn make_law_hmac_key() !primitives.Key {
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

fn make_law_profile(ver u32) !DeviceProfile {
	mut caps := []CapabilitySpec{cap: 1}
	unsafe { caps.flags.set(.noslices) }
	caps << CapabilitySpec{
		name:  'telemetry.temp'
		major: 1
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

fn test_law_canonical_format_roundtrip_and_atomicity() ! {
	mut rng := LawRng{
		state: u64(0x123456789abcdef0)
	}
	for _ in 0 .. 40 {
		mut t := gen_canonical_token(mut rng, 1, 24)
		mut k := gen_canonical_token(mut rng, 1, 24)
		defer {
			unsafe {
				t.free()
				k.free()
			}
		}
		mut h := new_discovery_hint(t, k, 'mdns.local')!
		defer {
			h.destroy()
		}
		need := t.len + 1 + k.len
		if need > 1 {
			mut small := []u8{len: need - 1, init: u8(0xa5)}
			defer {
				unsafe { small.free() }
			}
			if _ := h.format_canonical_into(mut small) {
				assert false
			} else {
				assert errors.code_of(err) == err_buffer_too_small
				errors.destroy_error(err)
			}
			for b in small {
				assert b == u8(0xa5)
			}
		}
		mut dst := []u8{len: need + 8, init: u8(0x00)}
		defer {
			unsafe { dst.free() }
		}
		written := h.format_canonical_into(mut dst)!
		assert written == need
		assert dst[t.len] == u8(`/`)
		for i := 0; i < t.len; i++ {
			assert dst[i] == t[i]
		}
		for i := 0; i < k.len; i++ {
			assert dst[t.len + 1 + i] == k[i]
		}
	}
}

fn run_freshness_curve_trial(mut rng LawRng, max_age time.Duration) ! {
	mut ticks_ns := u64(1_000_000_000)
	t0 := provenance.from_device_clock(1, ticks_ns)!
	st := new_device_status(DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         max_age
		status_revision: 1
	})!

	mut elapsed := time.Duration(0)
	for _ in 0 .. 10 {
		step := time.Duration(1 + (rng.next() % u64(30))) * time.second
		elapsed += step
		ticks_ns += u64(step)
		now := provenance.from_device_clock(1, ticks_ns)!
		expected_fresh := elapsed <= max_age
		assert st.is_fresh_at(now)! == expected_fresh
		eval := st.evaluate_at(now)!
		if expected_fresh {
			assert eval.connectivity() == .online
			assert eval.quality().is_nominal()
		} else {
			assert eval.connectivity() == .unknown
			assert eval.quality().is_stale()
			assert eval.quality().reason() == .expired
		}
	}
}

fn test_law_freshness_monotonicity_curve() ! {
	mut rng := LawRng{
		state: u64(0x0ddc0ffee1234567)
	}
	for _ in 0 .. 20 {
		max_sec := i64(1 + (rng.next() % 120))
		run_freshness_curve_trial(mut rng, max_sec * time.second)!
	}
}

fn test_law_firmware_security_epoch_total_order() ! {
	mut rng := LawRng{
		state: u64(0x9e3779b97f4a7c15)
	}
	mut items := []FirmwareVersion{cap: 30}
	unsafe { items.flags.set(.noslices) }
	defer {
		unsafe { items.free() }
	}
	for _ in 0 .. 30 {
		epoch := u64(1 + (rng.next() % 5))
		maj := u32(1 + (rng.next() % 4))
		min := u32(rng.next() % 5)
		pat := u32(rng.next() % 5)
		items << FirmwareVersion{
			semver:         updates.SemVer{
				major: maj
				minor: min
				patch: pat
			}
			security_epoch: epoch
		}
	}
	for a in items {
		assert a.compare_security_epoch(a) == 0
		for b in items {
			ab := a.compare_security_epoch(b)
			ba := b.compare_security_epoch(a)
			assert ab == -ba
			if a.security_epoch < b.security_epoch {
				assert ab < 0
			} else if a.security_epoch > b.security_epoch {
				assert ab > 0
			}
		}
	}
}

fn test_law_device_monotonic_revision_state_machine() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut hmac_key := make_law_hmac_key()!
	defer {
		hmac_key.destroy()
	}
	tok := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'idp-k1'
		sub:      'dev-law'
		iss:      'idp.acme.test'
		aud:      'iot.control'
		tenant:   'tenant-law'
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
	mut id := device_id_from_identity(&ident)!
	defer {
		id.destroy()
	}
	mut prof := make_law_profile(1)!
	defer {
		prof.destroy()
	}
	st0 := new_device_status(DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         60 * time.second
		status_revision: 1
	})!
	mut dev := new_device(&id, &prof, st0)!
	defer {
		dev.destroy()
	}

	mut oracle_rev := u64(1)
	mut rng := LawRng{
		state: u64(0xfeedfacecafebeef)
	}
	for _ in 0 .. 40 {
		cand_rev := u64(1 + (rng.next() % 25))
		cand_st := new_device_status(DeviceStatusConfig{
			connectivity:    .degraded
			quality:         quality.uncertain(.comm_loss)!
			observed_at:     t0
			max_age:         60 * time.second
			status_revision: cand_rev
		})!
		if cand_rev > oracle_rev {
			dev.update_status(cand_st)!
			oracle_rev = cand_rev
		} else {
			if _ := dev.update_status(cand_st) {
				assert false
			} else {
				assert errors.code_of(err) == err_conflict
				errors.destroy_error(err)
			}
		}
		cur := dev.status()!
		assert cur.status_revision() == oracle_rev
	}
}
