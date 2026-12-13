module health

import base.clock
import base.errors
import iot
import observations.provenance
import observations.quality
import observe
import security
import security.identity
import security.primitives
import time

struct LawRng {
mut:
	state u64
}

fn (mut r LawRng) next_u64() u64 {
	r.state += u64(0x9e3779b97f4a7c15)
	mut z := r.state
	z = (z ^ (z >> 30)) * u64(0xbf58476d1ce4e5b9)
	z = (z ^ (z >> 27)) * u64(0x94d049bb133111eb)
	return z ^ (z >> 31)
}

fn (mut r LawRng) next_int(bound int) int {
	return int(r.next_u64() % u64(bound))
}

fn make_law_identity(tenant_id string, device_key string) !identity.Identity {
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
	hk_val := primitives.new_key(primitives.KeyConfig{
		key_id:      'idp-k1'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, key_bytes)!
	mut hmac_key := &primitives.Key{}
	unsafe {
		*hmac_key = hk_val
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
	claims_val := verifier.verify_hs256(tok, 'idp.acme.test', hmac_key, 'n-01')!
	mut claims := &identity.Claims{}
	unsafe {
		*claims = claims_val
	}
	defer {
		claims.destroy()
		unsafe { free(claims) }
	}
	return claims.to_identity()
}

fn make_law_device_id(tenant_id string, device_key string) !iot.DeviceId {
	ident_val := make_law_identity(tenant_id, device_key)!
	mut ident := &identity.Identity{}
	unsafe {
		*ident = ident_val
	}
	defer {
		ident.destroy()
		unsafe { free(ident) }
	}
	return iot.device_id_from_identity(ident)
}

fn make_law_redactor() !observe.Redactor {
	mut keys := []string{cap: 2}
	unsafe { keys.flags.set(.noslices) }
	keys << 'secret'.clone()
	keys << 'token'.clone()
	defer {
		unsafe { keys.free() }
	}
	mut subs := []string{cap: 2}
	unsafe { subs.flags.set(.noslices) }
	subs << 'tok_'.clone()
	subs << 'Bearer '.clone()
	defer {
		unsafe { subs.free() }
	}
	return observe.new_redactor(observe.RedactionConfig{
		policy:                     errors.RedactionPolicy{
			sensitive_keys: keys
			replacement:    '[REDACTED]'
		}
		sensitive_value_substrings: subs
		max_key_bytes:              64
		max_value_bytes:            256
		max_input_bytes:            1024
		value_overflow:             .truncate
	})
}

fn test_law_stale_unknown_redaction_and_capacity() ! {
	mut rng := LawRng{
		state: u64(0x2468ace13579bdf0)
	}
	red_val := make_law_redactor()!
	mut red := &observe.Redactor{}
	unsafe {
		*red = red_val
	}
	red_ref := red.ref()!

	max_devs := 3
	max_diags := 4
	max_maint := 3
	mon_val := new_health_monitor(HealthConfig{
		tenant_id:                  'tenant-acme'
		max_devices:                max_devs
		max_diagnostics_per_device: max_diags
		max_maintenance_events:     max_maint
		max_identifier_bytes:       64
		max_detail_bytes:           128
		overflow:                   .reject_new
		redactor:                   red_ref
	})!
	mut mon := &HealthMonitor{}
	unsafe {
		*mon = mon_val
	}

	mut dev_ids := []iot.DeviceId{cap: 5}
	unsafe { dev_ids.flags.set(.noslices) }
	mut dev_ids_ok := false
	defer {
		if !dev_ids_ok {
			for mut id in dev_ids {
				id.destroy()
			}
			unsafe { dev_ids.free() }
		}
	}
	dev_names := ['dev-0', 'dev-1', 'dev-2', 'dev-3', 'dev-4']
	defer {
		unsafe { (&array(&dev_names)).free() }
	}
	for name in dev_names {
		dev_ids << make_law_device_id('tenant-acme', name)!
	}
	dev_ids_ok = true

	mc_val := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	mut mc := &clock.ManualClock{}
	unsafe {
		*mc = mc_val
	}

	// Independent oracle tracking per-device presence, status expiry, and counts.
	mut oracle_present := [5]bool{}
	mut oracle_has_status := [5]bool{}
	mut oracle_status_exp := [5]i64{}
	mut oracle_diag_count := [5]int{}
	mut oracle_maint_count := [5]int{}
	mut oracle_crit_or_err := [5]bool{}
	mut oracle_dev_count := 0

	mut now_sec := i64(0)
	for step := 0; step < 80; step++ {
		idx := rng.next_int(5)
		op := rng.next_int(5)
		if op == 0 {
			mc.advance(5 * time.second)!
			now_sec += 5
		}
		cur_dev := unsafe { &dev_ids[idx] }
		t_now := provenance.from_instant(mc.monotonic_now()!)!
		match op {
			0 {
				// Record fresh status
				st := iot.new_device_status(iot.DeviceStatusConfig{
					connectivity:    .online
					quality:         quality.valid()
					observed_at:     t_now
					max_age:         15 * time.second
					status_revision: u64(step + 1)
				})!
				if !oracle_present[idx] && oracle_dev_count >= max_devs {
					if _ := mon.record_status(cur_dev, st) {
						assert false, 'expected max_devices rejection'
					} else {
						assert errors.code_of(err) == err_limit_exceeded
						errors.destroy_error(err)
					}
				} else {
					mon.record_status(cur_dev, st)!
					if !oracle_present[idx] {
						oracle_present[idx] = true
						oracle_dev_count++
					}
					oracle_has_status[idx] = true
					oracle_status_exp[idx] = now_sec + 15
				}
			}
			1 {
				// Record diagnostic with sensitive token
				is_sens := rng.next_int(2) == 0
				detail := if is_sens { 'leak tok_999' } else { 'nominal diag' }
				sev := if rng.next_int(3) == 0 {
					DiagnosticSeverity.critical
				} else {
					DiagnosticSeverity.info
				}
				inp := DiagnosticInput{
					code:        'DIAG_LAW'
					source_id:   'sensor-a'
					severity:    sev
					detail:      detail
					observed_at: t_now
					quality:     quality.valid()
				}
				should_fail := (!oracle_present[idx] && oracle_dev_count >= max_devs)
					|| (oracle_present[idx] && oracle_diag_count[idx] >= max_diags)
				if should_fail {
					if _ := mon.record_diagnostic(cur_dev, inp) {
						assert false, 'expected diagnostic limit rejection'
					} else {
						assert errors.code_of(err) == err_limit_exceeded
						errors.destroy_error(err)
					}
				} else {
					was_red := mon.record_diagnostic(cur_dev, inp)!
					assert was_red == is_sens
					if !oracle_present[idx] {
						oracle_present[idx] = true
						oracle_dev_count++
					}
					oracle_diag_count[idx]++
					if sev == .critical {
						oracle_crit_or_err[idx] = true
					}
				}
			}
			2 {
				// Record maintenance with sensitive note
				is_sens := rng.next_int(2) == 0
				note := if is_sens { 'auth Bearer secret_tok' } else { 'routine check' }
				inp := MaintenanceEventInput{
					kind:              .inspection
					actor:             security.Principal{
						subject:   'tech-01'
						issuer:    'idp.acme.test'
						tenant_id: 'tenant-acme'
					}
					provenance_source: 'ops'
					note:              note
					occurred_at:       t_now
				}
				should_fail := (!oracle_present[idx] && oracle_dev_count >= max_devs)
					|| (oracle_present[idx] && oracle_maint_count[idx] >= max_maint)
				if should_fail {
					if _ := mon.record_maintenance(cur_dev, inp) {
						assert false, 'expected maintenance limit rejection'
					} else {
						assert errors.code_of(err) == err_limit_exceeded
						errors.destroy_error(err)
					}
				} else {
					was_red := mon.record_maintenance(cur_dev, inp)!
					assert was_red == is_sens
					if !oracle_present[idx] {
						oracle_present[idx] = true
						oracle_dev_count++
					}
					oracle_maint_count[idx]++
				}
			}
			3 {
				// Remove device
				if !oracle_present[idx] {
					if _ := mon.remove_device(cur_dev) {
						assert false, 'expected err_not_found'
					} else {
						assert errors.code_of(err) == err_not_found
						errors.destroy_error(err)
					}
				} else {
					mon.remove_device(cur_dev)!
					oracle_present[idx] = false
					oracle_has_status[idx] = false
					oracle_status_exp[idx] = 0
					oracle_diag_count[idx] = 0
					oracle_maint_count[idx] = 0
					oracle_crit_or_err[idx] = false
					oracle_dev_count--
				}
			}
			else {
				// Evaluate & inspect report
				rep_val := mon.report(cur_dev, t_now)!
				mut rep := &HealthReport{}
				unsafe {
					*rep = rep_val
				}
				h := rep.health()
				assert rep.diagnostic_count() == oracle_diag_count[idx]
				assert rep.maintenance_count() == oracle_maint_count[idx]
				if !oracle_has_status[idx] {
					assert h.state == .unknown
					assert h.state != .healthy
				} else if oracle_crit_or_err[idx] {
					assert h.state == .faulty
				} else if now_sec > oracle_status_exp[idx] {
					assert h.state == .stale
					assert h.state != .healthy
				} else {
					assert h.state == .healthy
				}
				for di := 0; di < rep.diagnostic_count(); di++ {
					d_val := rep.diagnostic_at(di)!
					mut d := &Diagnostic{}
					unsafe {
						*d = d_val
					}
					assert !d.detail().contains('tok_999')
					d.destroy()
					unsafe { free(d) }
				}
				for mi := 0; mi < rep.maintenance_count(); mi++ {
					m_val := rep.maintenance_at(mi)!
					mut m := &MaintenanceEvent{}
					unsafe {
						*m = m_val
					}
					assert !m.note().contains('secret_tok')
					m.destroy()
					unsafe { free(m) }
				}
				rep.destroy()
				unsafe { free(rep) }
			}
		}
	}
	mc.destroy()
	unsafe { free(mc) }
	for mut id in dev_ids {
		id.destroy()
	}
	unsafe { dev_ids.free() }
	mon.destroy()
	unsafe { free(mon) }
	red.destroy()
	unsafe { free(red) }
}
