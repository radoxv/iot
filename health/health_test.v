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

fn make_test_identity(tenant_id string, device_key string) !identity.Identity {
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

fn make_auth_device_id(tenant_id string, device_key string) !iot.DeviceId {
	ident_val := make_test_identity(tenant_id, device_key)!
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

fn make_test_redactor() !observe.Redactor {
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

fn make_default_cfg(red observe.RedactorRef) HealthConfig {
	return HealthConfig{
		tenant_id:                  'tenant-acme'
		max_devices:                4
		max_diagnostics_per_device: 3
		max_maintenance_events:     2
		max_identifier_bytes:       64
		max_detail_bytes:           128
		overflow:                   .reject_new
		redactor:                   red
	}
}

fn test_config_and_input_validation() ! {
	assert !issues_automatic_commands()

	mut red := make_test_redactor()!
	red_ref := red.ref()!

	// Invalid config cases
	bad_cfgs := [
		HealthConfig{
			tenant_id:                  ''
			max_devices:                4
			max_diagnostics_per_device: 3
			max_maintenance_events:     2
			max_identifier_bytes:       64
			max_detail_bytes:           128
			overflow:                   .reject_new
			redactor:                   red_ref
		},
		HealthConfig{
			tenant_id:                  'tenant-acme'
			max_devices:                0
			max_diagnostics_per_device: 3
			max_maintenance_events:     2
			max_identifier_bytes:       64
			max_detail_bytes:           128
			overflow:                   .reject_new
			redactor:                   red_ref
		},
		HealthConfig{
			tenant_id:                  'tenant-acme'
			max_devices:                4
			max_diagnostics_per_device: 3
			max_maintenance_events:     2
			max_identifier_bytes:       64
			max_detail_bytes:           128
			overflow:                   .unset
			redactor:                   red_ref
		},
		HealthConfig{
			tenant_id:                  'tenant-acme'
			max_devices:                4
			max_diagnostics_per_device: 3
			max_maintenance_events:     2
			max_identifier_bytes:       64
			max_detail_bytes:           128
			overflow:                   .reject_new
			redactor:                   observe.RedactorRef{}
		},
	]
	defer {
		unsafe { (&array(&bad_cfgs)).free() }
	}
	for cfg in bad_cfgs {
		if mut mon := new_health_monitor(cfg) {
			mon.destroy()
			assert false, 'expected invalid config error'
		} else {
			assert errors.code_of(err) == err_invalid_config
			assert errors.category_of(err) == .invalid_input
			errors.destroy_error(err)
		}
	}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!

	// DiagnosticInput validation
	bad_diag := DiagnosticInput{
		code:        ''
		source_id:   'src'
		severity:    .warning
		detail:      'ok'
		observed_at: t0
		quality:     quality.valid()
	}
	if _ := bad_diag.validate() {
		assert false, 'expected invalid diagnostic input'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	// MaintenanceEventInput validation
	bad_maint := MaintenanceEventInput{
		kind:              .inspection
		actor:             security.Principal{
			subject:   ''
			issuer:    'idp.acme.test'
			tenant_id: 'tenant-acme'
		}
		provenance_source: 'field-ops'
		note:              'checked'
		occurred_at:       t0
	}
	if _ := bad_maint.validate() {
		assert false, 'expected invalid maintenance input'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
	mc.destroy()
	red.destroy()
}

fn test_status_classification_and_clock_domain() ! {
	red_val := make_test_redactor()!
	mut red := &observe.Redactor{}
	unsafe {
		*red = red_val
	}
	red_ref := red.ref()!
	mon_val := new_health_monitor(make_default_cfg(red_ref))!
	mut mon := &HealthMonitor{}
	unsafe {
		*mon = mon_val
	}

	dev_id_val := make_auth_device_id('tenant-acme', 'pump-01')!
	mut dev_id := &iot.DeviceId{}
	unsafe {
		*dev_id = dev_id_val
	}
	hint_val := iot.new_discovery_hint('tenant-acme', 'pump-02', 'mdns.local')!
	mut hint := &iot.DeviceId{}
	unsafe {
		*hint = hint_val
	}
	other_val := make_auth_device_id('tenant-other', 'pump-03')!
	mut other_tenant := &iot.DeviceId{}
	unsafe {
		*other_tenant = other_val
	}

	mc_val := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	mut mc := &clock.ManualClock{}
	unsafe {
		*mc = mc_val
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!

	// Absent device evaluates to .unknown
	h_abs := mon.evaluate(dev_id, t0)!
	assert h_abs.state == .unknown
	assert h_abs.quality.is_unknown()
	assert h_abs.connectivity == .unknown

	// Discovery hint rejected
	if _ := mon.evaluate(hint, t0) {
		assert false, 'expected discovery hint rejection'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	// Cross-tenant rejected
	if _ := mon.evaluate(other_tenant, t0) {
		assert false, 'expected cross-tenant rejection'
	} else {
		assert errors.code_of(err) == err_tenant_mismatch
		assert errors.category_of(err) == .conflict
		errors.destroy_error(err)
	}

	// Nominal healthy
	st_ok := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 1
	})!
	mon.record_status(dev_id, st_ok)!
	h_ok := mon.evaluate(dev_id, t0)!
	assert h_ok.state == .healthy
	assert h_ok.connectivity == .online
	assert h_ok.quality.is_nominal()

	// Degraded via connectivity
	st_deg := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .degraded
		quality:         quality.valid()
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 2
	})!
	mon.record_status(dev_id, st_deg)!
	h_deg := mon.evaluate(dev_id, t0)!
	assert h_deg.state == .degraded

	// Expired status -> .stale (never .healthy)
	mc.advance(31 * time.second)!
	t_stale := provenance.from_instant(mc.monotonic_now()!)!
	h_stale := mon.evaluate(dev_id, t_stale)!
	assert h_stale.state == .stale
	assert h_stale.quality.is_stale()

	// Cross-clock-domain fails closed with err_clock_domain_mismatch
	t_ext := provenance.from_device_clock(99, 1000)!
	if _ := mon.evaluate(dev_id, t_ext) {
		assert false, 'expected clock domain mismatch'
	} else {
		assert errors.code_of(err) == err_clock_domain_mismatch
		assert errors.category_of(err) == .invalid_input
		errors.destroy_error(err)
	}

	// Critical diagnostic escalates stale/healthy to .faulty
	redacted := mon.record_diagnostic(dev_id, DiagnosticInput{
		code:        'OVERHEAT'
		source_id:   'therm-1'
		severity:    .critical
		detail:      'sensor fault tok_secret_123'
		observed_at: t_stale
		quality:     quality.bad(.sensor_fault)!
	})!
	assert redacted
	h_fault := mon.evaluate(dev_id, t_stale)!
	assert h_fault.state == .faulty
	assert h_fault.diagnostic_count == 1
	assert h_fault.critical_count == 1
	mc.destroy()
	other_tenant.destroy()
	hint.destroy()
	dev_id.destroy()
	mon.destroy()
	red.destroy()
	unsafe {
		free(mc)
		free(other_tenant)
		free(hint)
		free(dev_id)
		free(mon)
		free(red)
	}
}

fn test_redaction_bounds_overflow_and_removal() ! {
	red_val := make_test_redactor()!
	mut red := &observe.Redactor{}
	unsafe {
		*red = red_val
	}
	red_ref := red.ref()!
	mut cfg := HealthConfig{
		tenant_id:                  'tenant-acme'
		max_devices:                1
		max_diagnostics_per_device: 2
		max_maintenance_events:     2
		max_identifier_bytes:       16
		max_detail_bytes:           64
		overflow:                   .reject_new
		redactor:                   red_ref
	}
	mon_val := new_health_monitor(cfg)!
	mut mon := &HealthMonitor{}
	unsafe {
		*mon = mon_val
	}

	dev1_val := make_auth_device_id('tenant-acme', 'pump-01')!
	mut dev1 := &iot.DeviceId{}
	unsafe {
		*dev1 = dev1_val
	}
	dev2_val := make_auth_device_id('tenant-acme', 'pump-02')!
	mut dev2 := &iot.DeviceId{}
	unsafe {
		*dev2 = dev2_val
	}
	mc_val := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	mut mc := &clock.ManualClock{}
	unsafe {
		*mc = mc_val
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!

	// Identifier length ceiling
	if _ := mon.record_diagnostic(dev1, DiagnosticInput{
		code:        'CODE_TOO_LONG_FOR_16_BYTES'
		source_id:   'src-1'
		severity:    .warning
		detail:      'ok'
		observed_at: t0
		quality:     quality.valid()
	})
	{
		assert false, 'expected identifier limit exceeded'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Record 2 diagnostics (fills capacity = 2)
	r1 := mon.record_diagnostic(dev1, DiagnosticInput{
		code:        'WARN_1'
		source_id:   'src-1'
		severity:    .warning
		detail:      'auth tok_abc_999'
		observed_at: t0
		quality:     quality.valid()
	})!
	assert r1
	r2 := mon.record_diagnostic(dev1, DiagnosticInput{
		code:        'INFO_2'
		source_id:   'src-1'
		severity:    .info
		detail:      'normal'
		observed_at: t0
		quality:     quality.valid()
	})!
	assert !r2

	// 3rd diagnostic fails atomically under .reject_new
	if _ := mon.record_diagnostic(dev1, DiagnosticInput{
		code:        'INFO_3'
		source_id:   'src-1'
		severity:    .info
		detail:      'overflow'
		observed_at: t0
		quality:     quality.valid()
	})
	{
		assert false, 'expected diagnostic overflow error'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Maintenance event with redaction and cross-tenant actor rejection
	if _ := mon.record_maintenance(dev1, MaintenanceEventInput{
		kind:              .calibration
		actor:             security.Principal{
			subject:   'tech-01'
			issuer:    'idp.acme.test'
			tenant_id: 'tenant-other'
		}
		provenance_source: 'field-ops'
		note:              'ok'
		occurred_at:       t0
	})
	{
		assert false, 'expected actor tenant mismatch'
	} else {
		assert errors.code_of(err) == err_tenant_mismatch
		errors.destroy_error(err)
	}

	m_red := mon.record_maintenance(dev1, MaintenanceEventInput{
		kind:              .calibration
		actor:             security.Principal{
			subject:   'tech-01'
			issuer:    'idp.acme.test'
			tenant_id: 'tenant-acme'
		}
		provenance_source: 'field-ops'
		note:              'used Bearer secret_xyz'
		occurred_at:       t0
	})!
	assert m_red

	rep_val := mon.report(dev1, t0)!
	mut rep := &HealthReport{}
	unsafe {
		*rep = rep_val
	}
	assert rep.diagnostic_count() == 2
	assert rep.maintenance_count() == 1
	d0_val := rep.diagnostic_at(0)!
	mut d0 := &Diagnostic{}
	unsafe {
		*d0 = d0_val
	}
	assert d0.was_redacted()
	assert !d0.detail().contains('tok_abc_999')
	m0_val := rep.maintenance_at(0)!
	mut m0 := &MaintenanceEvent{}
	unsafe {
		*m0 = m0_val
	}
	assert m0.was_redacted()
	assert !m0.note().contains('secret_xyz')
	assert m0.actor_subject() == 'tech-01'
	assert m0.provenance_source() == 'field-ops'

	// Out-of-bounds report accessors
	if mut bad := rep.diagnostic_at(99) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	// max_devices = 1 blocks dev2 until dev1 is removed
	st_ok := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 1
	})!
	if _ := mon.record_status(dev2, st_ok) {
		assert false, 'expected max_devices limit exceeded'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	mon.remove_device(dev1)!
	if _ := mon.remove_device(dev1) {
		assert false, 'expected err_not_found on second remove'
	} else {
		assert errors.code_of(err) == err_not_found
		errors.destroy_error(err)
	}
	mon.record_status(dev2, st_ok)!
	h2 := mon.evaluate(dev2, t0)!
	assert h2.state == .healthy

	// Idempotent destroys
	rep.destroy()
	rep.destroy()
	d0.destroy()
	d0.destroy()
	m0.destroy()
	m0.destroy()
	mc.destroy()
	dev2.destroy()
	dev1.destroy()
	mon.destroy()
	red.destroy()
	unsafe {
		free(m0)
		free(d0)
		free(rep)
		free(mc)
		free(dev2)
		free(dev1)
		free(mon)
		free(red)
	}
}

fn test_drop_oldest_overflow_policy() ! {
	red_val := make_test_redactor()!
	mut red := &observe.Redactor{}
	unsafe {
		*red = red_val
	}
	red_ref := red.ref()!
	mon_val := new_health_monitor(HealthConfig{
		tenant_id:                  'tenant-acme'
		max_devices:                2
		max_diagnostics_per_device: 2
		max_maintenance_events:     2
		max_identifier_bytes:       32
		max_detail_bytes:           128
		overflow:                   .drop_oldest
		redactor:                   red_ref
	})!
	mut mon := &HealthMonitor{}
	unsafe {
		*mon = mon_val
	}

	dev1_val := make_auth_device_id('tenant-acme', 'pump-01')!
	mut dev1 := &iot.DeviceId{}
	unsafe {
		*dev1 = dev1_val
	}
	mc_val := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	mut mc := &clock.ManualClock{}
	unsafe {
		*mc = mc_val
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!

	_ = mon.record_diagnostic(dev1, DiagnosticInput{
		code:        'D1'
		source_id:   's1'
		severity:    .info
		detail:      'first'
		observed_at: t0
		quality:     quality.valid()
	})!
	_ = mon.record_diagnostic(dev1, DiagnosticInput{
		code:        'D2'
		source_id:   's1'
		severity:    .info
		detail:      'second'
		observed_at: t0
		quality:     quality.valid()
	})!
	_ = mon.record_diagnostic(dev1, DiagnosticInput{
		code:        'D3'
		source_id:   's1'
		severity:    .warning
		detail:      'third'
		observed_at: t0
		quality:     quality.valid()
	})!

	rep_val := mon.report(dev1, t0)!
	mut rep := &HealthReport{}
	unsafe {
		*rep = rep_val
	}
	assert rep.diagnostic_count() == 2
	first_val := rep.diagnostic_at(0)!
	mut first := &Diagnostic{}
	unsafe {
		*first = first_val
	}
	second_val := rep.diagnostic_at(1)!
	mut second := &Diagnostic{}
	unsafe {
		*second = second_val
	}
	assert first.code() == 'D2'
	assert second.code() == 'D3'
	second.destroy()
	first.destroy()
	rep.destroy()
	mc.destroy()
	dev1.destroy()
	mon.destroy()
	red.destroy()
	unsafe {
		free(second)
		free(first)
		free(rep)
		free(mc)
		free(dev1)
		free(mon)
		free(red)
	}
}

fn test_all_retained_fields_redacted_and_status_revision_monotonicity() ! {
	red_val := make_test_redactor()!
	mut red := &observe.Redactor{}
	unsafe {
		*red = red_val
	}
	red_ref := red.ref()!
	mon_val := new_health_monitor(HealthConfig{
		tenant_id:                  'tenant-acme'
		max_devices:                2
		max_diagnostics_per_device: 4
		max_maintenance_events:     4
		max_identifier_bytes:       64
		max_detail_bytes:           128
		overflow:                   .reject_new
		redactor:                   red_ref
	})!
	mut mon := &HealthMonitor{}
	unsafe {
		*mon = mon_val
	}
	dev1_val := make_auth_device_id('tenant-acme', 'pump-01')!
	mut dev1 := &iot.DeviceId{}
	unsafe {
		*dev1 = dev1_val
	}
	mc_val := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	mut mc := &clock.ManualClock{}
	unsafe {
		*mc = mc_val
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!

	// Sensitive marker in code and source_id must be redacted even when detail is clean.
	r_code := mon.record_diagnostic(dev1, DiagnosticInput{
		code:        'ERR_tok_secret_1'
		source_id:   'src_Bearer abc'
		severity:    .warning
		detail:      'clean detail'
		observed_at: t0
		quality:     quality.valid()
	})!
	assert r_code

	// Sensitive marker in actor.subject and provenance_source must be redacted even when note is clean.
	r_maint := mon.record_maintenance(dev1, MaintenanceEventInput{
		kind:              .inspection
		actor:             security.Principal{
			subject:   'op_tok_xyz'
			issuer:    'idp.acme.test'
			tenant_id: 'tenant-acme'
		}
		provenance_source: 'prov_Bearer 999'
		note:              'clean note'
		occurred_at:       t0
	})!
	assert r_maint

	// Status revision monotonicity: rev 5 accepted, rev 5 and rev 4 rejected atomically.
	st5 := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 5
	})!
	mon.record_status(dev1, st5)!

	st_eq := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .offline
		quality:         quality.bad(.sensor_fault)!
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 5
	})!
	if _ := mon.record_status(dev1, st_eq) {
		assert false, 'equal status_revision must fail'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	st_old := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .offline
		quality:         quality.bad(.sensor_fault)!
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 4
	})!
	if _ := mon.record_status(dev1, st_old) {
		assert false, 'older status_revision must fail'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	rep_val := mon.report(dev1, t0)!
	mut rep := &HealthReport{}
	unsafe {
		*rep = rep_val
	}
	// Newer status (online/valid) remained intact -> .healthy (despite 1 warning diag -> .degraded, not .faulty)
	assert rep.health().connectivity == .online
	assert rep.health().state == .degraded

	d0_val := rep.diagnostic_at(0)!
	mut d0 := &Diagnostic{}
	unsafe {
		*d0 = d0_val
	}
	assert d0.was_redacted()
	assert !d0.code().contains('tok_secret_1')
	assert !d0.source_id().contains('Bearer abc')

	m0_val := rep.maintenance_at(0)!
	mut m0 := &MaintenanceEvent{}
	unsafe {
		*m0 = m0_val
	}
	assert m0.was_redacted()
	assert !m0.actor_subject().contains('tok_xyz')
	assert !m0.provenance_source().contains('Bearer 999')

	m0.destroy()
	d0.destroy()
	rep.destroy()
	mc.destroy()
	dev1.destroy()
	mon.destroy()
	red.destroy()
	unsafe {
		free(m0)
		free(d0)
		free(rep)
		free(mc)
		free(dev1)
		free(mon)
		free(red)
	}
}
