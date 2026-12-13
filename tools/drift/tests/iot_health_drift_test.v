module main

import base.clock
import base.errors
import drift_v
import iot
import iot.health
import observations.provenance
import observations.quality
import observe
import security
import security.identity
import security.primitives
import time
import x.json2

fn make_health_drift_identity(tenant_id string, device_key string) !identity.Identity {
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

fn make_health_drift_device_id(tenant_id string, device_key string) !iot.DeviceId {
	mut ident := make_health_drift_identity(tenant_id, device_key)!
	dev := iot.device_id_from_identity(&ident) or {
		ident.destroy()
		return err
	}
	ident.destroy()
	return dev
}

fn make_health_drift_redactor() !observe.Redactor {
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

fn health_state_str(s health.HealthState) string {
	return match s {
		.unset { 'unset' }
		.healthy { 'healthy' }
		.degraded { 'degraded' }
		.stale { 'stale' }
		.unknown { 'unknown' }
		.faulty { 'faulty' }
	}
}

fn run_iot_health_case(mut ctx drift_v.DriftContext, case_id string) ! {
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

	mut red := make_health_drift_redactor()!
	defer {
		red.destroy()
	}
	red_ref := red.ref()!
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!

	match op {
		'health_nominal_healthy' {
			mut mon := health.new_health_monitor(health.HealthConfig{
				tenant_id:                  'tenant-acme'
				max_devices:                4
				max_diagnostics_per_device: 4
				max_maintenance_events:     4
				max_identifier_bytes:       64
				max_detail_bytes:           128
				overflow:                   .reject_new
				redactor:                   red_ref
			})!
			defer {
				mon.destroy()
			}
			mut dev := make_health_drift_device_id('tenant-acme', 'pump-01')!
			defer {
				dev.destroy()
			}
			st := iot.new_device_status(iot.DeviceStatusConfig{
				connectivity:    .online
				quality:         quality.valid()
				observed_at:     t0
				max_age:         30 * time.second
				status_revision: 1
			})!
			mon.record_status(&dev, st)!
			h := mon.evaluate(&dev, t0)!
			status = health_state_str(h.state)
			bool_out = health.issues_automatic_commands()
		}
		'health_expired_stale' {
			mut mon := health.new_health_monitor(health.HealthConfig{
				tenant_id:                  'tenant-acme'
				max_devices:                4
				max_diagnostics_per_device: 4
				max_maintenance_events:     4
				max_identifier_bytes:       64
				max_detail_bytes:           128
				overflow:                   .reject_new
				redactor:                   red_ref
			})!
			defer {
				mon.destroy()
			}
			mut dev := make_health_drift_device_id('tenant-acme', 'pump-01')!
			defer {
				dev.destroy()
			}
			st := iot.new_device_status(iot.DeviceStatusConfig{
				connectivity:    .online
				quality:         quality.valid()
				observed_at:     t0
				max_age:         30 * time.second
				status_revision: 1
			})!
			mon.record_status(&dev, st)!
			mc.advance(31 * time.second)!
			t1 := provenance.from_instant(mc.monotonic_now()!)!
			h := mon.evaluate(&dev, t1)!
			status = health_state_str(h.state)
		}
		'health_absent_unknown' {
			mut mon := health.new_health_monitor(health.HealthConfig{
				tenant_id:                  'tenant-acme'
				max_devices:                4
				max_diagnostics_per_device: 4
				max_maintenance_events:     4
				max_identifier_bytes:       64
				max_detail_bytes:           128
				overflow:                   .reject_new
				redactor:                   red_ref
			})!
			defer {
				mon.destroy()
			}
			mut dev := make_health_drift_device_id('tenant-acme', 'pump-absent')!
			defer {
				dev.destroy()
			}
			h := mon.evaluate(&dev, t0)!
			status = health_state_str(h.state)
		}
		'health_critical_faulty' {
			mut mon := health.new_health_monitor(health.HealthConfig{
				tenant_id:                  'tenant-acme'
				max_devices:                4
				max_diagnostics_per_device: 4
				max_maintenance_events:     4
				max_identifier_bytes:       64
				max_detail_bytes:           128
				overflow:                   .reject_new
				redactor:                   red_ref
			})!
			defer {
				mon.destroy()
			}
			mut dev := make_health_drift_device_id('tenant-acme', 'pump-01')!
			defer {
				dev.destroy()
			}
			st := iot.new_device_status(iot.DeviceStatusConfig{
				connectivity:    .online
				quality:         quality.valid()
				observed_at:     t0
				max_age:         30 * time.second
				status_revision: 1
			})!
			mon.record_status(&dev, st)!
			_ = mon.record_diagnostic(&dev, health.DiagnosticInput{
				code:        'CRIT_OVERHEAT'
				source_id:   'therm-01'
				severity:    .critical
				detail:      'thermal trip'
				observed_at: t0
				quality:     quality.bad(.sensor_fault)!
			})!
			h := mon.evaluate(&dev, t0)!
			status = health_state_str(h.state)
			int_out = i64(h.critical_count)
		}
		'health_diagnostic_redaction' {
			mut mon := health.new_health_monitor(health.HealthConfig{
				tenant_id:                  'tenant-acme'
				max_devices:                4
				max_diagnostics_per_device: 4
				max_maintenance_events:     4
				max_identifier_bytes:       64
				max_detail_bytes:           128
				overflow:                   .reject_new
				redactor:                   red_ref
			})!
			defer {
				mon.destroy()
			}
			mut dev := make_health_drift_device_id('tenant-acme', 'pump-01')!
			defer {
				dev.destroy()
			}
			was_red := mon.record_diagnostic(&dev, health.DiagnosticInput{
				code:        'AUTH_WARN'
				source_id:   'agent-01'
				severity:    .warning
				detail:      'failed with tok_live_secret_99'
				observed_at: t0
				quality:     quality.valid()
			})!
			mut rep := mon.report(&dev, t0)!
			defer {
				rep.destroy()
			}
			mut d := rep.diagnostic_at(0)!
			defer {
				d.destroy()
			}
			bool_out = was_red && d.was_redacted()
			bool_sec = d.detail().contains('tok_live_secret_99')
		}
		'health_maintenance_redaction' {
			mut mon := health.new_health_monitor(health.HealthConfig{
				tenant_id:                  'tenant-acme'
				max_devices:                4
				max_diagnostics_per_device: 4
				max_maintenance_events:     4
				max_identifier_bytes:       64
				max_detail_bytes:           128
				overflow:                   .reject_new
				redactor:                   red_ref
			})!
			defer {
				mon.destroy()
			}
			mut dev := make_health_drift_device_id('tenant-acme', 'pump-01')!
			defer {
				dev.destroy()
			}
			was_red := mon.record_maintenance(&dev, health.MaintenanceEventInput{
				kind:              .calibration
				actor:             security.Principal{
					subject:   'tech-01'
					issuer:    'idp.acme.test'
					tenant_id: 'tenant-acme'
				}
				provenance_source: 'field-ops'
				note:              'calibrated using Bearer super_secret_token'
				occurred_at:       t0
			})!
			mut rep := mon.report(&dev, t0)!
			defer {
				rep.destroy()
			}
			mut ev := rep.maintenance_at(0)!
			defer {
				ev.destroy()
			}
			bool_out = was_red && ev.was_redacted()
			bool_sec = ev.note().contains('super_secret_token')
			text_out = '${ev.actor_subject()}|${ev.provenance_source()}'
			int_out = i64(rep.maintenance_count())
		}
		'health_overflow_reject_new' {
			mut mon := health.new_health_monitor(health.HealthConfig{
				tenant_id:                  'tenant-acme'
				max_devices:                4
				max_diagnostics_per_device: 2
				max_maintenance_events:     2
				max_identifier_bytes:       64
				max_detail_bytes:           128
				overflow:                   .reject_new
				redactor:                   red_ref
			})!
			defer {
				mon.destroy()
			}
			mut dev := make_health_drift_device_id('tenant-acme', 'pump-01')!
			defer {
				dev.destroy()
			}
			_ = mon.record_diagnostic(&dev, health.DiagnosticInput{
				code:        'D1'
				source_id:   's1'
				severity:    .info
				detail:      'one'
				observed_at: t0
				quality:     quality.valid()
			})!
			_ = mon.record_diagnostic(&dev, health.DiagnosticInput{
				code:        'D2'
				source_id:   's1'
				severity:    .info
				detail:      'two'
				observed_at: t0
				quality:     quality.valid()
			})!
			if _ := mon.record_diagnostic(&dev, health.DiagnosticInput{
				code:        'D3'
				source_id:   's1'
				severity:    .info
				detail:      'three'
				observed_at: t0
				quality:     quality.valid()
			})
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut rep := mon.report(&dev, t0)!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.diagnostic_count())
		}
		'health_remove_device_reclaims' {
			mut mon := health.new_health_monitor(health.HealthConfig{
				tenant_id:                  'tenant-acme'
				max_devices:                1
				max_diagnostics_per_device: 2
				max_maintenance_events:     2
				max_identifier_bytes:       64
				max_detail_bytes:           128
				overflow:                   .reject_new
				redactor:                   red_ref
			})!
			defer {
				mon.destroy()
			}
			mut dev1 := make_health_drift_device_id('tenant-acme', 'pump-01')!
			defer {
				dev1.destroy()
			}
			mut dev2 := make_health_drift_device_id('tenant-acme', 'pump-02')!
			defer {
				dev2.destroy()
			}
			st := iot.new_device_status(iot.DeviceStatusConfig{
				connectivity:    .online
				quality:         quality.valid()
				observed_at:     t0
				max_age:         30 * time.second
				status_revision: 1
			})!
			mon.record_status(&dev1, st)!
			mon.remove_device(&dev1)!
			mon.record_status(&dev2, st)!
			h := mon.evaluate(&dev2, t0)!
			status = health_state_str(h.state)
		}
		'health_cross_tenant_denied' {
			mut mon := health.new_health_monitor(health.HealthConfig{
				tenant_id:                  'tenant-acme'
				max_devices:                4
				max_diagnostics_per_device: 2
				max_maintenance_events:     2
				max_identifier_bytes:       64
				max_detail_bytes:           128
				overflow:                   .reject_new
				redactor:                   red_ref
			})!
			defer {
				mon.destroy()
			}
			mut foreign := make_health_drift_device_id('tenant-other', 'pump-99')!
			defer {
				foreign.destroy()
			}
			if _ := mon.evaluate(&foreign, t0) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'health_missing_redactor' {
			if mut mon := health.new_health_monitor(health.HealthConfig{
				tenant_id:                  'tenant-acme'
				max_devices:                4
				max_diagnostics_per_device: 2
				max_maintenance_events:     2
				max_identifier_bytes:       64
				max_detail_bytes:           128
				overflow:                   .reject_new
				redactor:                   observe.RedactorRef{}
			})
			{
				mon.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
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

fn test_iot_health_contract() ! {
	cases := [
		'nominal-fresh-status-evaluates-healthy',
		'expired-status-evaluates-stale-never-healthy',
		'unknown-or-absent-status-evaluates-unknown',
		'critical-diagnostic-escalates-to-faulty',
		'diagnostic-sensitive-detail-is-redacted-in-report',
		'maintenance-event-redacts-retained-note-and-provenance',
		'history-overflow-reject-new-fails-atomically',
		'remove-device-reclaims-bounded-capacity',
		'cross-tenant-device-rejected',
		'missing-redactor-config-rejected',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'iot-health'
		test:     'tools.drift.tests.iot_health_drift_test#test_iot_health_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_iot_health_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
