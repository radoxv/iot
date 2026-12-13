module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import flow
import iot
import iot.gateway
import observations.provenance
import observations.quality
import observe
import security
import security.capabilities
import security.identity
import security.primitives
import time
import x.json2

struct GwDriftAdapterState {
mut:
	calls        int
	use_out_qual bool
	out_qual     quality.Quality
}

fn gw_drift_normalize(self voidptr, raw &gateway.IngressEnvelope, max_payload_bytes int) !gateway.NormalizedPayload {
	_ = max_payload_bytes
	mut st := unsafe { &GwDriftAdapterState(self) }
	st.calls++
	q := if st.use_out_qual { st.out_qual } else { raw.quality }
	return gateway.new_normalized_payload(raw.topic, raw.payload, raw.observed_at, q)
}

fn make_gw_drift_identity_into(tenant_id string, device_key string, mut out_ident identity.Identity) ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	clk := observe.manual_clock_ref(mc)!
	mut key_bytes := [u8(`k`), `e`, `y`, `-`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`,
		`a`, `b`, `c`, `d`, `e`, `f`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`, `b`]
	mut hmac_key := primitives.new_key(primitives.KeyConfig{
		key_id:      'idp-k1'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, key_bytes)!
	unsafe { key_bytes.free() }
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
	mut issuers := []string{cap: 1}
	unsafe { issuers.flags.set(.noslices) }
	issuers << 'idp.acme.test'.clone()
	mut algs := []identity.TokenAlg{cap: 1}
	unsafe { algs.flags.set(.noslices) }
	algs << identity.TokenAlg.hs256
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
	unsafe {
		issuers.free()
		algs.free()
	}
	mut claims := verifier.verify_hs256(tok, 'idp.acme.test', &hmac_key, 'n-01')!
	unsafe { tok.free() }
	out_ident = claims.to_identity()!
	claims.destroy()
	verifier.destroy()
	hmac_key.destroy()
	mc.destroy()
}

fn make_gw_drift_principal(tenant_id string, subject string) !security.Principal {
	mut roles := []string{cap: 1}
	unsafe { roles.flags.set(.noslices) }
	roles << 'admin'.clone()
	defer {
		unsafe { roles.free() }
	}
	return security.new_owned_principal(subject, 'idp.acme.test', tenant_id, roles)
}

fn outcome_str(o gateway.IngressOutcome) string {
	return match o {
		.unset { 'unset' }
		.routed { 'routed' }
		.routed_evicted_oldest { 'routed_evicted_oldest' }
		.dropped_backpressure { 'dropped_backpressure' }
	}
}

fn trust_str(t iot.IdentityTrust) string {
	return match t {
		.unset { 'unset' }
		.unverified_discovery_hint { 'unverified_discovery_hint' }
		.authenticated_credential { 'authenticated_credential' }
		.attested_hardware { 'attested_hardware' }
	}
}

fn quality_status_str(s quality.Status) string {
	return match s {
		.unset { 'unset' }
		.valid { 'valid' }
		.uncertain { 'uncertain' }
		.stale { 'stale' }
		.unknown { 'unknown' }
		.bad { 'bad' }
	}
}

fn setup_drift_gateway(bp flow.BackpressurePolicy, max_inflight int, max_payload int, mut cap_reg capabilities.CapabilityRegistry, actor security.Principal, tok capabilities.CapabilityToken, mut ast GwDriftAdapterState) !gateway.Gateway {
	mut gw := gateway.new_gateway(gateway.GatewayConfig{
		gateway_id:        'gw-drift'
		max_routes:        4
		max_adapters:      2
		max_inflight:      max_inflight
		max_payload_bytes: max_payload
		backpressure:      bp
	}, mut cap_reg)!
	mut ok := false
	defer {
		if !ok {
			gw.destroy()
		}
	}
	gw.register_adapter(gateway.ProtocolAdapterRef{
		self:         voidptr(ast)
		name:         'mqtt-norm'
		protocol:     'mqtt'
		normalize_fn: gw_drift_normalize
	})!
	mut schemes := []string{cap: 1}
	unsafe { schemes.flags.set(.noslices) }
	schemes << 'mqtts'.clone()
	defer {
		unsafe { schemes.free() }
	}
	gw.add_route(actor, tok, gateway.RouteSpec{
		route_id:        'r-1'
		tenant_id:       'tenant-acme'
		topic_prefix:    'sensors/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://broker.acme.test:8883/v1'
		allowed_schemes: schemes
		policy:          gateway.RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .allow_degraded
			max_payload_bytes: max_payload
		}
	})!
	ok = true
	return gw
}

fn run_iot_gateway_case(mut dctx drift_v.DriftContext, case_id string) ! {
	op := dctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut text_out := ''
	mut int_out := i64(0)
	mut bool_out := false
	observed_writes := []string{}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     64
		max_delegation_depth: 4
		clock:                clk
	})!
	defer {
		cap_reg.destroy()
	}
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut actor := make_gw_drift_principal('tenant-acme', 'op-1')!
	defer {
		actor.destroy()
	}
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/gateway/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          gateway.right_write
		expires_at_unix: 1700003600
	})!
	mut ident := identity.Identity{}
	make_gw_drift_identity_into('tenant-acme', 'pump-01', mut ident)!
	defer {
		ident.destroy()
	}
	mut auth_id := iot.device_id_from_identity(&ident)!
	defer {
		auth_id.destroy()
	}
	mut payload := [u8(`o`), `k`]
	defer {
		unsafe { payload.free() }
	}

	match op {
		'gateway_route_and_receive' {
			mut ast := GwDriftAdapterState{}
			mut gw := setup_drift_gateway(.fail_fast, 4, 64, mut cap_reg, actor, tok, mut
				ast)!
			defer {
				gw.destroy()
			}
			env := gateway.IngressEnvelope{
				device_id:   auth_id
				protocol:    'mqtt'
				topic:       'sensors/pump-01/temp'
				payload:     payload
				observed_at: t0
				quality:     quality.valid()
			}
			out := gw.ingest(mut ctx, &env)!
			status = outcome_str(out)
			mut msg, got := gw.try_receive()!
			assert got
			defer {
				msg.destroy()
			}
			text_out = '${msg.tenant_id()}|${msg.device_key()}|${trust_str(msg.device_trust())}|${msg.destination_uri()}'
			int_out = i64(msg.sequence())
			bool_out = gateway.implements_network_listener()
		}
		'gateway_unlisted_route' {
			mut ast := GwDriftAdapterState{}
			mut gw := setup_drift_gateway(.fail_fast, 4, 64, mut cap_reg, actor, tok, mut
				ast)!
			defer {
				gw.destroy()
			}
			env := gateway.IngressEnvelope{
				device_id:   auth_id
				protocol:    'mqtt'
				topic:       'unlisted/topic'
				payload:     payload
				observed_at: t0
				quality:     quality.valid()
			}
			if _ := gw.ingest(mut ctx, &env) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(gw.stats().inflight)
		}
		'gateway_discovery_hint_denied' {
			mut ast := GwDriftAdapterState{}
			mut gw := setup_drift_gateway(.fail_fast, 4, 64, mut cap_reg, actor, tok, mut
				ast)!
			defer {
				gw.destroy()
			}
			mut hint_id := iot.new_discovery_hint('tenant-acme', 'hint-01', 'mdns')!
			defer {
				hint_id.destroy()
			}
			env := gateway.IngressEnvelope{
				device_id:   hint_id
				protocol:    'mqtt'
				topic:       'sensors/hint-01/temp'
				payload:     payload
				observed_at: t0
				quality:     quality.valid()
			}
			if _ := gw.ingest(mut ctx, &env) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(gw.stats().inflight)
		}
		'gateway_quality_upgrade_rejected' {
			mut ast := GwDriftAdapterState{
				use_out_qual: true
				out_qual:     quality.valid()
			}
			mut gw := setup_drift_gateway(.fail_fast, 4, 64, mut cap_reg, actor, tok, mut
				ast)!
			defer {
				gw.destroy()
			}
			in_q := quality.uncertain(.uncalibrated)!.with_flags(quality.flag_clamped)!
			env := gateway.IngressEnvelope{
				device_id:   auth_id
				protocol:    'mqtt'
				topic:       'sensors/pump-01/temp'
				payload:     payload
				observed_at: t0
				quality:     in_q
			}
			if _ := gw.ingest(mut ctx, &env) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(gw.stats().inflight)
		}
		'gateway_quality_degrade_allowed' {
			mut ast := GwDriftAdapterState{
				use_out_qual: true
				out_qual:     quality.uncertain(.uncalibrated)!.with_flags(quality.flag_clamped)!
			}
			mut gw := setup_drift_gateway(.fail_fast, 4, 64, mut cap_reg, actor, tok, mut
				ast)!
			defer {
				gw.destroy()
			}
			in_q := quality.valid_with_flags(quality.flag_clamped)!
			env := gateway.IngressEnvelope{
				device_id:   auth_id
				protocol:    'mqtt'
				topic:       'sensors/pump-01/temp'
				payload:     payload
				observed_at: t0
				quality:     in_q
			}
			_ = gw.ingest(mut ctx, &env)!
			mut msg, got := gw.try_receive()!
			assert got
			defer {
				msg.destroy()
			}
			status = quality_status_str(msg.quality().status())
		}
		'gateway_backpressure_error_full' {
			mut ast := GwDriftAdapterState{}
			mut gw := setup_drift_gateway(.fail_fast, 1, 64, mut cap_reg, actor, tok, mut
				ast)!
			defer {
				gw.destroy()
			}
			env1 := gateway.IngressEnvelope{
				device_id:   auth_id
				protocol:    'mqtt'
				topic:       'sensors/1'
				payload:     payload
				observed_at: t0
				quality:     quality.valid()
			}
			env2 := gateway.IngressEnvelope{
				device_id:   auth_id
				protocol:    'mqtt'
				topic:       'sensors/2'
				payload:     payload
				observed_at: t0
				quality:     quality.valid()
			}
			_ = gw.ingest(mut ctx, &env1)!
			if _ := gw.ingest(mut ctx, &env2) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(gw.stats().inflight)
		}
		'gateway_backpressure_drop_newest' {
			mut ast := GwDriftAdapterState{}
			mut gw := setup_drift_gateway(.drop_newest, 1, 64, mut cap_reg, actor, tok, mut
				ast)!
			defer {
				gw.destroy()
			}
			env1 := gateway.IngressEnvelope{
				device_id:   auth_id
				protocol:    'mqtt'
				topic:       'sensors/1'
				payload:     payload
				observed_at: t0
				quality:     quality.valid()
			}
			env2 := gateway.IngressEnvelope{
				device_id:   auth_id
				protocol:    'mqtt'
				topic:       'sensors/2'
				payload:     payload
				observed_at: t0
				quality:     quality.valid()
			}
			_ = gw.ingest(mut ctx, &env1)!
			out := gw.ingest(mut ctx, &env2)!
			status = outcome_str(out)
			int_out = i64(gw.stats().inflight)
		}
		'gateway_backpressure_drop_oldest' {
			mut ast := GwDriftAdapterState{}
			mut gw := setup_drift_gateway(.drop_oldest, 1, 64, mut cap_reg, actor, tok, mut
				ast)!
			defer {
				gw.destroy()
			}
			env1 := gateway.IngressEnvelope{
				device_id:   auth_id
				protocol:    'mqtt'
				topic:       'sensors/1'
				payload:     payload
				observed_at: t0
				quality:     quality.valid()
			}
			env2 := gateway.IngressEnvelope{
				device_id:   auth_id
				protocol:    'mqtt'
				topic:       'sensors/2'
				payload:     payload
				observed_at: t0
				quality:     quality.valid()
			}
			_ = gw.ingest(mut ctx, &env1)!
			out := gw.ingest(mut ctx, &env2)!
			status = outcome_str(out)
			int_out = i64(gw.stats().inflight)
		}
		'gateway_oversized_payload' {
			mut ast := GwDriftAdapterState{}
			mut gw := setup_drift_gateway(.fail_fast, 4, 4, mut cap_reg, actor, tok, mut
				ast)!
			defer {
				gw.destroy()
			}
			mut big := [u8(1), 2, 3, 4, 5]
			defer {
				unsafe { big.free() }
			}
			env := gateway.IngressEnvelope{
				device_id:   auth_id
				protocol:    'mqtt'
				topic:       'sensors/1'
				payload:     big
				observed_at: t0
				quality:     quality.valid()
			}
			if _ := gw.ingest(mut ctx, &env) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(ast.calls)
		}
		'gateway_invalid_route_uri' {
			mut ast := GwDriftAdapterState{}
			mut gw := setup_drift_gateway(.fail_fast, 4, 64, mut cap_reg, actor, tok, mut
				ast)!
			defer {
				gw.destroy()
			}
			mut schemes := []string{cap: 1}
			unsafe { schemes.flags.set(.noslices) }
			schemes << 'mqtts'.clone()
			defer {
				unsafe { schemes.free() }
			}
			if _ := gw.add_route(actor, tok, gateway.RouteSpec{
				route_id:        'r-bad'
				tenant_id:       'tenant-acme'
				topic_prefix:    'bad/'
				protocol:        'mqtt'
				destination_uri: 'http://bad.example.test'
				allowed_schemes: schemes
				policy:          gateway.RoutePolicy{
					identity_policy:   .authenticated_only
					min_usability:     .valid_only
					max_payload_bytes: 64
				}
			}) {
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
	obs_map['text_output'] = json2.Any(text_out)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
		}
	}
	dctx.check_projection(case_id, obs)!
	if !dctx.in_mutation {
		payload_json := json2.decode[json2.Any](obs)!
		dctx.record_observation_with_writes(case_id, payload_json, observed_writes)
	}
}

fn test_iot_gateway_contract() ! {
	cases := [
		'authorized-route-stamps-identity-and-delivers',
		'unlisted-route-denied-atomically',
		'discovery-hint-rejected-under-authenticated-only',
		'adapter-quality-upgrade-or-flag-strip-forbidden',
		'adapter-conservative-degradation-allowed',
		'backpressure-error-when-full',
		'backpressure-drop-newest-reports-dropped',
		'backpressure-drop-oldest-evicts-cleanly',
		'oversized-payload-rejected-before-adapter',
		'route-destination-invalid-uri-rejected',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'iot-gateway'
		test:     'tools.drift.tests.iot_gateway_drift_test#test_iot_gateway_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for case_id in ctx.cases {
			run_iot_gateway_case(mut ctx, case_id)!
		}
	})!
	assert outcome == 'passed'
}
