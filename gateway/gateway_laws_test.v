module gateway

import base.clock
import base.context as bctx
import base.errors
import iot
import observations.provenance
import observations.quality
import observe
import security
import security.capabilities
import security.identity
import security.primitives
import time

struct LawAdapterState {
mut:
	out_qual quality.Quality
}

fn law_adapter_normalize(self voidptr, raw &IngressEnvelope, max_payload_bytes int) !NormalizedPayload {
	_ = max_payload_bytes
	st := unsafe { &LawAdapterState(self) }
	return new_normalized_payload(raw.topic, raw.payload, raw.observed_at, st.out_qual)
}

fn make_law_identity_into(tenant_id string, device_key string, mut out_ident identity.Identity) ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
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
	mut claims := verifier.verify_hs256(tok, 'idp.acme.test', &hmac_key, 'n-01')!
	unsafe { tok.free() }
	out_ident = claims.to_identity()!
	claims.destroy()
	verifier.destroy()
	hmac_key.destroy()
	mc.destroy()
}

fn make_law_principal(tenant_id string, subject string) !security.Principal {
	mut roles := []string{cap: 1}
	unsafe { roles.flags.set(.noslices) }
	roles << 'admin'.clone()
	defer {
		unsafe { roles.free() }
	}
	return security.new_owned_principal(subject, 'idp.acme.test', tenant_id, roles)
}

fn test_law_quality_non_upgrade_monotonicity() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     32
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
	mut gw := new_gateway(GatewayConfig{
		gateway_id:        'gw-law-qual'
		max_routes:        4
		max_adapters:      2
		max_inflight:      32
		max_payload_bytes: 64
		backpressure:      .fail_fast
	}, mut cap_reg)!
	defer {
		gw.destroy()
	}

	mut ast := LawAdapterState{
		out_qual: quality.valid()
	}
	gw.register_adapter(ProtocolAdapterRef{
		self:         voidptr(&ast)
		name:         'mqtt'
		protocol:     'mqtt'
		normalize_fn: law_adapter_normalize
	})!

	mut actor := make_law_principal('tenant-acme', 'op-1')!
	defer {
		actor.destroy()
	}
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/gateway/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          right_write
		expires_at_unix: 1700003600
	})!
	mut schemes := []string{cap: 1}
	unsafe { schemes.flags.set(.noslices) }
	schemes << 'mqtts'.clone()
	defer {
		unsafe { schemes.free() }
	}
	gw.add_route(actor, tok, RouteSpec{
		route_id:        'r-1'
		tenant_id:       'tenant-acme'
		topic_prefix:    't/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://broker.acme.test:8883/v1'
		allowed_schemes: schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .allow_degraded
			max_payload_bytes: 64
		}
	})!

	mut ident := identity.Identity{}
	make_law_identity_into('tenant-acme', 'dev-1', mut ident)!
	defer {
		ident.destroy()
	}
	mut dev_id := iot.device_id_from_identity(&ident)!
	defer {
		dev_id.destroy()
	}
	mut payload := [u8(42)]
	defer {
		unsafe { payload.free() }
	}

	mut quals := [
		quality.valid(),
		quality.valid_with_flags(quality.flag_clamped)!,
		quality.uncertain(.uncalibrated)!,
		quality.uncertain(.uncalibrated)!.with_flags(quality.flag_clamped)!,
		quality.stale(.expired)!,
	]
	defer {
		unsafe { quals.free() }
	}
	for q_in in quals {
		for q_out in quals {
			ast.out_qual = q_out
			non_upgrade := q_out.severity() >= q_in.severity()
				&& (q_out.flags() & q_in.flags()) == q_in.flags()
			env := IngressEnvelope{
				device_id:   dev_id
				protocol:    'mqtt'
				topic:       't/x'
				payload:     payload
				observed_at: t0
				quality:     q_in
			}
			if outcome := gw.ingest(mut ctx, &env) {
				assert non_upgrade
				assert outcome == .routed
				mut m, ok := gw.try_receive()!
				assert ok
				m.destroy()
			} else {
				assert !non_upgrade
				assert errors.code_of(err) == err_quality_upgrade_forbidden
				errors.destroy_error(err)
			}
		}
	}
}

fn test_law_longest_prefix_and_tenant_isolation() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     32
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
	mut gw := new_gateway(GatewayConfig{
		gateway_id:        'gw-law-route'
		max_routes:        4
		max_adapters:      2
		max_inflight:      8
		max_payload_bytes: 64
		backpressure:      .fail_fast
	}, mut cap_reg)!
	defer {
		gw.destroy()
	}

	mut ast := LawAdapterState{
		out_qual: quality.valid()
	}
	gw.register_adapter(ProtocolAdapterRef{
		self:         voidptr(&ast)
		name:         'mqtt'
		protocol:     'mqtt'
		normalize_fn: law_adapter_normalize
	})!

	mut actor_a := make_law_principal('tenant-a', 'op-a')!
	defer {
		actor_a.destroy()
	}
	tok_a := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/gateway/tenant-a'
		tenant_id:       'tenant-a'
		rights:          right_write
		expires_at_unix: 1700003600
	})!
	mut schemes := []string{cap: 1}
	unsafe { schemes.flags.set(.noslices) }
	schemes << 'mqtts'.clone()
	defer {
		unsafe { schemes.free() }
	}
	gw.add_route(actor_a, tok_a, RouteSpec{
		route_id:        'r-short'
		tenant_id:       'tenant-a'
		topic_prefix:    'sensors/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://short.acme.test:8883/v1'
		allowed_schemes: schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .valid_only
			max_payload_bytes: 64
		}
	})!
	gw.add_route(actor_a, tok_a, RouteSpec{
		route_id:        'r-long'
		tenant_id:       'tenant-a'
		topic_prefix:    'sensors/critical/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://long.acme.test:8883/v1'
		allowed_schemes: schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .valid_only
			max_payload_bytes: 64
		}
	})!

	mut id_a_raw := identity.Identity{}
	make_law_identity_into('tenant-a', 'dev-a', mut id_a_raw)!
	defer {
		id_a_raw.destroy()
	}
	mut id_a := iot.device_id_from_identity(&id_a_raw)!
	defer {
		id_a.destroy()
	}
	mut id_b_raw := identity.Identity{}
	make_law_identity_into('tenant-b', 'dev-b', mut id_b_raw)!
	defer {
		id_b_raw.destroy()
	}
	mut id_b := iot.device_id_from_identity(&id_b_raw)!
	defer {
		id_b.destroy()
	}
	mut payload := [u8(7)]
	defer {
		unsafe { payload.free() }
	}

	// Longest prefix wins for tenant-a.
	env_crit := IngressEnvelope{
		device_id:   id_a
		protocol:    'mqtt'
		topic:       'sensors/critical/temp'
		payload:     payload
		observed_at: t0
		quality:     quality.valid()
	}
	env_norm := IngressEnvelope{
		device_id:   id_a
		protocol:    'mqtt'
		topic:       'sensors/normal/temp'
		payload:     payload
		observed_at: t0
		quality:     quality.valid()
	}
	assert gw.ingest(mut ctx, &env_crit)! == .routed
	assert gw.ingest(mut ctx, &env_norm)! == .routed

	mut m1, ok1 := gw.try_receive()!
	assert ok1
	assert m1.route_id() == 'r-long'
	assert m1.sequence() == 1
	m1.destroy()

	mut m2, ok2 := gw.try_receive()!
	assert ok2
	assert m2.route_id() == 'r-short'
	assert m2.sequence() == 2
	m2.destroy()

	// Tenant-b cannot route through tenant-a's routes.
	env_b := IngressEnvelope{
		device_id:   id_b
		protocol:    'mqtt'
		topic:       'sensors/critical/temp'
		payload:     payload
		observed_at: t0
		quality:     quality.valid()
	}
	if _ := gw.ingest(mut ctx, &env_b) {
		assert false
	} else {
		assert errors.code_of(err) == err_route_denied
		errors.destroy_error(err)
	}
}
