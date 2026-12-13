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

struct TestAdapterState {
mut:
	calls        int
	force_fail   bool
	out_quality  quality.Quality
	use_out_qual bool
	out_topic    string
	out_payload  []u8
}

fn stub_adapter_normalize(self voidptr, raw &IngressEnvelope, max_payload_bytes int) !NormalizedPayload {
	mut st := unsafe { &TestAdapterState(self) }
	st.calls++
	if st.force_fail {
		return errors.new_literal(err_adapter_failed, .unavailable, 'adapter forced failure')
	}
	if raw.payload.len > max_payload_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'payload too large in adapter')
	}
	q := if st.use_out_qual { st.out_quality } else { raw.quality }
	topic := if st.out_topic != '' { st.out_topic } else { raw.topic }
	payload := if st.out_payload.len > 0 { st.out_payload } else { raw.payload }
	return new_normalized_payload(topic, payload, raw.observed_at, q)
}

fn make_test_identity_into(tenant_id string, device_key string, mut out_ident identity.Identity) ! {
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

fn make_test_principal(tenant_id string, subject string) !security.Principal {
	mut roles := []string{cap: 1}
	unsafe { roles.flags.set(.noslices) }
	roles << 'admin'.clone()
	defer {
		unsafe { roles.free() }
	}
	return security.new_owned_principal(subject, 'idp.acme.test', tenant_id, roles)
}

fn make_test_cap_reg(clk observe.ClockRef) !capabilities.CapabilityRegistry {
	return capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     64
		max_delegation_depth: 4
		clock:                clk
	})
}

fn make_schemes() []string {
	mut schemes := []string{cap: 1}
	unsafe { schemes.flags.set(.noslices) }
	schemes << 'mqtts'.clone()
	return schemes
}

fn test_scope_and_validation() ! {
	assert !implements_network_listener()
	s := scope_for_tenant('tenant-acme')!
	assert s == '/iot/gateway/tenant-acme'
	unsafe { s.free() }

	for bad in ['', 'a/b', 'a b', 'a\nb', 'a..b'] {
		if res := scope_for_tenant(bad) {
			unsafe { res.free() }
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_input
			errors.destroy_error(err)
		}
	}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	mut payload := [u8(1), 2, 3]
	defer {
		unsafe { payload.free() }
	}
	mut np := new_normalized_payload('sensors/temp', payload, t0, quality.valid())!
	np.destroy()
	np.destroy()

	if mut bad_np := new_normalized_payload('', payload, t0, quality.valid()) {
		bad_np.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
}

fn test_route_auth_and_ingest_delivery() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_test_cap_reg(clk)!
	defer {
		cap_reg.destroy()
	}
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}

	mut gw := new_gateway(GatewayConfig{
		gateway_id:        'gw-1'
		max_routes:        4
		max_adapters:      2
		max_inflight:      4
		max_payload_bytes: 64
		backpressure:      .fail_fast
	}, mut cap_reg)!
	defer {
		gw.destroy()
	}

	mut adapter_st := TestAdapterState{}
	gw.register_adapter(ProtocolAdapterRef{
		self:         voidptr(&adapter_st)
		name:         'mqtt-norm'
		protocol:     'mqtt'
		normalize_fn: stub_adapter_normalize
	})!

	// Duplicate adapter rejected.
	if _ := gw.register_adapter(ProtocolAdapterRef{
		self:         voidptr(&adapter_st)
		name:         'mqtt-norm-2'
		protocol:     'mqtt'
		normalize_fn: stub_adapter_normalize
	}) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	mut actor := make_test_principal('tenant-acme', 'op-1')!
	defer {
		actor.destroy()
	}
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/gateway/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          right_write
		expires_at_unix: 1700003600
	})!
	mut schemes := make_schemes()
	defer {
		unsafe { schemes.free() }
	}

	// Invalid URI rejected.
	if _ := gw.add_route(actor, tok, RouteSpec{
		route_id:        'r-bad'
		tenant_id:       'tenant-acme'
		topic_prefix:    'sensors/'
		protocol:        'mqtt'
		destination_uri: 'http://insecure.example.test'
		allowed_schemes: schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .allow_degraded
			max_payload_bytes: 64
		}
	}) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Cross-tenant actor rejected.
	mut other_actor := make_test_principal('tenant-other', 'op-2')!
	defer {
		other_actor.destroy()
	}
	if _ := gw.add_route(other_actor, tok, RouteSpec{
		route_id:        'r-1'
		tenant_id:       'tenant-acme'
		topic_prefix:    'sensors/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://broker.acme.test:8883/v1'
		allowed_schemes: schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .allow_degraded
			max_payload_bytes: 64
		}
	}) {
		assert false
	} else {
		assert errors.code_of(err) == err_unauthorized
		errors.destroy_error(err)
	}

	gw.add_route(actor, tok, RouteSpec{
		route_id:        'r-1'
		tenant_id:       'tenant-acme'
		topic_prefix:    'sensors/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://broker.acme.test:8883/v1'
		allowed_schemes: schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .allow_degraded
			max_payload_bytes: 64
		}
	})!
	assert gw.route_count() == 1

	mut ident := identity.Identity{}
	make_test_identity_into('tenant-acme', 'pump-01', mut ident)!
	defer {
		ident.destroy()
	}
	mut dev_id := iot.device_id_from_identity(&ident)!
	defer {
		dev_id.destroy()
	}
	mut payload := [u8(`o`), `k`]
	defer {
		unsafe { payload.free() }
	}

	env := IngressEnvelope{
		device_id:   dev_id
		protocol:    'mqtt'
		topic:       'sensors/pump-01/temp'
		payload:     payload
		observed_at: t0
		quality:     quality.valid()
	}
	outcome := gw.ingest(mut ctx, &env)!
	assert outcome == .routed

	mut msg, has_msg := gw.try_receive()!
	assert has_msg
	defer {
		msg.destroy()
	}
	assert msg.is_valid()
	assert msg.route_id() == 'r-1'
	assert msg.destination_uri() == 'mqtts://broker.acme.test:8883/v1'
	assert msg.tenant_id() == 'tenant-acme'
	assert msg.device_key() == 'pump-01'
	assert msg.device_trust() == .authenticated_credential
	mut cloned_id := msg.device_id_clone()
	assert cloned_id.equals(&dev_id)
	cloned_id.destroy()
	assert msg.topic() == 'sensors/pump-01/temp'
	assert msg.payload_view() == payload
	assert msg.sequence() == 1

	_, empty := gw.try_receive()!
	assert !empty

	// Remove route cleanly.
	gw.remove_route(actor, tok, 'r-1')!
	assert gw.route_count() == 0
}

fn test_security_quality_and_budget_gates() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_test_cap_reg(clk)!
	defer {
		cap_reg.destroy()
	}
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}

	mut gw := new_gateway(GatewayConfig{
		gateway_id:        'gw-sec'
		max_routes:        4
		max_adapters:      2
		max_inflight:      4
		max_payload_bytes: 8
		backpressure:      .fail_fast
	}, mut cap_reg)!
	defer {
		gw.destroy()
	}

	mut adapter_st := TestAdapterState{}
	gw.register_adapter(ProtocolAdapterRef{
		self:         voidptr(&adapter_st)
		name:         'mqtt-norm'
		protocol:     'mqtt'
		normalize_fn: stub_adapter_normalize
	})!

	mut actor := make_test_principal('tenant-acme', 'op-1')!
	defer {
		actor.destroy()
	}
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/gateway/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          right_write
		expires_at_unix: 1700003600
	})!
	mut schemes := make_schemes()
	defer {
		unsafe { schemes.free() }
	}
	gw.add_route(actor, tok, RouteSpec{
		route_id:        'r-auth'
		tenant_id:       'tenant-acme'
		topic_prefix:    'sensors/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://broker.acme.test:8883/v1'
		allowed_schemes: schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .allow_degraded
			max_payload_bytes: 8
		}
	})!

	mut ident := identity.Identity{}
	make_test_identity_into('tenant-acme', 'pump-01', mut ident)!
	defer {
		ident.destroy()
	}
	mut auth_id := iot.device_id_from_identity(&ident)!
	defer {
		auth_id.destroy()
	}
	mut hint_id := iot.new_discovery_hint('tenant-acme', 'hint-01', 'mdns')!
	defer {
		hint_id.destroy()
	}
	mut small := [u8(1), 2]
	defer {
		unsafe { small.free() }
	}
	mut big := [u8(1), 2, 3, 4, 5, 6, 7, 8, 9]
	defer {
		unsafe { big.free() }
	}

	// Oversized payload rejected before adapter.
	env_big := IngressEnvelope{
		device_id:   auth_id
		protocol:    'mqtt'
		topic:       'sensors/a'
		payload:     big
		observed_at: t0
		quality:     quality.valid()
	}
	if _ := gw.ingest(mut ctx, &env_big) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert adapter_st.calls == 0

	// Unlisted route denied.
	env_unlisted := IngressEnvelope{
		device_id:   auth_id
		protocol:    'mqtt'
		topic:       'other/a'
		payload:     small
		observed_at: t0
		quality:     quality.valid()
	}
	if _ := gw.ingest(mut ctx, &env_unlisted) {
		assert false
	} else {
		assert errors.code_of(err) == err_route_denied
		errors.destroy_error(err)
	}

	// Discovery hint rejected under .authenticated_only.
	env_hint := IngressEnvelope{
		device_id:   hint_id
		protocol:    'mqtt'
		topic:       'sensors/a'
		payload:     small
		observed_at: t0
		quality:     quality.valid()
	}
	if _ := gw.ingest(mut ctx, &env_hint) {
		assert false
	} else {
		assert errors.code_of(err) == err_unauthorized
		errors.destroy_error(err)
	}

	// Quality upgrade rejected.
	adapter_st.use_out_qual = true
	adapter_st.out_quality = quality.valid()
	in_stale := quality.stale(.expired)!
	env_stale := IngressEnvelope{
		device_id:   auth_id
		protocol:    'mqtt'
		topic:       'sensors/a'
		payload:     small
		observed_at: t0
		quality:     in_stale
	}
	if _ := gw.ingest(mut ctx, &env_stale) {
		assert false
	} else {
		assert errors.code_of(err) == err_quality_upgrade_forbidden
		errors.destroy_error(err)
	}

	// Flag stripping rejected.
	in_flagged := quality.valid_with_flags(quality.flag_clamped)!
	env_flagged := IngressEnvelope{
		device_id:   auth_id
		protocol:    'mqtt'
		topic:       'sensors/a'
		payload:     small
		observed_at: t0
		quality:     in_flagged
	}
	if _ := gw.ingest(mut ctx, &env_flagged) {
		assert false
	} else {
		assert errors.code_of(err) == err_quality_upgrade_forbidden
		errors.destroy_error(err)
	}

	// Conservative degradation allowed.
	adapter_st.out_quality = quality.uncertain(.uncalibrated)!.with_flags(quality.flag_clamped)!
	res := gw.ingest(mut ctx, &env_flagged)!
	assert res == .routed
	mut m, ok := gw.try_receive()!
	assert ok
	assert m.quality().status() == .uncertain
	assert m.quality().has_flag(quality.flag_clamped)
	m.destroy()
}

fn test_backpressure_policies_and_destroy_drains() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_test_cap_reg(clk)!
	defer {
		cap_reg.destroy()
	}
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut actor := make_test_principal('tenant-acme', 'op-1')!
	defer {
		actor.destroy()
	}
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/gateway/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          right_write
		expires_at_unix: 1700003600
	})!
	mut schemes := make_schemes()
	defer {
		unsafe { schemes.free() }
	}
	mut ident := identity.Identity{}
	make_test_identity_into('tenant-acme', 'pump-01', mut ident)!
	defer {
		ident.destroy()
	}
	mut dev_id := iot.device_id_from_identity(&ident)!
	defer {
		dev_id.destroy()
	}
	mut p1 := [u8(1)]
	mut p2 := [u8(2)]
	defer {
		unsafe {
			p1.free()
			p2.free()
		}
	}

	// 1. drop_newest
	mut gw_dn := new_gateway(GatewayConfig{
		gateway_id:        'gw-dn'
		max_routes:        2
		max_adapters:      2
		max_inflight:      1
		max_payload_bytes: 32
		backpressure:      .drop_newest
	}, mut cap_reg)!
	mut ast1 := TestAdapterState{}
	gw_dn.register_adapter(ProtocolAdapterRef{
		self:         voidptr(&ast1)
		name:         'mqtt'
		protocol:     'mqtt'
		normalize_fn: stub_adapter_normalize
	})!
	gw_dn.add_route(actor, tok, RouteSpec{
		route_id:        'r-1'
		tenant_id:       'tenant-acme'
		topic_prefix:    'sensors/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://broker.acme.test:8883/v1'
		allowed_schemes: schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .valid_only
			max_payload_bytes: 32
		}
	})!
	env1 := IngressEnvelope{
		device_id:   dev_id
		protocol:    'mqtt'
		topic:       'sensors/1'
		payload:     p1
		observed_at: t0
		quality:     quality.valid()
	}
	env2 := IngressEnvelope{
		device_id:   dev_id
		protocol:    'mqtt'
		topic:       'sensors/2'
		payload:     p2
		observed_at: t0
		quality:     quality.valid()
	}
	assert gw_dn.ingest(mut ctx, &env1)! == .routed
	assert gw_dn.ingest(mut ctx, &env2)! == .dropped_backpressure
	assert gw_dn.stats().dropped_backpressure == 1
	// Destroy gw_dn WHILE p1 is still queued in the channel!
	gw_dn.destroy()
	gw_dn.destroy()

	// 2. drop_oldest
	mut gw_do := new_gateway(GatewayConfig{
		gateway_id:        'gw-do'
		max_routes:        2
		max_adapters:      2
		max_inflight:      1
		max_payload_bytes: 32
		backpressure:      .drop_oldest
	}, mut cap_reg)!
	defer {
		gw_do.destroy()
	}
	mut ast2 := TestAdapterState{}
	gw_do.register_adapter(ProtocolAdapterRef{
		self:         voidptr(&ast2)
		name:         'mqtt'
		protocol:     'mqtt'
		normalize_fn: stub_adapter_normalize
	})!
	gw_do.add_route(actor, tok, RouteSpec{
		route_id:        'r-1'
		tenant_id:       'tenant-acme'
		topic_prefix:    'sensors/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://broker.acme.test:8883/v1'
		allowed_schemes: schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .valid_only
			max_payload_bytes: 32
		}
	})!
	assert gw_do.ingest(mut ctx, &env1)! == .routed
	assert gw_do.ingest(mut ctx, &env2)! == .routed_evicted_oldest
	assert gw_do.stats().evicted_oldest == 1
	mut m, ok := gw_do.try_receive()!
	assert ok
	assert m.topic() == 'sensors/2'
	assert m.payload_view() == p2
	m.destroy()
}

fn test_per_tenant_route_id_independence() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_test_cap_reg(clk)!
	defer {
		cap_reg.destroy()
	}
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut actor_a := make_test_principal('tenant-a', 'op-a')!
	defer {
		actor_a.destroy()
	}
	mut actor_b := make_test_principal('tenant-b', 'op-b')!
	defer {
		actor_b.destroy()
	}
	tok_a := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/gateway/tenant-a'
		tenant_id:       'tenant-a'
		rights:          right_write
		expires_at_unix: 1700003600
	})!
	tok_b := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/gateway/tenant-b'
		tenant_id:       'tenant-b'
		rights:          right_write
		expires_at_unix: 1700003600
	})!
	mut schemes := make_schemes()
	defer {
		unsafe { schemes.free() }
	}
	mut gw := new_gateway(GatewayConfig{
		gateway_id:        'gw-multi-tenant'
		max_routes:        4
		max_adapters:      2
		max_inflight:      4
		max_payload_bytes: 64
		backpressure:      .drop_newest
	}, mut cap_reg)!
	defer {
		gw.destroy()
	}
	mut ast := TestAdapterState{}
	gw.register_adapter(ProtocolAdapterRef{
		self:         voidptr(&ast)
		name:         'mqtt'
		protocol:     'mqtt'
		normalize_fn: stub_adapter_normalize
	})!

	// Both tenants can install a route named 'telemetry' independently.
	gw.add_route(actor_a, tok_a, RouteSpec{
		route_id:        'telemetry'
		tenant_id:       'tenant-a'
		topic_prefix:    'sensors/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://a.broker.test:8883/v1'
		allowed_schemes: schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .valid_only
			max_payload_bytes: 64
		}
	})!
	gw.add_route(actor_b, tok_b, RouteSpec{
		route_id:        'telemetry'
		tenant_id:       'tenant-b'
		topic_prefix:    'sensors/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://b.broker.test:8883/v1'
		allowed_schemes: schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .valid_only
			max_payload_bytes: 64
		}
	})!
	assert gw.route_count() == 2

	// Duplicate within the same tenant still fails.
	if _ := gw.add_route(actor_a, tok_a, RouteSpec{
		route_id:        'telemetry'
		tenant_id:       'tenant-a'
		topic_prefix:    'sensors/v2/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://a2.broker.test:8883/v1'
		allowed_schemes: schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .valid_only
			max_payload_bytes: 64
		}
	}) {
		assert false, 'duplicate route_id in same tenant must fail'
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}

	// Removing tenant-a's 'telemetry' leaves tenant-b's 'telemetry' intact and routable.
	gw.remove_route(actor_a, tok_a, 'telemetry')!
	assert gw.route_count() == 1

	mut ident_b := identity.Identity{}
	make_test_identity_into('tenant-b', 'dev-b', mut ident_b)!
	defer {
		ident_b.destroy()
	}
	mut dev_b := iot.device_id_from_identity(&ident_b)!
	defer {
		dev_b.destroy()
	}
	mut p := [u8(42)]
	defer {
		unsafe { p.free() }
	}
	env_b := IngressEnvelope{
		device_id:   dev_b
		protocol:    'mqtt'
		topic:       'sensors/temp'
		payload:     p
		observed_at: t0
		quality:     quality.valid()
	}
	assert gw.ingest(mut ctx, &env_b)! == .routed
	mut msg, ok := gw.try_receive()!
	assert ok
	assert msg.route_id() == 'telemetry'
	assert msg.tenant_id() == 'tenant-b'
	assert msg.destination_uri() == 'mqtts://b.broker.test:8883/v1'
	msg.destroy()

	gw.remove_route(actor_b, tok_b, 'telemetry')!
	assert gw.route_count() == 0
}
