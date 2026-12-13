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
import sync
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

struct GwTsanGate {
mut:
	mtx         sync.Mutex
	ready       int
	go          bool
	stop        bool
	progress    int
	closed_seen int
	failed      bool
}

fn (mut g GwTsanGate) mark_ready_and_wait() {
	g.mtx.lock()
	g.ready++
	g.mtx.unlock()
	for {
		g.mtx.lock()
		start := g.go || g.stop
		g.mtx.unlock()
		if start {
			return
		}
		time.sleep(1 * time.millisecond)
	}
}

fn (mut g GwTsanGate) wait_all_ready_and_go(expected int, timeout time.Duration) bool {
	sw := time.new_stopwatch()
	for {
		g.mtx.lock()
		if g.ready >= expected {
			g.go = true
			g.mtx.unlock()
			return true
		}
		if g.failed || sw.elapsed() >= timeout {
			g.go = true
			g.stop = true
			g.mtx.unlock()
			return false
		}
		g.mtx.unlock()
		time.sleep(1 * time.millisecond)
	}
}

fn (mut g GwTsanGate) mark_progress() {
	g.mtx.lock()
	g.progress++
	g.mtx.unlock()
}

fn (mut g GwTsanGate) wait_progress(target int, timeout time.Duration) bool {
	sw := time.new_stopwatch()
	for {
		g.mtx.lock()
		if g.progress >= target {
			g.mtx.unlock()
			return true
		}
		if g.failed || sw.elapsed() >= timeout {
			g.mtx.unlock()
			return false
		}
		g.mtx.unlock()
		time.sleep(1 * time.millisecond)
	}
}

fn (mut g GwTsanGate) mark_closed_seen() {
	g.mtx.lock()
	g.closed_seen++
	g.mtx.unlock()
}

fn (mut g GwTsanGate) wait_closed_seen(timeout time.Duration) bool {
	sw := time.new_stopwatch()
	for {
		g.mtx.lock()
		if g.closed_seen > 0 {
			g.mtx.unlock()
			return true
		}
		if g.failed || sw.elapsed() >= timeout {
			g.mtx.unlock()
			return false
		}
		g.mtx.unlock()
		time.sleep(1 * time.millisecond)
	}
}

fn (mut g GwTsanGate) mark_failed() {
	g.mtx.lock()
	g.failed = true
	g.mtx.unlock()
}

fn (mut g GwTsanGate) is_stopped() bool {
	g.mtx.lock()
	s := g.stop
	g.mtx.unlock()
	return s
}

fn (mut g GwTsanGate) signal_stop() {
	g.mtx.lock()
	g.go = true
	g.stop = true
	g.mtx.unlock()
}

struct SyncAdapterState {
mut:
	mtx   sync.Mutex
	calls int
}

fn (mut s SyncAdapterState) call_count() int {
	s.mtx.lock()
	c := s.calls
	s.mtx.unlock()
	return c
}

fn sync_adapter_normalize(self voidptr, raw &IngressEnvelope, max_payload_bytes int) !NormalizedPayload {
	mut st := unsafe { &SyncAdapterState(self) }
	st.mtx.lock()
	st.calls++
	st.mtx.unlock()
	if raw.payload.len > max_payload_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'payload too large')
	}
	return new_normalized_payload(raw.topic, raw.payload, raw.observed_at, raw.quality)
}

struct GwIngestWorkerArgs {
mut:
	gate           &GwTsanGate
	gw             &Gateway
	dev_id         &iot.DeviceId
	topic          string
	obs_at         provenance.SampleTime
	iters          int
	sent           int
	unexpected_err int
}

fn gw_ingest_worker(args &GwIngestWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut pay := [u8(`t`), `s`, `a`, `n`]
	defer {
		unsafe { pay.free() }
	}
	env := IngressEnvelope{
		device_id:   *a.dev_id
		protocol:    'mqtt'
		topic:       a.topic
		payload:     pay
		observed_at: a.obs_at
		quality:     quality.valid()
	}
	a.gate.mark_ready_and_wait()
	for i := 0; i < a.iters; i++ {
		if out := a.gw.ingest(mut ctx, &env) {
			if out == .routed || out == .routed_evicted_oldest {
				a.sent++
			}
		} else {
			a.unexpected_err = errors.code_of(err)
			errors.destroy_error(err)
			a.gate.mark_failed()
			return
		}
	}
}

struct GwRecvWorkerArgs {
mut:
	gate           &GwTsanGate
	gw             &Gateway
	received       int
	polls          int
	saw_closed     bool
	unexpected_err int
}

fn gw_recv_worker(args &GwRecvWorkerArgs) {
	mut a := unsafe { args }
	a.gate.mark_ready_and_wait()
	for !a.gate.is_stopped() {
		if mut msg, ok := a.gw.try_receive() {
			if ok {
				msg.destroy()
				a.received++
				a.gate.mark_progress()
			}
			a.polls++
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == err_closed {
				a.saw_closed = true
				a.gate.mark_closed_seen()
			} else {
				a.unexpected_err = code
				a.gate.mark_failed()
				return
			}
		}
		_ = a.gw.stats()
	}
}

struct GwRouteWorkerArgs {
mut:
	gate           &GwTsanGate
	gw             &Gateway
	actor          security.Principal
	tok            capabilities.CapabilityToken
	schemes        []string
	iters          int
	cycles         int
	unexpected_err int
}

fn gw_route_worker(args &GwRouteWorkerArgs) {
	mut a := unsafe { args }
	spec := RouteSpec{
		route_id:        'aux-route'
		tenant_id:       'tenant-acme'
		topic_prefix:    'aux/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://aux.acme.test:8883/v1'
		allowed_schemes: a.schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .allow_degraded
			max_payload_bytes: 64
		}
	}
	a.gate.mark_ready_and_wait()
	for i := 0; i < a.iters; i++ {
		a.gw.add_route(a.actor, a.tok, spec) or {
			a.unexpected_err = errors.code_of(err)
			errors.destroy_error(err)
			a.gate.mark_failed()
			return
		}
		_ = a.gw.route_count()
		a.gw.remove_route(a.actor, a.tok, 'aux-route') or {
			a.unexpected_err = errors.code_of(err)
			errors.destroy_error(err)
			a.gate.mark_failed()
			return
		}
		a.cycles++
	}
}

fn test_concurrent_gateway_ingest_receive_routes_and_stats_tsan() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!,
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
	// Allocate callback backing fixture before Gateway so LIFO teardown destroys Gateway first.
	mut adapter_st := &SyncAdapterState{}
	adapter_st.mtx.init()
	defer {
		adapter_st.mtx.destroy()
		unsafe { free(adapter_st) }
	}
	gw_val := new_gateway(GatewayConfig{
		gateway_id:        'gw-tsan'
		max_routes:        8
		max_adapters:      2
		max_inflight:      6
		max_payload_bytes: 64
		backpressure:      .drop_oldest
	}, mut cap_reg)!
	mut gw := &Gateway{}
	unsafe {
		*gw = gw_val
	}
	defer {
		gw.destroy()
		unsafe { free(gw) }
	}

	gw.register_adapter(ProtocolAdapterRef{
		self:         voidptr(adapter_st)
		name:         'sync-mqtt'
		protocol:     'mqtt'
		normalize_fn: sync_adapter_normalize
	})!

	mut actor := make_test_principal('tenant-acme', 'gw-op')!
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
		route_id:        'r-sensors'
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

	mut id1 := identity.Identity{}
	make_test_identity_into('tenant-acme', 'dev-gw-1', mut id1)!
	mut dev1 := iot.device_id_from_identity(&id1)!
	id1.destroy()
	defer {
		dev1.destroy()
	}
	mut id2 := identity.Identity{}
	make_test_identity_into('tenant-acme', 'dev-gw-2', mut id2)!
	mut dev2 := iot.device_id_from_identity(&id2)!
	id2.destroy()
	defer {
		dev2.destroy()
	}

	mut gate := &GwTsanGate{}
	gate.mtx.init()
	defer {
		gate.mtx.destroy()
		unsafe { free(gate) }
	}
	mut w_p1 := &GwIngestWorkerArgs{
		gate:   gate
		gw:     gw
		dev_id: &dev1
		topic:  'sensors/p1'
		obs_at: t0
		iters:  25
	}
	mut w_p2 := &GwIngestWorkerArgs{
		gate:   gate
		gw:     gw
		dev_id: &dev2
		topic:  'sensors/p2'
		obs_at: t0
		iters:  25
	}
	mut w_cons := &GwRecvWorkerArgs{
		gate: gate
		gw:   gw
	}
	mut w_route := &GwRouteWorkerArgs{
		gate:    gate
		gw:      gw
		actor:   actor
		tok:     tok
		schemes: schemes
		iters:   12
	}
	defer {
		unsafe {
			free(w_p1)
			free(w_p2)
			free(w_cons)
			free(w_route)
		}
	}

	mut p1_joined := false
	mut p2_joined := false
	mut route_joined := false
	mut cons_joined := false
	t_p1 := spawn gw_ingest_worker(w_p1)
	t_p2 := spawn gw_ingest_worker(w_p2)
	t_route := spawn gw_route_worker(w_route)
	t_cons := spawn gw_recv_worker(w_cons)
	defer {
		gate.signal_stop()
		if !p1_joined {
			t_p1.wait()
		}
		if !p2_joined {
			t_p2.wait()
		}
		if !route_joined {
			t_route.wait()
		}
		if !cons_joined {
			t_cons.wait()
		}
	}

	if !gate.wait_all_ready_and_go(4, 5 * time.second) {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'gateway tsan workers failed to become ready')
	}
	// Concurrently register a second protocol adapter while ingest/route workers contend on st.mtx.
	gw.register_adapter(ProtocolAdapterRef{
		self:         voidptr(adapter_st)
		name:         'sync-coap'
		protocol:     'coap'
		normalize_fn: sync_adapter_normalize
	})!
	t_p1.wait()
	p1_joined = true
	t_p2.wait()
	p2_joined = true
	t_route.wait()
	route_joined = true

	// Require at least one non-empty message receipt before closing.
	recv_ack := gate.wait_progress(1, 5 * time.second)
	st := gw.stats()

	gw.close()
	closed_ack := gate.wait_closed_seen(5 * time.second)
	gate.signal_stop()
	t_cons.wait()
	cons_joined = true

	assert recv_ack
	assert closed_ack
	assert st.accepted == 50
	assert st.rejected_unauthorized == 0
	assert st.rejected_quality == 0
	assert adapter_st.call_count() == 50
	assert w_p1.unexpected_err == 0
	assert w_p1.sent == 25
	assert w_p2.unexpected_err == 0
	assert w_p2.sent == 25
	assert w_route.unexpected_err == 0
	assert w_route.cycles == 12
	assert w_cons.unexpected_err == 0
	assert w_cons.received > 0
	assert w_cons.polls > 0
	assert w_cons.saw_closed
	assert gw.route_count() == 1
}
