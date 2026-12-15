module gateway

import base.clock
import base.context as bctx
import base.errors
import flow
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

fn make_test_msg(dev_id &iot.DeviceId, obs_at provenance.SampleTime, seq u64, payload_len int) NormalizedMessage {
	mut pay := []u8{len: payload_len}
	unsafe { pay.flags.set(.noslices) }
	for i := 0; i < payload_len; i++ {
		pay[i] = u8((int(seq) + i) & 0xff)
	}
	return NormalizedMessage{
		route_val:   'r-1'.clone()
		dest_val:    'mqtts://broker.acme.test:8883/v1'.clone()
		dev_id:      dev_id.clone()
		topic_val:   'sensors/temp'.clone()
		payload:     pay
		obs_at:      obs_at
		qual_val:    quality.valid()
		seq_val:     seq
		initialized: true
	}
}

struct RegressClockState {
mut:
	cur u64
}

fn regress_clock_cb(ud voidptr) u64 {
	st := unsafe { &RegressClockState(ud) }
	return st.cur
}

struct TestBatchSinkState {
mut:
	max_per_call int
	force_err    bool
	force_zero   bool
	seqs         []u64
	calls        int
}

fn stub_batch_sink_write(mut ctx bctx.Context, batch &flow.Batch[NormalizedMessage], ud voidptr) !int {
	_ = ctx
	mut st := unsafe { &TestBatchSinkState(ud) }
	st.calls++
	if st.force_err {
		return errors.new_literal(flow.err_io_failed, .unavailable, 'forced sink failure')
	}
	if st.force_zero {
		return 0
	}
	n := batch.len()
	take := if st.max_per_call > 0 && st.max_per_call < n { st.max_per_call } else { n }
	for i := 0; i < take; i++ {
		m := batch.at(i)!
		st.seqs << m.sequence()
	}
	return take
}

fn test_adaptive_batch_config_validation_and_uninitialized() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk_src := mc.monotonic_source()!

	// Zero-value config fails closed.
	if _ := (AdaptiveBatchConfig{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Unset mode, unset backpressure, invalid clock, inverted bounds, bad AIMD/fixed params.
	bad_configs := [
		AdaptiveBatchConfig{
			min_items:         0
			max_items:         4
			initial_items:     2
			max_bytes:         64
			max_age_ns:        1000
			mode:              .aimd
			grow_step:         1
			shrink_divisor:    2
			max_ready_batches: 2
			backpressure:      .fail_fast
			clock:             clk_src
		},
		AdaptiveBatchConfig{
			min_items:         4
			max_items:         2
			initial_items:     2
			max_bytes:         64
			max_age_ns:        1000
			mode:              .aimd
			grow_step:         1
			shrink_divisor:    2
			max_ready_batches: 2
			backpressure:      .fail_fast
			clock:             clk_src
		},
		AdaptiveBatchConfig{
			min_items:         2
			max_items:         4
			initial_items:     5
			max_bytes:         64
			max_age_ns:        1000
			mode:              .aimd
			grow_step:         1
			shrink_divisor:    2
			max_ready_batches: 2
			backpressure:      .fail_fast
			clock:             clk_src
		},
		AdaptiveBatchConfig{
			min_items:         2
			max_items:         4
			initial_items:     2
			max_bytes:         0
			max_age_ns:        1000
			mode:              .aimd
			grow_step:         1
			shrink_divisor:    2
			max_ready_batches: 2
			backpressure:      .fail_fast
			clock:             clk_src
		},
		AdaptiveBatchConfig{
			min_items:         2
			max_items:         4
			initial_items:     2
			max_bytes:         64
			max_age_ns:        0
			mode:              .aimd
			grow_step:         1
			shrink_divisor:    2
			max_ready_batches: 2
			backpressure:      .fail_fast
			clock:             clk_src
		},
		AdaptiveBatchConfig{
			min_items:         2
			max_items:         4
			initial_items:     2
			max_bytes:         64
			max_age_ns:        1000
			mode:              .unset
			grow_step:         1
			shrink_divisor:    2
			max_ready_batches: 2
			backpressure:      .fail_fast
			clock:             clk_src
		},
		AdaptiveBatchConfig{
			min_items:         2
			max_items:         4
			initial_items:     2
			max_bytes:         64
			max_age_ns:        1000
			mode:              .aimd
			grow_step:         0
			shrink_divisor:    2
			max_ready_batches: 2
			backpressure:      .fail_fast
			clock:             clk_src
		},
		AdaptiveBatchConfig{
			min_items:         2
			max_items:         4
			initial_items:     2
			max_bytes:         64
			max_age_ns:        1000
			mode:              .aimd
			grow_step:         1
			shrink_divisor:    1
			max_ready_batches: 2
			backpressure:      .fail_fast
			clock:             clk_src
		},
		AdaptiveBatchConfig{
			min_items:         2
			max_items:         4
			initial_items:     2
			max_bytes:         64
			max_age_ns:        1000
			mode:              .fixed
			grow_step:         1
			shrink_divisor:    0
			max_ready_batches: 2
			backpressure:      .fail_fast
			clock:             clk_src
		},
		AdaptiveBatchConfig{
			min_items:         2
			max_items:         4
			initial_items:     2
			max_bytes:         64
			max_age_ns:        1000
			mode:              .fixed
			grow_step:         0
			shrink_divisor:    0
			max_ready_batches: 2
			backpressure:      .unset
			clock:             clk_src
		},
		AdaptiveBatchConfig{
			min_items:         2
			max_items:         4
			initial_items:     2
			max_bytes:         64
			max_age_ns:        1000
			mode:              .fixed
			grow_step:         0
			shrink_divisor:    0
			max_ready_batches: 2
			backpressure:      .fail_fast
		},
	]
	defer {
		unsafe { bad_configs.free() }
	}
	for cfg in bad_configs {
		if mut b := new_adaptive_batcher(cfg) {
			b.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_config
			errors.destroy_error(err)
		}
	}

	// Capacity overflow on max_items and max_ready_batches fails closed with err_overflow (0 leaks).
	if mut b := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         1
		max_items:         max_int
		initial_items:     1
		max_bytes:         64
		max_age_ns:        1000
		mode:              .fixed
		grow_step:         0
		shrink_divisor:    0
		max_ready_batches: 2
		backpressure:      .fail_fast
		clock:             clk_src
	}) {
		b.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_overflow
		errors.destroy_error(err)
	}
	if mut b := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         1
		max_items:         4
		initial_items:     1
		max_bytes:         64
		max_age_ns:        1000
		mode:              .fixed
		grow_step:         0
		shrink_divisor:    0
		max_ready_batches: max_int
		backpressure:      .fail_fast
		clock:             clk_src
	}) {
		b.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_overflow
		errors.destroy_error(err)
	}

	// Uninitialized AdaptiveBatcher and MessageBatch fail closed.
	mut uninit := AdaptiveBatcher{}
	assert !uninit.is_valid()
	assert uninit.target_items() == 0
	assert uninit.pending_len() == 0
	assert uninit.pending_bytes() == 0
	_ = uninit.stats()
	uninit.close()
	uninit.destroy()

	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut zero_msg := NormalizedMessage{}
	if _ := uninit.push(mut ctx, mut zero_msg) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _, _ := uninit.next_deadline_ns() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	mut uninit_mb := MessageBatch{}
	assert !uninit_mb.is_valid()
	assert uninit_mb.is_empty()
	assert uninit_mb.len() == 0
	assert uninit_mb.bytes() == 0
	assert uninit_mb.reason() == .unset
	uninit_mb.destroy()
}

fn test_adaptive_batch_flush_size_bytes_age_aimd_and_sink() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk_src := mc.monotonic_source()!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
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

	mut batcher := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         2
		max_items:         6
		initial_items:     2
		max_bytes:         10
		max_age_ns:        10_000_000
		mode:              .aimd
		grow_step:         3
		shrink_divisor:    2
		max_ready_batches: 8
		backpressure:      .fail_fast
		clock:             clk_src
	})!
	defer {
		batcher.destroy()
	}

	// Empty deadline is (0, false).
	d0, has_d0 := batcher.next_deadline_ns()!
	assert !has_d0 && d0 == 0

	// 1. Item-count flush + AIMD grow (2 -> 5).
	mut m1 := make_test_msg(&dev_id, t0, 1, 2)
	defer {
		m1.destroy()
	}
	r1 := batcher.push(mut ctx, mut m1)!
	assert !m1.is_valid() // moved!
	assert r1.outcome == .buffered
	assert r1.flushed_batches == 0
	assert batcher.pending_len() == 1
	assert batcher.pending_bytes() == 2

	d1, has_d1 := batcher.next_deadline_ns()!
	assert has_d1 && d1 == 1_000_000 + 10_000_000

	mut m2 := make_test_msg(&dev_id, t0, 2, 3)
	defer {
		m2.destroy()
	}
	r2 := batcher.push(mut ctx, mut m2)!
	assert r2.outcome == .flushed
	assert r2.flushed_batches == 1
	assert r2.last_reason == .size_items
	assert r2.target_items == 5 // 2 + 3 = 5 <= 6
	assert batcher.pending_len() == 0

	mut b1, got1 := batcher.try_receive_batch()!
	assert got1
	defer {
		b1.destroy()
	}
	assert b1.is_valid()
	assert b1.len() == 2
	assert b1.bytes() == 5
	assert b1.seq() == 1
	assert b1.reason() == .size_items
	assert b1.oldest_ns() == 1_000_000
	assert b1.flushed_ns() == 1_000_000
	assert b1.age_ns() == 0
	assert b1.clock_domain_id() == mc.domain_id()
	mut c0 := b1.at(0)!
	mut c1 := b1.at(1)!
	assert c0.sequence() == 1 && c1.sequence() == 2
	c0.destroy()
	c1.destroy()

	// Test write_to_sink partial prefix ack + full drain + zero-progress rejection.
	mut sink_st := TestBatchSinkState{
		max_per_call: 1
		seqs:         []u64{cap: 4}
	}
	unsafe { sink_st.seqs.flags.set(.noslices) }
	defer {
		unsafe { sink_st.seqs.free() }
	}
	sink_ref := flow.new_batch_sink_ref[NormalizedMessage](stub_batch_sink_write, voidptr(&sink_st))!
	sink_st.force_zero = true
	if _ := b1.write_to_sink(mut ctx, sink_ref) {
		assert false
	} else {
		assert errors.code_of(err) == err_adapter_failed
		errors.destroy_error(err)
	}
	assert b1.len() == 2 // atomic on invalid sink count!
	sink_st.force_zero = false
	assert b1.write_to_sink(mut ctx, sink_ref)! == 1
	assert b1.len() == 1 && b1.bytes() == 3
	assert b1.write_to_sink(mut ctx, sink_ref)! == 1
	assert b1.is_empty() && b1.bytes() == 0
	assert sink_st.seqs.len == 2 && sink_st.seqs[0] == 1 && sink_st.seqs[1] == 2

	// 2. Byte-split pre-flush + immediate exact max_bytes post-flush (2 flushes in 1 push!).
	mut m3 := make_test_msg(&dev_id, t0, 3, 4)
	defer {
		m3.destroy()
	}
	assert batcher.push(mut ctx, mut m3)!.outcome == .buffered
	mut m4 := make_test_msg(&dev_id, t0, 4, 10) // == max_bytes, 4+10 > 10 => pre-flush [m3], post-flush [m4]
	defer {
		m4.destroy()
	}
	r4 := batcher.push(mut ctx, mut m4)!
	assert r4.flushed_batches == 2
	assert r4.last_reason == .size_bytes
	assert r4.target_items == 5 // unchanged on .size_bytes!

	mut b2, got2 := batcher.try_receive_batch()!
	assert got2 && b2.seq() == 2 && b2.len() == 1 && b2.bytes() == 4 && b2.reason() == .size_bytes
	b2.destroy()
	mut b3, got3 := batcher.try_receive_batch()!
	assert got3 && b3.seq() == 3 && b3.len() == 1 && b3.bytes() == 10 && b3.reason() == .size_bytes
	b3.destroy()

	// 3. Burst AIMD clamp at max_items (5 + 3 -> clamped to 6), including 0-byte payload.
	for s := u64(5); s <= 9; s++ {
		plen := if s == 5 { 0 } else { 1 }
		mut m := make_test_msg(&dev_id, t0, s, plen)
		r := batcher.push(mut ctx, mut m)!
		m.destroy()
		if s == 9 {
			assert r.last_reason == .size_items
			assert r.target_items == 6 // clamped to max_items!
		}
	}
	mut b4, got4 := batcher.try_receive_batch()!
	assert got4 && b4.len() == 5 && b4.bytes() == 4 && b4.seq() == 4
	b4.destroy()

	// 4. Timer-driven max_age flush without new arrivals + AIMD shrink (6 -> 3 -> 2 clamped).
	mut m10 := make_test_msg(&dev_id, t0, 10, 2)
	defer {
		m10.destroy()
	}
	assert batcher.push(mut ctx, mut m10)!.outcome == .buffered

	// Just before max_age_ns (9_999_999 ns): no flush!
	mc.advance(9_999_999 * time.nanosecond)!
	pf_early := batcher.poll_flush(mut ctx)!
	assert !pf_early.flushed && pf_early.outcome == .no_flush && batcher.pending_len() == 1

	// Exact boundary (10_000_000 ns): flushes with .max_age and shrinks 6 -> 3!
	mc.advance(1 * time.nanosecond)!
	pf_due := batcher.poll_flush(mut ctx)!
	assert pf_due.flushed && pf_due.outcome == .flushed && pf_due.reason == .max_age
	assert pf_due.flushed_items == 1 && pf_due.flushed_bytes == 2 && pf_due.target_items == 3

	mut b5, got5 := batcher.try_receive_batch()!
	assert got5 && b5.reason() == .max_age && b5.age_ns() == 10_000_000 && b5.seq() == 5
	b5.destroy()

	// Second age timeout shrinks 3 / 2 = 1 -> clamped at min_items = 2!
	mut m11 := make_test_msg(&dev_id, t0, 11, 2)
	defer {
		m11.destroy()
	}
	assert batcher.push(mut ctx, mut m11)!.outcome == .buffered
	mc.advance(10_000_000 * time.nanosecond)!
	pf_due2 := batcher.poll_flush(mut ctx)!
	assert pf_due2.flushed && pf_due2.target_items == 2
	mut b6, got6 := batcher.try_receive_batch()!
	assert got6 && b6.seq() == 6
	b6.destroy()

	// 5. flush_now() + close_and_flush() + EOF err_closed.
	fn_empty := batcher.flush_now(mut ctx)!
	assert !fn_empty.flushed && fn_empty.outcome == .no_flush

	mut m12 := make_test_msg(&dev_id, t0, 12, 3)
	defer {
		m12.destroy()
	}
	assert batcher.push(mut ctx, mut m12)!.outcome == .buffered
	fn_res := batcher.flush_now(mut ctx)!
	assert fn_res.flushed && fn_res.reason == .manual && fn_res.flushed_items == 1
	assert fn_res.target_items == 2 // manual does not alter target

	mut m13 := make_test_msg(&dev_id, t0, 13, 1)
	defer {
		m13.destroy()
	}
	assert batcher.push(mut ctx, mut m13)!.outcome == .buffered
	cf_res := batcher.close_and_flush(mut ctx)!
	assert cf_res.flushed && cf_res.reason == .close && cf_res.flushed_items == 1

	mut b7, got7 := batcher.try_receive_batch()!
	assert got7 && b7.reason() == .manual && b7.seq() == 7
	b7.destroy()
	mut b8, got8 := batcher.try_receive_batch()!
	assert got8 && b8.reason() == .close && b8.seq() == 8
	b8.destroy()

	// Drained closed batcher returns err_closed.
	if mut bx, _ := batcher.try_receive_batch() {
		bx.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}

	st := batcher.stats()
	assert st.accepted_messages == 13
	assert st.delivered_messages == 13
	assert st.flushed_batches == 8
	assert st.delivered_batches == 8
	assert st.pending_items == 0
	assert st.ready_messages == 0
	assert st.dropped_newest_messages == 0
	assert st.evicted_oldest_messages == 0
}

fn test_adaptive_batch_clock_overflow_oversize_and_rollback() ! {
	// Near-max_u64 monotonic clock: verify overflow-free age check AND fail-closed next_deadline_ns().
	mut mc_hi := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		max_u64 - 10)!
	defer {
		mc_hi.destroy()
	}
	mut mc_other := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc_other.destroy()
	}
	t0 := provenance.from_instant(mc_other.monotonic_now()!)!
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut ident := identity.Identity{}
	make_test_identity_into('tenant-acme', 'pump-02', mut ident)!
	defer {
		ident.destroy()
	}
	mut dev_id := iot.device_id_from_identity(&ident)!
	defer {
		dev_id.destroy()
	}

	mut b_hi := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         2
		max_items:         4
		initial_items:     2
		max_bytes:         8
		max_age_ns:        100
		mode:              .fixed
		grow_step:         0
		shrink_divisor:    0
		max_ready_batches: 2
		backpressure:      .fail_fast
		clock:             mc_hi.monotonic_source()!
	})!
	defer {
		b_hi.destroy()
	}

	t_hi0 := mc_hi.monotonic_now()!
	mut m1 := make_test_msg(&dev_id, t0, 1, 3)
	defer {
		m1.destroy()
	}
	assert b_hi.push_at(mut ctx, mut m1, t_hi0)!.outcome == .buffered

	// Advance +5 ns (still at max_u64 - 5, age == 5 < 100): MUST NOT wrap or spuriously flush!
	mc_hi.advance(5 * time.nanosecond)!
	pf := b_hi.poll_flush(mut ctx)!
	assert !pf.flushed && b_hi.pending_len() == 1

	// next_deadline_ns() detects oldest_ns + max_age_ns > max_u64 and fails closed with err_overflow!
	if _, _ := b_hi.next_deadline_ns() {
		assert false
	} else {
		assert errors.code_of(err) == err_overflow
		errors.destroy_error(err)
	}

	// Clock domain mismatch fails atomically without consuming msg or mutating pending.
	mut m_bad_dom := make_test_msg(&dev_id, t0, 2, 3)
	defer {
		m_bad_dom.destroy()
	}
	t_other := mc_other.monotonic_now()!
	if _ := b_hi.push_at(mut ctx, mut m_bad_dom, t_other) {
		assert false
	} else {
		assert errors.code_of(err) == err_clock_domain_mismatch
		errors.destroy_error(err)
	}
	assert m_bad_dom.is_valid()
	assert b_hi.pending_len() == 1 && b_hi.pending_bytes() == 3

	// Clock regression in same domain fails atomically.
	if _ := b_hi.push_at(mut ctx, mut m_bad_dom, t_hi0) {
		assert false
	} else {
		assert errors.code_of(err) == err_clock_regression
		errors.destroy_error(err)
	}
	assert m_bad_dom.is_valid() && b_hi.pending_len() == 1

	// Oversized payload fails atomically without consuming msg or mutating pending.
	mut m_big := make_test_msg(&dev_id, t0, 3, 9)
	defer {
		m_big.destroy()
	}
	if _ := b_hi.push(mut ctx, mut m_big) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert m_big.is_valid()
	assert b_hi.pending_len() == 1 && b_hi.pending_bytes() == 3
	assert b_hi.stats().rejected_oversize == 1

	// Regressing custom MonotonicClockRef callback is also caught fail-closed!
	mut rc := RegressClockState{
		cur: 500
	}
	rc_ref := bctx.new_monotonic_source(regress_clock_cb, voidptr(&rc), 9999)!
	mut b_rc := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         2
		max_items:         4
		initial_items:     2
		max_bytes:         16
		max_age_ns:        100
		mode:              .fixed
		grow_step:         0
		shrink_divisor:    0
		max_ready_batches: 2
		backpressure:      .fail_fast
		clock:             rc_ref
	})!
	defer {
		b_rc.destroy()
	}
	rc.cur = 400 // clock went backwards!
	mut m_rc := make_test_msg(&dev_id, t0, 4, 2)
	defer {
		m_rc.destroy()
	}
	if _ := b_rc.push(mut ctx, mut m_rc) {
		assert false
	} else {
		assert errors.code_of(err) == err_clock_regression
		errors.destroy_error(err)
	}
	assert m_rc.is_valid()

	// Backpressure .fail_fast exact rollback + retry after drain.
	mut b_ff := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         2
		max_items:         2
		initial_items:     2
		max_bytes:         16
		max_age_ns:        1000
		mode:              .fixed
		grow_step:         0
		shrink_divisor:    0
		max_ready_batches: 1
		backpressure:      .fail_fast
		clock:             mc_other.monotonic_source()!
	})!
	defer {
		b_ff.destroy()
	}
	for s := u64(1); s <= 3; s++ {
		mut m := make_test_msg(&dev_id, t0, s, 2)
		_ = b_ff.push(mut ctx, mut m)!
		m.destroy()
	}
	// Ready has 1/1 batch ([1,2]); pending has 1 item ([3]). Pushing [4] must fail atomically!
	mut m4 := make_test_msg(&dev_id, t0, 4, 2)
	defer {
		m4.destroy()
	}
	if _ := b_ff.push(mut ctx, mut m4) {
		assert false
	} else {
		assert errors.code_of(err) == err_backpressure_full
		errors.destroy_error(err)
	}
	assert m4.is_valid()
	assert b_ff.pending_len() == 1 && b_ff.pending_bytes() == 2
	assert b_ff.stats().ready_batches == 1

	// Drain 1 batch, then retry push(m4) succeeds with [3,4]!
	mut drained1, ok1 := b_ff.try_receive_batch()!
	assert ok1 && drained1.len() == 2
	drained1.destroy()
	assert b_ff.push(mut ctx, mut m4)!.outcome == .flushed
	assert !m4.is_valid()
	mut drained2, ok2 := b_ff.try_receive_batch()!
	assert ok2 && drained2.len() == 2
	mut dm0 := drained2.at(0)!
	mut dm1 := drained2.at(1)!
	assert dm0.sequence() == 3 && dm1.sequence() == 4
	dm0.destroy()
	dm1.destroy()
	drained2.destroy()

	// Backpressure .block with canceled context rolls back pending cleanly!
	mut b_blk := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         2
		max_items:         2
		initial_items:     2
		max_bytes:         16
		max_age_ns:        1000
		mode:              .fixed
		grow_step:         0
		shrink_divisor:    0
		max_ready_batches: 1
		backpressure:      .block
		clock:             mc_other.monotonic_source()!
	})!
	defer {
		b_blk.destroy()
	}
	for s := u64(10); s <= 12; s++ {
		mut m := make_test_msg(&dev_id, t0, s, 2)
		_ = b_blk.push(mut ctx, mut m)!
		m.destroy()
	}
	mut cctx, mut cancel := bctx.with_cancel(mut ctx, bctx.ContextOptions{
		max_callbacks: 4
		max_children:  4
	})!
	defer {
		cancel.close()
		cctx.destroy()
	}
	cancel.cancel()
	mut m13 := make_test_msg(&dev_id, t0, 13, 2)
	defer {
		m13.destroy()
	}
	if _ := b_blk.push(mut cctx, mut m13) {
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}
	assert m13.is_valid() && b_blk.pending_len() == 1
	// Destroy while both pending and ready are non-empty (LSan verifies 0 leaks!).
	b_blk.destroy()
	b_blk.destroy()

	// Backpressure .drop_oldest and .drop_newest conservation & zero leaks.
	mut b_do := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         1
		max_items:         1
		initial_items:     1
		max_bytes:         16
		max_age_ns:        1000
		mode:              .fixed
		grow_step:         0
		shrink_divisor:    0
		max_ready_batches: 1
		backpressure:      .drop_oldest
		clock:             mc_other.monotonic_source()!
	})!
	defer {
		b_do.destroy()
	}
	mut md1 := make_test_msg(&dev_id, t0, 21, 2)
	mut md2 := make_test_msg(&dev_id, t0, 22, 2)
	assert b_do.push(mut ctx, mut md1)!.outcome == .flushed
	r_ev := b_do.push(mut ctx, mut md2)!
	assert r_ev.outcome == .flushed_evicted_oldest && r_ev.evicted_batches == 1
	st_do := b_do.stats()
	assert st_do.accepted_messages == 2 && st_do.evicted_oldest_messages == 1
		&& st_do.ready_messages == 1

	mut b_dn := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         1
		max_items:         1
		initial_items:     1
		max_bytes:         16
		max_age_ns:        1000
		mode:              .fixed
		grow_step:         0
		shrink_divisor:    0
		max_ready_batches: 1
		backpressure:      .drop_newest
		clock:             mc_other.monotonic_source()!
	})!
	defer {
		b_dn.destroy()
	}
	mut mn1 := make_test_msg(&dev_id, t0, 31, 2)
	mut mn2 := make_test_msg(&dev_id, t0, 32, 2)
	assert b_dn.push(mut ctx, mut mn1)!.outcome == .flushed
	r_dn := b_dn.push(mut ctx, mut mn2)!
	assert r_dn.outcome == .flushed_dropped_newest && r_dn.dropped_batches == 1
	st_dn := b_dn.stats()
	assert st_dn.accepted_messages == 2 && st_dn.dropped_newest_messages == 1
		&& st_dn.ready_messages == 1
}

fn test_gateway_ingest_batched_security_and_quality() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	mut mc2 := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc2.destroy()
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
		gateway_id:        'gw-batch'
		max_routes:        4
		max_adapters:      2
		max_inflight:      4
		max_payload_bytes: 32
		backpressure:      .fail_fast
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
		route_id:        'r-batch'
		tenant_id:       'tenant-acme'
		topic_prefix:    'sensors/'
		protocol:        'mqtt'
		destination_uri: 'mqtts://broker.acme.test:8883/v1'
		allowed_schemes: schemes
		policy:          RoutePolicy{
			identity_policy:   .authenticated_only
			min_usability:     .allow_degraded
			max_payload_bytes: 32
		}
	})!

	mut batcher := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         2
		max_items:         4
		initial_items:     2
		max_bytes:         16
		max_age_ns:        5_000_000
		mode:              .aimd
		grow_step:         1
		shrink_divisor:    2
		max_ready_batches: 4
		backpressure:      .fail_fast
		clock:             mc.monotonic_source()!
	})!
	defer {
		batcher.destroy()
	}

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
	mut pay := [u8(`o`), `k`]
	defer {
		unsafe { pay.free() }
	}

	// Wrong clock domain fails BEFORE invoking adapter!
	env_ok := IngressEnvelope{
		device_id:   auth_id
		protocol:    'mqtt'
		topic:       'sensors/temp'
		payload:     pay
		observed_at: t0
		quality:     quality.valid()
	}
	if _ := gw.ingest_batched_at(mut ctx, &env_ok, mut batcher, mc2.monotonic_now()!) {
		assert false
	} else {
		assert errors.code_of(err) == err_clock_domain_mismatch
		errors.destroy_error(err)
	}
	assert ast.calls == 0

	// Discovery hint denied before adapter.
	env_hint := IngressEnvelope{
		device_id:   hint_id
		protocol:    'mqtt'
		topic:       'sensors/temp'
		payload:     pay
		observed_at: t0
		quality:     quality.valid()
	}
	if _ := gw.ingest_batched(mut ctx, &env_hint, mut batcher) {
		assert false
	} else {
		assert errors.code_of(err) == err_unauthorized
		errors.destroy_error(err)
	}
	assert ast.calls == 0

	// Quality upgrade rejected without buffering.
	ast.use_out_qual = true
	ast.out_quality = quality.valid()
	env_deg := IngressEnvelope{
		device_id:   auth_id
		protocol:    'mqtt'
		topic:       'sensors/temp'
		payload:     pay
		observed_at: t0
		quality:     quality.uncertain(.uncalibrated)!.with_flags(quality.flag_clamped)!
	}
	if _ := gw.ingest_batched(mut ctx, &env_deg, mut batcher) {
		assert false
	} else {
		assert errors.code_of(err) == err_quality_upgrade_forbidden
		errors.destroy_error(err)
	}
	assert batcher.pending_len() == 0

	// Valid + conservatively degraded messages batch together and preserve stamped identity & quality.
	ast.use_out_qual = false
	assert gw.ingest_batched(mut ctx, &env_ok, mut batcher)!.outcome == .buffered
	ast.use_out_qual = true
	ast.out_quality = quality.uncertain(.uncalibrated)!.with_flags(quality.flag_clamped)!
	env_flagged := IngressEnvelope{
		device_id:   auth_id
		protocol:    'mqtt'
		topic:       'sensors/press'
		payload:     pay
		observed_at: t0
		quality:     quality.valid_with_flags(quality.flag_clamped)!
	}
	assert gw.ingest_batched(mut ctx, &env_flagged, mut batcher)!.outcome == .flushed

	mut mb, ok := batcher.try_receive_batch()!
	assert ok && mb.len() == 2 && mb.bytes() == 4
	defer {
		mb.destroy()
	}
	mut x0 := mb.at(0)!
	mut x1 := mb.at(1)!
	defer {
		x0.destroy()
		x1.destroy()
	}
	assert x0.tenant_id() == 'tenant-acme' && x0.device_key() == 'pump-01'
	assert x0.device_trust() == .authenticated_credential
	assert x0.destination_uri() == 'mqtts://broker.acme.test:8883/v1'
	assert x1.quality().status() == .uncertain && x1.quality().has_flag(quality.flag_clamped)
}

struct BatchProdWorkerArgs {
mut:
	gate           &GwTsanGate
	gw             &Gateway
	batcher        &AdaptiveBatcher
	dev_id         &iot.DeviceId
	topic          string
	obs_at         provenance.SampleTime
	iters          int
	sent           int
	unexpected_err int
}

fn batch_prod_worker(args &BatchProdWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut pay := [u8(`b`), `a`, `t`, `c`, `h`]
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
		if _ := a.gw.ingest_batched(mut ctx, &env, mut a.batcher) {
			a.sent++
		} else {
			a.unexpected_err = errors.code_of(err)
			errors.destroy_error(err)
			a.gate.mark_failed()
			return
		}
	}
}

struct BatchTimerWorkerArgs {
mut:
	gate           &GwTsanGate
	batcher        &AdaptiveBatcher
	polls          int
	unexpected_err int
}

fn batch_timer_worker(args &BatchTimerWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	a.gate.mark_ready_and_wait()
	for !a.gate.is_stopped() {
		if _ := a.batcher.poll_flush(mut ctx) {
			a.polls++
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == err_closed {
				return
			}
			a.unexpected_err = code
			a.gate.mark_failed()
			return
		}
		if _, _ := a.batcher.next_deadline_ns() {
		} else {
			errors.destroy_error(err)
		}
		_ = a.batcher.stats()
		_ = a.batcher.target_items()
		time.sleep(1 * time.millisecond)
	}
}

struct BatchConsWorkerArgs {
mut:
	gate           &GwTsanGate
	batcher        &AdaptiveBatcher
	batches        int
	messages       int
	saw_closed     bool
	unexpected_err int
}

fn batch_cons_worker(args &BatchConsWorkerArgs) {
	mut a := unsafe { args }
	a.gate.mark_ready_and_wait()
	for !a.gate.is_stopped() {
		if mut mb, ok := a.batcher.try_receive_batch() {
			if ok {
				a.batches++
				a.messages += mb.len()
				mb.destroy()
				a.gate.mark_progress()
			}
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == err_closed {
				a.saw_closed = true
				a.gate.mark_closed_seen()
				return
			}
			a.unexpected_err = code
			a.gate.mark_failed()
			return
		}
		_ = a.batcher.stats()
	}
}

fn test_concurrent_adaptive_batcher_tsan() ! {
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
	mut adapter_st := &SyncAdapterState{}
	adapter_st.mtx.init()
	defer {
		adapter_st.mtx.destroy()
		unsafe { free(adapter_st) }
	}
	gw_val := new_gateway(GatewayConfig{
		gateway_id:        'gw-batch-tsan'
		max_routes:        4
		max_adapters:      2
		max_inflight:      4
		max_payload_bytes: 64
		backpressure:      .fail_fast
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

	// Use OS monotonic clock for real wall-time concurrency under TSan (.block exercises
	// blocking ready.send outside state_mtx while timer/consumer/stats contend!).
	b_val := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         2
		max_items:         6
		initial_items:     3
		max_bytes:         64
		max_age_ns:        2_000_000
		mode:              .aimd
		grow_step:         2
		shrink_divisor:    2
		max_ready_batches: 3
		backpressure:      .block
		clock:             bctx.system_monotonic_source()
	})!
	mut batcher := &AdaptiveBatcher{}
	unsafe {
		*batcher = b_val
	}
	defer {
		batcher.destroy()
		unsafe { free(batcher) }
	}

	mut id1 := identity.Identity{}
	make_test_identity_into('tenant-acme', 'dev-b-1', mut id1)!
	mut dev1 := iot.device_id_from_identity(&id1)!
	id1.destroy()
	defer {
		dev1.destroy()
	}
	mut id2 := identity.Identity{}
	make_test_identity_into('tenant-acme', 'dev-b-2', mut id2)!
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
	mut w_p1 := &BatchProdWorkerArgs{
		gate:    gate
		gw:      gw
		batcher: batcher
		dev_id:  &dev1
		topic:   'sensors/b1'
		obs_at:  t0
		iters:   30
	}
	mut w_p2 := &BatchProdWorkerArgs{
		gate:    gate
		gw:      gw
		batcher: batcher
		dev_id:  &dev2
		topic:   'sensors/b2'
		obs_at:  t0
		iters:   30
	}
	mut w_timer := &BatchTimerWorkerArgs{
		gate:    gate
		batcher: batcher
	}
	mut w_cons := &BatchConsWorkerArgs{
		gate:    gate
		batcher: batcher
	}
	defer {
		unsafe {
			free(w_p1)
			free(w_p2)
			free(w_timer)
			free(w_cons)
		}
	}

	mut p1_joined := false
	mut p2_joined := false
	mut timer_joined := false
	mut cons_joined := false
	t_p1 := spawn batch_prod_worker(w_p1)
	t_p2 := spawn batch_prod_worker(w_p2)
	t_timer := spawn batch_timer_worker(w_timer)
	t_cons := spawn batch_cons_worker(w_cons)
	defer {
		gate.signal_stop()
		batcher.close()
		if !p1_joined {
			t_p1.wait()
		}
		if !p2_joined {
			t_p2.wait()
		}
		if !timer_joined {
			t_timer.wait()
		}
		if !cons_joined {
			t_cons.wait()
		}
	}

	if !gate.wait_all_ready_and_go(4, 5 * time.second) {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'batcher tsan workers failed to start')
	}
	t_p1.wait()
	p1_joined = true
	t_p2.wait()
	p2_joined = true

	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	_ = batcher.close_and_flush(mut ctx)!
	closed_ack := gate.wait_closed_seen(5 * time.second)
	gate.signal_stop()
	t_timer.wait()
	timer_joined = true
	t_cons.wait()
	cons_joined = true

	assert closed_ack
	assert w_p1.unexpected_err == 0 && w_p1.sent == 30
	assert w_p2.unexpected_err == 0 && w_p2.sent == 30
	assert w_timer.unexpected_err == 0
	assert w_cons.unexpected_err == 0 && w_cons.saw_closed
	assert w_cons.messages == 60 // lossless 1:1 conservation under .block + close_and_flush!

	st := batcher.stats()
	assert st.accepted_messages == 60
	assert st.delivered_messages == 60
	assert st.pending_items == 0
	assert st.inflight_messages == 0
	assert st.ready_messages == 0
	assert st.dropped_newest_messages == 0
	assert st.evicted_oldest_messages == 0
}

fn noop_cancel_cb(_ int, _ voidptr) {}

struct BlockPushWorkerArgs {
mut:
	batcher    &AdaptiveBatcher
	dev_id     &iot.DeviceId
	obs_at     provenance.SampleTime
	seq        u64
	timeout_ms int
	use_cancel bool
	ctx_ptr    &bctx.Context = unsafe { nil }
	err_code   int
	msg_valid  bool
	done       bool
	mtx        sync.Mutex
}

fn (mut a BlockPushWorkerArgs) mark_done(code int, valid bool) {
	a.mtx.lock()
	a.err_code = code
	a.msg_valid = valid
	a.done = true
	a.mtx.unlock()
}

fn block_push_worker(args &BlockPushWorkerArgs) {
	mut a := unsafe { args }
	mut msg := make_test_msg(a.dev_id, a.obs_at, a.seq, 2)
	defer {
		msg.destroy()
	}
	if a.use_cancel && a.ctx_ptr != unsafe { nil } {
		if _ := a.batcher.push(mut a.ctx_ptr, mut msg) {
			a.mark_done(0, msg.is_valid())
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			a.mark_done(code, msg.is_valid())
		}
		return
	}
	mut bg := bctx.background()
	defer {
		bg.destroy()
	}
	mut tctx, mut tcancel := bctx.with_timeout(mut bg, time.Duration(a.timeout_ms) * time.millisecond,
		bctx.ContextOptions{
			max_callbacks: 4
			max_children:  4
		}) or {
		errors.destroy_error(err)
		a.mark_done(-1, msg.is_valid())
		return
	}
	defer {
		tcancel.close()
		tctx.destroy()
	}
	if _ := a.batcher.push(mut tctx, mut msg) {
		a.mark_done(0, msg.is_valid())
	} else {
		code := errors.code_of(err)
		errors.destroy_error(err)
		a.mark_done(code, msg.is_valid())
	}
}

struct BadSinkState {
mut:
	ret_val   int
	force_err bool
}

fn bad_sink_write(mut ctx bctx.Context, batch &flow.Batch[NormalizedMessage], ud voidptr) !int {
	_ = ctx
	_ = batch
	st := unsafe { &BadSinkState(ud) }
	if st.force_err {
		return errors.new_literal(flow.err_io_failed, .unavailable, 'sink io failure')
	}
	return st.ret_val
}

fn test_adaptive_batch_two_flush_atomicity_deadline_equality_and_bad_sink() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		max_u64 - 100)!
	defer {
		mc.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut ident := identity.Identity{}
	make_test_identity_into('tenant-acme', 'pump-edge', mut ident)!
	defer {
		ident.destroy()
	}
	mut dev_id := iot.device_id_from_identity(&ident)!
	defer {
		dev_id.destroy()
	}

	// 1. Exact deadline equality (oldest_ns + max_age_ns == max_u64) succeeds!
	mut b_eq := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         2
		max_items:         4
		initial_items:     3
		max_bytes:         10
		max_age_ns:        100
		mode:              .fixed
		grow_step:         0
		shrink_divisor:    0
		max_ready_batches: 1
		backpressure:      .fail_fast
		clock:             mc.monotonic_source()!
	})!
	defer {
		b_eq.destroy()
	}
	mut m1 := make_test_msg(&dev_id, t0, 1, 4)
	defer {
		m1.destroy()
	}
	assert b_eq.push(mut ctx, mut m1)!.outcome == .buffered
	dl, has_dl := b_eq.next_deadline_ns()!
	assert has_dl && dl == max_u64

	// 2. Capacity-1 two-flush push under .fail_fast MUST fail with 100% atomic rollback (0 partial commit!).
	mut m2 := make_test_msg(&dev_id, t0, 2, 10) // == max_bytes, 4+10 > 10 => needs 2 flushes!
	defer {
		m2.destroy()
	}
	if _ := b_eq.push(mut ctx, mut m2) {
		assert false
	} else {
		assert errors.code_of(err) == err_backpressure_full
		errors.destroy_error(err)
	}
	assert m2.is_valid()
	st_after := b_eq.stats()
	assert st_after.pending_items == 1 && st_after.pending_bytes == 4
	assert st_after.ready_batches == 0 && st_after.flushed_batches == 0
	assert st_after.rejected_backpressure == 1

	// Explicit flush_now + drain + retry push(m2) succeeds cleanly!
	assert b_eq.flush_now(mut ctx)!.flushed
	mut d1, ok1 := b_eq.try_receive_batch()!
	assert ok1 && d1.len() == 1 && d1.bytes() == 4
	// Test negative, excessive, and error sink returns leave MessageBatch completely intact!
	mut bad_st := BadSinkState{
		ret_val: -1
	}
	bad_ref := flow.new_batch_sink_ref[NormalizedMessage](bad_sink_write, voidptr(&bad_st))!
	if _ := d1.write_to_sink(mut ctx, bad_ref) {
		assert false
	} else {
		assert errors.code_of(err) == err_adapter_failed
		errors.destroy_error(err)
	}
	assert d1.len() == 1 && d1.bytes() == 4
	bad_st.ret_val = 5
	if _ := d1.write_to_sink(mut ctx, bad_ref) {
		assert false
	} else {
		assert errors.code_of(err) == err_adapter_failed
		errors.destroy_error(err)
	}
	assert d1.len() == 1 && d1.bytes() == 4
	bad_st.force_err = true
	if _ := d1.write_to_sink(mut ctx, bad_ref) {
		assert false
	} else {
		assert errors.code_of(err) == err_adapter_failed
		errors.destroy_error(err)
	}
	assert d1.len() == 1 && d1.bytes() == 4
	d1.destroy()

	assert b_eq.push(mut ctx, mut m2)!.outcome == .flushed
	assert !m2.is_valid()
	mut d2, ok2 := b_eq.try_receive_batch()!
	assert ok2 && d2.len() == 1 && d2.bytes() == 10
	d2.destroy()

	// 3. Context callback exhaustion under .block maps to err_limit_exceeded with exact rollback!
	mut b_cb := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         2
		max_items:         2
		initial_items:     2
		max_bytes:         16
		max_age_ns:        1000
		mode:              .fixed
		grow_step:         0
		shrink_divisor:    0
		max_ready_batches: 1
		backpressure:      .block
		clock:             mc.monotonic_source()!
	})!
	defer {
		b_cb.destroy()
	}
	for s := u64(10); s <= 12; s++ {
		mut m := make_test_msg(&dev_id, t0, s, 2)
		_ = b_cb.push(mut ctx, mut m)!
		m.destroy()
	}
	mut cctx, mut ccancel := bctx.with_cancel(mut ctx, bctx.ContextOptions{
		max_callbacks: 1
		max_children:  1
	})!
	defer {
		ccancel.close()
		cctx.destroy()
	}
	mut filled_reg := cctx.on_cancel(noop_cancel_cb, unsafe { nil })!
	defer {
		filled_reg.close()
	}
	mut m13 := make_test_msg(&dev_id, t0, 13, 2)
	defer {
		m13.destroy()
	}
	if _ := b_cb.push(mut cctx, mut m13) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert m13.is_valid()
	assert b_cb.pending_len() == 1 && b_cb.stats().inflight_messages == 0
}

fn test_adaptive_batch_blocking_deadline_cancel_op_wait_and_take_pending_tsan() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	mut bg := bctx.background()
	defer {
		bg.destroy()
	}
	mut ident := identity.Identity{}
	make_test_identity_into('tenant-acme', 'pump-blk', mut ident)!
	defer {
		ident.destroy()
	}
	mut dev_id := iot.device_id_from_identity(&ident)!
	defer {
		dev_id.destroy()
	}

	b_val := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         2
		max_items:         2
		initial_items:     2
		max_bytes:         16
		max_age_ns:        1_000_000_000
		mode:              .fixed
		grow_step:         0
		shrink_divisor:    0
		max_ready_batches: 1
		backpressure:      .block
		clock:             bctx.system_monotonic_source()
	})!
	mut batcher := &AdaptiveBatcher{}
	unsafe {
		*batcher = b_val
	}
	defer {
		batcher.destroy()
		unsafe { free(batcher) }
	}

	// Fill ready (1 batch: seq 1,2) and buffer 1 pending item (seq 3).
	for s := u64(1); s <= 3; s++ {
		mut m := make_test_msg(&dev_id, t0, s, 2)
		_ = batcher.push(mut bg, mut m)!
		m.destroy()
	}

	// 1. Real in-flight deadline rollback inside ready.send!
	mut tctx, mut tcancel := bctx.with_timeout(mut bg, 15 * time.millisecond, bctx.ContextOptions{
		max_callbacks: 4
		max_children:  4
	})!
	defer {
		tcancel.close()
		tctx.destroy()
	}
	mut m4 := make_test_msg(&dev_id, t0, 4, 2)
	defer {
		m4.destroy()
	}
	if _ := batcher.push(mut tctx, mut m4) {
		assert false
	} else {
		assert errors.code_of(err) == err_deadline_exceeded
		errors.destroy_error(err)
	}
	assert m4.is_valid()
	st_dl := batcher.stats()
	assert st_dl.accepted_messages == 3 && st_dl.pending_items == 1 && st_dl.inflight_messages == 0
		&& st_dl.ready_messages == 2

	// 2. Worker A genuinely blocks inside ready.send (inflight_messages == 1);
	//    meanwhile Worker B waits on op_busy with a 15ms timeout and fails promptly (bounded cancellation!),
	//    live stats() satisfies exact conservation WHILE A is blocked,
	//    and close() unblocks A + take_pending() recovers pending item [3] with 0 loss!
	mut a_ctx, mut a_cancel := bctx.with_cancel(mut bg, bctx.ContextOptions{
		max_callbacks: 4
		max_children:  4
	})!
	defer {
		a_cancel.close()
		a_ctx.destroy()
	}
	mut wa := &BlockPushWorkerArgs{
		batcher:    batcher
		dev_id:     &dev_id
		obs_at:     t0
		seq:        4
		use_cancel: true
		ctx_ptr:    &a_ctx
	}
	wa.mtx.init()
	mut wb := &BlockPushWorkerArgs{
		batcher:    batcher
		dev_id:     &dev_id
		obs_at:     t0
		seq:        5
		timeout_ms: 15
	}
	wb.mtx.init()
	defer {
		wa.mtx.destroy()
		wb.mtx.destroy()
		unsafe {
			free(wa)
			free(wb)
		}
	}

	mut ta_joined := false
	mut tb_joined := false
	ta := spawn block_push_worker(wa)
	defer {
		batcher.close()
		a_cancel.cancel()
		if !ta_joined {
			ta.wait()
		}
	}

	// Wait until Worker A is genuinely blocked inside ready.send (inflight_messages == 1).
	sw := time.new_stopwatch()
	mut saw_inflight := false
	for sw.elapsed() < 2 * time.second {
		s_live := batcher.stats()
		if s_live.inflight_messages == 1 {
			// Exact live conservation while blocked!
			assert s_live.accepted_messages == 3
			assert s_live.pending_items == 0
			assert s_live.ready_messages == 2
			assert s_live.accepted_messages == s_live.delivered_messages + u64(s_live.pending_items) + u64(s_live.inflight_messages) + u64(s_live.ready_messages) + s_live.dropped_newest_messages + s_live.evicted_oldest_messages
			saw_inflight = true
			break
		}
		time.sleep(1 * time.millisecond)
	}
	assert saw_inflight

	// Launch Worker B with 15ms timeout while Worker A holds op_busy in ready.send.
	tb := spawn block_push_worker(wb)
	tb.wait()
	tb_joined = true
	_ = tb_joined
	wb.mtx.lock()
	assert wb.done && wb.err_code == err_deadline_exceeded && wb.msg_valid
	wb.mtx.unlock()

	// close() immediately unblocks Worker A with err_closed and rolls back [3] into pending!
	batcher.close()
	ta.wait()
	ta_joined = true
	wa.mtx.lock()
	assert wa.done && wa.err_code == err_closed && wa.msg_valid
	wa.mtx.unlock()

	// Drain ready batch ([1,2]) AND recover pending ([3]) via take_pending()!
	mut rb, got_rb := batcher.try_receive_batch()!
	assert got_rb && rb.len() == 2
	rb.destroy()
	mut pb, got_pb := batcher.take_pending()!
	assert got_pb && pb.len() == 1 && pb.reason() == .close
	mut pm0 := pb.at(0)!
	assert pm0.sequence() == 3
	pm0.destroy()
	pb.destroy()

	_, got_pb2 := batcher.take_pending()!
	assert !got_pb2

	final_st := batcher.stats()
	assert final_st.accepted_messages == 3 && final_st.delivered_messages == 3
	assert final_st.pending_items == 0 && final_st.inflight_messages == 0
		&& final_st.ready_messages == 0
}
