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

// Independent reference state-machine oracle for AdaptiveBatcher.
// Uses pure value slices and never calls any production decision helper.
struct RefBatch {
	seqs       []u64
	bytes      int
	seq        u64
	oldest_ns  u64
	flushed_ns u64
	reason     BatchFlushReason
}

struct RefBatchOracle {
	min_items  int
	max_items  int
	max_bytes  int
	max_age_ns u64
	aimd       bool
	grow_step  int
	shrink_div int
	max_ready  int
	bp         flow.BackpressurePolicy
mut:
	target          int
	oldest_ns       u64
	last_now_ns     u64
	next_batch_seq  u64
	pending_seqs    []u64
	pending_byts    int
	ready           []RefBatch
	delivered       []u64
	accepted        u64
	flushed_batches u64
	flushed_msgs    u64
	flushed_bytes   u64
	delivered_btchs u64
	dropped_btchs   u64
	dropped_msgs    u64
	evicted_btchs   u64
	evicted_msgs    u64
	oversize_rej    u64
	bp_rej          u64
	by_items        u64
	by_bytes        u64
	by_age          u64
	by_manual       u64
	by_close        u64
	closed          bool
}

fn (mut o RefBatchOracle) destroy() {
	if o.pending_seqs.cap > 0 {
		unsafe { o.pending_seqs.free() }
	}
	for i := 0; i < o.ready.len; i++ {
		if o.ready[i].seqs.cap > 0 {
			unsafe { o.ready[i].seqs.free() }
		}
	}
	if o.ready.cap > 0 {
		unsafe { o.ready.free() }
	}
	if o.delivered.cap > 0 {
		unsafe { o.delivered.free() }
	}
}

fn clone_u64s(src []u64) []u64 {
	mut out := []u64{len: src.len, cap: if src.len > 0 { src.len } else { 1 }}
	unsafe { out.flags.set(.noslices) }
	for i := 0; i < src.len; i++ {
		out[i] = src[i]
	}
	return out
}

fn (o &RefBatchOracle) next_target_for(cur int, reason BatchFlushReason) int {
	if !o.aimd {
		return cur
	}
	if reason == .size_items {
		rem := o.max_items - cur
		return if o.grow_step >= rem { o.max_items } else { cur + o.grow_step }
	}
	if reason == .max_age {
		q := cur / o.shrink_div
		return if q < o.min_items { o.min_items } else { q }
	}
	return cur
}

fn (mut o RefBatchOracle) record_reason(r BatchFlushReason) {
	match r {
		.size_items { o.by_items++ }
		.size_bytes { o.by_bytes++ }
		.max_age { o.by_age++ }
		.manual { o.by_manual++ }
		.close { o.by_close++ }
		else {}
	}
}

fn (mut o RefBatchOracle) enqueue_ready(rb RefBatch) (int, int) {
	o.flushed_batches++
	o.flushed_msgs += u64(rb.seqs.len)
	o.flushed_bytes += u64(rb.bytes)
	o.next_batch_seq++
	o.record_reason(rb.reason)
	if o.ready.len < o.max_ready {
		o.ready << rb
		return 0, 0
	}
	if o.bp == .drop_oldest {
		ev := o.ready[0]
		o.evicted_btchs++
		o.evicted_msgs += u64(ev.seqs.len)
		if ev.seqs.cap > 0 {
			unsafe { ev.seqs.free() }
		}
		for i := 1; i < o.ready.len; i++ {
			o.ready[i - 1] = o.ready[i]
		}
		o.ready[o.ready.len - 1] = rb
		return 1, 0
	}
	if o.bp == .drop_newest {
		o.dropped_btchs++
		o.dropped_msgs += u64(rb.seqs.len)
		if rb.seqs.cap > 0 {
			unsafe { rb.seqs.free() }
		}
		return 0, 1
	}
	return 0, 0
}

struct RefPushExpect {
	err_code        int
	outcome         BatchPushOutcome
	flushed_batches int
	evicted_batches int
	dropped_batches int
	last_reason     BatchFlushReason
}

struct RefFlushExpect {
	err_code      int
	flushed       bool
	outcome       BatchFlushOutcome
	reason        BatchFlushReason
	flushed_items int
	flushed_bytes int
}

fn (mut o RefBatchOracle) model_push(seq u64, msg_bytes int, now_ns u64) RefPushExpect {
	if o.closed {
		return RefPushExpect{
			err_code: err_closed
		}
	}
	if now_ns < o.last_now_ns {
		return RefPushExpect{
			err_code: err_clock_regression
		}
	}
	if msg_bytes > o.max_bytes {
		o.oversize_rej++
		return RefPushExpect{
			err_code: err_limit_exceeded
		}
	}
	mut pre := false
	mut pre_r := BatchFlushReason.none
	if o.pending_seqs.len > 0 {
		if now_ns - o.oldest_ns >= o.max_age_ns {
			pre = true
			pre_r = .max_age
		} else if msg_bytes > o.max_bytes - o.pending_byts {
			pre = true
			pre_r = .size_bytes
		} else if o.pending_seqs.len >= o.target {
			pre = true
			pre_r = .size_items
		}
	}
	after_n := if pre || o.pending_seqs.len == 0 { 1 } else { o.pending_seqs.len + 1 }
	after_b := if pre || o.pending_seqs.len == 0 { msg_bytes } else { o.pending_byts + msg_bytes }
	t_after := if pre { o.next_target_for(o.target, pre_r) } else { o.target }
	mut post := false
	mut post_r := BatchFlushReason.none
	if after_n >= t_after {
		post = true
		post_r = .size_items
	} else if after_b >= o.max_bytes {
		post = true
		post_r = .size_bytes
	}
	if o.bp == .fail_fast {
		needed := (if pre { 1 } else { 0 }) + (if post { 1 } else { 0 })
		free_slots := o.max_ready - o.ready.len
		if free_slots < needed {
			o.bp_rej++
			return RefPushExpect{
				err_code: err_backpressure_full
			}
		}
	}
	if !pre && !post {
		if o.pending_seqs.len == 0 {
			o.oldest_ns = now_ns
		}
		o.pending_seqs << seq
		o.pending_byts = after_b
		o.last_now_ns = now_ns
		o.accepted++
		return RefPushExpect{
			outcome:     .buffered
			last_reason: .none
		}
	}
	if !pre && post {
		b_oldest := if o.pending_seqs.len == 0 { now_ns } else { o.oldest_ns }
		o.pending_seqs << seq
		rb := RefBatch{
			seqs:       clone_u64s(o.pending_seqs)
			bytes:      after_b
			seq:        o.next_batch_seq
			oldest_ns:  b_oldest
			flushed_ns: now_ns
			reason:     post_r
		}
		o.pending_seqs.clear()
		o.pending_byts = 0
		o.oldest_ns = 0
		ev, dr := o.enqueue_ready(rb)
		o.last_now_ns = now_ns
		o.accepted++
		o.target = o.next_target_for(o.target, post_r)
		out := if dr > 0 {
			BatchPushOutcome.flushed_dropped_newest
		} else if ev > 0 {
			BatchPushOutcome.flushed_evicted_oldest
		} else {
			BatchPushOutcome.flushed
		}
		return RefPushExpect{
			outcome:         out
			flushed_batches: 1
			evicted_batches: ev
			dropped_batches: dr
			last_reason:     post_r
		}
	}
	// Pre-flush first.
	rb1 := RefBatch{
		seqs:       clone_u64s(o.pending_seqs)
		bytes:      o.pending_byts
		seq:        o.next_batch_seq
		oldest_ns:  o.oldest_ns
		flushed_ns: now_ns
		reason:     pre_r
	}
	o.pending_seqs.clear()
	o.pending_byts = 0
	o.oldest_ns = 0
	ev1, dr1 := o.enqueue_ready(rb1)
	o.last_now_ns = now_ns
	o.target = o.next_target_for(o.target, pre_r)
	if !post {
		o.pending_seqs << seq
		o.pending_byts = msg_bytes
		o.oldest_ns = now_ns
		o.accepted++
		out := if dr1 > 0 {
			BatchPushOutcome.flushed_dropped_newest
		} else if ev1 > 0 {
			BatchPushOutcome.flushed_evicted_oldest
		} else {
			BatchPushOutcome.flushed
		}
		return RefPushExpect{
			outcome:         out
			flushed_batches: 1
			evicted_batches: ev1
			dropped_batches: dr1
			last_reason:     pre_r
		}
	}
	mut single := []u64{cap: 1}
	unsafe { single.flags.set(.noslices) }
	single << seq
	rb2 := RefBatch{
		seqs:       single
		bytes:      msg_bytes
		seq:        o.next_batch_seq
		oldest_ns:  now_ns
		flushed_ns: now_ns
		reason:     post_r
	}
	ev2, dr2 := o.enqueue_ready(rb2)
	o.accepted++
	o.target = o.next_target_for(o.target, post_r)
	tev := ev1 + ev2
	tdr := dr1 + dr2
	out := if tdr > 0 {
		BatchPushOutcome.flushed_dropped_newest
	} else if tev > 0 {
		BatchPushOutcome.flushed_evicted_oldest
	} else {
		BatchPushOutcome.flushed
	}
	return RefPushExpect{
		outcome:         out
		flushed_batches: 2
		evicted_batches: tev
		dropped_batches: tdr
		last_reason:     post_r
	}
}

fn (mut o RefBatchOracle) model_flush(now_ns u64, reason BatchFlushReason, age_only bool, close_after bool) RefFlushExpect {
	if o.closed {
		return RefFlushExpect{
			err_code: err_closed
		}
	}
	if now_ns < o.last_now_ns {
		return RefFlushExpect{
			err_code: err_clock_regression
		}
	}
	if o.pending_seqs.len == 0 || (age_only && now_ns - o.oldest_ns < o.max_age_ns) {
		o.last_now_ns = now_ns
		if close_after {
			o.closed = true
		}
		return RefFlushExpect{
			flushed: false
			outcome: .no_flush
			reason:  .none
		}
	}
	if o.bp == .fail_fast && o.ready.len >= o.max_ready {
		o.bp_rej++
		return RefFlushExpect{
			err_code: err_backpressure_full
		}
	}
	f_items := o.pending_seqs.len
	f_bytes := o.pending_byts
	rb := RefBatch{
		seqs:       clone_u64s(o.pending_seqs)
		bytes:      f_bytes
		seq:        o.next_batch_seq
		oldest_ns:  o.oldest_ns
		flushed_ns: now_ns
		reason:     reason
	}
	o.pending_seqs.clear()
	o.pending_byts = 0
	o.oldest_ns = 0
	ev, dr := o.enqueue_ready(rb)
	o.last_now_ns = now_ns
	o.target = o.next_target_for(o.target, reason)
	if close_after {
		o.closed = true
	}
	out := if dr > 0 {
		BatchFlushOutcome.flushed_dropped_newest
	} else if ev > 0 {
		BatchFlushOutcome.flushed_evicted_oldest
	} else {
		BatchFlushOutcome.flushed
	}
	return RefFlushExpect{
		flushed:       true
		outcome:       out
		reason:        reason
		flushed_items: f_items
		flushed_bytes: f_bytes
	}
}

fn (mut o RefBatchOracle) model_recv() (RefBatch, bool) {
	if o.ready.len == 0 {
		return RefBatch{}, false
	}
	rb := o.ready[0]
	for i := 1; i < o.ready.len; i++ {
		o.ready[i - 1] = o.ready[i]
	}
	o.ready.trim(o.ready.len - 1)
	o.delivered_btchs++
	for s in rb.seqs {
		o.delivered << s
	}
	return rb, true
}

fn (o &RefBatchOracle) ready_msg_count() int {
	mut total := 0
	for i := 0; i < o.ready.len; i++ {
		total += o.ready[i].seqs.len
	}
	return total
}

struct LawLcg {
mut:
	state u64
}

fn (mut l LawLcg) next() u64 {
	l.state = l.state * 6364136223846793005 + 1442695040888963407
	return l.state >> 33
}

fn make_law_msg(dev_id &iot.DeviceId, obs_at provenance.SampleTime, seq u64, payload_len int) NormalizedMessage {
	mut pay := []u8{len: payload_len}
	unsafe { pay.flags.set(.noslices) }
	for i := 0; i < payload_len; i++ {
		pay[i] = u8((int(seq) + i) & 0xff)
	}
	return NormalizedMessage{
		route_val:   'r-law'.clone()
		dest_val:    'mqtts://law.acme.test:8883/v1'.clone()
		dev_id:      dev_id.clone()
		topic_val:   'sensors/law'.clone()
		payload:     pay
		obs_at:      obs_at
		qual_val:    quality.valid()
		seq_val:     seq
		initialized: true
	}
}

fn new_ref_batch_oracle(min_it int, max_it int, init_it int, max_b int, max_age u64, aimd bool, max_ready int, bp flow.BackpressurePolicy, init_now_ns u64) RefBatchOracle {
	mut pending_seqs := []u64{cap: 16}
	unsafe { pending_seqs.flags.set(.noslices) }
	mut ready_vec := []RefBatch{cap: 16}
	unsafe { ready_vec.flags.set(.noslices) }
	mut delivered_vec := []u64{cap: 512}
	unsafe { delivered_vec.flags.set(.noslices) }
	return RefBatchOracle{
		min_items:      min_it
		max_items:      max_it
		max_bytes:      max_b
		max_age_ns:     max_age
		aimd:           aimd
		grow_step:      if aimd { 2 } else { 0 }
		shrink_div:     if aimd { 2 } else { 0 }
		max_ready:      max_ready
		bp:             bp
		target:         init_it
		last_now_ns:    init_now_ns
		next_batch_seq: 1
		pending_seqs:   pending_seqs
		ready:          ready_vec
		delivered:      delivered_vec
	}
}

fn assert_atomic_error_snapshot(before BatchStats, before_dl u64, before_has_dl bool, after BatchStats, after_dl u64, after_has_dl bool, err_code int) {
	assert after.accepted_messages == before.accepted_messages
	assert after.flushed_batches == before.flushed_batches
	assert after.flushed_messages == before.flushed_messages
	assert after.flushed_bytes == before.flushed_bytes
	assert after.delivered_batches == before.delivered_batches
	assert after.delivered_messages == before.delivered_messages
	assert after.dropped_newest_batches == before.dropped_newest_batches
	assert after.dropped_newest_messages == before.dropped_newest_messages
	assert after.evicted_oldest_batches == before.evicted_oldest_batches
	assert after.evicted_oldest_messages == before.evicted_oldest_messages
	assert after.flushes_by_items == before.flushes_by_items
	assert after.flushes_by_bytes == before.flushes_by_bytes
	assert after.flushes_by_age == before.flushes_by_age
	assert after.flushes_by_manual == before.flushes_by_manual
	assert after.flushes_by_close == before.flushes_by_close
	assert after.pending_items == before.pending_items
	assert after.pending_bytes == before.pending_bytes
	assert after.inflight_messages == 0
	assert after.ready_batches == before.ready_batches
	assert after.ready_messages == before.ready_messages
	assert after.target_items == before.target_items
	assert after_has_dl == before_has_dl && after_dl == before_dl
	if err_code == err_limit_exceeded {
		assert after.rejected_oversize == before.rejected_oversize + 1
		assert after.rejected_backpressure == before.rejected_backpressure
	} else if err_code == err_backpressure_full {
		assert after.rejected_oversize == before.rejected_oversize
		assert after.rejected_backpressure == before.rejected_backpressure + 1
	} else {
		assert after.rejected_oversize == before.rejected_oversize
		assert after.rejected_backpressure == before.rejected_backpressure
	}
}

fn run_differential_batch_scenario(seed u64, bp flow.BackpressurePolicy, max_ready int, aimd bool, min_it int, steps int) ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		10_000_000)!
	defer {
		mc.destroy()
	}
	mut mc_wrong := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		10_000_000)!
	defer {
		mc_wrong.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut ident := identity.Identity{}
	make_law_identity_into('tenant-law', 'dev-law', mut ident)!
	defer {
		ident.destroy()
	}
	mut dev_id := iot.device_id_from_identity(&ident)!
	defer {
		dev_id.destroy()
	}

	max_it := 6
	init_it := 3
	max_b := 20
	max_age := u64(50_000)

	mut batcher := new_adaptive_batcher(AdaptiveBatchConfig{
		min_items:         min_it
		max_items:         max_it
		initial_items:     init_it
		max_bytes:         max_b
		max_age_ns:        max_age
		mode:              if aimd { AdaptiveMode.aimd } else { AdaptiveMode.fixed }
		grow_step:         if aimd { 2 } else { 0 }
		shrink_divisor:    if aimd { 2 } else { 0 }
		max_ready_batches: max_ready
		backpressure:      bp
		clock:             mc.monotonic_source()!
	})!
	defer {
		batcher.destroy()
	}

	mut oracle := new_ref_batch_oracle(min_it, max_it, init_it, max_b, max_age, aimd,
		max_ready, bp, mc.monotonic_now_ns())
	defer {
		oracle.destroy()
	}

	mut actual_delivered := []u64{cap: 512}
	unsafe { actual_delivered.flags.set(.noslices) }
	defer {
		unsafe { actual_delivered.free() }
	}

	mut rng := LawLcg{
		state: seed
	}
	mut seq := u64(1)
	t_start := mc.monotonic_now()!

	for step := 0; step < steps; step++ {
		// Alternate bursty (0..4us steps) and trickle (10..80us steps) phases.
		in_burst := (step / 40) % 2 == 0
		dt := if in_burst {
			rng.next() % 4_000
		} else {
			10_000 + (rng.next() % 70_000)
		}
		if dt > 0 {
			mc.advance(time.Duration(dt))!
		}
		now := mc.monotonic_now()!
		op := int(rng.next() % 100)
		before_st := batcher.stats()
		before_dl, before_has_dl := batcher.next_deadline_ns()!

		if op < 58 {
			sz_pick := int(rng.next() % 20)
			msg_bytes := if sz_pick == 0 {
				0
			} else if sz_pick == 1 {
				max_b
			} else if sz_pick == 2 {
				max_b + 5
			} else {
				1 + int(rng.next() % u64(max_b))
			}
			cur_seq := seq
			seq++
			mut msg := make_law_msg(&dev_id, t0, cur_seq, msg_bytes)
			exp := oracle.model_push(cur_seq, msg_bytes, now.nanos())
			if res := batcher.push_at(mut ctx, mut msg, now) {
				assert exp.err_code == 0
				assert !msg.is_valid()
				assert res.outcome == exp.outcome
				assert res.flushed_batches == exp.flushed_batches
				assert res.evicted_batches == exp.evicted_batches
				assert res.dropped_batches == exp.dropped_batches
				assert res.last_reason == exp.last_reason
				assert res.target_items == oracle.target
				// Independent spec-level postcondition: no pending batch may exceed thresholds after ok push!
				if batcher.pending_len() > 0 {
					dl_now, has_dl_now := batcher.next_deadline_ns()!
					assert has_dl_now && now.nanos() < dl_now
					assert batcher.pending_len() < batcher.target_items()
					assert batcher.pending_bytes() < max_b
				}
			} else {
				code := errors.code_of(err)
				errors.destroy_error(err)
				assert code == exp.err_code
				assert msg.is_valid()
				msg.destroy()
				after_dl, after_has_dl := batcher.next_deadline_ns()!
				assert_atomic_error_snapshot(before_st, before_dl, before_has_dl, batcher.stats(),
					after_dl, after_has_dl, code)
			}
		} else if op < 74 {
			exp := oracle.model_flush(now.nanos(), .max_age, true, false)
			if res := batcher.poll_flush_at(mut ctx, now) {
				assert exp.err_code == 0
				assert res.flushed == exp.flushed
				assert res.outcome == exp.outcome
				assert res.reason == exp.reason
				assert res.flushed_items == exp.flushed_items
				assert res.flushed_bytes == exp.flushed_bytes
				assert res.target_items == oracle.target
				// Spec-level postcondition: no pending item older than max_age_ns after ok poll_flush!
				if batcher.pending_len() > 0 {
					dl_now, has_dl_now := batcher.next_deadline_ns()!
					assert has_dl_now && now.nanos() < dl_now
				}
			} else {
				code := errors.code_of(err)
				errors.destroy_error(err)
				assert code == exp.err_code
				after_dl, after_has_dl := batcher.next_deadline_ns()!
				assert_atomic_error_snapshot(before_st, before_dl, before_has_dl, batcher.stats(),
					after_dl, after_has_dl, code)
			}
		} else if op < 80 {
			exp := oracle.model_flush(now.nanos(), .manual, false, false)
			if res := batcher.flush_now_at(mut ctx, now) {
				assert exp.err_code == 0
				assert res.flushed == exp.flushed
				assert res.outcome == exp.outcome
				assert res.reason == exp.reason
				assert res.flushed_items == exp.flushed_items
				assert res.flushed_bytes == exp.flushed_bytes
				assert res.target_items == oracle.target
				assert batcher.pending_len() == 0
			} else {
				code := errors.code_of(err)
				errors.destroy_error(err)
				assert code == exp.err_code
				after_dl, after_has_dl := batcher.next_deadline_ns()!
				assert_atomic_error_snapshot(before_st, before_dl, before_has_dl, batcher.stats(),
					after_dl, after_has_dl, code)
			}
		} else if op < 95 {
			exp_b, exp_ok := oracle.model_recv()
			mut got_b, got_ok := batcher.try_receive_batch()!
			assert got_ok == exp_ok
			if got_ok {
				assert got_b.len() == exp_b.seqs.len
				assert got_b.len() >= 1 && got_b.len() <= max_it
				assert got_b.bytes() == exp_b.bytes
				assert got_b.bytes() <= max_b
				assert got_b.seq() == exp_b.seq
				assert got_b.oldest_ns() == exp_b.oldest_ns
				assert got_b.flushed_ns() == exp_b.flushed_ns
				assert got_b.age_ns() == exp_b.flushed_ns - exp_b.oldest_ns
				assert got_b.reason() == exp_b.reason
				for i := 0; i < got_b.len(); i++ {
					mut item := got_b.at(i)!
					assert item.sequence() == exp_b.seqs[i]
					actual_delivered << item.sequence()
					item.destroy()
				}
				got_b.destroy()
				if exp_b.seqs.cap > 0 {
					unsafe { exp_b.seqs.free() }
				}
			}
		} else if op < 97 {
			// Inject wrong clock domain on push_at / poll_flush_at / flush_now_at -> 100% atomic!
			t_wrong := mc_wrong.monotonic_now()!
			if step % 3 == 0 {
				mut msg := make_law_msg(&dev_id, t0, 999_999, 2)
				if _ := batcher.push_at(mut ctx, mut msg, t_wrong) {
					assert false
				} else {
					assert errors.code_of(err) == err_clock_domain_mismatch
					errors.destroy_error(err)
				}
				assert msg.is_valid()
				msg.destroy()
			} else if step % 3 == 1 {
				if _ := batcher.poll_flush_at(mut ctx, t_wrong) {
					assert false
				} else {
					assert errors.code_of(err) == err_clock_domain_mismatch
					errors.destroy_error(err)
				}
			} else {
				if _ := batcher.flush_now_at(mut ctx, t_wrong) {
					assert false
				} else {
					assert errors.code_of(err) == err_clock_domain_mismatch
					errors.destroy_error(err)
				}
			}
			after_dl, after_has_dl := batcher.next_deadline_ns()!
			assert_atomic_error_snapshot(before_st, before_dl, before_has_dl, batcher.stats(),
				after_dl, after_has_dl, err_clock_domain_mismatch)
		} else {
			// Inject genuine clock regression on push_at / poll_flush_at / flush_now_at -> 100% atomic!
			if t_start.nanos() < oracle.last_now_ns {
				if step % 2 == 0 {
					mut msg := make_law_msg(&dev_id, t0, 999_998, 2)
					if _ := batcher.push_at(mut ctx, mut msg, t_start) {
						assert false
					} else {
						assert errors.code_of(err) == err_clock_regression
						errors.destroy_error(err)
					}
					assert msg.is_valid()
					msg.destroy()
				} else {
					if _ := batcher.poll_flush_at(mut ctx, t_start) {
						assert false
					} else {
						assert errors.code_of(err) == err_clock_regression
						errors.destroy_error(err)
					}
				}
				after_dl, after_has_dl := batcher.next_deadline_ns()!
				assert_atomic_error_snapshot(before_st, before_dl, before_has_dl, batcher.stats(),
					after_dl, after_has_dl, err_clock_regression)
			}
		}

		// Step-by-step full stats & conservation verification against independent oracle.
		assert batcher.target_items() == oracle.target
		assert batcher.target_items() >= min_it && batcher.target_items() <= max_it
		assert batcher.pending_len() == oracle.pending_seqs.len
		assert batcher.pending_bytes() == oracle.pending_byts
		dl, has_dl := batcher.next_deadline_ns()!
		if oracle.pending_seqs.len == 0 {
			assert !has_dl && dl == 0
		} else {
			assert has_dl && dl == oracle.oldest_ns + max_age
		}
		st := batcher.stats()
		assert st.accepted_messages == oracle.accepted
		assert st.flushed_batches == oracle.flushed_batches
		assert st.flushed_messages == oracle.flushed_msgs
		assert st.flushed_bytes == oracle.flushed_bytes
		assert st.delivered_batches == oracle.delivered_btchs
		assert st.delivered_messages == u64(oracle.delivered.len)
		assert st.dropped_newest_batches == oracle.dropped_btchs
		assert st.dropped_newest_messages == oracle.dropped_msgs
		assert st.evicted_oldest_batches == oracle.evicted_btchs
		assert st.evicted_oldest_messages == oracle.evicted_msgs
		assert st.rejected_oversize == oracle.oversize_rej
		assert st.rejected_backpressure == oracle.bp_rej
		assert st.flushes_by_items == oracle.by_items
		assert st.flushes_by_bytes == oracle.by_bytes
		assert st.flushes_by_age == oracle.by_age
		assert st.flushes_by_manual == oracle.by_manual
		assert st.flushes_by_close == oracle.by_close
		assert st.inflight_messages == 0
		assert st.ready_batches == oracle.ready.len
		assert st.ready_messages == oracle.ready_msg_count()
		assert st.accepted_messages == st.delivered_messages + u64(st.pending_items) + u64(st.inflight_messages) + u64(st.ready_messages) + st.dropped_newest_messages + st.evicted_oldest_messages
	}

	// If .fail_fast is full with pending > 0, verify close_and_flush fails atomically and stays open!
	end_now := mc.monotonic_now()!
	if bp == .fail_fast && oracle.ready.len >= max_ready && oracle.pending_seqs.len > 0 {
		before_st := batcher.stats()
		before_dl, before_has_dl := batcher.next_deadline_ns()!
		exp_fail := oracle.model_flush(end_now.nanos(), .close, false, true)
		assert exp_fail.err_code == err_backpressure_full
		if _ := batcher.close_and_flush_at(mut ctx, end_now) {
			assert false
		} else {
			assert errors.code_of(err) == err_backpressure_full
			errors.destroy_error(err)
		}
		after_dl, after_has_dl := batcher.next_deadline_ns()!
		assert_atomic_error_snapshot(before_st, before_dl, before_has_dl, batcher.stats(),
			after_dl, after_has_dl, err_backpressure_full)
	}

	// Drain ready batches, then close_and_flush cleanly.
	for {
		exp_b, exp_ok := oracle.model_recv()
		mut got_b, got_ok := batcher.try_receive_batch()!
		assert got_ok == exp_ok
		if !got_ok {
			break
		}
		assert got_b.seq() == exp_b.seq
		for i := 0; i < got_b.len(); i++ {
			mut item := got_b.at(i)!
			assert item.sequence() == exp_b.seqs[i]
			actual_delivered << item.sequence()
			item.destroy()
		}
		got_b.destroy()
		if exp_b.seqs.cap > 0 {
			unsafe { exp_b.seqs.free() }
		}
	}

	exp_cf := oracle.model_flush(end_now.nanos(), .close, false, true)
	cf := batcher.close_and_flush_at(mut ctx, end_now)!
	assert exp_cf.err_code == 0 && cf.flushed == exp_cf.flushed && cf.outcome == exp_cf.outcome

	// Post-close mutators must fail closed with err_closed.
	mut late_msg := make_law_msg(&dev_id, t0, 999_997, 1)
	if _ := batcher.push_at(mut ctx, mut late_msg, end_now) {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	assert late_msg.is_valid()
	late_msg.destroy()
	if _ := batcher.poll_flush_at(mut ctx, end_now) {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}

	for {
		exp_b, exp_ok := oracle.model_recv()
		if mut got_b, got_ok := batcher.try_receive_batch() {
			assert got_ok && exp_ok
			assert got_b.seq() == exp_b.seq
			for i := 0; i < got_b.len(); i++ {
				mut item := got_b.at(i)!
				assert item.sequence() == exp_b.seqs[i]
				actual_delivered << item.sequence()
				item.destroy()
			}
			got_b.destroy()
			if exp_b.seqs.cap > 0 {
				unsafe { exp_b.seqs.free() }
			}
		} else {
			assert errors.code_of(err) == err_closed
			errors.destroy_error(err)
			assert !exp_ok
			break
		}
	}

	// Final exact 1:1 sequence equivalence and zero duplicates/losses.
	assert actual_delivered.len == oracle.delivered.len
	for i := 0; i < actual_delivered.len; i++ {
		assert actual_delivered[i] == oracle.delivered[i]
		if i > 0 {
			assert actual_delivered[i] > actual_delivered[i - 1]
		}
	}
	final_st := batcher.stats()
	assert final_st.pending_items == 0
	assert final_st.inflight_messages == 0
	assert final_st.ready_batches == 0
	assert final_st.ready_messages == 0
	assert final_st.accepted_messages == final_st.delivered_messages + final_st.dropped_newest_messages + final_st.evicted_oldest_messages
}

fn test_law_adaptive_batcher_differential_oracle() ! {
	// 1. Lossless AIMD + .fail_fast (max_ready = 3 and strict atomic max_ready = 1)
	run_differential_batch_scenario(0xAD15_0001, .fail_fast, 3, true, 2, 300)!
	run_differential_batch_scenario(0xAD15_0002, .fail_fast, 1, true, 2, 250)!
	// 2. min_items = 1 exercises .max_age shrink-to-1 + .size_items post-flush in a single push!
	run_differential_batch_scenario(0xAD15_0006, .fail_fast, 3, true, 1, 300)!
	// 3. Fixed mode + .fail_fast
	run_differential_batch_scenario(0xAD15_0003, .fail_fast, 2, false, 2, 200)!
	// 4. AIMD + .drop_oldest (exact conservation with evictions)
	run_differential_batch_scenario(0xAD15_0004, .drop_oldest, 2, true, 1, 300)!
	// 5. AIMD + .drop_newest (exact conservation with drops)
	run_differential_batch_scenario(0xAD15_0005, .drop_newest, 2, true, 1, 300)!
}
