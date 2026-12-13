module twin

import base.clock as base_clock
import iot
import observations.provenance
import observations.quality
import observe
import security.identity
import security.primitives
import syncdata.clock
import time

fn make_law_device_id_into(tenant_id string, device_key string, mut out_id iot.DeviceId) ! {
	mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000000),
		.manual)!, 1_000_000)!
	clk := observe.manual_clock_ref(mc) or {
		mc.destroy()
		return err
	}
	mut key_bytes := [u8(`k`), `e`, `y`, `-`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`,
		`a`, `b`, `c`, `d`, `e`, `f`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`, `b`]
	mut hmac_key := primitives.new_key(primitives.KeyConfig{
		key_id:      'idp-k1'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, key_bytes) or {
		unsafe { key_bytes.free() }
		mc.destroy()
		return err
	}
	unsafe { key_bytes.free() }
	mut tok := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'idp-k1'
		sub:      device_key
		iss:      'idp.acme.test'
		aud:      'iot.control'
		tenant:   tenant_id
		jti:      'jti-law'
		nonce:    'n-law'
		exp_unix: 1700003600
		has_nbf:  true
		nbf_unix: 1700000000
		has_iat:  true
		iat_unix: 1700000000
	}, &hmac_key, 2048) or {
		hmac_key.destroy()
		mc.destroy()
		return err
	}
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
	}) or {
		unsafe {
			issuers.free()
			algs.free()
			tok.free()
		}
		hmac_key.destroy()
		mc.destroy()
		return err
	}
	unsafe {
		issuers.free()
		algs.free()
	}
	mut claims := verifier.verify_hs256(tok, 'idp.acme.test', &hmac_key, 'n-law') or {
		unsafe { tok.free() }
		verifier.destroy()
		hmac_key.destroy()
		mc.destroy()
		return err
	}
	unsafe { tok.free() }
	mut ident := claims.to_identity() or {
		claims.destroy()
		verifier.destroy()
		hmac_key.destroy()
		mc.destroy()
		return err
	}
	claims.destroy()
	verifier.destroy()
	hmac_key.destroy()
	mc.destroy()
	out_id = iot.device_id_from_identity(&ident) or {
		ident.destroy()
		return err
	}
	ident.destroy()
}

fn make_law_twin(dev_id &iot.DeviceId, replica_num u64, policy ConflictPolicy) !Twin {
	rep := clock.new_replica_id(replica_num)!
	return new_twin(TwinConfig{
		device_id:       *dev_id
		local_replica:   rep
		conflict_policy: policy
		max_properties:  16
		max_key_bytes:   64
		max_value_bytes: 128
		max_age:         30 * time.second
		vector_clock:    clock.VectorClockConfig{
			max_replicas: 8
			max_counter:  1000
		}
	})
}

fn test_law_intent_observation_orthogonality() ! {
	mut dev_id := iot.DeviceId{}
	make_law_device_id_into('tenant-law', 'pump-law', mut dev_id)!
	defer {
		dev_id.destroy()
	}
	mut tw := make_law_twin(&dev_id, 1, .prefer_higher_replica)!
	defer {
		tw.destroy()
	}
	mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000000),
		.manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	mut src := provenance.new_source('sensor-law')!
	defer {
		src.destroy()
	}

	v1 := new_i64_value(100)
	v2 := new_i64_value(200)
	_ = tw.set_desired('k1', &v1, 0)!
	assert tw.reported_count() == 0
	assert tw.reported_revision() == 0

	t0 := provenance.from_instant(mc.monotonic_now()!)!
	_ = tw.report_observed('k1', &v2, t0, quality.valid(), src)!
	assert tw.desired_count() == 1
	assert tw.desired_revision() == 1
	mut d_prop := tw.desired_get('k1')!
	assert d_prop.value_clone().i64_value() or { 0 } == 100
	d_prop.destroy()

	mc.advance(1 * time.second)!
	t1 := provenance.from_instant(mc.monotonic_now()!)!
	_ = tw.report_absent('k2', t1, quality.unknown(.comm_loss)!, src)!
	assert tw.desired_count() == 1
	assert tw.desired_revision() == 1
}

fn test_law_revision_join_semilattice() ! {
	vc_cfg := clock.VectorClockConfig{
		max_replicas: 8
		max_counter:  1000
	}
	r1 := clock.new_replica_id(1)!
	r2 := clock.new_replica_id(2)!
	r3 := clock.new_replica_id(3)!

	mut a := new_revision(vc_cfg)!
	mut b := new_revision(vc_cfg)!
	mut c := new_revision(vc_cfg)!
	defer {
		a.destroy()
		b.destroy()
		c.destroy()
	}
	_ = a.advance(r1)!
	_ = a.advance(r1)!
	_ = b.advance(r2)!
	_ = c.advance(r3)!
	assert a.compare(&b)! == .concurrent

	// Idempotence: merge(a, a) == a
	mut a_idem := a.clone()!
	defer {
		a_idem.destroy()
	}
	a_idem.merge(&a)!
	assert a_idem.compare(&a)! == .equal
	assert a_idem.local_seq() == a.local_seq()

	// Commutativity: merge(a, b) == merge(b, a)
	mut ab := a.clone()!
	mut ba := b.clone()!
	defer {
		ab.destroy()
		ba.destroy()
	}
	ab.merge(&b)!
	ba.merge(&a)!
	assert ab.compare(&ba)! == .equal
	assert ab.local_seq() == ba.local_seq()

	// Associativity: merge(merge(a, b), c) == merge(a, merge(b, c))
	mut lhs := a.clone()!
	lhs.merge(&b)!
	lhs.merge(&c)!
	mut bc := b.clone()!
	bc.merge(&c)!
	mut rhs := a.clone()!
	rhs.merge(&bc)!
	defer {
		lhs.destroy()
		bc.destroy()
		rhs.destroy()
	}
	assert lhs.compare(&rhs)! == .equal
	assert lhs.local_seq() == rhs.local_seq()
}

fn test_law_replicated_order_independence_and_float_equality() ! {
	mut dev_id := iot.DeviceId{}
	make_law_device_id_into('tenant-law', 'pump-law', mut dev_id)!
	defer {
		dev_id.destroy()
	}
	mut tw_a := make_law_twin(&dev_id, 1, .prefer_higher_replica)!
	mut tw_b := make_law_twin(&dev_id, 2, .prefer_higher_replica)!
	mut tw_c := make_law_twin(&dev_id, 3, .prefer_higher_replica)!
	mut tw_d := make_law_twin(&dev_id, 4, .prefer_higher_replica)!
	defer {
		tw_a.destroy()
		tw_b.destroy()
		tw_c.destroy()
		tw_d.destroy()
	}

	va := new_f64_value(-0.0)!
	vb := new_f64_value(0.0)!
	assert va.equals(&vb)

	v_a := new_i64_value(11)
	v_b := new_i64_value(22)
	_ = tw_a.set_desired('pressure', &v_a, 0)!
	_ = tw_b.set_desired('pressure', &v_b, 0)!

	mut ua := tw_a.export_desired_update('pressure')!
	mut ub := tw_b.export_desired_update('pressure')!
	defer {
		ua.destroy()
		ub.destroy()
	}

	// Order 1: A then B
	_ = tw_c.merge_remote_desired(&ua)!
	_ = tw_c.merge_remote_desired(&ub)!

	// Order 2: B then A
	_ = tw_d.merge_remote_desired(&ub)!
	_ = tw_d.merge_remote_desired(&ua)!

	mut pc := tw_c.desired_get('pressure')!
	mut pd := tw_d.desired_get('pressure')!
	defer {
		pc.destroy()
		pd.destroy()
	}
	pc_val := pc.value_clone()
	pd_val := pd.value_clone()
	assert pc_val.equals(&pd_val)
	assert pc.writer().equal(pd.writer())

	mut rc := tw_c.desired_revision_clone()!
	mut rd := tw_d.desired_revision_clone()!
	defer {
		rc.destroy()
		rd.destroy()
	}
	assert rc.compare(&rd)! == .equal
	assert rc.local_seq() == rd.local_seq()
}
