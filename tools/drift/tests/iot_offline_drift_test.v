module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import iot
import iot.offline
import observations.provenance
import observations.quality
import observe
import os
import security.identity
import security.primitives
import storage.journal
import time
import x.json2

fn make_off_drift_identity_into(tenant_id string, device_key string, mut out_ident identity.Identity) ! {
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

fn make_off_drift_device_id_into(tenant_id string, device_key string, mut out_id iot.DeviceId) ! {
	mut ident := identity.Identity{}
	make_off_drift_identity_into(tenant_id, device_key, mut ident)!
	out_id = iot.device_id_from_identity(&ident)!
	ident.destroy()
}

fn off_drift_cfg(max_entries int, max_dedup int, max_retries u32, overflow offline.OverflowPolicy) offline.SpoolConfig {
	return offline.SpoolConfig{
		tenant_id:         'tenant-acme'
		max_entries:       max_entries
		max_payload_bytes: 1024
		max_dedup_keys:    max_dedup
		max_retries:       max_retries
		overflow:          overflow
		journal:           journal.JournalConfig{
			durability:       .buffered_write
			checksum:         .crc32c
			recovery:         .truncate_corrupt_tail
			max_record_bytes: 4096
			max_total_bytes:  65536
		}
	}
}

fn status_str(s offline.DeliveryStatus) string {
	return match s {
		.unset { 'unset' }
		.pending { 'pending' }
		.inflight { 'inflight' }
		.acked { 'acked' }
		.retry_scheduled { 'retry_scheduled' }
		.dead_letter { 'dead_letter' }
	}
}

fn run_iot_offline_case(mut dctx drift_v.DriftContext, case_id string) ! {
	op := dctx.when_str(case_id, 'operation')!
	defer {
		unsafe { op.free() }
	}
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	mut observed_writes := []string{}
	defer {
		unsafe { observed_writes.free() }
	}

	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	wall := clock.from_v_time(time.unix(1700000000), .manual)!
	t0 := provenance.from_device_clock_with_wall(1, 500, wall)!
	q0 := quality.valid()
	mut dev := iot.DeviceId{}
	make_off_drift_device_id_into('tenant-acme', 'dev-a', mut dev)!
	defer {
		dev.destroy()
	}
	mut p1 := [u8(`t`), `e`, `l`, `-`, `1`]
	defer {
		unsafe { p1.free() }
	}

	match op {
		'offline_enqueue_ack_checkpoint' {
			mut sp := offline.open_memory(off_drift_cfg(4, 4, 2, .reject_new))!
			defer {
				sp.destroy()
			}
			_ = sp.enqueue(&ctx, &dev, 'k1', p1, t0, q0)!
			_ = sp.enqueue(&ctx, &dev, 'k2', p1, t0, q0)!
			mut batch := sp.pending(10)!
			assert batch.len() == 2
			batch.destroy()
			d1 := sp.mark_inflight(&ctx, 1, 100)!
			_ = sp.ack(&ctx, 1, d1.attempt_id)!
			d2 := sp.mark_inflight(&ctx, 2, 200)!
			ck := sp.ack(&ctx, 2, d2.attempt_id)!
			int_out = i64(ck.committed_seq)
			int_sec = i64(ck.acked_count)
			bool_out = ck.is_valid()
			bool_sec = offline.is_lossless_under_drop_oldest()
		}
		'offline_deduplicate_enqueue' {
			mut sp := offline.open_memory(off_drift_cfg(4, 4, 2, .reject_new))!
			defer {
				sp.destroy()
			}
			_ = sp.enqueue(&ctx, &dev, 'k1', p1, t0, q0)!
			r2 := sp.enqueue(&ctx, &dev, 'k1', p1, t0, q0)!
			int_out = i64(r2.seq)
			int_sec = i64(sp.stats().total_enqueued)
			bool_out = r2.deduplicated
		}
		'offline_overflow_reject_new' {
			mut sp := offline.open_memory(off_drift_cfg(2, 2, 2, .reject_new))!
			defer {
				sp.destroy()
			}
			_ = sp.enqueue(&ctx, &dev, 'k1', p1, t0, q0)!
			_ = sp.enqueue(&ctx, &dev, 'k2', p1, t0, q0)!
			if _ := sp.enqueue(&ctx, &dev, 'k3', p1, t0, q0) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(sp.stats().total_enqueued)
		}
		'offline_overflow_drop_oldest' {
			mut sp := offline.open_memory(off_drift_cfg(2, 4, 2, .drop_oldest_unacked))!
			defer {
				sp.destroy()
			}
			_ = sp.enqueue(&ctx, &dev, 'k1', p1, t0, q0)!
			_ = sp.enqueue(&ctx, &dev, 'k2', p1, t0, q0)!
			r3 := sp.enqueue(&ctx, &dev, 'k3', p1, t0, q0)!
			int_out = i64(sp.stats().dropped_count)
			bool_out = r3.dropped_oldest
			bool_sec = offline.is_lossless_under_drop_oldest()
		}
		'offline_retry_to_dead_letter' {
			mut sp := offline.open_memory(off_drift_cfg(4, 4, 2, .reject_new))!
			defer {
				sp.destroy()
			}
			_ = sp.enqueue(&ctx, &dev, 'k1', p1, t0, q0)!
			d1 := sp.mark_inflight(&ctx, 1, 100)!
			_ = sp.record_retry(&ctx, 1, d1.attempt_id, -1, 150)!
			d2 := sp.mark_inflight(&ctx, 1, 200)!
			_ = sp.record_retry(&ctx, 1, d2.attempt_id, -2, 250)!
			ds := sp.delivery_state(1)!
			status = status_str(ds.status)
			int_out = i64(sp.stats().acked_count)
			mut dl := sp.dead_letter(10)!
			int_sec = i64(dl.len())
			dl.destroy()
			bool_out = sp.checkpoint()!.is_valid()
		}
		'offline_stale_attempt_rejected' {
			mut sp := offline.open_memory(off_drift_cfg(4, 4, 3, .reject_new))!
			defer {
				sp.destroy()
			}
			_ = sp.enqueue(&ctx, &dev, 'k1', p1, t0, q0)!
			d1 := sp.mark_inflight(&ctx, 1, 100)!
			_ = sp.record_retry(&ctx, 1, d1.attempt_id, -1, 150)!
			_ = sp.mark_inflight(&ctx, 1, 200)!
			if _ := sp.ack(&ctx, 1, d1.attempt_id) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'offline_out_of_order_ack' {
			mut sp := offline.open_memory(off_drift_cfg(4, 4, 2, .reject_new))!
			defer {
				sp.destroy()
			}
			_ = sp.enqueue(&ctx, &dev, 'k1', p1, t0, q0)!
			_ = sp.enqueue(&ctx, &dev, 'k2', p1, t0, q0)!
			d2 := sp.mark_inflight(&ctx, 2, 100)!
			ck1 := sp.ack(&ctx, 2, d2.attempt_id)!
			int_out = i64(ck1.committed_seq)
			d1 := sp.mark_inflight(&ctx, 1, 200)!
			ck2 := sp.ack(&ctx, 1, d1.attempt_id)!
			int_sec = i64(ck2.committed_seq)
		}
		'offline_file_crash_recovery' {
			tdir := os.temp_dir()
			mut fname := 'iot_offline_drift_${os.getpid()}.jrnl'
			jpath := '${tdir}/${fname}'
			unsafe {
				fname.free()
				tdir.free()
			}
			if os.exists(jpath) {
				os.rm(jpath)!
			}
			defer {
				if os.exists(jpath) {
					os.rm(jpath) or {}
				}
				unsafe { jpath.free() }
			}
			mut pay2 := 'telemetry-payload-2'.bytes()
			defer {
				unsafe { pay2.free() }
			}
			cfg := off_drift_cfg(4, 8, 3, .reject_new)
			mut sp1 := offline.open_file(jpath, cfg)!
			_ = sp1.enqueue(&ctx, &dev, 'dedup-1', p1, t0, q0)!
			_ = sp1.enqueue(&ctx, &dev, 'dedup-2', pay2, t0, q0)!
			d1 := sp1.mark_inflight(&ctx, 1, 100)!
			_ = sp1.ack(&ctx, 1, d1.attempt_id)!
			_ = sp1.mark_inflight(&ctx, 2, 200)!
			sp1.sync()!
			sp1.close()!
			sp1.destroy()

			mut sp2 := offline.open_file(jpath, cfg)!
			defer {
				sp2.destroy()
			}
			status = status_str(sp2.delivery_state(2)!.status)
			mut batch := sp2.pending(10)!
			defer {
				batch.destroy()
			}
			mut e2 := batch.at(0)!
			defer {
				e2.destroy()
			}
			text_out = e2.payload_view().bytestr()
			dup := sp2.enqueue(&ctx, &dev, 'dedup-1', p1, t0, q0)!
			int_out = i64(dup.seq)
			bool_out = dup.deduplicated
		}
		'offline_unauthenticated_rejected' {
			mut sp := offline.open_memory(off_drift_cfg(4, 4, 2, .reject_new))!
			defer {
				sp.destroy()
			}
			mut unauth := iot.new_discovery_hint('tenant-acme', 'dev-a', 'mdns')!
			defer {
				unauth.destroy()
			}
			if _ := sp.enqueue(&ctx, &unauth, 'k1', p1, t0, q0) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'offline_zero_config' {
			if _ := offline.open_memory(offline.SpoolConfig{}) {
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
	obs_map['int_secondary'] = json2.Any(int_sec)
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
	dctx.check_projection(case_id, obs)!
	if !dctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		dctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_iot_offline_contract() ! {
	cases := [
		'enqueue-pending-and-ack-advances-verified-checkpoint',
		'dedup-key-returns-existing-seq-without-duplicate',
		'overflow-reject-new-fails-atomically',
		'overflow-drop-oldest-evicts-and-counts-loss',
		'retry-distinct-from-ack-and-inspectable-dead-letter',
		'stale-attempt-id-rejected-for-ack-and-retry',
		'out-of-order-ack-holds-contiguous-checkpoint',
		'file-backed-reopen-recovers-inflight-payload-and-dedup',
		'unauthenticated-device-rejected',
		'zero-config-and-undersized-dedup-rejected',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'iot-offline'
		test:     'tools.drift.tests.iot_offline_drift_test#test_iot_offline_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_iot_offline_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
