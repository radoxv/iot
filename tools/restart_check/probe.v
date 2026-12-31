module main

import base.clock
import base.context as bctx
import base.errors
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

const spool_cfg = offline.SpoolConfig{
	tenant_id:         'restart-test'
	max_entries:       4
	max_payload_bytes: 128
	max_dedup_keys:    8
	max_retries:       3
	overflow:          .reject_new
	journal:           journal.JournalConfig{
		durability:       .fsync_full
		checksum:         .crc32c
		recovery:         .strict_fail
		max_record_bytes: 4096
		max_total_bytes:  65536
	}
}

fn crash_cut() IError {
	println('READY')
	flush_stdout()
	_ = os.get_line()
	return error('crash cut returned without SIGKILL')
}

fn fixture_device() !iot.DeviceId {
	// Use a fixed test credential; enqueue requires a verified device identity.
	wall := clock.from_v_time(time.unix(1700000000), .manual)!
	mut clk := clock.new_manual_clock(wall, 1000)!
	defer {
		clk.destroy()
	}
	key_bytes := 'restart-probe-test-key-0123456789'.bytes()
	issuers := ['restart.test']
	algs := [identity.TokenAlg.hs256]
	defer {
		unsafe {
			key_bytes.free()
			issuers.free()
			algs.free()
		}
	}
	mut key := primitives.new_key(primitives.KeyConfig{
		key_id:      'restart-key'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, key_bytes)!
	defer {
		key.destroy()
	}
	token := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'restart-key'
		sub:      'probe-device'
		iss:      'restart.test'
		aud:      'iot.control'
		tenant:   spool_cfg.tenant_id
		jti:      'restart-token'
		nonce:    'restart-nonce'
		exp_unix: 1700003600
		has_nbf:  true
		nbf_unix: 1700000000
		has_iat:  true
		iat_unix: 1700000000
	}, &key, 2048)!
	defer {
		unsafe { token.free() }
	}
	mut verifier := identity.new_token_verifier(identity.VerifierConfig{
		allowed_issuers:    issuers
		allowed_algs:       algs
		expected_audience:  'iot.control'
		max_clock_skew_sec: 30
		max_token_bytes:    2048
		require_nonce:      true
		require_jti:        true
		clock:              observe.manual_clock_ref(clk)!
	})!
	defer {
		verifier.destroy()
	}
	mut claims := verifier.verify_hs256(token, 'restart.test', &key, 'restart-nonce')!
	defer {
		claims.destroy()
	}
	mut ident := claims.to_identity()!
	defer {
		ident.destroy()
	}
	return iot.device_id_from_identity(&ident)
}

fn run() ! {
	phase := os.args[1]
	path := '${os.args[2]}/spool.journal'
	payload := 'offline sample'.bytes()
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
		unsafe {
			path.free()
			payload.free()
		}
	}
	mut spool := offline.open_file(path, spool_cfg)!
	defer {
		spool.destroy()
	}
	if phase == 'write' {
		mut dev := fixture_device()!
		defer {
			dev.destroy()
		}
		wall := clock.from_v_time(time.unix(1700000000), .manual)!
		sample := provenance.from_device_clock_with_wall(42, 100, wall)!
		qual := quality.new_quality(.valid, .ok, 1)!
		enqueued := spool.enqueue(&ctx, &dev, 'sample-1', payload, sample, qual)!
		assert enqueued.seq == 1 && !enqueued.deduplicated
		attempt := spool.mark_inflight(&ctx, 1, 200)!
		assert attempt.status == .inflight && attempt.attempts == 1 && attempt.attempt_id > 0
		return crash_cut()
	}
	mut batch := spool.pending(4)!
	defer {
		batch.destroy()
	}
	state := spool.delivery_state(1)!
	if phase == 'recover' {
		assert batch.len() == 1
		mut entry := batch.at(0)!
		defer {
			entry.destroy()
		}
		assert entry.seq() == 1 && entry.device_key() == 'probe-device'
		assert entry.dedup_key() == 'sample-1' && entry.payload_view() == payload
		assert state.status == .retry_scheduled && state.attempts == 1 && state.attempt_id > 0
		retry := spool.mark_inflight(&ctx, 1, 300)!
		assert retry.attempts == 2 && retry.attempt_id > state.attempt_id
		if _ := spool.ack(&ctx, 1, state.attempt_id) {
			return error('pre-crash attempt was allowed to acknowledge redelivery')
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			assert code == offline.err_stale_attempt
		}
		ack := spool.ack(&ctx, 1, retry.attempt_id)!
		assert ack.is_valid() && ack.committed_seq == 1 && ack.acked_count == 1
		return crash_cut()
	}
	assert phase == 'verify'
	assert batch.len() == 0 && state.status == .acked && state.attempts == 2
	checkpoint := spool.checkpoint()!
	assert checkpoint.is_valid() && checkpoint.committed_seq == 1 && checkpoint.acked_count == 1
	spool.close()!
}

fn main() {
	run() or {
		eprintln(err.msg())
		errors.destroy_error(err)
		exit(1)
	}
}
