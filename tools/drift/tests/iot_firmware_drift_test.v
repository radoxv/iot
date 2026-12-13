module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import inspect
import iot
import iot.firmware
import observe
import security.identity
import security.primitives
import security.updates
import time
import x.json2

fn fw_drift_verify(self voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	_ = self
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn fw_drift_selftest(self voidptr) ! {
	_ = self
}

fn fw_drift_sign(key []u8, msg []u8) ![]u8 {
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			unsafe { mac.free() }
		}
	}
	_ = primitives.hmac_sha256_into(key, msg, mut mac)!
	ok = true
	return mac
}

fn make_fw_drift_provider() !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'fw-drift-ed25519'
		algorithm:    .ed25519
		verify_fn:    fw_drift_verify
		self_test_fn: fw_drift_selftest
	})
}

fn make_fw_drift_key() []u8 {
	mut k := []u8{len: 32, cap: 32}
	unsafe { k.flags.set(.noslices) }
	for i := 0; i < 32; i++ {
		k[i] = u8(0x41 + i)
	}
	return k
}

fn make_fw_drift_device_id(clk observe.ClockRef) !iot.DeviceId {
	mut key_bytes := []u8{len: 32, cap: 32}
	unsafe { key_bytes.flags.set(.noslices) }
	defer {
		unsafe { key_bytes.free() }
	}
	for i := 0; i < 32; i++ {
		key_bytes[i] = u8(0x10 + i)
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
		sub:      'dev-fw-drift'
		iss:      'idp.acme.test'
		aud:      'iot.control'
		tenant:   'tenant-acme'
		jti:      'jti-fw-drift'
		nonce:    'n-fw-drift'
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
	mut claims := verifier.verify_hs256(tok, 'idp.acme.test', &hmac_key, 'n-fw-drift')!
	defer {
		claims.destroy()
	}
	mut ident := claims.to_identity()!
	defer {
		ident.destroy()
	}
	return iot.device_id_from_identity(&ident)
}

struct DriftBootloader {
mut:
	slot_a      firmware.PartitionInfo
	slot_b      firmware.PartitionInfo
	stage_calls int
}

fn drift_boot_stage(self voidptr, mut ctx bctx.Context, slot firmware.PartitionSlot, fw &firmware.FirmwareRef, artifact []u8) ! {
	_ = ctx
	_ = artifact
	mut b := unsafe { &DriftBootloader(self) }
	b.stage_calls++
	info := firmware.PartitionInfo{
		slot:           slot
		state:          .staged
		version:        fw.version()
		security_epoch: fw.security_epoch()
		digest:         fw.digest()
	}
	if slot == .slot_a {
		b.slot_a = info
	} else {
		b.slot_b = info
	}
}

fn drift_boot_activate(self voidptr, mut ctx bctx.Context, slot firmware.PartitionSlot) ! {
	_ = ctx
	mut b := unsafe { &DriftBootloader(self) }
	if slot == .slot_a {
		b.slot_a = firmware.PartitionInfo{
			...b.slot_a
			state:         .pending_trial
			boot_attempts: b.slot_a.boot_attempts + 1
		}
	} else {
		b.slot_b = firmware.PartitionInfo{
			...b.slot_b
			state:         .pending_trial
			boot_attempts: b.slot_b.boot_attempts + 1
		}
	}
}

fn drift_boot_confirm(self voidptr, slot firmware.PartitionSlot) ! {
	mut b := unsafe { &DriftBootloader(self) }
	if slot == .slot_a {
		b.slot_a = firmware.PartitionInfo{
			...b.slot_a
			state: .active_confirmed
		}
		if b.slot_b.state == .active_confirmed || b.slot_b.state == .pending_trial {
			b.slot_b = firmware.PartitionInfo{
				...b.slot_b
				state: .inactive
			}
		}
	} else {
		b.slot_b = firmware.PartitionInfo{
			...b.slot_b
			state: .active_confirmed
		}
		if b.slot_a.state == .active_confirmed || b.slot_a.state == .pending_trial {
			b.slot_a = firmware.PartitionInfo{
				...b.slot_a
				state: .inactive
			}
		}
	}
}

fn drift_boot_read(self voidptr) !(firmware.PartitionInfo, firmware.PartitionInfo) {
	b := unsafe { &DriftBootloader(self) }
	return b.slot_a, b.slot_b
}

fn make_drift_release(key []u8, ver updates.SemVer, epoch u64, board string, artifact []u8, exp i64) !(firmware.FirmwareRef, updates.ReleasePackage) {
	dig := inspect.sha256_bytes(artifact)
	mut tpay := firmware.canonical_target_payload(ver, epoch, board, dig)!
	defer {
		unsafe { tpay.free() }
	}
	mut tsig := fw_drift_sign(key, tpay)!
	defer {
		unsafe { tsig.free() }
	}
	mut fw := firmware.new_firmware_ref(ver, epoch, board, dig, tsig)!
	mut ok := false
	defer {
		if !ok {
			fw.destroy()
		}
	}
	base := updates.ReleasePackage{
		version:         ver
		security_epoch:  epoch
		artifact_digest: dig
		expires_at_unix: exp
		key_id:          'rel-k1'
		signature:       [u8(1)]
	}
	mut rpay := base.canonical_payload()!
	defer {
		unsafe { rpay.free() }
	}
	rsig := fw_drift_sign(key, rpay)!
	ok = true
	return fw, updates.ReleasePackage{
		...base
		signature: rsig
	}
}

fn outcome_name(o firmware.UpdateOutcome) string {
	return match o {
		.unset { 'unset' }
		.idle { 'idle' }
		.staged { 'staged' }
		.trial_active { 'trial_active' }
		.confirmed { 'confirmed' }
		.rolled_back { 'rolled_back' }
		.recovery_required { 'recovery_required' }
		.failed { 'failed' }
	}
}

fn slot_name(s firmware.PartitionSlot) string {
	return match s {
		.unset { 'unset' }
		.slot_a { 'slot_a' }
		.slot_b { 'slot_b' }
	}
}

fn run_iot_firmware_case(mut dctx drift_v.DriftContext, case_id string) ! {
	op := dctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status_str := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut text_out := ''
	observed_writes := []string{}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut dev_id := make_fw_drift_device_id(clk)!
	defer {
		dev_id.destroy()
	}
	mut key := make_fw_drift_key()
	defer {
		unsafe { key.free() }
	}
	prov := make_fw_drift_provider()!

	art1 := 'firmware-v1.0.0'.bytes()
	dig1 := inspect.sha256_bytes(art1)
	v1 := updates.SemVer{
		major: 1
		minor: 0
		patch: 0
	}
	v2 := updates.SemVer{
		major: 2
		minor: 0
		patch: 0
	}
	mut boot := DriftBootloader{
		slot_a: firmware.PartitionInfo{
			slot:           .slot_a
			state:          .active_confirmed
			version:        v1
			security_epoch: 1
			digest:         dig1
		}
		slot_b: firmware.PartitionInfo{
			slot:  .slot_b
			state: .inactive
		}
	}
	cfg := firmware.FirmwareConfig{
		device_id:    dev_id
		target_board: 'board-alpha'
		updater:      updates.UpdaterConfig{
			updater_id:         'upd-fw-drift'
			initial_version:    v1
			initial_epoch:      1
			initial_digest:     dig1
			version_policy:     updates.VersionPolicy{
				min_security_epoch: 1
				min_compatible:     v1
				rollback_mode:      .signed_rollback_ticket
			}
			trusted_algorithm:  .ed25519
			trusted_public_key: key
			trusted_key_id:     'rel-k1'
			sig_provider:       prov
			durability:         .memory_only
			checksum:           .crc32c
			recovery:           .strict_fail
			max_journal_bytes:  65536
			clock:              clk
		}
	}
	boot_ref := firmware.BootloaderProviderRef{
		self:               voidptr(&boot)
		name:               'drift-ab-boot'
		stage_fn:           drift_boot_stage
		activate_fn:        drift_boot_activate
		confirm_fn:         drift_boot_confirm
		read_partitions_fn: drift_boot_read
	}
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}

	match op {
		'firmware_trial_then_confirm' {
			mut mgr := firmware.open_memory(cfg, boot_ref)!
			defer {
				mgr.destroy()
			}
			art2 := 'firmware-v2.0.0'.bytes()
			mut fw2, mut pkg2 := make_drift_release(key, v2, 2, 'board-alpha', art2, 1700003600)!
			defer {
				fw2.destroy()
				unsafe { pkg2.signature.free() }
			}
			st_t := mgr.stage_for_trial(mut ctx, &fw2, pkg2, art2)!
			int_out = i64(st_t.highest_epoch)
			st_c := mgr.confirm_boot(mut ctx, pkg2, art2)!
			int_sec = i64(st_c.highest_epoch)
			status_str = outcome_name(st_c.outcome)
			bool_out = firmware.owns_hardware_secure_boot() || firmware.implements_flash_driver()
		}
		'firmware_wrong_board_valid_release_sig' {
			mut mgr := firmware.open_memory(cfg, boot_ref)!
			defer {
				mgr.destroy()
			}
			art2 := 'firmware-v2.0.0'.bytes()
			mut fw2, mut pkg2 := make_drift_release(key, v2, 2, 'board-other', art2, 1700003600)!
			defer {
				fw2.destroy()
				unsafe { pkg2.signature.free() }
			}
			if _ := mgr.stage_for_trial(mut ctx, &fw2, pkg2, art2) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(boot.stage_calls)
		}
		'firmware_failed_trial_recover' {
			mut mgr := firmware.open_memory(cfg, boot_ref)!
			defer {
				mgr.destroy()
			}
			art2 := 'firmware-v2.0.0'.bytes()
			mut fw2, mut pkg2 := make_drift_release(key, v2, 2, 'board-alpha', art2, 1700003600)!
			defer {
				fw2.destroy()
				unsafe { pkg2.signature.free() }
			}
			_ = mgr.stage_for_trial(mut ctx, &fw2, pkg2, art2)!
			st_rec := mgr.recover()!
			status_str = outcome_name(st_rec.outcome)
			text_out = '${slot_name(st_rec.active_slot)}:${st_rec.active_version.major}.${st_rec.active_version.minor}.${st_rec.active_version.patch}:${st_rec.highest_epoch}'
			bool_out = st_rec.rollback_count == 1 && st_rec.active_slot == .slot_a
		}
		'firmware_anti_rollback' {
			mut mgr := firmware.open_memory(cfg, boot_ref)!
			defer {
				mgr.destroy()
			}
			art2 := 'firmware-v2.0.0'.bytes()
			mut fw2, mut pkg2 := make_drift_release(key, v2, 3, 'board-alpha', art2, 1700003600)!
			defer {
				fw2.destroy()
				unsafe { pkg2.signature.free() }
			}
			_ = mgr.stage_for_trial(mut ctx, &fw2, pkg2, art2)!
			_ = mgr.confirm_boot(mut ctx, pkg2, art2)!

			art3 := 'firmware-v3.0.0'.bytes()
			v3 := updates.SemVer{
				major: 3
				minor: 0
				patch: 0
			}
			mut fw3, mut pkg3 := make_drift_release(key, v3, 2, 'board-alpha', art3, 1700003600)!
			defer {
				fw3.destroy()
				unsafe { pkg3.signature.free() }
			}
			if _ := mgr.stage_for_trial(mut ctx, &fw3, pkg3, art3) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'firmware_bad_signature' {
			mut mgr := firmware.open_memory(cfg, boot_ref)!
			defer {
				mgr.destroy()
			}
			art2 := 'firmware-v2.0.0'.bytes()
			mut fw2, mut pkg2 := make_drift_release(key, v2, 2, 'board-alpha', art2, 1700003600)!
			defer {
				fw2.destroy()
				unsafe { pkg2.signature.free() }
			}
			mut bad_sig := pkg2.signature.clone()
			bad_sig[0] ^= u8(0xff)
			bad_pkg := updates.ReleasePackage{
				...pkg2
				signature: bad_sig
			}
			if _ := mgr.stage_for_trial(mut ctx, &fw2, bad_pkg, art2) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			unsafe { bad_sig.free() }
			int_out = i64(boot.stage_calls)
		}
		'firmware_digest_mismatch' {
			mut mgr := firmware.open_memory(cfg, boot_ref)!
			defer {
				mgr.destroy()
			}
			art2 := 'firmware-v2.0.0'.bytes()
			mut fw2, mut pkg2 := make_drift_release(key, v2, 2, 'board-alpha', art2, 1700003600)!
			defer {
				fw2.destroy()
				unsafe { pkg2.signature.free() }
			}
			corrupt_art := 'corrupted-bytes'.bytes()
			if _ := mgr.stage_for_trial(mut ctx, &fw2, pkg2, corrupt_art) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'firmware_expired_release' {
			mut mgr := firmware.open_memory(cfg, boot_ref)!
			defer {
				mgr.destroy()
			}
			art2 := 'firmware-v2.0.0'.bytes()
			mut fw2, mut pkg2 := make_drift_release(key, v2, 2, 'board-alpha', art2, 1699999000)!
			defer {
				fw2.destroy()
				unsafe { pkg2.signature.free() }
			}
			if _ := mgr.stage_for_trial(mut ctx, &fw2, pkg2, art2) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'firmware_signed_rollback_and_replay' {
			mut mgr := firmware.open_memory(cfg, boot_ref)!
			defer {
				mgr.destroy()
			}
			art2 := 'firmware-v2.0.0'.bytes()
			mut fw2, mut pkg2 := make_drift_release(key, v2, 2, 'board-alpha', art2, 1700003600)!
			defer {
				fw2.destroy()
				unsafe { pkg2.signature.free() }
			}
			_ = mgr.stage_for_trial(mut ctx, &fw2, pkg2, art2)!
			_ = mgr.confirm_boot(mut ctx, pkg2, art2)!

			tkt_base := updates.RollbackTicket{
				updater_id:      'upd-fw-drift'
				ticket_id:       'tkt-drift-1'
				from_version:    v2
				from_epoch:      2
				target_version:  v1
				target_epoch:    1
				target_digest:   dig1
				reason:          'drift-rollback'
				expires_at_unix: 1700003600
				key_id:          'rel-k1'
				signature:       [u8(1)]
			}
			mut tpay := tkt_base.canonical_payload()!
			tsig := fw_drift_sign(key, tpay)!
			unsafe { tpay.free() }
			tkt := updates.RollbackTicket{
				...tkt_base
				signature: tsig
			}
			st_rb := mgr.rollback(mut ctx, tkt)!
			int_out = i64(st_rb.rollback_count)
			text_out = '${slot_name(st_rb.active_slot)}:${st_rb.active_version.major}.${st_rb.active_version.minor}.${st_rb.active_version.patch}'
			if _ := mgr.rollback(mut ctx, tkt) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			unsafe { tsig.free() }
		}
		'firmware_fw_pkg_mismatch' {
			mut mgr := firmware.open_memory(cfg, boot_ref)!
			defer {
				mgr.destroy()
			}
			art2 := 'firmware-v2.0.0'.bytes()
			mut fw2, mut pkg2 := make_drift_release(key, v2, 2, 'board-alpha', art2, 1700003600)!
			defer {
				fw2.destroy()
				unsafe { pkg2.signature.free() }
			}
			art3 := 'firmware-v3.0.0'.bytes()
			v3 := updates.SemVer{
				major: 3
				minor: 0
				patch: 0
			}
			mut fw3, mut pkg3 := make_drift_release(key, v3, 3, 'board-alpha', art3, 1700003600)!
			defer {
				fw3.destroy()
				unsafe { pkg3.signature.free() }
			}
			if _ := mgr.stage_for_trial(mut ctx, &fw2, pkg3, art3) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(boot.stage_calls)
		}
		'firmware_zero_config_boundary' {
			if mut mgr := firmware.open_memory(firmware.FirmwareConfig{}, firmware.BootloaderProviderRef{}) {
				mgr.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = firmware.owns_hardware_secure_boot() || firmware.implements_flash_driver()
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['status'] = json2.Any(status_str)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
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

fn test_iot_firmware_contract() ! {
	cases := [
		'stage-for-trial-then-confirm-advances-epoch',
		'valid-release-sig-wrong-board-target-rejected-before-flash',
		'failed-trial-boot-recovers-without-rollback-ticket',
		'anti-rollback-rejects-lower-security-epoch',
		'bad-signature-rejected-before-staging',
		'corrupted-artifact-digest-rejected',
		'expired-release-rejected',
		'authorized-rollback-ticket-succeeds-once-and-blocks-replay',
		'fw-pkg-field-mismatch-rejected-before-staging',
		'zero-config-and-honest-secure-boot-boundary',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'iot-firmware'
		test:     'tools.drift.tests.iot_firmware_drift_test#test_iot_firmware_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_iot_firmware_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
