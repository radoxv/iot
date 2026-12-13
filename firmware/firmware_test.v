module firmware

import base.clock
import base.context as bctx
import base.errors
import inspect
import iot
import observe
import os
import security.identity
import security.primitives
import security.updates
import time

fn fw_test_verify(self voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	_ = self
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn fw_test_selftest(self voidptr) ! {
	_ = self
}

fn fw_test_sign(key []u8, msg []u8) ![]u8 {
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

fn make_fw_test_provider() !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'fw-test-ed25519'
		algorithm:    .ed25519
		verify_fn:    fw_test_verify
		self_test_fn: fw_test_selftest
	})
}

fn make_fw_test_key() []u8 {
	mut k := []u8{len: 32, cap: 32}
	unsafe { k.flags.set(.noslices) }
	for i := 0; i < 32; i++ {
		k[i] = u8(0x41 + i)
	}
	return k
}

fn make_fw_test_device_id_into(clk observe.ClockRef, mut out_id iot.DeviceId) ! {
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
	mut tok := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'idp-k1'
		sub:      'dev-fw-01'
		iss:      'idp.acme.test'
		aud:      'iot.control'
		tenant:   'tenant-acme'
		jti:      'jti-fw-1'
		nonce:    'n-fw-1'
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
	mut claims := verifier.verify_hs256(tok, 'idp.acme.test', &hmac_key, 'n-fw-1')!
	unsafe { tok.free() }
	mut ident := claims.to_identity()!
	claims.destroy()
	verifier.destroy()
	hmac_key.destroy()
	out_id = iot.device_id_from_identity(&ident)!
	ident.destroy()
}

struct TestBootloader {
mut:
	slot_a         PartitionInfo
	slot_b         PartitionInfo
	stage_calls    int
	activate_calls int
	confirm_calls  int
	fail_stage     bool
	fail_activate  bool
	fail_confirm   bool
	reentrant_mgr  &FirmwareManager = unsafe { nil }
	reentrant_ok   bool
}

fn fw_boot_stage(self voidptr, mut ctx bctx.Context, slot PartitionSlot, fw &FirmwareRef, artifact []u8) ! {
	_ = ctx
	_ = artifact
	mut b := unsafe { &TestBootloader(self) }
	b.stage_calls++
	if b.fail_stage {
		return errors.new_literal(err_provider_failed, .unavailable, 'injected stage failure')
	}
	info := PartitionInfo{
		slot:           slot
		state:          .staged
		version:        fw.version()
		security_epoch: fw.security_epoch()
		digest:         fw.digest()
		boot_attempts:  0
	}
	if slot == .slot_a {
		b.slot_a = info
	} else {
		b.slot_b = info
	}
}

fn fw_boot_activate(self voidptr, mut ctx bctx.Context, slot PartitionSlot) ! {
	_ = ctx
	mut b := unsafe { &TestBootloader(self) }
	b.activate_calls++
	if b.reentrant_mgr != unsafe { nil } {
		_ = b.reentrant_mgr.status()!
		b.reentrant_ok = true
	}
	if b.fail_activate {
		return errors.new_literal(err_provider_failed, .unavailable, 'injected activate failure')
	}
	if slot == .slot_a {
		b.slot_a = PartitionInfo{
			...b.slot_a
			state:         .pending_trial
			boot_attempts: b.slot_a.boot_attempts + 1
		}
	} else {
		b.slot_b = PartitionInfo{
			...b.slot_b
			state:         .pending_trial
			boot_attempts: b.slot_b.boot_attempts + 1
		}
	}
}

fn fw_boot_confirm(self voidptr, slot PartitionSlot) ! {
	mut b := unsafe { &TestBootloader(self) }
	b.confirm_calls++
	if b.fail_confirm {
		return errors.new_literal(err_provider_failed, .unavailable, 'injected confirm failure')
	}
	if slot == .slot_a {
		b.slot_a = PartitionInfo{
			...b.slot_a
			state: .active_confirmed
		}
		if b.slot_b.state == .active_confirmed || b.slot_b.state == .pending_trial {
			b.slot_b = PartitionInfo{
				...b.slot_b
				state: .inactive
			}
		}
	} else {
		b.slot_b = PartitionInfo{
			...b.slot_b
			state: .active_confirmed
		}
		if b.slot_a.state == .active_confirmed || b.slot_a.state == .pending_trial {
			b.slot_a = PartitionInfo{
				...b.slot_a
				state: .inactive
			}
		}
	}
}

fn fw_boot_read(self voidptr) !(PartitionInfo, PartitionInfo) {
	b := unsafe { &TestBootloader(self) }
	return b.slot_a, b.slot_b
}

fn make_boot_ref(mut b TestBootloader) BootloaderProviderRef {
	return BootloaderProviderRef{
		self:               voidptr(&b)
		name:               'test-ab-boot'
		stage_fn:           fw_boot_stage
		activate_fn:        fw_boot_activate
		confirm_fn:         fw_boot_confirm
		read_partitions_fn: fw_boot_read
	}
}

fn make_signed_release(key []u8, ver updates.SemVer, epoch u64, board string, artifact []u8, exp i64) !(FirmwareRef, updates.ReleasePackage) {
	dig := inspect.sha256_bytes(artifact)
	mut tpay := canonical_target_payload(ver, epoch, board, dig)!
	defer {
		unsafe { tpay.free() }
	}
	mut tsig := fw_test_sign(key, tpay)!
	defer {
		unsafe { tsig.free() }
	}
	mut fw := new_firmware_ref(ver, epoch, board, dig, tsig)!
	mut ok := false
	defer {
		if !ok {
			fw.destroy()
		}
	}
	mut pkg := updates.ReleasePackage{
		version:         ver
		security_epoch:  epoch
		artifact_digest: dig
		expires_at_unix: exp
		key_id:          'rel-k1'
	}
	mut dummy_sig := [u8(1)]
	defer {
		unsafe { dummy_sig.free() }
	}
	mut rpay := updates.ReleasePackage{
		...pkg
		signature: dummy_sig
	}.canonical_payload()!
	defer {
		unsafe { rpay.free() }
	}
	rsig := fw_test_sign(key, rpay)!
	ok = true
	return fw, updates.ReleasePackage{
		...pkg
		signature: rsig
	}
}

fn make_signed_ticket(key []u8, tid string, from_v updates.SemVer, from_e u64, to_v updates.SemVer, to_e u64, to_dig inspect.Digest, exp i64) !updates.RollbackTicket {
	mut dummy_sig := [u8(1)]
	defer {
		unsafe { dummy_sig.free() }
	}
	base := updates.RollbackTicket{
		updater_id:      'upd-fw-01'
		ticket_id:       tid
		from_version:    from_v
		from_epoch:      from_e
		target_version:  to_v
		target_epoch:    to_e
		target_digest:   to_dig
		reason:          'regress-fallback'
		expires_at_unix: exp
		key_id:          'rel-k1'
		signature:       dummy_sig
	}
	mut pay := base.canonical_payload()!
	defer {
		unsafe { pay.free() }
	}
	sig := fw_test_sign(key, pay)!
	return updates.RollbackTicket{
		...base
		signature: sig
	}
}

fn test_firmware_honest_boundaries_and_config_validation() {
	assert !owns_hardware_secure_boot()
	assert !implements_flash_driver()

	if _ := open_memory(FirmwareConfig{}, BootloaderProviderRef{}) {
		assert false, 'expected zero config rejection'
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	p_bad := PartitionInfo{
		slot:  .unset
		state: .inactive
	}
	if _ := p_bad.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_input
		errors.destroy_error(err)
	}
}

fn test_firmware_ref_canonical_payload_clone_destroy() ! {
	v := updates.SemVer{
		major: 1
		minor: 2
		patch: 3
	}
	mut art_v123 := 'fw-v123'.bytes()
	defer {
		unsafe { art_v123.free() }
	}
	dig := inspect.sha256_bytes(art_v123)
	mut p1 := canonical_target_payload(v, 5, 'board-x1', dig)!
	mut p2 := canonical_target_payload(v, 5, 'board-x1', dig)!
	defer {
		unsafe {
			p1.free()
			p2.free()
		}
	}
	assert p1 == p2

	mut sig := [u8(1), 2, 3, 4]
	defer {
		unsafe { sig.free() }
	}
	mut fw := new_firmware_ref(v, 5, 'board-x1', dig, sig)!
	assert fw.is_valid()
	assert fw.version() == v
	assert fw.security_epoch() == 5
	assert fw.target_board() == 'board-x1'
	assert fw.digest().equal(dig)
	assert fw.target_signature_view() == sig

	mut cloned := fw.clone()
	fw.destroy()
	fw.destroy()
	assert !fw.is_valid()
	assert cloned.is_valid()
	assert cloned.target_board() == 'board-x1'
	cloned.destroy()
	cloned.destroy()
}

fn test_firmware_two_phase_trial_confirm_and_rollback() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut dev_id := iot.DeviceId{}
	make_fw_test_device_id_into(clk, mut dev_id)!
	defer {
		dev_id.destroy()
	}
	mut key := make_fw_test_key()
	defer {
		unsafe { key.free() }
	}
	prov := make_fw_test_provider()!

	mut art1 := 'firmware-v1.0.0'.bytes()
	defer {
		unsafe { art1.free() }
	}
	dig1 := inspect.sha256_bytes(art1)
	v1 := updates.SemVer{
		major: 1
		minor: 0
		patch: 0
	}
	mut boot := TestBootloader{
		slot_a: PartitionInfo{
			slot:           .slot_a
			state:          .active_confirmed
			version:        v1
			security_epoch: 1
			digest:         dig1
		}
		slot_b: PartitionInfo{
			slot:  .slot_b
			state: .inactive
		}
	}
	cfg := FirmwareConfig{
		device_id:    dev_id
		target_board: 'board-alpha'
		updater:      updates.UpdaterConfig{
			updater_id:         'upd-fw-01'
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
	mut mgr := open_memory(cfg, make_boot_ref(mut boot))!
	defer {
		mgr.destroy()
	}

	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}

	mut art2 := 'firmware-v2.0.0'.bytes()
	defer {
		unsafe { art2.free() }
	}
	v2 := updates.SemVer{
		major: 2
		minor: 0
		patch: 0
	}
	mut fw2, mut pkg2 := make_signed_release(key, v2, 2, 'board-alpha', art2, 1700003600)!
	defer {
		fw2.destroy()
		unsafe { pkg2.signature.free() }
	}

	st_trial := mgr.stage_for_trial(mut ctx, &fw2, pkg2, art2)!
	assert st_trial.outcome == .trial_active
	assert st_trial.active_slot == .slot_b
	assert st_trial.highest_epoch == 1
	assert boot.stage_calls == 1
	assert boot.activate_calls == 1

	st_conf := mgr.confirm_boot(mut ctx, pkg2, art2)!
	assert st_conf.outcome == .confirmed
	assert st_conf.active_slot == .slot_b
	assert st_conf.active_version == v2
	assert st_conf.highest_epoch == 2
	assert boot.confirm_calls == 1

	mut ticket := make_signed_ticket(key, 'tkt-001', v2, 2, v1, 1, dig1, 1700003600)!
	defer {
		unsafe { ticket.signature.free() }
	}
	st_rb := mgr.rollback(mut ctx, ticket)!
	assert st_rb.outcome == .rolled_back
	assert st_rb.active_slot == .slot_a
	assert st_rb.active_version == v1
	assert st_rb.rollback_count == 1
	assert st_rb.highest_epoch == 2

	if _ := mgr.rollback(mut ctx, ticket) {
		assert false, 'expected ticket replay rejection'
	} else {
		assert errors.code_of(err) == err_rollback_rejected
		errors.destroy_error(err)
	}

	mgr.close()!
	mgr.close()!
	if _ := mgr.status() {
		assert false, 'expected err_closed after close'
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	mgr.destroy()
	mgr.destroy()
}

fn build_temp_journal_path(fname string) string {
	tdir := os.temp_dir()
	defer {
		unsafe { tdir.free() }
	}
	mut buf := []u8{cap: tdir.len + 1 + fname.len}
	unsafe { buf.flags.set(.noslices) }
	for i := 0; i < tdir.len; i++ {
		buf << tdir[i]
	}
	if tdir.len == 0 || (tdir[tdir.len - 1] != `/` && tdir[tdir.len - 1] != `\\`) {
		buf << `/`
	}
	for i := 0; i < fname.len; i++ {
		buf << fname[i]
	}
	out := buf.bytestr()
	unsafe { buf.free() }
	return out
}

fn test_firmware_file_backed_crash_recovery() ! {
	jpath := build_temp_journal_path('iot_fw_test.jrnl')
	defer {
		if os.exists(jpath) {
			os.rm(jpath) or { errors.destroy_error(err) }
		}
		unsafe { jpath.free() }
	}
	if os.exists(jpath) {
		os.rm(jpath)!
	}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut dev_id := iot.DeviceId{}
	make_fw_test_device_id_into(clk, mut dev_id)!
	defer {
		dev_id.destroy()
	}
	mut key := make_fw_test_key()
	defer {
		unsafe { key.free() }
	}
	prov := make_fw_test_provider()!

	mut art1 := 'firmware-v1.0.0'.bytes()
	defer {
		unsafe { art1.free() }
	}
	dig1 := inspect.sha256_bytes(art1)
	v1 := updates.SemVer{
		major: 1
		minor: 0
		patch: 0
	}
	mut boot := TestBootloader{
		slot_a: PartitionInfo{
			slot:           .slot_a
			state:          .active_confirmed
			version:        v1
			security_epoch: 1
			digest:         dig1
		}
		slot_b: PartitionInfo{
			slot:  .slot_b
			state: .inactive
		}
	}
	cfg := FirmwareConfig{
		device_id:    dev_id
		target_board: 'board-alpha'
		updater:      updates.UpdaterConfig{
			updater_id:         'upd-fw-01'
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
			durability:         .fsync_data
			checksum:           .crc32c
			recovery:           .strict_fail
			max_journal_bytes:  65536
			clock:              clk
		}
	}
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}

	mut mgr1 := open_file(jpath, cfg, make_boot_ref(mut boot))!
	mut art2 := 'firmware-v2.0.0'.bytes()
	defer {
		unsafe { art2.free() }
	}
	v2 := updates.SemVer{
		major: 2
		minor: 0
		patch: 0
	}
	mut fw2, mut pkg2 := make_signed_release(key, v2, 2, 'board-alpha', art2, 1700003600)!
	defer {
		fw2.destroy()
		unsafe { pkg2.signature.free() }
	}
	_ = mgr1.stage_for_trial(mut ctx, &fw2, pkg2, art2)!
	mgr1.destroy()

	mut mgr2 := open_file(jpath, cfg, make_boot_ref(mut boot))!
	defer {
		mgr2.destroy()
	}
	st_init := mgr2.status()!
	assert st_init.outcome == .recovery_required
	st_rec := mgr2.recover()!
	assert st_rec.outcome == .rolled_back
	assert st_rec.active_slot == .slot_a
	assert st_rec.active_version == v1
	assert st_rec.highest_epoch == 1
	assert st_rec.rollback_count == 1
}

fn test_firmware_corrupt_slot_zero_fields_and_idempotent_recover() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut dev_id := iot.DeviceId{}
	make_fw_test_device_id_into(clk, mut dev_id)!
	defer {
		dev_id.destroy()
	}
	mut key := make_fw_test_key()
	defer {
		unsafe { key.free() }
	}
	prov := make_fw_test_provider()!

	mut art1 := 'firmware-v1.0.0'.bytes()
	defer {
		unsafe { art1.free() }
	}
	dig1 := inspect.sha256_bytes(art1)
	v1 := updates.SemVer{
		major: 1
		minor: 0
		patch: 0
	}
	// Corrupt slot_b with zero version/epoch/digest must validate cleanly
	corrupt_b := PartitionInfo{
		slot:  .slot_b
		state: .corrupt
	}
	corrupt_b.validate()!

	mut boot := TestBootloader{
		slot_a: PartitionInfo{
			slot:           .slot_a
			state:          .active_confirmed
			version:        v1
			security_epoch: 1
			digest:         dig1
		}
		slot_b: corrupt_b
	}
	cfg := FirmwareConfig{
		device_id:    dev_id
		target_board: 'board-alpha'
		updater:      updates.UpdaterConfig{
			updater_id:         'upd-fw-corrupt'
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
	mut mgr := open_memory(cfg, make_boot_ref(mut boot))!
	defer {
		mgr.destroy()
	}

	// First recover when already reconciled -> 0 activations, 0 rollbacks
	st1 := mgr.recover()!
	assert st1.outcome == .idle
	assert st1.rollback_count == 0
	assert boot.activate_calls == 0

	// Simulate an inactive slot_a matching updater + pending_trial on slot_b
	boot.slot_a = PartitionInfo{
		slot:           .slot_a
		state:          .inactive
		version:        v1
		security_epoch: 1
		digest:         dig1
	}
	boot.slot_b = PartitionInfo{
		slot:           .slot_b
		state:          .pending_trial
		version:        updates.SemVer{
			major: 2
			minor: 0
			patch: 0
		}
		security_epoch: 2
		digest:         dig1
	}
	st2 := mgr.recover()!
	assert st2.outcome == .rolled_back
	assert st2.active_slot == .slot_a
	assert st2.rollback_count == 1
	acts_after_first := boot.activate_calls
	confs_after_first := boot.confirm_calls
	assert acts_after_first == 1
	assert confs_after_first == 1

	// Repeated recover() must be 100% idempotent
	st3 := mgr.recover()!
	assert st3.rollback_count == 1
	assert boot.activate_calls == acts_after_first
	assert boot.confirm_calls == confs_after_first
}

fn test_firmware_reopen_staged_pending_trial_can_confirm_boot() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut dev_id := iot.DeviceId{}
	make_fw_test_device_id_into(clk, mut dev_id)!
	defer {
		dev_id.destroy()
	}
	mut key := make_fw_test_key()
	defer {
		unsafe { key.free() }
	}
	prov := make_fw_test_provider()!

	mut art1 := 'firmware-v1.0.0'.bytes()
	mut art2 := 'firmware-v2.0.0'.bytes()
	defer {
		unsafe {
			art1.free()
			art2.free()
		}
	}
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
	mut fw2, mut pkg2 := make_signed_release(key, v2, 2, 'board-alpha', art2, 1700003600)!
	defer {
		fw2.destroy()
		unsafe { pkg2.signature.free() }
	}

	mut boot := TestBootloader{
		slot_a: PartitionInfo{
			slot:           .slot_a
			state:          .active_confirmed
			version:        v1
			security_epoch: 1
			digest:         dig1
		}
		slot_b: PartitionInfo{
			slot:  .slot_b
			state: .inactive
		}
	}
	cfg := FirmwareConfig{
		device_id:    dev_id
		target_board: 'board-alpha'
		updater:      updates.UpdaterConfig{
			updater_id:         'upd-fw-01'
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
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}

	mut mgr := open_memory(cfg, make_boot_ref(mut boot))!
	defer {
		mgr.destroy()
	}
	st0 := mgr.stage_for_trial(mut ctx, &fw2, pkg2, art2)!
	assert st0.outcome == .trial_active
	assert st0.active_slot == .slot_b

	st1 := mgr.confirm_boot(mut ctx, pkg2, art2)!
	assert st1.outcome == .confirmed
	assert st1.active_slot == .slot_b
	assert st1.highest_epoch == 2
}

fn test_firmware_rollback_activate_failure_preserves_ticket_and_reentrant_status() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut dev_id := iot.DeviceId{}
	make_fw_test_device_id_into(clk, mut dev_id)!
	defer {
		dev_id.destroy()
	}
	mut key := make_fw_test_key()
	defer {
		unsafe { key.free() }
	}
	prov := make_fw_test_provider()!

	mut art1 := 'firmware-v1.0.0'.bytes()
	mut art2 := 'firmware-v2.0.0'.bytes()
	defer {
		unsafe {
			art1.free()
			art2.free()
		}
	}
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
	mut boot := TestBootloader{
		slot_a: PartitionInfo{
			slot:           .slot_a
			state:          .active_confirmed
			version:        v1
			security_epoch: 1
			digest:         dig1
		}
		slot_b: PartitionInfo{
			slot:  .slot_b
			state: .inactive
		}
	}
	cfg := FirmwareConfig{
		device_id:    dev_id
		target_board: 'board-alpha'
		updater:      updates.UpdaterConfig{
			updater_id:         'upd-fw-01'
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
	mut mgr := open_memory(cfg, make_boot_ref(mut boot))!
	defer {
		mgr.destroy()
	}
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}

	mut fw2, mut pkg2 := make_signed_release(key, v2, 2, 'board-alpha', art2, 1700003600)!
	defer {
		fw2.destroy()
		unsafe { pkg2.signature.free() }
	}

	// Verify re-entrant m.status() inside boot.activate_fn does NOT deadlock!
	boot.reentrant_mgr = &mgr
	_ = mgr.stage_for_trial(mut ctx, &fw2, pkg2, art2)!
	assert boot.reentrant_ok
	boot.reentrant_mgr = unsafe { nil }
	_ = mgr.confirm_boot(mut ctx, pkg2, art2)!

	mut ticket := make_signed_ticket(key, 'tkt-ord', v2, 2, v1, 1, dig1, 1700003600)!
	defer {
		unsafe { ticket.signature.free() }
	}

	// Inject activate_fn failure during rollback: ticket must NOT be burned!
	boot.fail_activate = true
	if _ := mgr.rollback(mut ctx, ticket) {
		assert false, 'expected provider failure'
	} else {
		assert errors.code_of(err) == err_provider_failed
		errors.destroy_error(err)
	}
	boot.fail_activate = false

	// Now retry rollback with the SAME ticket -> must succeed!
	st_rb := mgr.rollback(mut ctx, ticket)!
	assert st_rb.outcome == .rolled_back
	assert st_rb.active_slot == .slot_a
	assert st_rb.rollback_count == 1
}
