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
import sync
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

struct FwTsanGate {
mut:
	mtx          sync.Mutex
	ready        int
	go           bool
	stop         bool
	progress     int
	closed_seen  int
	primary_done bool
	failed       bool
}

fn (mut g FwTsanGate) mark_ready_and_wait() {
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

fn (mut g FwTsanGate) wait_all_ready_and_go(expected int, timeout time.Duration) bool {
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

fn (mut g FwTsanGate) mark_progress() {
	g.mtx.lock()
	g.progress++
	g.mtx.unlock()
}

fn (mut g FwTsanGate) progress_count() int {
	g.mtx.lock()
	p := g.progress
	g.mtx.unlock()
	return p
}

fn (mut g FwTsanGate) wait_progress(target int, timeout time.Duration) bool {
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

fn (mut g FwTsanGate) mark_closed_seen() {
	g.mtx.lock()
	g.closed_seen++
	g.mtx.unlock()
}

fn (mut g FwTsanGate) wait_closed_seen(timeout time.Duration) bool {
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

fn (mut g FwTsanGate) mark_primary_done() {
	g.mtx.lock()
	g.primary_done = true
	g.mtx.unlock()
}

fn (mut g FwTsanGate) is_primary_done() bool {
	g.mtx.lock()
	d := g.primary_done
	g.mtx.unlock()
	return d
}

fn (mut g FwTsanGate) mark_failed() {
	g.mtx.lock()
	g.failed = true
	g.mtx.unlock()
}

fn (mut g FwTsanGate) is_stopped() bool {
	g.mtx.lock()
	s := g.stop
	g.mtx.unlock()
	return s
}

fn (mut g FwTsanGate) signal_stop() {
	g.mtx.lock()
	g.go = true
	g.stop = true
	g.mtx.unlock()
}

struct SyncBootloader {
mut:
	mtx           sync.Mutex
	slot_a        PartitionInfo
	slot_b        PartitionInfo
	pause_stage   bool
	in_stage      bool
	release_stage bool
	stage_calls   int
	activate_cnt  int
	confirm_cnt   int
}

fn (mut b SyncBootloader) is_in_stage() bool {
	b.mtx.lock()
	v := b.in_stage
	b.mtx.unlock()
	return v
}

fn (mut b SyncBootloader) release() {
	b.mtx.lock()
	b.release_stage = true
	b.mtx.unlock()
}

fn sync_fw_boot_stage(self voidptr, mut _ctx bctx.Context, slot PartitionSlot, fw &FirmwareRef, _artifact []u8) ! {
	mut b := unsafe { &SyncBootloader(self) }
	b.mtx.lock()
	b.stage_calls++
	should_pause := b.pause_stage && b.stage_calls == 1
	if should_pause {
		b.in_stage = true
	}
	b.mtx.unlock()
	if should_pause {
		for {
			b.mtx.lock()
			rel := b.release_stage
			b.mtx.unlock()
			if rel {
				break
			}
			time.sleep(1 * time.millisecond)
		}
	}
	info := PartitionInfo{
		slot:           slot
		state:          .staged
		version:        fw.version()
		security_epoch: fw.security_epoch()
		digest:         fw.digest()
		boot_attempts:  0
	}
	b.mtx.lock()
	if slot == .slot_a {
		b.slot_a = info
	} else {
		b.slot_b = info
	}
	b.mtx.unlock()
}

fn sync_fw_boot_activate(self voidptr, mut _ctx bctx.Context, slot PartitionSlot) ! {
	mut b := unsafe { &SyncBootloader(self) }
	b.mtx.lock()
	b.activate_cnt++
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
	b.mtx.unlock()
}

fn sync_fw_boot_confirm(self voidptr, slot PartitionSlot) ! {
	mut b := unsafe { &SyncBootloader(self) }
	b.mtx.lock()
	b.confirm_cnt++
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
	b.mtx.unlock()
}

fn sync_fw_boot_read(self voidptr) !(PartitionInfo, PartitionInfo) {
	mut b := unsafe { &SyncBootloader(self) }
	b.mtx.lock()
	sa := b.slot_a
	sb := b.slot_b
	b.mtx.unlock()
	return sa, sb
}

fn make_sync_boot_ref(b &SyncBootloader) BootloaderProviderRef {
	return BootloaderProviderRef{
		self:               voidptr(b)
		name:               'sync-ab-boot'
		stage_fn:           sync_fw_boot_stage
		activate_fn:        sync_fw_boot_activate
		confirm_fn:         sync_fw_boot_confirm
		read_partitions_fn: sync_fw_boot_read
	}
}

struct FwStageWorkerArgs {
mut:
	gate     &FwTsanGate
	mgr      &FirmwareManager
	fw       &FirmwareRef
	pkg      updates.ReleasePackage
	artifact []u8
	err_code int
	outcome  UpdateOutcome
}

fn fw_stage_worker(args &FwStageWorkerArgs) {
	mut a := unsafe { args }
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
		a.gate.mark_primary_done()
	}
	a.gate.mark_ready_and_wait()
	st := a.mgr.stage_for_trial(mut ctx, a.fw, a.pkg, a.artifact) or {
		a.err_code = errors.code_of(err)
		errors.destroy_error(err)
		a.gate.mark_failed()
		return
	}
	a.outcome = st.outcome
}

struct FwStatusWorkerArgs {
mut:
	gate           &FwTsanGate
	mgr            &FirmwareManager
	polls          int
	saw_closed     bool
	unexpected_err int
}

fn fw_status_worker(args &FwStatusWorkerArgs) {
	mut a := unsafe { args }
	a.gate.mark_ready_and_wait()
	for !a.gate.is_stopped() {
		mut iter_ok := false
		if _ := a.mgr.status() {
			iter_ok = true
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == err_closed {
				a.saw_closed = true
				a.gate.mark_closed_seen()
				continue
			}
			a.unexpected_err = code
			a.gate.mark_failed()
			return
		}
		if _, _ := a.mgr.partitions() {
			if iter_ok {
				a.polls++
				a.gate.mark_progress()
			}
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			if code == err_closed {
				a.saw_closed = true
				a.gate.mark_closed_seen()
				continue
			}
			a.unexpected_err = code
			a.gate.mark_failed()
			return
		}
	}
}

fn test_concurrent_firmware_lifecycle_and_status_tsan() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000100), .manual)!,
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
	mut art1 := 'fw-tsan-v1'.bytes()
	mut art2 := 'fw-tsan-v2'.bytes()
	defer {
		unsafe {
			art1.free()
			art2.free()
		}
	}
	dig1 := inspect.sha256_bytes(art1)

	tdir := os.temp_dir()
	sep := os.path_separator
	pid := os.getpid()
	jpath := '${tdir}${sep}iot_fw_tsan_${pid}.jrnl'
	unsafe { tdir.free() }
	if os.exists(jpath) {
		os.rm(jpath)!
	}
	defer {
		if os.exists(jpath) {
			os.rm(jpath) or { errors.destroy_error(err) }
		}
		unsafe { jpath.free() }
	}

	mut boot := &SyncBootloader{
		slot_a:      PartitionInfo{
			slot:           .slot_a
			state:          .active_confirmed
			version:        v1
			security_epoch: 1
			digest:         dig1
		}
		slot_b:      PartitionInfo{
			slot:  .slot_b
			state: .inactive
		}
		pause_stage: true
	}
	boot.mtx.init()
	defer {
		boot.mtx.destroy()
		unsafe { free(boot) }
	}

	cfg := FirmwareConfig{
		device_id:    dev_id
		target_board: 'board-tsan'
		updater:      updates.UpdaterConfig{
			updater_id:         'upd-fw-tsan'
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

	mgr_val := open_file(jpath, cfg, make_sync_boot_ref(boot))!
	mut mgr := &FirmwareManager{}
	unsafe {
		*mgr = mgr_val
	}
	defer {
		mgr.destroy()
		unsafe { free(mgr) }
	}

	mut fw2, mut pkg2 := make_signed_release(key, v2, 2, 'board-tsan', art2, 1700003600)!
	defer {
		fw2.destroy()
		unsafe { pkg2.signature.free() }
	}

	mut gate := &FwTsanGate{}
	gate.mtx.init()
	defer {
		gate.mtx.destroy()
		unsafe { free(gate) }
	}
	mut w_stage := &FwStageWorkerArgs{
		gate:     gate
		mgr:      mgr
		fw:       &fw2
		pkg:      pkg2
		artifact: art2
	}
	mut w_status := &FwStatusWorkerArgs{
		gate: gate
		mgr:  mgr
	}
	defer {
		unsafe {
			free(w_stage)
			free(w_status)
		}
	}

	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}

	mut stage_joined := false
	mut status_joined := false
	t_stage := spawn fw_stage_worker(w_stage)
	t_status := spawn fw_status_worker(w_status)
	defer {
		gate.signal_stop()
		boot.release()
		if !stage_joined {
			t_stage.wait()
		}
		if !status_joined {
			t_status.wait()
		}
	}

	if !gate.wait_all_ready_and_go(2, 5 * time.second) {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'firmware tsan workers failed to become ready')
	}
	sw_stage := time.new_stopwatch()
	for !boot.is_in_stage() && !gate.is_primary_done() && sw_stage.elapsed() < 5 * time.second {
		time.sleep(1 * time.millisecond)
	}
	if !boot.is_in_stage() {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'stage worker exited or timed out before entering stage_fn')
	}

	// Ensure observer completes a fresh status/partitions poll while stage_fn is paused.
	prog_before_pause := gate.progress_count()
	if !gate.wait_progress(prog_before_pause + 1, 5 * time.second) {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'status observer made no progress during paused stage_fn')
	}

	// While stage_for_trial is paused outside st.mtx with in_progress == true:
	// status/partitions succeed and concurrent mutating operations fail closed.
	_ = mgr.status()!
	_, _ = mgr.partitions()!
	mut stage_dup_code := 0
	if _ := mgr.stage_for_trial(mut ctx, &fw2, pkg2, art2) {
		return errors.new_literal(err_invalid_input, .conflict, 'concurrent stage_for_trial unexpectedly succeeded')
	} else {
		stage_dup_code = errors.code_of(err)
		errors.destroy_error(err)
	}
	mut recover_dup_code := 0
	if _ := mgr.recover() {
		return errors.new_literal(err_invalid_input, .conflict, 'concurrent recover unexpectedly succeeded')
	} else {
		recover_dup_code = errors.code_of(err)
		errors.destroy_error(err)
	}

	boot.release()
	t_stage.wait()
	stage_joined = true

	st_conf := mgr.confirm_boot(mut ctx, pkg2, art2)!
	prog_after_conf := gate.progress_count()
	if !gate.wait_progress(prog_after_conf + 1, 5 * time.second) {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'status observer made no progress after confirm_boot')
	}

	mgr.close()!
	closed_ack := gate.wait_closed_seen(5 * time.second)
	gate.signal_stop()
	t_status.wait()
	status_joined = true

	assert stage_dup_code == err_recovery_required
	assert recover_dup_code == err_recovery_required
	assert w_stage.err_code == 0
	assert w_stage.outcome == .trial_active
	assert st_conf.outcome == .confirmed
	assert st_conf.active_slot == .slot_b
	assert st_conf.highest_epoch == 2
	assert closed_ack
	assert w_status.unexpected_err == 0
	assert w_status.polls > 0
	assert w_status.saw_closed

	// Reopen file-backed journal to verify durability after concurrent lifecycle.
	mut mgr2 := open_file(jpath, cfg, make_sync_boot_ref(boot))!
	defer {
		mgr2.destroy()
	}
	st_re := mgr2.status()!
	assert st_re.active_version == v2
	assert st_re.highest_epoch == 2
	assert st_re.active_slot == .slot_b
}

fn test_firmware_forged_expired_wrong_key_rollback_does_not_activate_slot() ! {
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
	_ = mgr.stage_for_trial(mut ctx, &fw2, pkg2, art2)!
	_ = mgr.confirm_boot(mut ctx, pkg2, art2)!
	acts_before := boot.activate_calls

	// 1. Forged signature on a RollbackTicket whose target matches fallback slot_a.
	mut orig_tkt := make_signed_ticket(key, 'tkt-forged', v2, 2, v1, 1, dig1, 1700003600)!
	defer {
		unsafe { orig_tkt.signature.free() }
	}
	mut forged_sig := clone_bytes(orig_tkt.signature)
	defer {
		unsafe { forged_sig.free() }
	}
	forged_sig[0] ^= u8(0xff)
	bad_sig_tkt := updates.RollbackTicket{
		...orig_tkt
		signature: forged_sig
	}
	if _ := mgr.rollback(mut ctx, bad_sig_tkt) {
		assert false, 'forged rollback ticket must fail'
	} else {
		assert errors.code_of(err) == err_signature_invalid
		errors.destroy_error(err)
	}
	assert boot.activate_calls == acts_before
	assert boot.slot_a.state == .inactive
	assert boot.slot_b.state == .active_confirmed

	// 2. Wrong key_id with matching fallback slot_a.
	mut wrong_kid := make_signed_ticket(key, 'tkt-wkid', v2, 2, v1, 1, dig1, 1700003600)!
	defer {
		unsafe { wrong_kid.signature.free() }
	}
	wrong_kid_tkt := updates.RollbackTicket{
		...wrong_kid
		key_id: 'other-key'
	}
	if _ := mgr.rollback(mut ctx, wrong_kid_tkt) {
		assert false, 'wrong key_id rollback ticket must fail'
	} else {
		assert errors.code_of(err) == err_signature_invalid
		errors.destroy_error(err)
	}
	assert boot.activate_calls == acts_before
	assert boot.slot_a.state == .inactive

	// 3. Expired ticket with valid signature and matching fallback slot_a.
	mut exp_tkt := make_signed_ticket(key, 'tkt-exp', v2, 2, v1, 1, dig1, 1699999999)!
	defer {
		unsafe { exp_tkt.signature.free() }
	}
	if _ := mgr.rollback(mut ctx, exp_tkt) {
		assert false, 'expired rollback ticket must fail'
	} else {
		assert errors.code_of(err) == err_expired
		errors.destroy_error(err)
	}
	assert boot.activate_calls == acts_before
	assert boot.slot_a.state == .inactive

	// 4. Wrong updater_id with valid signature and matching fallback slot_a.
	mut dummy_s := [u8(1)]
	defer {
		unsafe { dummy_s.free() }
	}
	wu_base := updates.RollbackTicket{
		updater_id:      'upd-other'
		ticket_id:       'tkt-wu'
		from_version:    v2
		from_epoch:      2
		target_version:  v1
		target_epoch:    1
		target_digest:   dig1
		reason:          'wrong-upd'
		expires_at_unix: 1700003600
		key_id:          'rel-k1'
		signature:       dummy_s
	}
	mut wu_pay := wu_base.canonical_payload()!
	defer {
		unsafe { wu_pay.free() }
	}
	mut wu_sig := fw_test_sign(key, wu_pay)!
	defer {
		unsafe { wu_sig.free() }
	}
	wu_tkt := updates.RollbackTicket{
		...wu_base
		signature: wu_sig
	}
	if _ := mgr.rollback(mut ctx, wu_tkt) {
		assert false, 'wrong updater_id rollback ticket must fail'
	} else {
		assert errors.code_of(err) == err_rollback_rejected
		errors.destroy_error(err)
	}
	assert boot.activate_calls == acts_before
	assert boot.slot_a.state == .inactive
	assert mgr.status()!.outcome == .confirmed

	// 5. After a legitimate rollback (v2 -> v1, so has_prev == false), a second validly signed
	//    ticket attempting v1 -> v2 (while slot_b still holds v2) MUST fail closed BEFORE activate_fn!
	mut good_rb := make_signed_ticket(key, 'tkt-good-rb', v2, 2, v1, 1, dig1, 1700003600)!
	defer {
		unsafe { good_rb.signature.free() }
	}
	st_rb := mgr.rollback(mut ctx, good_rb)!
	assert st_rb.outcome == .rolled_back
	assert st_rb.active_slot == .slot_a
	acts_after_rb := boot.activate_calls
	dig2 := inspect.sha256_bytes(art2)
	mut second_rb := make_signed_ticket(key, 'tkt-second-rb', v1, 1, v2, 2, dig2, 1700003600)!
	defer {
		unsafe { second_rb.signature.free() }
	}
	if _ := mgr.rollback(mut ctx, second_rb) {
		assert false, 'second rollback with has_prev==false must fail'
	} else {
		assert errors.code_of(err) == err_rollback_rejected
		assert errors.category_of(err) == .conflict
		errors.destroy_error(err)
	}
	assert boot.activate_calls == acts_after_rb
	assert boot.slot_a.state == .active_confirmed
	assert boot.slot_b.state == .inactive
}

fn test_firmware_confirm_failure_and_dual_active_recovery_reconciles_committed_slot() ! {
	mut jname := 'iot_fw_confirm_crash_${os.getpid()}.jrnl'
	jpath := build_temp_journal_path(jname)
	unsafe { jname.free() }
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

	mut fw2, mut pkg2 := make_signed_release(key, v2, 2, 'board-alpha', art2, 1700003600)!
	defer {
		fw2.destroy()
		unsafe { pkg2.signature.free() }
	}

	// Case 1: updater.install commits v2, then boot.confirm_fn fails -> recover() MUST
	// reconcile bootloader to slot_b (v2), NOT revert to slot_a (v1)!
	mut mgr1 := open_file(jpath, cfg, make_boot_ref(mut boot))!
	_ = mgr1.stage_for_trial(mut ctx, &fw2, pkg2, art2)!
	boot.fail_confirm = true
	if _ := mgr1.confirm_boot(mut ctx, pkg2, art2) {
		mgr1.destroy()
		assert false, 'confirm failure must return err_provider_failed'
	} else {
		assert errors.code_of(err) == err_provider_failed
		errors.destroy_error(err)
	}
	boot.fail_confirm = false

	// Save bootloader snapshot (slot_a active_confirmed v1, slot_b pending_trial v2) to also test crash reopen!
	saved_sa := boot.slot_a
	saved_sb := boot.slot_b

	st_rec1 := mgr1.recover()!
	assert st_rec1.active_slot == .slot_b
	assert st_rec1.active_version == v2
	assert st_rec1.outcome == .confirmed
	assert st_rec1.rollback_count == 0
	assert boot.slot_b.state == .active_confirmed
	assert boot.slot_a.state == .inactive
	mgr1.destroy()

	// Case 2: Reopen file-backed manager after crash between updater.install and boot.confirm_fn.
	boot.slot_a = saved_sa
	boot.slot_b = saved_sb
	mut mgr2 := open_file(jpath, cfg, make_boot_ref(mut boot))!
	defer {
		mgr2.destroy()
	}
	assert mgr2.status()!.outcome == .recovery_required
	st_rec2 := mgr2.recover()!
	assert st_rec2.active_slot == .slot_b
	assert st_rec2.active_version == v2
	assert st_rec2.outcome == .confirmed
	assert st_rec2.rollback_count == 0
	assert boot.slot_b.state == .active_confirmed

	// Case 3: Dual active_confirmed bootloader slots must require recovery on open AND
	// recover() must reconcile the bootloader to a single active_confirmed slot so reopen is .idle!
	mut boot_dual := TestBootloader{
		slot_a: PartitionInfo{
			slot:           .slot_a
			state:          .active_confirmed
			version:        v1
			security_epoch: 1
			digest:         dig1
		}
		slot_b: PartitionInfo{
			slot:           .slot_b
			state:          .active_confirmed
			version:        v1
			security_epoch: 1
			digest:         dig1
		}
	}
	cfg_mem := FirmwareConfig{
		...cfg
		updater: updates.UpdaterConfig{
			...cfg.updater
			durability: .memory_only
		}
	}
	mut mgr_dual := open_memory(cfg_mem, make_boot_ref(mut boot_dual))!
	defer {
		mgr_dual.destroy()
	}
	assert mgr_dual.status()!.outcome == .recovery_required
	st_dual_rec := mgr_dual.recover()!
	assert st_dual_rec.outcome == .confirmed
	assert st_dual_rec.rollback_count == 0
	assert boot_dual.confirm_calls == 1
	assert (boot_dual.slot_a.state == .active_confirmed) != (boot_dual.slot_b.state == .active_confirmed)
	mut mgr_dual2 := open_memory(cfg_mem, make_boot_ref(mut boot_dual))!
	defer {
		mgr_dual2.destroy()
	}
	assert mgr_dual2.status()!.outcome == .idle

	// Case 4: If neither bootloader partition matches the committed release, recover() fails closed!
	mut boot_none := TestBootloader{
		slot_a: PartitionInfo{
			slot:  .slot_a
			state: .corrupt
		}
		slot_b: PartitionInfo{
			slot:  .slot_b
			state: .inactive
		}
	}
	mut mgr_none := open_memory(cfg_mem, make_boot_ref(mut boot_none))!
	defer {
		mgr_none.destroy()
	}
	assert mgr_none.status()!.outcome == .recovery_required
	if _ := mgr_none.recover() {
		assert false, 'recover with no matching partition must fail closed'
	} else {
		assert errors.code_of(err) == err_recovery_required
		assert errors.category_of(err) == .conflict
		errors.destroy_error(err)
	}
	assert mgr_none.status()!.outcome == .recovery_required

	// Case 5: Interrupted explicit rollback (updater.rollback committed, boot.confirm_fn failed):
	// recover() reconciles fallback slot_a with outcome == .rolled_back and rollback_count == 1 (idempotent!).
	mut boot_irb := TestBootloader{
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
	mut mgr_irb := open_memory(cfg_mem, make_boot_ref(mut boot_irb))!
	defer {
		mgr_irb.destroy()
	}
	_ = mgr_irb.stage_for_trial(mut ctx, &fw2, pkg2, art2)!
	_ = mgr_irb.confirm_boot(mut ctx, pkg2, art2)!
	mut irb_tkt := make_signed_ticket(key, 'tkt-irb', v2, 2, v1, 1, dig1, 1700003600)!
	defer {
		unsafe { irb_tkt.signature.free() }
	}
	boot_irb.fail_confirm = true
	if _ := mgr_irb.rollback(mut ctx, irb_tkt) {
		assert false, 'rollback confirm failure must return err_provider_failed'
	} else {
		assert errors.code_of(err) == err_provider_failed
		errors.destroy_error(err)
	}
	boot_irb.fail_confirm = false
	st_irb1 := mgr_irb.recover()!
	assert st_irb1.active_slot == .slot_a
	assert st_irb1.active_version == v1
	assert st_irb1.outcome == .rolled_back
	assert st_irb1.rollback_count == 1
	assert boot_irb.slot_a.state == .active_confirmed
	st_irb2 := mgr_irb.recover()!
	assert st_irb2.outcome == .rolled_back
	assert st_irb2.rollback_count == 1
}
