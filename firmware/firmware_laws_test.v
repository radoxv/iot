module firmware

import base.clock
import base.context as bctx
import base.errors
import inspect
import iot
import observe
import rand.pcg32
import security.identity
import security.primitives
import security.updates
import time

fn law_fw_verify(self voidptr, pub_key []u8, message []u8, signature []u8) !bool {
	_ = self
	mut mac := []u8{len: 32, cap: 32}
	unsafe { mac.flags.set(.noslices) }
	defer {
		unsafe { mac.free() }
	}
	_ = primitives.hmac_sha256_into(pub_key, message, mut mac)!
	return primitives.constant_time_equal(mac, signature)
}

fn law_fw_selftest(self voidptr) ! {
	_ = self
}

fn law_fw_sign(key []u8, msg []u8) ![]u8 {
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

fn make_law_fw_provider() !primitives.SignatureProvider {
	return primitives.open_signature_provider(primitives.SignatureProviderRef{
		self:         unsafe { nil }
		name:         'law-fw-ed25519'
		algorithm:    .ed25519
		verify_fn:    law_fw_verify
		self_test_fn: law_fw_selftest
	})
}

fn make_law_fw_key(seed_byte u8) []u8 {
	mut k := []u8{len: 32, cap: 32}
	unsafe { k.flags.set(.noslices) }
	for i := 0; i < 32; i++ {
		k[i] = seed_byte ^ u8(i)
	}
	return k
}

fn make_law_fw_device_id_into(clk observe.ClockRef, mut out_id iot.DeviceId) ! {
	mut key_bytes := make_law_fw_key(0x55)
	defer {
		unsafe { key_bytes.free() }
	}
	mut hmac_key := primitives.new_key(primitives.KeyConfig{
		key_id:      'idp-law'
		algorithm:   .hmac_sha256
		usage:       .hmac_auth
		policy_mode: .standard_approved_only
	}, key_bytes)!
	mut tok := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'idp-law'
		sub:      'dev-law-01'
		iss:      'idp.law.test'
		aud:      'iot.control'
		tenant:   'tenant-law'
		jti:      'jti-law-1'
		nonce:    'n-law-1'
		exp_unix: 1700003600
		has_nbf:  true
		nbf_unix: 1700000000
		has_iat:  true
		iat_unix: 1700000000
	}, &hmac_key, 2048)!
	mut issuers := []string{cap: 1}
	unsafe { issuers.flags.set(.noslices) }
	issuers << 'idp.law.test'.clone()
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
	mut claims := verifier.verify_hs256(tok, 'idp.law.test', &hmac_key, 'n-law-1')!
	unsafe { tok.free() }
	mut ident := claims.to_identity()!
	claims.destroy()
	verifier.destroy()
	hmac_key.destroy()
	out_id = iot.device_id_from_identity(&ident)!
	ident.destroy()
}

struct LawBootloader {
mut:
	slot_a      PartitionInfo
	slot_b      PartitionInfo
	stage_calls int
}

fn law_boot_stage(self voidptr, mut ctx bctx.Context, slot PartitionSlot, fw &FirmwareRef, artifact []u8) ! {
	_ = ctx
	_ = artifact
	mut b := unsafe { &LawBootloader(self) }
	b.stage_calls++
	info := PartitionInfo{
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

fn law_boot_activate(self voidptr, mut ctx bctx.Context, slot PartitionSlot) ! {
	_ = ctx
	mut b := unsafe { &LawBootloader(self) }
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

fn law_boot_confirm(self voidptr, slot PartitionSlot) ! {
	mut b := unsafe { &LawBootloader(self) }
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

fn law_boot_read(self voidptr) !(PartitionInfo, PartitionInfo) {
	b := unsafe { &LawBootloader(self) }
	return b.slot_a, b.slot_b
}

fn make_law_release(key []u8, ver updates.SemVer, epoch u64, board string, artifact []u8, exp i64) !(FirmwareRef, updates.ReleasePackage) {
	dig := inspect.sha256_bytes(artifact)
	mut tpay := canonical_target_payload(ver, epoch, board, dig)!
	defer {
		unsafe { tpay.free() }
	}
	mut tsig := law_fw_sign(key, tpay)!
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
	mut dummy_sig := [u8(1)]
	defer {
		unsafe { dummy_sig.free() }
	}
	base := updates.ReleasePackage{
		version:         ver
		security_epoch:  epoch
		artifact_digest: dig
		expires_at_unix: exp
		key_id:          'rel-law'
		signature:       dummy_sig
	}
	mut rpay := base.canonical_payload()!
	defer {
		unsafe { rpay.free() }
	}
	rsig := law_fw_sign(key, rpay)!
	ok = true
	return fw, updates.ReleasePackage{
		...base
		signature: rsig
	}
}

fn make_law_ticket(key []u8, tid string, from_v updates.SemVer, from_e u64, to_v updates.SemVer, to_e u64, to_dig inspect.Digest, exp i64) !updates.RollbackTicket {
	mut dummy_tkt_sig := [u8(1)]
	defer {
		unsafe { dummy_tkt_sig.free() }
	}
	tkt_base := updates.RollbackTicket{
		updater_id:      'upd-law-01'
		ticket_id:       tid
		from_version:    from_v
		from_epoch:      from_e
		target_version:  to_v
		target_epoch:    to_e
		target_digest:   to_dig
		reason:          'oracle-rollback'
		expires_at_unix: exp
		key_id:          'rel-law'
		signature:       dummy_tkt_sig
	}
	mut tpay := tkt_base.canonical_payload()!
	defer {
		unsafe { tpay.free() }
	}
	tsig := law_fw_sign(key, tpay)!
	return updates.RollbackTicket{
		...tkt_base
		signature: tsig
	}
}

// Law 1: Cryptographic Target Binding & Anti-Rollback Law
// - Wrong target_board or tampered target_signature always fails before any flash/stage call.
// - Unconfirmed stage_for_trial never advances highest_epoch.
// - Installing any firmware with security_epoch < highest_epoch fails closed with err_rollback_rejected.
fn test_law_cryptographic_target_binding_and_anti_rollback() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut dev_id := iot.DeviceId{}
	make_law_fw_device_id_into(clk, mut dev_id)!
	defer {
		dev_id.destroy()
	}
	mut key := make_law_fw_key(0x73)
	defer {
		unsafe { key.free() }
	}
	prov := make_law_fw_provider()!

	mut art1 := 'law-v1'.bytes()
	defer {
		unsafe { art1.free() }
	}
	dig1 := inspect.sha256_bytes(art1)
	v1 := updates.SemVer{
		major: 1
		minor: 0
		patch: 0
	}
	mut boot := LawBootloader{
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
		target_board: 'board-law'
		updater:      updates.UpdaterConfig{
			updater_id:         'upd-law-01'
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
			trusted_key_id:     'rel-law'
			sig_provider:       prov
			durability:         .memory_only
			checksum:           .crc32c
			recovery:           .strict_fail
			max_journal_bytes:  65536
			clock:              clk
		}
	}
	mut mgr := open_memory(cfg, BootloaderProviderRef{
		self:               voidptr(&boot)
		name:               'law-boot'
		stage_fn:           law_boot_stage
		activate_fn:        law_boot_activate
		confirm_fn:         law_boot_confirm
		read_partitions_fn: law_boot_read
	})!
	defer {
		mgr.destroy()
	}
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}

	// Wrong board must fail BEFORE stage_fn is invoked.
	mut art_wrong := 'law-wrong-board'.bytes()
	defer {
		unsafe { art_wrong.free() }
	}
	v2 := updates.SemVer{
		major: 2
		minor: 0
		patch: 0
	}
	mut fw_wrong, mut pkg_wrong := make_law_release(key, v2, 2, 'board-other', art_wrong,
		1700003600)!
	defer {
		fw_wrong.destroy()
		unsafe { pkg_wrong.signature.free() }
	}
	if _ := mgr.stage_for_trial(mut ctx, &fw_wrong, pkg_wrong, art_wrong) {
		assert false, 'expected wrong board rejection'
	} else {
		assert errors.code_of(err) == err_incompatible_target
		errors.destroy_error(err)
	}
	assert boot.stage_calls == 0

	// Stage and confirm v2 at epoch 5 -> highest_epoch becomes 5.
	mut art2 := 'law-v2-e5'.bytes()
	defer {
		unsafe { art2.free() }
	}
	mut fw2, mut pkg2 := make_law_release(key, v2, 5, 'board-law', art2, 1700003600)!
	defer {
		fw2.destroy()
		unsafe { pkg2.signature.free() }
	}
	st_trial := mgr.stage_for_trial(mut ctx, &fw2, pkg2, art2)!
	assert st_trial.highest_epoch == 1
	st_conf := mgr.confirm_boot(mut ctx, pkg2, art2)!
	assert st_conf.highest_epoch == 5

	// Attempting to stage a lower epoch (epoch 4) even with higher SemVer 3.0.0 must fail closed.
	mut art3 := 'law-v3-e4'.bytes()
	defer {
		unsafe { art3.free() }
	}
	v3 := updates.SemVer{
		major: 3
		minor: 0
		patch: 0
	}
	mut fw3, mut pkg3 := make_law_release(key, v3, 4, 'board-law', art3, 1700003600)!
	defer {
		fw3.destroy()
		unsafe { pkg3.signature.free() }
	}
	before_calls := boot.stage_calls
	if _ := mgr.stage_for_trial(mut ctx, &fw3, pkg3, art3) {
		assert false, 'expected anti-rollback rejection'
	} else {
		assert errors.code_of(err) == err_rollback_rejected
		errors.destroy_error(err)
	}
	assert boot.stage_calls == before_calls
}

// Law 2: Randomized Model-Based Oracle for Two-Phase Trial Recovery & Single-Use Rollback.
fn test_law_model_oracle_trial_confirm_recover_rollback() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut dev_id := iot.DeviceId{}
	make_law_fw_device_id_into(clk, mut dev_id)!
	defer {
		dev_id.destroy()
	}
	mut key := make_law_fw_key(0x91)
	defer {
		unsafe { key.free() }
	}
	prov := make_law_fw_provider()!

	mut art1 := 'oracle-init'.bytes()
	defer {
		unsafe { art1.free() }
	}
	dig1 := inspect.sha256_bytes(art1)
	v1 := updates.SemVer{
		major: 1
		minor: 0
		patch: 0
	}
	mut boot := LawBootloader{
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
		target_board: 'board-oracle'
		updater:      updates.UpdaterConfig{
			updater_id:         'upd-law-01'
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
			trusted_key_id:     'rel-law'
			sig_provider:       prov
			durability:         .memory_only
			checksum:           .crc32c
			recovery:           .strict_fail
			max_journal_bytes:  131072
			clock:              clk
		}
	}
	mut mgr := open_memory(cfg, BootloaderProviderRef{
		self:               voidptr(&boot)
		name:               'oracle-boot'
		stage_fn:           law_boot_stage
		activate_fn:        law_boot_activate
		confirm_fn:         law_boot_confirm
		read_partitions_fn: law_boot_read
	})!
	defer {
		mgr.destroy()
	}
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}

	// Independent model state
	mut m_confirmed_slot := PartitionSlot.slot_a
	mut m_cur_ver := v1
	mut m_cur_epoch := u64(1)
	mut m_cur_dig := dig1
	mut m_prev_ver := updates.SemVer{}
	mut m_prev_epoch := u64(0)
	mut m_prev_dig := inspect.Digest{}
	mut m_has_prev := false
	mut m_highest_epoch := u64(1)
	mut m_rollback_count := u64(0)

	mut rng := pcg32.PCG32RNG{}
	mut seed_arr := [u32(0x13572468), 0x24681357, 0x9abcdef0, 0x0fedcba9]
	rng.seed(seed_arr)
	unsafe { seed_arr.free() }

	for step := 0; step < 12; step++ {
		next_epoch := m_highest_epoch + u64(1)
		next_ver := updates.SemVer{
			major: u32(step + 2)
			minor: 0
			patch: 0
		}
		step_s := step.str()
		art_s := 'oracle-art-' + step_s
		art := art_s.bytes()
		unsafe {
			art_s.free()
			step_s.free()
		}
		mut fw, mut pkg := make_law_release(key, next_ver, next_epoch, 'board-oracle',
			art, 1700003600)!

		st_t := mgr.stage_for_trial(mut ctx, &fw, pkg, art)!
		expected_trial_slot := if m_confirmed_slot == .slot_a {
			PartitionSlot.slot_b
		} else {
			PartitionSlot.slot_a
		}
		assert st_t.outcome == .trial_active
		assert st_t.active_slot == expected_trial_slot
		assert st_t.highest_epoch == m_highest_epoch

		fail_trial := rng.u32() % 3 == 0
		if fail_trial {
			st_r := mgr.recover()!
			m_rollback_count++
			assert st_r.outcome == .rolled_back
			assert st_r.active_slot == m_confirmed_slot
			assert st_r.active_version == m_cur_ver
			assert st_r.highest_epoch == m_highest_epoch
			assert st_r.rollback_count == m_rollback_count
		} else {
			st_c := mgr.confirm_boot(mut ctx, pkg, art)!
			m_prev_ver = m_cur_ver
			m_prev_epoch = m_cur_epoch
			m_prev_dig = m_cur_dig
			m_has_prev = true
			m_confirmed_slot = expected_trial_slot
			m_cur_ver = next_ver
			m_cur_epoch = next_epoch
			m_cur_dig = pkg.artifact_digest
			m_highest_epoch = next_epoch

			assert st_c.outcome == .confirmed
			assert st_c.active_slot == m_confirmed_slot
			assert st_c.active_version == m_cur_ver
			assert st_c.highest_epoch == m_highest_epoch

			if m_has_prev && rng.u32() % 3 == 0 {
				step_s2 := step.str()
				tid_s := 'tkt-oracle-' + step_s2
				tkt := make_law_ticket(key, tid_s, m_cur_ver, m_cur_epoch, m_prev_ver,
					m_prev_epoch, m_prev_dig, 1700003600)!
				st_rb := mgr.rollback(mut ctx, tkt) or {
					unsafe {
						tkt.signature.free()
						tid_s.free()
						step_s2.free()
					}
					return err
				}
				m_confirmed_slot = if m_confirmed_slot == .slot_a {
					PartitionSlot.slot_b
				} else {
					PartitionSlot.slot_a
				}
				m_cur_ver = m_prev_ver
				m_cur_epoch = m_prev_epoch
				m_cur_dig = m_prev_dig
				m_has_prev = false
				m_rollback_count++

				assert st_rb.outcome == .rolled_back
				assert st_rb.active_slot == m_confirmed_slot
				assert st_rb.active_version == m_cur_ver
				assert st_rb.highest_epoch == m_highest_epoch
				assert st_rb.rollback_count == m_rollback_count

				// Replay of the exact same ticket must fail closed.
				if _ := mgr.rollback(mut ctx, tkt) {
					assert false, 'expected replay rejection'
				} else {
					assert errors.code_of(err) == err_rollback_rejected
					errors.destroy_error(err)
				}
				unsafe {
					tkt.signature.free()
					tid_s.free()
					step_s2.free()
				}
			}
		}

		fw.destroy()
		unsafe {
			pkg.signature.free()
			art.free()
		}
	}
}
