module registry

import base.clock
import base.context as bctx
import base.errors
import iot
import observations.provenance
import observations.quality
import observe
import os
import security
import security.capabilities
import security.identity
import security.primitives
import security.updates
import storage.journal
import time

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

fn make_test_device_into(tenant_id string, device_key string, prof_ver u32, status_rev u64, t0 provenance.SampleTime, mut out_dev iot.Device) ! {
	mut ident := identity.Identity{}
	make_test_identity_into(tenant_id, device_key, mut ident)!
	mut id := iot.device_id_from_identity(&ident)!
	ident.destroy()
	mut caps := []iot.CapabilitySpec{cap: 1}
	unsafe { caps.flags.set(.noslices) }
	caps << iot.CapabilitySpec{
		name:  'telemetry.temp'
		major: 1
		minor: 0
	}
	defer {
		unsafe { caps.free() }
	}
	mut prof := iot.new_device_profile(iot.DeviceProfileConfig{
		profile_version:  prof_ver
		model:            'sensor-x1'
		hardware_rev:     'rev-a'
		firmware:         iot.FirmwareVersion{
			semver:         updates.SemVer{
				major: 1
				minor: 0
				patch: 0
			}
			security_epoch: 1
		}
		capabilities:     caps
		max_capabilities: 8
	})!
	st := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: status_rev
	})!
	out_dev = iot.new_device(&id, &prof, st)!
	prof.destroy()
	id.destroy()
}

fn make_cap_registry(clk observe.ClockRef) !capabilities.CapabilityRegistry {
	return capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     64
		max_delegation_depth: 4
		clock:                clk
	})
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

fn default_test_cfg(tenant_id string, mode PersistenceMode, mac_key []u8) RegistryConfig {
	return RegistryConfig{
		tenant_id:             tenant_id
		persistence:           mode
		max_devices:           16
		max_groups:            8
		max_members_per_group: 8
		max_page_size:         4
		journal:               journal.JournalConfig{
			durability:       .buffered_write
			checksum:         .crc32c
			recovery:         .truncate_corrupt_tail
			max_record_bytes: 4096
			max_total_bytes:  65536
		}
		storage_mac_key:       mac_key
	}
}

fn test_scope_and_config_validation() {
	assert !enforces_os_isolation()
	mut sc := scope_for_tenant('tenant-acme') or {
		errors.destroy_error(err)
		assert false
		return
	}
	assert sc == '/iot/registry/tenant-acme'
	unsafe { sc.free() }

	for bad in ['', 'bad/tenant', 'bad..tenant', 'bad tenant'] {
		if mut s := scope_for_tenant(bad) {
			unsafe { s.free() }
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_input
			errors.destroy_error(err)
		}
	}

	bad_cfg := RegistryConfig{}
	if _ := bad_cfg.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Journaled persistence without 32-byte storage_mac_key fails closed.
	no_key_cfg := default_test_cfg('tenant-acme', .memory_journal, []u8{})
	if _ := no_key_cfg.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

fn test_insert_get_has_resolve_and_monotonic_rev() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_cap_registry(clk)!
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/registry/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!

	mut mac_key := []u8{len: 32, cap: 32, init: u8(0x41)}
	defer {
		unsafe { mac_key.free() }
	}
	mut reg := open_memory(default_test_cfg('tenant-acme', .memory_journal, mac_key), mut
		cap_reg)!
	assert reg.is_valid()
	assert reg.tenant_id() == 'tenant-acme'

	mut ctx := bctx.background()
	mut actor := make_test_principal('tenant-acme', 'op-1')!
	mut dev := iot.Device{}
	make_test_device_into('tenant-acme', 'dev-a', 1, 1, t0, mut dev)!

	rev1 := reg.insert(&ctx, actor, tok, &dev, 'provision', t0)!
	assert rev1 == 1
	assert reg.len() == 1

	mut id := dev.id_clone()!
	mut rec := reg.get(&ctx, actor, tok, &id)!
	assert rec.is_valid()
	assert rec.revision() == 1
	assert rec.tenant_id() == 'tenant-acme'
	assert rec.device_key() == 'dev-a'
	assert rec.provenance_source() == 'provision'
	rec.destroy()

	// Stale CAS remove fails.
	if _ := reg.remove(&ctx, actor, tok, &id, 99) {
		assert false
	} else {
		assert errors.code_of(err) == err_conflict
		errors.destroy_error(err)
	}

	// Valid CAS remove succeeds and reinsert advances monotonic revision to 2.
	reg.remove(&ctx, actor, tok, &id, 1)!
	assert reg.len() == 0

	rev2 := reg.insert(&ctx, actor, tok, &dev, 'provision-v2', t0)!
	assert rev2 == 2

	id.destroy()
	dev.destroy()
	actor.destroy()
	ctx.destroy()
	reg.destroy()
	cap_reg.destroy()
	mc.destroy()
}

fn assert_has_device(mut r Registry, ctx &bctx.Context, id &iot.DeviceId, expected bool) {
	if ok := r.has_device(ctx, id) {
		assert ok == expected
	} else {
		errors.destroy_error(err)
		assert false
	}
}

fn test_has_device_and_resolve_device_id() {
	run_has_device_and_resolve_device_id() or {
		errors.destroy_error(err)
		assert false
	}
}

fn run_has_device_and_resolve_device_id() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_cap_registry(clk)!
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/registry/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!
	mut reg := open_memory(default_test_cfg('tenant-acme', .memory_only, []u8{}), mut cap_reg)!
	mut ctx := bctx.background()
	mut actor := make_test_principal('tenant-acme', 'op-1')!
	mut dev := iot.Device{}
	make_test_device_into('tenant-acme', 'dev-a', 1, 1, t0, mut dev)!
	rev1 := reg.insert(&ctx, actor, tok, &dev, 'provision', t0)!
	assert rev1 == 1

	mut id := dev.id_clone()!
	assert_has_device(mut reg, &ctx, &id, true)
	mut resolved := reg.resolve_device_id(&ctx, 'dev-a')!
	assert resolved.device_key() == 'dev-a'
	assert resolved.is_authenticated()
	resolved.destroy()

	reg.remove(&ctx, actor, tok, &id, 1)!
	assert_has_device(mut reg, &ctx, &id, false)

	id.destroy()
	dev.destroy()
	actor.destroy()
	ctx.destroy()
	reg.destroy()
	cap_reg.destroy()
	mc.destroy()
}

fn test_memory_journal_sync_close() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_cap_registry(clk)!
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/registry/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!
	mut mac_key := []u8{len: 32, cap: 32, init: u8(0x41)}
	defer {
		unsafe { mac_key.free() }
	}
	mut reg := open_memory(default_test_cfg('tenant-acme', .memory_journal, mac_key), mut
		cap_reg)!
	mut ctx := bctx.background()
	mut actor := make_test_principal('tenant-acme', 'op-1')!
	mut dev := iot.Device{}
	make_test_device_into('tenant-acme', 'dev-j', 1, 1, t0, mut dev)!
	_ = reg.insert(&ctx, actor, tok, &dev, 'prov', t0)!
	reg.sync()!
	reg.close()!
	reg.close()!
	dev.destroy()
	actor.destroy()
	ctx.destroy()
	reg.destroy()
	cap_reg.destroy()
	mc.destroy()
}

fn test_auth_tenant_isolation_and_revocation() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_cap_registry(clk)!
	mut foreign_reg := make_cap_registry(clk)!
	broad_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/'
		tenant_id:       'tenant-other'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!
	foreign_tok := foreign_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/registry/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!
	good_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/registry/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!

	mut reg := open_memory(default_test_cfg('tenant-acme', .memory_only, []u8{}), mut cap_reg)!
	mut ctx := bctx.background()
	mut other_actor := make_test_principal('tenant-other', 'op-other')!
	mut acme_actor := make_test_principal('tenant-acme', 'op-acme')!
	mut dev := iot.Device{}
	make_test_device_into('tenant-acme', 'dev-a', 1, 1, t0, mut dev)!

	// Cross-tenant actor denied even with broad `/` token.
	if _ := reg.insert(&ctx, other_actor, broad_tok, &dev, 'prov', t0) {
		assert false
	} else {
		assert errors.code_of(err) == err_tenant_mismatch
		errors.destroy_error(err)
	}

	// Foreign capability registry token denied.
	if _ := reg.insert(&ctx, acme_actor, foreign_tok, &dev, 'prov', t0) {
		assert false
	} else {
		assert errors.code_of(err) == err_unauthorized
		errors.destroy_error(err)
	}

	// Revoked token denied.
	_ = cap_reg.revoke(good_tok)!
	if _ := reg.insert(&ctx, acme_actor, good_tok, &dev, 'prov', t0) {
		assert false
	} else {
		assert errors.code_of(err) == err_unauthorized
		errors.destroy_error(err)
	}

	dev.destroy()
	acme_actor.destroy()
	other_actor.destroy()
	ctx.destroy()
	reg.destroy()
	foreign_reg.destroy()
	cap_reg.destroy()
	mc.destroy()
}

fn test_groups_and_bounded_pagination() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_cap_registry(clk)!
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/registry/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!

	mut reg := open_memory(default_test_cfg('tenant-acme', .memory_only, []u8{}), mut cap_reg)!
	mut ctx := bctx.background()
	mut actor := make_test_principal('tenant-acme', 'op-1')!

	for key in ['dev-c', 'dev-a', 'dev-b'] {
		mut dev := iot.Device{}
		make_test_device_into('tenant-acme', key, 1, 1, t0, mut dev)!
		_ = reg.insert(&ctx, actor, tok, &dev, 'prov', t0)!
		dev.destroy()
	}

	// Missing member fails with err_not_found.
	mut bad_members := []string{cap: 1}
	unsafe { bad_members.flags.set(.noslices) }
	bad_members << 'dev-missing'.clone()
	if mut g_bad := reg.set_group(&ctx, actor, tok, 'grp-1', bad_members, 0) {
		g_bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_not_found
		errors.destroy_error(err)
	}
	unsafe { bad_members.free() }

	mut members := []string{cap: 2}
	unsafe { members.flags.set(.noslices) }
	members << 'dev-b'.clone()
	members << 'dev-a'.clone()
	defer {
		unsafe { members.free() }
	}
	mut grp1 := reg.set_group(&ctx, actor, tok, 'grp-1', members, 0)!
	assert grp1.revision() == 1
	assert grp1.len() == 2
	assert grp1.contains('dev-a')
	assert grp1.contains('dev-b')
	grp1.destroy()

	// Remove referenced member fails with err_conflict.
	mut id_a := reg.resolve_device_id(&ctx, 'dev-a')!
	if _ := reg.remove(&ctx, actor, tok, &id_a, 1) {
		assert false
	} else {
		assert errors.code_of(err) == err_conflict
		errors.destroy_error(err)
	}
	id_a.destroy()

	// Paginate 2 then 1.
	mut p1 := reg.query(&ctx, actor, tok, QueryOptions{
		limit: 2
	})!
	assert p1.len() == 2
	assert p1.has_more()
	assert p1.next_cursor() == 'dev-b'
	mut r0 := p1.at(0)!
	mut r1 := p1.at(1)!
	assert r0.device_key() == 'dev-a'
	assert r1.device_key() == 'dev-b'
	r0.destroy()
	r1.destroy()

	mut p2 := reg.query(&ctx, actor, tok, QueryOptions{
		cursor: p1.next_cursor()
		limit:  2
	})!
	p1.destroy()
	assert p2.len() == 1
	assert !p2.has_more()
	mut r2 := p2.at(0)!
	assert r2.device_key() == 'dev-c'
	r2.destroy()
	p2.destroy()

	actor.destroy()
	ctx.destroy()
	reg.destroy()
	cap_reg.destroy()
	mc.destroy()
}

fn test_open_file_empty_journal() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_cap_registry(clk)!
	td := os.temp_dir()
	path := '${td}/iot_registry_empty_test_${os.getpid()}.jrnl'
	unsafe {
		td.free()
	}
	if os.exists(path) {
		os.rm(path)!
	}
	mut mac_key := []u8{len: 32, cap: 32, init: u8(0x41)}
	defer {
		unsafe { mac_key.free() }
	}
	mut reg := open_file(path, default_test_cfg('tenant-acme', .file_journal, mac_key), mut
		cap_reg)!
	assert reg.len() == 0
	reg.close()!
	reg.destroy()
	if os.exists(path) {
		os.rm(path) or {}
	}
	unsafe { path.free() }
	cap_reg.destroy()
	mc.destroy()
}

fn test_file_journal_wrong_mac_key_and_tampered_trust_rejected() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_cap_registry(clk)!
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/registry/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!
	td := os.temp_dir()
	path := '${td}/iot_registry_mac_tamper_${os.getpid()}.jrnl'
	unsafe { td.free() }
	if os.exists(path) {
		os.rm(path)!
	}
	defer {
		if os.exists(path) {
			os.rm(path) or {}
		}
		unsafe { path.free() }
	}

	mut key1 := []u8{len: 32, cap: 32, init: u8(0x11)}
	mut key2 := []u8{len: 32, cap: 32, init: u8(0x22)}
	defer {
		unsafe {
			key1.free()
			key2.free()
		}
	}
	mut reg := open_file(path, default_test_cfg('tenant-acme', .file_journal, key1), mut
		cap_reg)!
	mut ctx := bctx.background()
	mut actor := make_test_principal('tenant-acme', 'op-1')!
	mut dev := iot.Device{}
	make_test_device_into('tenant-acme', 'dev-mac', 1, 1, t0, mut dev)!
	_ = reg.insert(&ctx, actor, tok, &dev, 'prov', t0)!
	reg.sync()!
	reg.close()!
	reg.destroy()
	dev.destroy()
	actor.destroy()

	// Wrong storage_mac_key must fail closed with err_corrupt.
	if mut bad_reg := open_file(path, default_test_cfg('tenant-acme', .file_journal, key2), mut
		cap_reg)
	{
		bad_reg.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_corrupt
		errors.destroy_error(err)
	}

	// Re-open with valid key1, read raw frame, tamper trust byte in sealed DeviceId, and write a CRC-valid tampered journal.
	cfg1 := default_test_cfg('tenant-acme', .file_journal, key1)
	mut j_ro := journal.open_file(path, cfg1.journal)!
	mut cur := j_ro.replay_from(1)!
	mut rec, has := cur.next(&ctx, mut j_ro)!
	assert has
	orig := rec.payload_view()
	mut tampered := []u8{len: orig.len, cap: orig.len}
	unsafe { tampered.flags.set(.noslices) }
	for i := 0; i < orig.len; i++ {
		tampered[i] = orig[i]
	}
	rec.destroy()
	cur.destroy()
	j_ro.close()!
	j_ro.destroy()

	// Layout: op(1) + uvarint(11) + "tenant-acme"(11) + uvarint(id_len)(1) + trust_byte(1)...
	// Index 1 + 1 + 11 + 1 = 14 is the trust byte of the sealed DeviceId.
	assert tampered.len > 14
	tampered[14] = u8(iot.IdentityTrust.attested_hardware)

	td2 := os.temp_dir()
	path2 := '${td2}/iot_registry_trust_tamper_${os.getpid()}.jrnl'
	unsafe { td2.free() }
	if os.exists(path2) {
		os.rm(path2)!
	}
	defer {
		if os.exists(path2) {
			os.rm(path2) or {}
		}
		unsafe {
			tampered.free()
			path2.free()
		}
	}
	mut j_tamper := journal.open_file(path2, cfg1.journal)!
	_ = j_tamper.append(tampered)!
	j_tamper.sync()!
	j_tamper.close()!
	j_tamper.destroy()

	if mut bad_reg2 := open_file(path2, cfg1, mut cap_reg) {
		bad_reg2.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_corrupt
		errors.destroy_error(err)
	}

	ctx.destroy()
	cap_reg.destroy()
	mc.destroy()
}

fn test_file_journal_delete_reinsert_reopen_preserves_last_rev_and_rejects_stale_cas() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_cap_registry(clk)!
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/registry/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!
	td := os.temp_dir()
	path := '${td}/iot_registry_reopen_rev_${os.getpid()}.jrnl'
	unsafe { td.free() }
	if os.exists(path) {
		os.rm(path)!
	}
	mut mac_key := []u8{len: 32, cap: 32, init: u8(0x55)}
	defer {
		unsafe { mac_key.free() }
	}
	cfg := default_test_cfg('tenant-acme', .file_journal, mac_key)
	mut ctx := bctx.background()
	mut actor := make_test_principal('tenant-acme', 'op-1')!
	mut dev := iot.Device{}
	make_test_device_into('tenant-acme', 'dev-rev', 1, 1, t0, mut dev)!
	mut id := dev.id_clone()!

	mut reg1 := open_file(path, cfg, mut cap_reg)!
	assert reg1.insert(&ctx, actor, tok, &dev, 'p1', t0)! == 1
	reg1.remove(&ctx, actor, tok, &id, 1)!
	assert reg1.insert(&ctx, actor, tok, &dev, 'p2', t0)! == 2
	reg1.remove(&ctx, actor, tok, &id, 2)!
	reg1.sync()!
	reg1.close()!
	reg1.destroy()

	mut reg2 := open_file(path, cfg, mut cap_reg)!
	assert reg2.len() == 0
	rev3 := reg2.insert(&ctx, actor, tok, &dev, 'p3', t0)!
	assert rev3 == 3

	// Stale CAS revisions 1 and 2 must be rejected.
	mut stale_revs := [u64(1), u64(2)]
	for stale in stale_revs {
		if _ := reg2.replace(&ctx, actor, tok, &dev, stale, 'p-stale', t0) {
			unsafe { stale_revs.free() }
			assert false
		} else {
			assert errors.code_of(err) == err_conflict
			errors.destroy_error(err)
		}
		if _ := reg2.remove(&ctx, actor, tok, &id, stale) {
			unsafe { stale_revs.free() }
			assert false
		} else {
			assert errors.code_of(err) == err_conflict
			errors.destroy_error(err)
		}
	}
	unsafe { stale_revs.free() }

	reg2.destroy()
	if os.exists(path) {
		os.rm(path) or {}
	}
	unsafe { path.free() }
	id.destroy()
	dev.destroy()
	actor.destroy()
	ctx.destroy()
	cap_reg.destroy()
	mc.destroy()
}

fn test_journal_128_byte_device_key_full_lifecycle() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_cap_registry(clk)!

	mut t128 := 't'.repeat(128)
	mut k128 := 'd'.repeat(128)
	mut g128 := 'g'.repeat(128)
	defer {
		unsafe {
			t128.free()
			k128.free()
			g128.free()
		}
	}
	mut scope := scope_for_tenant(t128)!
	defer {
		unsafe { scope.free() }
	}
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           scope
		tenant_id:       t128
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!
	mut mac_key := []u8{len: 32, cap: 32, init: u8(0x66)}
	defer {
		unsafe { mac_key.free() }
	}
	mut reg := open_memory(default_test_cfg(t128, .memory_journal, mac_key), mut cap_reg)!
	mut ctx := bctx.background()
	mut actor := make_test_principal(t128, 'op-1')!
	mut dev1 := iot.Device{}
	make_test_device_into(t128, k128, 1, 1, t0, mut dev1)!
	mut dev2 := iot.Device{}
	make_test_device_into(t128, k128, 2, 2, t0, mut dev2)!
	mut id := dev1.id_clone()!

	rev1 := reg.insert(&ctx, actor, tok, &dev1, 'prov-1', t0)!
	assert rev1 == 1
	rev2 := reg.replace(&ctx, actor, tok, &dev2, 1, 'prov-2', t0)!
	assert rev2 == 2

	mut members := []string{cap: 1}
	unsafe { members.flags.set(.noslices) }
	members << k128.clone()
	defer {
		unsafe { members.free() }
	}
	mut grp := reg.set_group(&ctx, actor, tok, g128, members, 0)!
	assert grp.contains(k128)
	grp.destroy()

	mut empty_members := []string{}
	mut grp2 := reg.set_group(&ctx, actor, tok, g128, empty_members, 1)!
	assert grp2.len() == 0
	grp2.destroy()

	reg.remove(&ctx, actor, tok, &id, 2)!
	assert reg.len() == 0

	id.destroy()
	dev2.destroy()
	dev1.destroy()
	actor.destroy()
	ctx.destroy()
	reg.destroy()
	cap_reg.destroy()
	mc.destroy()
}
