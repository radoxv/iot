module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import iot
import iot.registry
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
import x.json2

fn make_reg_drift_identity(tenant_id string, device_key string) !identity.Identity {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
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
	defer {
		hmac_key.destroy()
	}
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
	mut claims := verifier.verify_hs256(tok, 'idp.acme.test', &hmac_key, 'n-01')!
	defer {
		claims.destroy()
	}
	return claims.to_identity()
}

fn make_reg_drift_device(tenant_id string, device_key string, prof_ver u32, status_rev u64, t0 provenance.SampleTime) !iot.Device {
	mut ident := make_reg_drift_identity(tenant_id, device_key)!
	defer {
		ident.destroy()
	}
	mut id := iot.device_id_from_identity(&ident)!
	defer {
		id.destroy()
	}
	mut caps := []iot.CapabilitySpec{cap: 1}
	unsafe { caps.flags.set(.noslices) }
	caps << iot.CapabilitySpec{
		name:  'telemetry.pressure'
		major: 1
		minor: 0
	}
	defer {
		unsafe { caps.free() }
	}
	mut prof := iot.new_device_profile(iot.DeviceProfileConfig{
		profile_version:  prof_ver
		model:            'pump-v2'
		hardware_rev:     'rev-b'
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
	defer {
		prof.destroy()
	}
	st := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: status_rev
	})!
	return iot.new_device(&id, &prof, st)
}

fn make_reg_drift_cap_reg(clk observe.ClockRef) !capabilities.CapabilityRegistry {
	return capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     64
		max_delegation_depth: 4
		clock:                clk
	})
}

fn make_reg_drift_principal(tenant_id string, subject string) !security.Principal {
	mut roles := []string{cap: 1}
	unsafe { roles.flags.set(.noslices) }
	roles << 'admin'.clone()
	defer {
		unsafe { roles.free() }
	}
	return security.new_owned_principal(subject, 'idp.acme.test', tenant_id, roles)
}

fn reg_drift_cfg(tenant_id string, mode registry.PersistenceMode) registry.RegistryConfig {
	return reg_drift_journal_cfg(tenant_id, mode, []u8{})
}

fn reg_drift_journal_cfg(tenant_id string, mode registry.PersistenceMode, mac_key []u8) registry.RegistryConfig {
	return registry.RegistryConfig{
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

fn run_iot_registry_case(mut dctx drift_v.DriftContext, case_id string) ! {
	op := dctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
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
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := make_reg_drift_cap_reg(clk)!
	defer {
		cap_reg.destroy()
	}
	mut ctx := bctx.background()
	defer {
		ctx.destroy()
	}
	mut actor := make_reg_drift_principal('tenant-acme', 'op-1')!
	defer {
		actor.destroy()
	}
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/registry/tenant-acme'
		tenant_id:       'tenant-acme'
		rights:          registry.right_read | registry.right_write
		expires_at_unix: 1700003600
	})!

	match op {
		'registry_insert_get' {
			mut reg := registry.open_memory(reg_drift_cfg('tenant-acme', .memory_only), mut
				cap_reg)!
			defer {
				reg.destroy()
			}
			mut dev := make_reg_drift_device('tenant-acme', 'dev-a', 1, 1, t0)!
			defer {
				dev.destroy()
			}
			rev := reg.insert(&ctx, actor, tok, &dev, 'provision', t0)!
			mut id := dev.id_clone()!
			defer {
				id.destroy()
			}
			mut rec := reg.get(&ctx, actor, tok, &id)!
			defer {
				rec.destroy()
			}
			int_out = i64(rec.revision())
			bool_out = registry.enforces_os_isolation()
			_ = rev
		}
		'registry_cross_tenant_denied' {
			mut reg := registry.open_memory(reg_drift_cfg('tenant-acme', .memory_only), mut
				cap_reg)!
			defer {
				reg.destroy()
			}
			broad_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
				scope:           '/'
				tenant_id:       'tenant-other'
				rights:          registry.right_read | registry.right_write
				expires_at_unix: 1700003600
			})!
			mut other := make_reg_drift_principal('tenant-other', 'op-other')!
			defer {
				other.destroy()
			}
			mut dev := make_reg_drift_device('tenant-acme', 'dev-a', 1, 1, t0)!
			defer {
				dev.destroy()
			}
			if _ := reg.insert(&ctx, other, broad_tok, &dev, 'provision', t0) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'registry_foreign_or_revoked_capability' {
			mut reg := registry.open_memory(reg_drift_cfg('tenant-acme', .memory_only), mut
				cap_reg)!
			defer {
				reg.destroy()
			}
			mut foreign := make_reg_drift_cap_reg(clk)!
			defer {
				foreign.destroy()
			}
			ftok := foreign.issue_root(capabilities.CapabilitySpec{
				scope:           '/iot/registry/tenant-acme'
				tenant_id:       'tenant-acme'
				rights:          registry.right_read | registry.right_write
				expires_at_unix: 1700003600
			})!
			mut dev := make_reg_drift_device('tenant-acme', 'dev-a', 1, 1, t0)!
			defer {
				dev.destroy()
			}
			if _ := reg.insert(&ctx, actor, ftok, &dev, 'provision', t0) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'registry_replace_cas_conflict' {
			mut reg := registry.open_memory(reg_drift_cfg('tenant-acme', .memory_only), mut
				cap_reg)!
			defer {
				reg.destroy()
			}
			mut dev1 := make_reg_drift_device('tenant-acme', 'dev-a', 1, 1, t0)!
			defer {
				dev1.destroy()
			}
			mut dev2 := make_reg_drift_device('tenant-acme', 'dev-a', 2, 2, t0)!
			defer {
				dev2.destroy()
			}
			r1 := reg.insert(&ctx, actor, tok, &dev1, 'prov1', t0)!
			_ = reg.replace(&ctx, actor, tok, &dev2, r1, 'prov2', t0)!
			if _ := reg.replace(&ctx, actor, tok, &dev1, 1, 'stale', t0) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut id := dev1.id_clone()!
			defer {
				id.destroy()
			}
			mut cur := reg.get(&ctx, actor, tok, &id)!
			defer {
				cur.destroy()
			}
			int_out = i64(cur.revision())
		}
		'registry_delete_reinsert_monotonic' {
			mut reg := registry.open_memory(reg_drift_cfg('tenant-acme', .memory_only), mut
				cap_reg)!
			defer {
				reg.destroy()
			}
			mut dev := make_reg_drift_device('tenant-acme', 'dev-a', 1, 1, t0)!
			defer {
				dev.destroy()
			}
			mut id := dev.id_clone()!
			defer {
				id.destroy()
			}
			r1 := reg.insert(&ctx, actor, tok, &dev, 'prov1', t0)!
			reg.remove(&ctx, actor, tok, &id, r1)!
			r2 := reg.insert(&ctx, actor, tok, &dev, 'prov2', t0)!
			if _ := reg.replace(&ctx, actor, tok, &dev, 1, 'stale', t0) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(r2)
		}
		'registry_query_pagination' {
			lim := int(dctx.when_int(case_id, 'int_limit')!)
			mut reg := registry.open_memory(reg_drift_cfg('tenant-acme', .memory_only), mut
				cap_reg)!
			defer {
				reg.destroy()
			}
			for key in ['dev-c', 'dev-a', 'dev-b'] {
				mut d := make_reg_drift_device('tenant-acme', key, 1, 1, t0)!
				_ = reg.insert(&ctx, actor, tok, &d, 'prov', t0)!
				d.destroy()
			}
			mut p1 := reg.query(&ctx, actor, tok, registry.QueryOptions{
				limit: lim
			})!
			defer {
				p1.destroy()
			}
			mut p2 := reg.query(&ctx, actor, tok, registry.QueryOptions{
				cursor: p1.next_cursor()
				limit:  lim
			})!
			defer {
				p2.destroy()
			}
			int_out = i64(p1.len())
			int_sec = i64(p2.len())
			bool_out = p1.has_more()
			mut r0 := p1.at(0)!
			mut r1 := p1.at(1)!
			mut r2 := p2.at(0)!
			text_out = '${r0.device_key()},${r1.device_key()}|${r2.device_key()}'
			r0.destroy()
			r1.destroy()
			r2.destroy()
		}
		'registry_group_missing_member' {
			mut reg := registry.open_memory(reg_drift_cfg('tenant-acme', .memory_only), mut
				cap_reg)!
			defer {
				reg.destroy()
			}
			mut members := []string{cap: 1}
			unsafe { members.flags.set(.noslices) }
			members << 'dev-missing'.clone()
			defer {
				unsafe { members.free() }
			}
			if mut g := reg.set_group(&ctx, actor, tok, 'grp-1', members, 0) {
				g.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'registry_remove_referenced_member' {
			mut reg := registry.open_memory(reg_drift_cfg('tenant-acme', .memory_only), mut
				cap_reg)!
			defer {
				reg.destroy()
			}
			mut dev := make_reg_drift_device('tenant-acme', 'dev-a', 1, 1, t0)!
			defer {
				dev.destroy()
			}
			r1 := reg.insert(&ctx, actor, tok, &dev, 'prov', t0)!
			mut members := []string{cap: 1}
			unsafe { members.flags.set(.noslices) }
			members << 'dev-a'.clone()
			defer {
				unsafe { members.free() }
			}
			mut g := reg.set_group(&ctx, actor, tok, 'grp-1', members, 0)!
			g.destroy()
			mut id := dev.id_clone()!
			defer {
				id.destroy()
			}
			if _ := reg.remove(&ctx, actor, tok, &id, r1) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(reg.len())
		}
		'registry_group_revision_advance' {
			mut reg := registry.open_memory(reg_drift_cfg('tenant-acme', .memory_only), mut
				cap_reg)!
			defer {
				reg.destroy()
			}
			for key in ['dev-a', 'dev-b'] {
				mut d := make_reg_drift_device('tenant-acme', key, 1, 1, t0)!
				_ = reg.insert(&ctx, actor, tok, &d, 'prov', t0)!
				d.destroy()
			}
			mut m1 := []string{cap: 1}
			unsafe { m1.flags.set(.noslices) }
			m1 << 'dev-a'.clone()
			defer {
				unsafe { m1.free() }
			}
			mut g1 := reg.set_group(&ctx, actor, tok, 'grp-1', m1, 0)!
			r1 := g1.revision()
			g1.destroy()

			mut m2 := []string{cap: 2}
			unsafe { m2.flags.set(.noslices) }
			m2 << 'dev-a'.clone()
			m2 << 'dev-b'.clone()
			defer {
				unsafe { m2.free() }
			}
			mut g2 := reg.set_group(&ctx, actor, tok, 'grp-1', m2, r1)!
			int_out = i64(g2.revision())
			int_sec = i64(g2.len())
			g2.destroy()
		}
		'registry_journal_recovery' {
			jpath := os.join_path(os.temp_dir(), 'iot_registry_drift_${os.getpid()}.jrnl')
			if os.exists(jpath) {
				os.rm(jpath)!
			}
			defer {
				if os.exists(jpath) {
					os.rm(jpath) or {}
				}
			}
			mut mac_key := []u8{len: 32, cap: 32, init: u8(0x42)}
			defer {
				unsafe { mac_key.free() }
			}
			mut reg1 := registry.open_file(jpath, reg_drift_journal_cfg('tenant-acme', .file_journal,
				mac_key), mut cap_reg)!
			for key in ['dev-a', 'dev-b'] {
				mut d := make_reg_drift_device('tenant-acme', key, 1, 1, t0)!
				_ = reg1.insert(&ctx, actor, tok, &d, 'prov', t0)!
				d.destroy()
			}
			reg1.sync()!
			reg1.close()!
			reg1.destroy()

			mut reg2 := registry.open_file(jpath, reg_drift_journal_cfg('tenant-acme', .file_journal,
				mac_key), mut cap_reg)!
			defer {
				reg2.destroy()
			}
			int_out = i64(reg2.len())
			mut p := reg2.query(&ctx, actor, tok, registry.QueryOptions{
				limit: 4
			})!
			defer {
				p.destroy()
			}
			mut r0 := p.at(0)!
			mut r1 := p.at(1)!
			mut id0 := r0.id_clone()
			bool_out = id0.is_authenticated()
			text_out = '${r0.device_key()},${r1.device_key()}'
			id0.destroy()
			r0.destroy()
			r1.destroy()
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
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

fn test_iot_registry_contract() ! {
	cases := [
		'insert-and-get-assigns-revision-one',
		'cross-tenant-actor-denied-even-with-broad-token',
		'foreign-capability-registry-and-revoked-token-denied',
		'replace-cas-conflict-leaves-state-unchanged',
		'delete-and-reinsert-advances-monotonic-revision',
		'query-bounded-ordered-cursor-pagination',
		'group-membership-validates-existence',
		'remove-referenced-group-member-rejected',
		'group-set-increments-revision',
		'journal-backed-reopen-recovers-inventory-and-generations',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'iot-registry'
		test:     'tools.drift.tests.iot_registry_drift_test#test_iot_registry_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_iot_registry_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
