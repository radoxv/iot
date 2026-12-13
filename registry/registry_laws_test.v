module registry

import base.clock
import base.context as bctx
import base.errors
import iot
import observations.provenance
import observations.quality
import observe
import security
import security.capabilities
import security.identity
import security.primitives
import security.updates
import storage.journal
import time

fn law_make_identity_into(tenant_id string, device_key string, mut out_ident identity.Identity) ! {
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

fn law_make_device_into(tenant_id string, device_key string, prof_ver u32, status_rev u64, t0 provenance.SampleTime, mut out_dev iot.Device) ! {
	mut ident := identity.Identity{}
	law_make_identity_into(tenant_id, device_key, mut ident)!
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

fn test_law_monotonic_revision_never_resets_across_cycles() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     32
		max_delegation_depth: 2
		clock:                clk
	})!
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/registry/tenant-law'
		tenant_id:       'tenant-law'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!
	mut reg := open_memory(RegistryConfig{
		tenant_id:             'tenant-law'
		persistence:           .memory_only
		max_devices:           8
		max_groups:            4
		max_members_per_group: 4
		max_page_size:         4
		journal:               journal.JournalConfig{}
	}, mut cap_reg)!
	mut ctx := bctx.background()
	mut roles := []string{cap: 1}
	unsafe { roles.flags.set(.noslices) }
	roles << 'admin'.clone()
	defer {
		unsafe { roles.free() }
	}
	mut actor := security.new_owned_principal('op-1', 'idp.acme.test', 'tenant-law', roles)!
	mut dev := iot.Device{}
	law_make_device_into('tenant-law', 'dev-law', 1, 1, t0, mut dev)!
	mut id := dev.id_clone()!

	mut last := u64(0)
	for _ in 0 .. 5 {
		rev := reg.insert(&ctx, actor, tok, &dev, 'prov', t0)!
		assert rev == last + 1
		rev2 := reg.replace(&ctx, actor, tok, &dev, rev, 'prov2', t0)!
		assert rev2 == rev + 1
		reg.remove(&ctx, actor, tok, &id, rev2)!
		last = rev2
	}

	id.destroy()
	dev.destroy()
	actor.destroy()
	ctx.destroy()
	reg.destroy()
	cap_reg.destroy()
	mc.destroy()
}

fn test_law_cas_conflict_is_atomic() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	clk := observe.manual_clock_ref(mc)!
	mut cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     32
		max_delegation_depth: 2
		clock:                clk
	})!
	tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           '/iot/registry/tenant-law'
		tenant_id:       'tenant-law'
		rights:          right_read | right_write
		expires_at_unix: 1700003600
	})!
	mut reg := open_memory(RegistryConfig{
		tenant_id:             'tenant-law'
		persistence:           .memory_only
		max_devices:           8
		max_groups:            4
		max_members_per_group: 4
		max_page_size:         4
		journal:               journal.JournalConfig{}
	}, mut cap_reg)!
	mut ctx := bctx.background()
	mut roles := []string{cap: 1}
	unsafe { roles.flags.set(.noslices) }
	roles << 'admin'.clone()
	defer {
		unsafe { roles.free() }
	}
	mut actor := security.new_owned_principal('op-1', 'idp.acme.test', 'tenant-law', roles)!
	mut dev1 := iot.Device{}
	law_make_device_into('tenant-law', 'dev-cas', 1, 1, t0, mut dev1)!
	mut dev2 := iot.Device{}
	law_make_device_into('tenant-law', 'dev-cas', 9, 2, t0, mut dev2)!
	rev1 := reg.insert(&ctx, actor, tok, &dev1, 'prov-1', t0)!
	assert rev1 == 1
	rev2 := reg.replace(&ctx, actor, tok, &dev2, rev1, 'prov-2', t0)!
	assert rev2 == 2

	if _ := reg.replace(&ctx, actor, tok, &dev1, 1, 'stale', t0) {
		assert false
	} else {
		assert errors.code_of(err) == err_conflict
		errors.destroy_error(err)
	}
	mut id := dev1.id_clone()!
	mut cur := reg.get(&ctx, actor, tok, &id)!
	assert cur.revision() == 2
	assert cur.provenance_source() == 'prov-2'

	cur.destroy()
	id.destroy()
	dev2.destroy()
	dev1.destroy()
	actor.destroy()
	ctx.destroy()
	reg.destroy()
	cap_reg.destroy()
	mc.destroy()
}
