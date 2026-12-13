module main

import base.clock as base_clock
import base.context as bctx
import base.errors
import drift_v
import iot
import iot.management
import iot.provision
import iot.registry
import iot.twin
import observations.provenance
import observations.quality
import observe
import security
import security.attestation
import security.capabilities
import security.identity
import security.primitives
import security.secrets
import security.updates
import syncdata.clock as sclock
import time
import x.json2

struct DriftMgmtProvider {
mut:
	calls  int
	obs_at provenance.SampleTime
	val    []u8
}

fn drift_mgmt_exec(self voidptr, mut _ctx bctx.Context, _dev &iot.DeviceId, _obj management.ObjectRef, _op management.ManagementOp, _payload []u8) !management.ProviderResponse {
	mut m := unsafe { &DriftMgmtProvider(self) }
	m.calls++
	return management.new_provider_response(.ok, m.val, m.obs_at, quality.valid(), 0)
}

fn drift_mgmt_identity(tenant_id string, device_key string) !identity.Identity {
	mut mc := &base_clock.ManualClock{}
	unsafe {
		*mc = base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000100),
			.manual) or {
			free(mc)
			return err
		}, 1_000_000) or {
			free(mc)
			return err
		}
	}
	defer {
		mc.destroy()
		unsafe { free(mc) }
	}
	clk := observe.manual_clock_ref(mc)!
	mut key_bytes := [u8(`k`), `e`, `y`, `-`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`,
		`a`, `b`, `c`, `d`, `e`, `f`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`, `b`]
	defer {
		unsafe { key_bytes.free() }
	}
	mut hmac_key := &primitives.Key{}
	unsafe {
		*hmac_key = primitives.new_key(primitives.KeyConfig{
			key_id:      'idp-k1'
			algorithm:   .hmac_sha256
			usage:       .hmac_auth
			policy_mode: .standard_approved_only
		}, key_bytes) or {
			free(hmac_key)
			return err
		}
	}
	defer {
		hmac_key.destroy()
		unsafe { free(hmac_key) }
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
	}, hmac_key, 2048)!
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
	mut verifier := &identity.TokenVerifier{}
	unsafe {
		*verifier = identity.new_token_verifier(identity.VerifierConfig{
			allowed_issuers:    issuers
			expected_audience:  'iot.control'
			allowed_algs:       algs
			max_clock_skew_sec: 30
			max_token_bytes:    2048
			require_nonce:      true
			require_jti:        true
			clock:              clk
		}) or {
			free(verifier)
			return err
		}
	}
	defer {
		verifier.destroy()
		unsafe { free(verifier) }
	}
	mut claims := &identity.Claims{}
	unsafe {
		*claims = verifier.verify_hs256(tok, 'idp.acme.test', hmac_key, 'n-01') or {
			free(claims)
			return err
		}
	}
	defer {
		claims.destroy()
		unsafe { free(claims) }
	}
	return claims.to_identity()
}

fn drift_mgmt_device_id(tenant_id string, device_key string) !iot.DeviceId {
	mut ident := &identity.Identity{}
	unsafe {
		*ident = drift_mgmt_identity(tenant_id, device_key) or {
			free(ident)
			return err
		}
	}
	defer {
		ident.destroy()
		unsafe { free(ident) }
	}
	return iot.device_id_from_identity(ident)
}

fn drift_prov_verify(_self voidptr, mut _ctx bctx.Context, tenant_id string, device_key string, _ev []u8) !provision.VerifiedBootstrap {
	mut ident := &identity.Identity{}
	unsafe {
		*ident = drift_mgmt_identity(tenant_id, device_key) or {
			free(ident)
			return err
		}
	}
	mut ok := false
	defer {
		if !ok {
			ident.destroy()
		}
		unsafe { free(ident) }
	}
	vb := provision.new_verified_bootstrap(*ident, false, attestation.AttestationResult{})!
	ok = true
	return vb
}

fn drift_prov_mint(_self voidptr, mut _ctx bctx.Context, _tenant_id string, _device_key string, version u64, mut dst []u8) !int {
	for i := 0; i < 16; i++ {
		dst[i] = u8(0x20 + u8(version) + u8(i))
	}
	return 16
}

fn drift_make_twin(tenant_id string, device_key string) !twin.Twin {
	mut dev_id := drift_mgmt_device_id(tenant_id, device_key)!
	defer {
		dev_id.destroy()
	}
	rep := sclock.new_replica_id(1)!
	return twin.new_twin(twin.TwinConfig{
		device_id:       dev_id
		local_replica:   rep
		conflict_policy: .reject_concurrent
		max_properties:  16
		max_key_bytes:   64
		max_value_bytes: 32
		max_age:         30 * time.second
		vector_clock:    sclock.VectorClockConfig{
			max_replicas: 4
			max_counter:  1000
		}
	})
}

fn report_status_str(s management.ReportStatus) string {
	return match s {
		.unset { 'unset' }
		.ok { 'ok' }
		.not_found { 'not_found' }
		.provider_error { 'provider_error' }
		.stale { 'stale' }
	}
}

fn setup_drift_mgmt_env(register_dev bool, enroll_dev bool, revoke_dev bool, payload_bytes []u8) !(&base_clock.ManualClock, &observe.Redactor, &capabilities.CapabilityRegistry, &registry.Registry, &provision.Provisioner, &security.Principal, capabilities.CapabilityToken, &bctx.Context, &DriftMgmtProvider, &management.ManagementClient, provenance.SampleTime) {
	mut mc := &base_clock.ManualClock{}
	unsafe {
		*mc = base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000100),
			.manual) or {
			free(mc)
			return err
		}, 1_000_000)!
	}
	clk := observe.manual_clock_ref(mc)!
	keys := ['secret']
	mut red := &observe.Redactor{}
	unsafe {
		*red = observe.new_redactor(observe.RedactionConfig{
			policy:          errors.RedactionPolicy{
				sensitive_keys: keys
				replacement:    '[REDACTED]'
			}
			max_key_bytes:   64
			max_value_bytes: 256
			max_input_bytes: 1024
			value_overflow:  .truncate
		})!
	}
	unsafe { (&array(&keys)).free() }
	red_ref := red.ref()!
	mut cap_reg := &capabilities.CapabilityRegistry{}
	unsafe {
		*cap_reg = capabilities.new_registry(capabilities.RegistryConfig{
			max_capabilities:     64
			max_delegation_depth: 4
			clock:                clk
		})!
	}
	mut reg := &registry.Registry{}
	unsafe {
		*reg = registry.open_memory(registry.RegistryConfig{
			tenant_id:             'tenant-acme'
			persistence:           .memory_only
			max_devices:           16
			max_groups:            4
			max_members_per_group: 8
			max_page_size:         8
		}, mut cap_reg)!
	}
	mut prov := &provision.Provisioner{}
	unsafe {
		*prov = provision.new_provisioner(provision.ProvisionerConfig{
			tenant_id:            'tenant-acme'
			bootstrap_mode:       .preshared_token_provider
			max_enrollments:      16
			max_idempotency_keys: 16
			max_credential_bytes: 64
			max_evidence_bytes:   64
			max_ttl_sec:          3600
			clock:                clk
			secret_store:         secrets.SecretStoreConfig{
				max_secrets:             16
				max_versions_per_secret: 4
				max_secret_bytes:        64
				rollback_policy:         .forbid_rollback
				allowed_tenant:          'tenant-acme'
				clock:                   clk
				redactor:                red_ref
			}
			audit_log:            security.AuditConfig{
				max_entries:          16
				max_identifier_bytes: 128
				max_detail_bytes:     256
				redactor:             red_ref
				clock:                clk
			}
		}, provision.TrustProviderRef{
			name:      'drift-trust'
			verify_fn: drift_prov_verify
			mint_fn:   drift_prov_mint
		}, mut cap_reg)!
	}
	roles := ['operator']
	mut actor := &security.Principal{}
	unsafe {
		*actor = security.new_owned_principal('op-1', 'idp.acme.test', 'tenant-acme',
			roles)!
	}
	unsafe { (&array(&roles)).free() }

	reg_scope := registry.scope_for_tenant('tenant-acme')!
	reg_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           reg_scope
		tenant_id:       'tenant-acme'
		rights:          registry.right_read | registry.right_write
		expires_at_unix: 1700003600
	})!
	unsafe { reg_scope.free() }

	prov_scope := provision.scope_for_tenant('tenant-acme')!
	prov_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           prov_scope
		tenant_id:       'tenant-acme'
		rights:          provision.right_read | provision.right_write
		expires_at_unix: 1700003600
	})!
	unsafe { prov_scope.free() }

	obj_scope := management.scope_for_object('tenant-acme', 3303)!
	obj_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
		scope:           obj_scope
		tenant_id:       'tenant-acme'
		rights:          management.right_read | management.right_write | management.right_exec
		expires_at_unix: 1700003600
	})!
	unsafe { obj_scope.free() }

	t0 := provenance.from_instant(mc.monotonic_now()!)!
	mut ctx := &bctx.Context{}
	unsafe {
		*ctx = bctx.background()
	}

	if register_dev {
		mut dev_id := &iot.DeviceId{}
		unsafe {
			*dev_id = drift_mgmt_device_id('tenant-acme', 'sensor-01')!
		}
		mut caps := []iot.CapabilitySpec{cap: 1}
		unsafe { caps.flags.set(.noslices) }
		caps << iot.CapabilitySpec{
			name:  'lwm2m'
			major: 1
			minor: 0
		}
		mut prof := &iot.DeviceProfile{}
		unsafe {
			*prof = iot.new_device_profile(iot.DeviceProfileConfig{
				profile_version:  1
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
		}
		unsafe { caps.free() }
		stat := iot.new_device_status(iot.DeviceStatusConfig{
			connectivity:    .online
			quality:         quality.valid()
			observed_at:     t0
			max_age:         30 * time.second
			status_revision: 1
		})!
		mut dev := &iot.Device{}
		unsafe {
			*dev = iot.new_device(dev_id, prof, stat)!
		}
		_ = reg.insert(ctx, *actor, reg_tok, dev, 'drift-seed', t0)!
		dev.destroy()
		prof.destroy()
		dev_id.destroy()
		unsafe {
			free(dev)
			free(prof)
			free(dev_id)
		}
	}

	if enroll_dev {
		ev := [u8(`t`), `o`, `k`]
		mut pres := prov.enroll(mut ctx, *actor, prov_tok, provision.EnrollmentRequest{
			device_key:           'sensor-01'
			idempotency_key:      'idemp-drift'
			attestation_evidence: ev
			ttl_sec:              600
		})!
		pres.destroy()
		unsafe { (&array(&ev)).free() }
		if revoke_dev {
			_ = prov.revoke(mut ctx, *actor, prov_tok, 'sensor-01', 'revoked')!
		}
	}

	mut val_clone := []u8{len: payload_bytes.len, cap: payload_bytes.len}
	unsafe { val_clone.flags.set(.noslices) }
	for i := 0; i < payload_bytes.len; i++ {
		val_clone[i] = payload_bytes[i]
	}
	mut pctx := &DriftMgmtProvider{
		obs_at: t0
		val:    val_clone
	}
	prov_ref := management.ManagementProviderRef{
		self:       pctx
		name:       'drift-lwm2m'
		execute_fn: drift_mgmt_exec
	}
	mut client := &management.ManagementClient{}
	unsafe {
		*client = management.new_management_client(management.ManagementConfig{
			tenant_id:         'tenant-acme'
			max_payload_bytes: 64
			max_report_age:    10 * time.second
			credential_policy: .require_active_enrollment
		}, prov_ref, mut cap_reg, mut reg, mut prov)!
	}

	return mc, red, cap_reg, reg, prov, actor, obj_tok, ctx, pctx, client, t0
}

fn teardown_drift_mgmt_env(mut mc &base_clock.ManualClock, mut red &observe.Redactor, mut cap_reg &capabilities.CapabilityRegistry, mut reg &registry.Registry, mut prov &provision.Provisioner, mut actor &security.Principal, mut ctx &bctx.Context, mut pctx &DriftMgmtProvider, mut client &management.ManagementClient) {
	client.destroy()
	if pctx.val.cap > 0 {
		unsafe { pctx.val.free() }
	}
	ctx.destroy()
	actor.destroy()
	prov.destroy()
	reg.destroy()
	cap_reg.destroy()
	red.destroy()
	mc.destroy()
	unsafe {
		free(client)
		free(pctx)
		free(ctx)
		free(actor)
		free(prov)
		free(reg)
		free(cap_reg)
		free(red)
		free(mc)
	}
}

fn run_iot_management_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut text_out := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	observed_writes := []string{}

	match op {
		'mgmt_object_ref_roundtrip' {
			path := ctx.when_str(case_id, 'text_arg')!
			oref := management.parse_object_ref(path, 1)!
			mut buf := []u8{len: 32, cap: 32}
			defer {
				unsafe { buf.free() }
			}
			n := oref.format_into(mut buf)!
			text_out = buf[..n].bytestr()
			bool_out = management.has_builtin_lwm2m_stack()
		}
		'mgmt_object_ref_invalid' {
			path := ctx.when_str(case_id, 'text_arg')!
			if _ := management.parse_object_ref(path, 1) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'mgmt_object_ref_dst_small' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			oref := management.parse_object_ref('/3303/0/5700', 1)!
			mut dst := []u8{len: lim, cap: lim, init: u8(0x5A)}
			defer {
				unsafe { dst.free() }
			}
			if _ := oref.format_into(mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut intact := true
			for b in dst {
				if b != u8(0x5A) {
					intact = false
				}
			}
			bool_out = intact
		}
		'mgmt_authorized_read' {
			p := [u8(`4`)]
			mut mc, mut red, mut cap_reg, mut reg, mut prov, mut actor, obj_tok, mut bctx_p, mut pctx, mut client, t0 := setup_drift_mgmt_env(true,
				true, false, p)!
			unsafe { (&array(&p)).free() }
			defer {
				teardown_drift_mgmt_env(mut mc, mut red, mut cap_reg, mut reg, mut prov, mut
					actor, mut bctx_p, mut pctx, mut client)
			}
			mut dev_id := &iot.DeviceId{}
			unsafe {
				*dev_id = drift_mgmt_device_id('tenant-acme', 'sensor-01')!
			}
			defer {
				dev_id.destroy()
				unsafe { free(dev_id) }
			}
			obj := management.parse_object_ref('/3303/0/5700', 1)!
			mut rep := client.read(mut bctx_p, *actor, obj_tok, dev_id, obj, t0)!
			status = report_status_str(rep.status())
			pv := rep.payload_view()
			int_out = if pv.len == 1 && pv[0] >= u8(`0`) && pv[0] <= u8(`9`) {
				i64(pv[0] - u8(`0`))
			} else {
				i64(0)
			}
			rep.destroy()
		}
		'mgmt_unregistered_device' {
			p := [u8(`4`), `2`]
			mut mc, mut red, mut cap_reg, mut reg, mut prov, mut actor, obj_tok, mut bctx_p, mut pctx, mut client, t0 := setup_drift_mgmt_env(false,
				true, false, p)!
			unsafe { (&array(&p)).free() }
			defer {
				teardown_drift_mgmt_env(mut mc, mut red, mut cap_reg, mut reg, mut prov, mut
					actor, mut bctx_p, mut pctx, mut client)
			}
			mut dev_id := &iot.DeviceId{}
			unsafe {
				*dev_id = drift_mgmt_device_id('tenant-acme', 'sensor-01')!
			}
			defer {
				dev_id.destroy()
				unsafe { free(dev_id) }
			}
			obj := management.parse_object_ref('/3303/0/5700', 1)!
			if mut rep := client.read(mut bctx_p, *actor, obj_tok, dev_id, obj, t0) {
				rep.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(pctx.calls)
		}
		'mgmt_revoked_credential' {
			p := [u8(`4`), `2`]
			mut mc, mut red, mut cap_reg, mut reg, mut prov, mut actor, obj_tok, mut bctx_p, mut pctx, mut client, t0 := setup_drift_mgmt_env(true,
				true, true, p)!
			unsafe { (&array(&p)).free() }
			defer {
				teardown_drift_mgmt_env(mut mc, mut red, mut cap_reg, mut reg, mut prov, mut
					actor, mut bctx_p, mut pctx, mut client)
			}
			mut dev_id := &iot.DeviceId{}
			unsafe {
				*dev_id = drift_mgmt_device_id('tenant-acme', 'sensor-01')!
			}
			defer {
				dev_id.destroy()
				unsafe { free(dev_id) }
			}
			obj := management.parse_object_ref('/3303/0/5700', 1)!
			if mut rep := client.read(mut bctx_p, *actor, obj_tok, dev_id, obj, t0) {
				rep.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(pctx.calls)
		}
		'mgmt_capability_denied' {
			p := [u8(`4`), `2`]
			mut mc, mut red, mut cap_reg, mut reg, mut prov, mut actor, _obj_tok, mut bctx_p, mut pctx, mut client, t0 := setup_drift_mgmt_env(true,
				true, false, p)!
			unsafe { (&array(&p)).free() }
			defer {
				teardown_drift_mgmt_env(mut mc, mut red, mut cap_reg, mut reg, mut prov, mut
					actor, mut bctx_p, mut pctx, mut client)
			}
			wrong_scope := management.scope_for_object('tenant-acme', 3304)!
			wrong_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
				scope:           wrong_scope
				tenant_id:       'tenant-acme'
				rights:          management.right_read
				expires_at_unix: 1700003600
			})!
			unsafe { wrong_scope.free() }
			mut dev_id := &iot.DeviceId{}
			unsafe {
				*dev_id = drift_mgmt_device_id('tenant-acme', 'sensor-01')!
			}
			defer {
				dev_id.destroy()
				unsafe { free(dev_id) }
			}
			obj := management.parse_object_ref('/3303/0/5700', 1)!
			if mut rep := client.read(mut bctx_p, *actor, wrong_tok, dev_id, obj, t0) {
				rep.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(pctx.calls)
		}
		'mgmt_stale_report' {
			p := [u8(`4`), `2`]
			mut mc, mut red, mut cap_reg, mut reg, mut prov, mut actor, obj_tok, mut bctx_p, mut pctx, mut client, _t0 := setup_drift_mgmt_env(true,
				true, false, p)!
			unsafe { (&array(&p)).free() }
			defer {
				teardown_drift_mgmt_env(mut mc, mut red, mut cap_reg, mut reg, mut prov, mut
					actor, mut bctx_p, mut pctx, mut client)
			}
			mut dev_id := &iot.DeviceId{}
			unsafe {
				*dev_id = drift_mgmt_device_id('tenant-acme', 'sensor-01')!
			}
			defer {
				dev_id.destroy()
				unsafe { free(dev_id) }
			}
			obj := management.parse_object_ref('/3303/0/5700', 1)!
			mc.advance(20 * time.second)!
			t_now := provenance.from_instant(mc.monotonic_now()!)!
			mut rep := client.read(mut bctx_p, *actor, obj_tok, dev_id, obj, t_now)!
			status = report_status_str(rep.status())
			rep.destroy()
		}
		'mgmt_sync_reported_only' {
			p := [u8(`4`), `2`]
			mut mc, mut red, mut cap_reg, mut reg, mut prov, mut actor, obj_tok, mut bctx_p, mut pctx, mut client, t0 := setup_drift_mgmt_env(true,
				true, false, p)!
			unsafe { (&array(&p)).free() }
			defer {
				teardown_drift_mgmt_env(mut mc, mut red, mut cap_reg, mut reg, mut prov, mut
					actor, mut bctx_p, mut pctx, mut client)
			}
			mut dev_id := &iot.DeviceId{}
			unsafe {
				*dev_id = drift_mgmt_device_id('tenant-acme', 'sensor-01')!
			}
			defer {
				dev_id.destroy()
				unsafe { free(dev_id) }
			}
			obj := management.parse_object_ref('/3303/0/5700', 1)!
			mut rep := &management.Report{}
			unsafe {
				*rep = client.read(mut bctx_p, *actor, obj_tok, dev_id, obj, t0)!
			}
			defer {
				rep.destroy()
				unsafe { free(rep) }
			}
			mut tw := drift_make_twin('tenant-acme', 'sensor-01')!
			defer {
				tw.destroy()
			}
			mut src := provenance.new_source('lwm2m-gateway')!
			defer {
				src.destroy()
			}
			_ = management.sync_report_to_twin(rep, mut tw, 'temp', .int_val, src)!
			int_out = i64(tw.desired_count())
			int_sec = i64(tw.reported_count())
			mut rp := tw.reported_get('temp')!
			defer {
				rp.destroy()
			}
			mut pv := rp.value_clone() or { twin.new_i64_value(0) }
			val := pv.i64_value() or { 0 }
			pv.destroy()
			text_out = '${val}|${rp.source_id()}'
		}
		'mgmt_wrong_device_and_unset_policy' {
			p := [u8(`4`), `2`]
			mut mc, mut red, mut cap_reg, mut reg, mut prov, mut actor, obj_tok, mut bctx_p, mut pctx, mut client, t0 := setup_drift_mgmt_env(true,
				true, false, p)!
			unsafe { (&array(&p)).free() }
			defer {
				teardown_drift_mgmt_env(mut mc, mut red, mut cap_reg, mut reg, mut prov, mut
					actor, mut bctx_p, mut pctx, mut client)
			}
			mut dev_id := &iot.DeviceId{}
			unsafe {
				*dev_id = drift_mgmt_device_id('tenant-acme', 'sensor-01')!
			}
			defer {
				dev_id.destroy()
				unsafe { free(dev_id) }
			}
			obj := management.parse_object_ref('/3303/0/5700', 1)!
			mut rep := &management.Report{}
			unsafe {
				*rep = client.read(mut bctx_p, *actor, obj_tok, dev_id, obj, t0)!
			}
			defer {
				rep.destroy()
				unsafe { free(rep) }
			}
			mut tw_other := drift_make_twin('tenant-acme', 'sensor-99')!
			defer {
				tw_other.destroy()
			}
			mut src := provenance.new_source('lwm2m-gateway')!
			defer {
				src.destroy()
			}
			if _ := management.sync_report_to_twin(rep, mut tw_other, 'temp', .int_val,
				src)
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			if _ := (management.ManagementConfig{
				tenant_id:         'tenant-acme'
				max_payload_bytes: 64
				max_report_age:    10 * time.second
				credential_policy: .unset
			}).validate()
			{
				int_out = 0
			} else {
				int_out = i64(errors.code_of(err))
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
	obs_map['text_output'] = json2.Any(text_out)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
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
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_iot_management_contract() ! {
	cases := [
		'object-ref-parse-and-format-roundtrip',
		'object-ref-rejects-leading-zero-and-zero-schema',
		'object-ref-format-too-small-dst-atomic',
		'least-privilege-object-token-reads-fresh-report',
		'unregistered-device-blocked-before-provider',
		'revoked-credential-blocked-before-provider',
		'missing-object-capability-blocked',
		'stale-provider-report-classified-stale',
		'sync-report-to-twin-updates-reported-value-only',
		'sync-wrong-device-and-unset-credential-policy-rejected',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'iot-management'
		test:     'tools.drift.tests.iot_management_drift_test#test_iot_management_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_iot_management_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
