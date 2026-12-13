module management

import base.clock as base_clock
import base.context as bctx
import base.errors
import iot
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

fn lcg_next(state u64) u64 {
	return state * 6364136223846793005 + 1442695040888963407
}

fn oracle_format_object_ref(obj u16, inst u16, res u16, has_res bool) string {
	s1 := obj.str()
	s2 := inst.str()
	p1 := '/' + s1
	p2 := p1 + '/'
	mut base := p2 + s2
	unsafe {
		s1.free()
		s2.free()
		p1.free()
		p2.free()
	}
	if !has_res {
		return base
	}
	s3 := res.str()
	p3 := base + '/'
	res_str := p3 + s3
	unsafe {
		base.free()
		s3.free()
		p3.free()
	}
	return res_str
}

fn test_law_object_ref_bijection_and_error_atomicity() ! {
	mut seed := u64(0x9e3779b97f4a7c15)
	mut buf := []u8{len: 32, cap: 32}
	defer {
		unsafe { buf.free() }
	}
	for i := 0; i < 200; i++ {
		seed = lcg_next(seed)
		r1 := seed
		seed = lcg_next(seed)
		r2 := seed
		seed = lcg_next(seed)
		r3 := seed
		obj := u16(r1 & 0xFFFF)
		inst := u16((r1 >> 16) & 0xFFFF)
		has_res := (r2 & 1) == 1
		res := if has_res { u16((r2 >> 8) & 0xFFFF) } else { u16(0) }
		ver := u32((r3 % 100) + 1)

		oref := new_object_ref(obj, inst, res, has_res, ver)!
		expected := oracle_format_object_ref(obj, inst, res, has_res)
		defer {
			unsafe { expected.free() }
		}
		n := oref.format_into(mut buf)!
		assert n == expected.len
		for k := 0; k < n; k++ {
			assert buf[k] == expected[k]
		}

		parsed := parse_object_ref(expected, ver)!
		assert parsed.object_id == obj
		assert parsed.instance_id == inst
		assert parsed.resource_id == res
		assert parsed.has_resource == has_res
		assert parsed.schema_version == ver

		// Undersized dst atomicity check
		mut small := []u8{len: n - 1, cap: n - 1, init: u8(0xA5)}
		if _ := oref.format_into(mut small) {
			assert false
		} else {
			assert errors.code_of(err) == err_buffer_too_small
			errors.destroy_error(err)
		}
		for b in small {
			assert b == u8(0xA5)
		}
		unsafe { small.free() }
	}
}

struct LawProviderCtx {
mut:
	calls  int
	obs_at provenance.SampleTime
}

fn law_execute_fn(self voidptr, mut _ctx bctx.Context, _dev &iot.DeviceId, _obj ObjectRef, _op ManagementOp, _payload []u8) !ProviderResponse {
	mut m := unsafe { &LawProviderCtx(self) }
	m.calls++
	p := [u8(`4`), `2`]
	defer {
		unsafe { (&array(&p)).free() }
	}
	return new_provider_response(.ok, p, m.obs_at, quality.valid(), 0)
}

fn law_make_identity(tenant_id string, device_key string) !identity.Identity {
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

fn law_make_device_id(tenant_id string, device_key string) !iot.DeviceId {
	mut ident := &identity.Identity{}
	unsafe {
		*ident = law_make_identity(tenant_id, device_key) or {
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

fn law_prov_verify(_self voidptr, mut _ctx bctx.Context, tenant_id string, device_key string, _ev []u8) !provision.VerifiedBootstrap {
	mut ident := law_make_identity(tenant_id, device_key)!
	mut ok := false
	defer {
		if !ok {
			ident.destroy()
		}
	}
	vb := provision.new_verified_bootstrap(ident, false, attestation.AttestationResult{})!
	ok = true
	return vb
}

fn law_prov_mint(_self voidptr, mut _ctx bctx.Context, _tenant_id string, _device_key string, version u64, mut dst []u8) !int {
	for i := 0; i < 16; i++ {
		dst[i] = u8(0x20 + u8(version) + u8(i))
	}
	return 16
}

fn law_make_twin(tenant_id string, device_key string) !twin.Twin {
	mut dev_id := law_make_device_id(tenant_id, device_key)!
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

fn test_law_pre_provider_gate_and_twin_safety() ! {
	mut seed := u64(0x517cc1b727220a95)
	for step := 0; step < 12; step++ {
		seed = lcg_next(seed)
		r := seed
		has_cap := (r & 1) == 1
		is_reg := ((r >> 1) & 1) == 1
		is_enr := ((r >> 2) & 1) == 1
		is_fresh := ((r >> 3) & 1) == 1

		mut mc := base_clock.new_manual_clock(base_clock.from_v_time(time.unix(1700000100),
			.manual)!, 1_000_000)!
		defer {
			mc.destroy()
		}
		clk := observe.manual_clock_ref(mc)!
		keys := ['secret']
		defer {
			unsafe { (&array(&keys)).free() }
		}
		mut red := observe.new_redactor(observe.RedactionConfig{
			policy:          errors.RedactionPolicy{
				sensitive_keys: keys
				replacement:    '[REDACTED]'
			}
			max_key_bytes:   64
			max_value_bytes: 256
			max_input_bytes: 1024
			value_overflow:  .truncate
		})!
		defer {
			red.destroy()
		}
		red_ref := red.ref()!
		mut cap_reg := capabilities.new_registry(capabilities.RegistryConfig{
			max_capabilities:     32
			max_delegation_depth: 4
			clock:                clk
		})!
		defer {
			cap_reg.destroy()
		}
		mut reg := registry.open_memory(registry.RegistryConfig{
			tenant_id:             'tenant-acme'
			persistence:           .memory_only
			max_devices:           16
			max_groups:            4
			max_members_per_group: 8
			max_page_size:         8
		}, mut cap_reg)!
		defer {
			reg.destroy()
		}
		mut prov := provision.new_provisioner(provision.ProvisionerConfig{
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
			name:      'law-trust'
			verify_fn: law_prov_verify
			mint_fn:   law_prov_mint
		}, mut cap_reg)!
		defer {
			prov.destroy()
		}

		roles := ['operator']
		defer {
			unsafe { (&array(&roles)).free() }
		}
		mut actor := security.new_owned_principal('op-1', 'idp.acme.test', 'tenant-acme',
			roles)!
		defer {
			actor.destroy()
		}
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
		obj_scope := scope_for_object('tenant-acme', 3303)!
		obj_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
			scope:           obj_scope
			tenant_id:       'tenant-acme'
			rights:          right_read
			expires_at_unix: 1700003600
		})!
		unsafe { obj_scope.free() }
		wrong_scope := scope_for_object('tenant-acme', 3304)!
		wrong_tok := cap_reg.issue_root(capabilities.CapabilitySpec{
			scope:           wrong_scope
			tenant_id:       'tenant-acme'
			rights:          right_read
			expires_at_unix: 1700003600
		})!
		unsafe { wrong_scope.free() }

		t0 := provenance.from_instant(mc.monotonic_now()!)!
		mut ctx := bctx.background()
		defer {
			ctx.destroy()
		}
		mut dev_id := &iot.DeviceId{}
		unsafe {
			*dev_id = law_make_device_id('tenant-acme', 'sensor-01') or {
				free(dev_id)
				return err
			}
		}
		defer {
			dev_id.destroy()
			unsafe { free(dev_id) }
		}

		if is_reg {
			mut caps := []iot.CapabilitySpec{cap: 1}
			unsafe { caps.flags.set(.noslices) }
			defer {
				unsafe { caps.free() }
			}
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
				}) or {
					free(prof)
					return err
				}
			}
			defer {
				prof.destroy()
				unsafe { free(prof) }
			}
			stat := iot.new_device_status(iot.DeviceStatusConfig{
				connectivity:    .online
				quality:         quality.valid()
				observed_at:     t0
				max_age:         30 * time.second
				status_revision: 1
			})!
			mut dev := &iot.Device{}
			unsafe {
				*dev = iot.new_device(dev_id, prof, stat) or {
					free(dev)
					return err
				}
			}
			defer {
				dev.destroy()
				unsafe { free(dev) }
			}
			_ = reg.insert(&ctx, actor, reg_tok, dev, 'law-seed', t0)!
		}
		if is_enr {
			ev := [u8(`t`), `o`, `k`]
			defer {
				unsafe { (&array(&ev)).free() }
			}
			mut pres := prov.enroll(mut ctx, actor, prov_tok, provision.EnrollmentRequest{
				device_key:           'sensor-01'
				idempotency_key:      'idemp-law'
				attestation_evidence: ev
				ttl_sec:              600
			})!
			pres.destroy()
		}

		mut pctx := &LawProviderCtx{
			obs_at: t0
		}
		defer {
			unsafe { free(pctx) }
		}
		prov_ref := ManagementProviderRef{
			self:       pctx
			name:       'law-lwm2m'
			execute_fn: law_execute_fn
		}
		mut client := new_management_client(ManagementConfig{
			tenant_id:         'tenant-acme'
			max_payload_bytes: 64
			max_report_age:    10 * time.second
			credential_policy: .require_active_enrollment
		}, prov_ref, mut cap_reg, mut reg, mut prov)!
		defer {
			client.destroy()
		}
		mut tw := law_make_twin('tenant-acme', 'sensor-01')!
		defer {
			tw.destroy()
		}
		mut src := provenance.new_source('lwm2m-gw')!
		defer {
			src.destroy()
		}
		obj := parse_object_ref('/3303/0/5700', 1)!
		tok := if has_cap { obj_tok } else { wrong_tok }

		if !is_fresh {
			mc.advance(20 * time.second)!
		}
		t_now := provenance.from_instant(mc.monotonic_now()!)!

		oracle_allow_provider := has_cap && is_reg && is_enr
		if mut rep := client.read(mut ctx, actor, tok, dev_id, obj, t_now) {
			assert oracle_allow_provider
			assert pctx.calls == 1
			assert rep.status() == if is_fresh { ReportStatus.ok } else { ReportStatus.stale }
			if is_fresh {
				_ = sync_report_to_twin(&rep, mut tw, 'rpm', .int_val, src)!
				assert tw.reported_count() == 1 && tw.desired_count() == 0
			} else {
				if _ := sync_report_to_twin(&rep, mut tw, 'rpm', .int_val, src) {
					assert false
				} else {
					assert errors.code_of(err) == err_invalid_input
					errors.destroy_error(err)
				}
				assert tw.reported_count() == 0 && tw.desired_count() == 0
			}
			rep.destroy()
		} else {
			assert !oracle_allow_provider
			assert pctx.calls == 0
			code := errors.code_of(err)
			errors.destroy_error(err)
			if !has_cap {
				assert code == err_unauthorized
			} else if !is_reg {
				assert code == err_device_not_registered
			} else {
				assert code == err_credential_inactive
			}
		}
	}
}
