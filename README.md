# iot

[![CI](https://github.com/radoxv/iot/actions/workflows/ci.yml/badge.svg)](https://github.com/radoxv/iot/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![11 modules](https://img.shields.io/badge/modules-11-2ea44f.svg)](#modules)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-rad--ox-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Explicit-policy IoT device, twin, firmware, offline spool, gateway, health,
fleet, LwM2M management, and robotics fleet operational interoperability
library for **V** (Phase 05 of the V6 ecosystem).

- **Mechanism strictly separated from policy:** zero values and `.unset` enum
  discriminants fail closed across every identity trust mode, persistence mode,
  bootstrap policy, twin conflict policy, overflow policy, rollout policy,
  route policy, and management/safety boundary. Rejected calls never partially
  mutate live state or caller `dst` buffers.
- **Progressive lower-layer dogfooding:** directly composes `base.errors`,
  `base.context` (`as bctx`), `memory`, `codec`, `storage.journal`,
  `storage.pages`, `flow`, `observations.provenance`, `observations.quality`,
  `observe`, `state`, `inspect`, `security`, `security.attestation`,
  `security.capabilities`, `security.identity`, `security.primitives`,
  `security.secrets`, `security.updates`, `syncdata.clock`, and `wire`
  without duplicating foundational primitives.
- **Honest domain & safety boundaries:**
  - `iot` (`iot.device`) derives authenticated `DeviceId` values exclusively
    from verified `security.identity.Identity` or `security.attestation.AttestationResult`,
    never from raw strings (`discovery_is_authenticated() == false`), and
    evaluates status freshness strictly within matching clock domains.
  - `iot.registry` binds its trusted `security.capabilities.CapabilityRegistry`
    at construction, enforces in-process tenant isolation with canonical
    `/iot/registry/<tenant_id>` scopes and monotonic revisions across
    delete/reinsert (`enforces_os_isolation() == false`).
  - `iot.provision` delegates bootstrap trust to `TrustProviderRef`, stores
    secrets in `security.secrets.SecretStore`, redacts both `CredentialRef` and
    `EnrollmentRequest`, provides constant-time `verify_credential` and
    inspectable hash-chained `security.AuditLog` (`exposes_raw_credentials() == false`,
    `has_builtin_ca() == false`).
  - `iot.twin` separates `DesiredState` (intent) from `ReportedState`
    (provenance-tagged observation) with causal `VectorClock` `DesiredUpdate`
    replication, inspectable/resolvable `TwinConflict`s, and zero implicit
    physical actuation (`has_implicit_physical_side_effects() == false`).
  - `iot.firmware` enforces cryptographic `target_board` signature binding and
    a durable two-phase `stage_for_trial` -> `confirm_boot` / `recover` A/B
    lifecycle backed by `security.updates.Updater` and `BootloaderProviderRef`
    (`owns_hardware_secure_boot() == false`, `implements_flash_driver() == false`).
  - `iot.fleet` reuses `iot.registry.DeviceGroup` directly and binds
    `CapabilityRegistry`, `Registry`, independent `ChangePolicyRef` (approving
    group revision + membership digest), `RolloutExecutorRef`, and a shared
    cross-rollout monotonic rate-limit window at construction
    (`executes_unapproved_changes() == false`).
  - `iot.gateway` enforces bounded `flow.Channel` backpressure (including clean
    eviction ownership on `.drop_oldest`), capability-authorized `wire.Endpoint`
    routes, gateway-stamped identity/trust metadata, and conservative quality
    non-upgrade normalization (`implements_network_listener() == false`).
  - `iot.offline` persists spool records (preserving `SampleTime` and
    `Quality`), dedup keys, attempt-generation-guarded delivery states, and
    CRC32C-verified atomic checkpoints in `storage.journal.Journal`, explicitly
    disclosing bounded loss under `.drop_oldest_unacked`
    (`is_lossless_under_drop_oldest() == false`).
  - `iot.health` reuses `observations.quality.Quality` and `iot.DeviceStatus`,
    redacts diagnostics through `observe.RedactorRef`, supports bounded capacity
    reclamation via `remove_device`, and never triggers automatic remediation
    commands (`issues_automatic_commands() == false`).
  - `iot.management` enforces fail-closed `CredentialPolicy`, LwM2M `ObjectRef`
    schema versioning, least-privilege `/iot/management/<tenant_id>/<object_id>`
    scopes, construction-bound registry/provisioner gates, and device-verified
    reported-only twin sync (`has_builtin_lwm2m_stack() == false`).
  - `iot.robotfleet` (`robotics.fleet`) provides Open-RMF-style fleet views,
    `FleetHealthReport` projection, and construction-bound external
    `SafetyAuthorityRef` single-use clearance gating on a trusted clock
    (`enforces_physical_safety() == false`,
    `has_motion_actuation_authority() == false`).
- **Dual memory mode (GC default & `-gc none`):** verified for **0 leaks**
  under Linux GCC ASan/LSan/UBSan (`make lsan` and `make ext-probe`) and **0
  diagnostics** under `vlint` (`make lint`).
- **Strictly acyclic Phase-05 DAG:** runtime dependencies are limited
  exclusively to lower-layer V6 repositories declared in [`v.mod`](v.mod) and
  pinned in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) `v_deps`,
  audited by [`tools/check_imports.py`](tools/check_imports.py).

## Installation

Compiler, static-analyzer, and DRIFT baselines are pinned in machine-readable
files: [`.v-version`](.v-version), [`tools/v-commit`](tools/v-commit),
[`vlint.toml`](vlint.toml), [`tools/drift/cli-version`](tools/drift/cli-version),
and [`.github/workflows/ci.yml`](.github/workflows/ci.yml). Add `radoxv/iot`
and its dependencies to your `v.mod`:

```v
Module {
	name: 'my_app'
	version: '0.1.0'
	dependencies: [
		'https://github.com/radoxv/iot',
		'https://github.com/radoxv/base',
		'https://github.com/radoxv/memory',
		'https://github.com/radoxv/codec',
		'https://github.com/radoxv/storage',
		'https://github.com/radoxv/flow',
		'https://github.com/radoxv/observations',
		'https://github.com/radoxv/observe',
		'https://github.com/radoxv/state',
		'https://github.com/radoxv/inspect',
		'https://github.com/radoxv/security',
		'https://github.com/radoxv/syncdata',
		'https://github.com/radoxv/wire',
	]
}
```

## Quick Start

```v
module main

import base.clock
import base.errors
import iot
import observations.provenance
import observations.quality
import observe
import security.identity
import security.primitives
import security.updates
import time

fn run() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	key_bytes := [u8(`k`), `e`, `y`, `-`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`,
		`b`, `c`, `d`, `e`, `f`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`, `b`]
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
		sub:      'pump-01'
		iss:      'idp.acme.test'
		aud:      'iot.control'
		tenant:   'tenant-acme'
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
	mut ident := claims.to_identity()!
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
	mut profile := iot.new_device_profile(iot.DeviceProfileConfig{
		profile_version:  1
		model:            'pump-v2'
		hardware_rev:     'rev-b'
		firmware:         iot.FirmwareVersion{
			semver:         updates.SemVer{
				major: 1
				minor: 2
				patch: 0
			}
			security_epoch: 3
		}
		capabilities:     caps
		max_capabilities: 8
	})!
	defer {
		profile.destroy()
	}
	t0 := provenance.from_instant(mc.monotonic_now()!)!
	status := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 1
	})!
	mut dev := iot.new_device(&id, &profile, status)!
	defer {
		dev.destroy()
	}
	mut snap := dev.profile()!
	defer {
		snap.destroy()
	}
	assert snap.has_capability('telemetry.pressure', 1)
}

fn main() {
	run() or {
		errors.destroy_error(err)
		exit(1)
	}
}
```

From the repository checkout, run the bundled end-to-end example:

```sh
V_C_ERROR_BUG_REPORT_DISABLED=1 make test
```

## Modules

| Module | V6 Surface | Error Range | Specification |
| --- | --- | --- | --- |
| `iot` (root) | `iot.device` | `140000..140099` | [`docs/modules/iot.md`](docs/modules/iot.md) |
| `iot.registry` | `iot.registry` | `140100..140199` | [`docs/modules/registry.md`](docs/modules/registry.md) |
| `iot.provision` | `iot.provision` | `140200..140299` | [`docs/modules/provision.md`](docs/modules/provision.md) |
| `iot.twin` | `iot.twin` | `140300..140399` | [`docs/modules/twin.md`](docs/modules/twin.md) |
| `iot.firmware` | `iot.firmware` | `140400..140499` | [`docs/modules/firmware.md`](docs/modules/firmware.md) |
| `iot.fleet` | `iot.fleet` | `140500..140599` | [`docs/modules/fleet.md`](docs/modules/fleet.md) |
| `iot.gateway` | `iot.gateway` | `140600..140699` | [`docs/modules/gateway.md`](docs/modules/gateway.md) |
| `iot.offline` | `iot.offline` | `140700..140799` | [`docs/modules/offline.md`](docs/modules/offline.md) |
| `iot.health` | `iot.health` | `140800..140899` | [`docs/modules/health.md`](docs/modules/health.md) |
| `iot.management` | `iot.management` | `140900..140999` | [`docs/modules/management.md`](docs/modules/management.md) |
| `iot.robotfleet` | `robotics.fleet` | `141000..141099` | [`docs/modules/robotfleet.md`](docs/modules/robotfleet.md) |

Reserved unallocated error range within the repository block: `141100..141999`.

## Documentation

- [Architecture & Phase-05 DAG](docs/architecture.md)
- [API design standard](docs/api-design.md)
- [Ownership, lifetime (`-gc none`) & error atomicity](docs/ownership-lifetime.md)
- [Mathematical laws & independent oracles](docs/laws.md)
- [DRIFT behavioural contracts](docs/contract.md) (11 contracts / 110 cases)
- [Testing strategy](docs/testing.md), [evidence](docs/evidence.md), [governance](docs/governance.md), [release checklist](docs/release.md), and [changelog](CHANGELOG.md)

## Verification & Development

Run the full local pre-flight suite:

```sh
V_C_ERROR_BUG_REPORT_DISABLED=1 make check
```

This executes `check-imports`, `check-docs`, `ext-probe`, `fmt`, `vet`, `test`,
`lsan` (`-gc none` ASan/LSan/UBSan), `lint`, `bridge-provenance`,
`drift-check`, and `drift-gate`. Build a reproducible source release archive
with `make package`. Preview repository hardening with
`tools/harden-github-repo.sh --repo radoxv/iot --dry-run`.

## Community & Support

- [Contributing](https://github.com/radoxv/.github/blob/main/CONTRIBUTING.md) · [Code of Conduct](https://github.com/radoxv/.github/blob/main/CODE_OF_CONDUCT.md)
- [Support](https://github.com/radoxv/.github/blob/main/SUPPORT.md) · [Security reporting](.github/SECURITY.md) · [Changelog](CHANGELOG.md)
- Sponsor development on GitHub Sponsors: [rad-ox](https://github.com/sponsors/rad-ox)

## License

MIT License ([`LICENSE`](LICENSE)).
