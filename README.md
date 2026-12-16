# iot

[![CI](https://img.shields.io/github/actions/workflow/status/radoxv/iot/ci.yml?branch=main&label=CI&style=flat-square)](https://github.com/radoxv/iot/actions/workflows/ci.yml)
![V 0.5.3](https://img.shields.io/badge/V-0.5.3-5D87BF?style=flat-square)
[![License: MIT](https://img.shields.io/badge/license-MIT-455A64?style=flat-square)](LICENSE)
[![Sponsor](https://img.shields.io/badge/sponsor-rad--ox-EA4AAA?style=flat-square&logo=githubsponsors)](https://github.com/sponsors/rad-ox)

IoT device lifecycle, registry, provisioning, digital twins, A/B firmware
updates, fleet rollouts, gateways, offline spools, health diagnostics, LwM2M
management, and robotics fleet views for V.

- **Identity separated from discovery:** authenticated `DeviceId` values come only from verified `security.identity` or attestation results, never from raw discovery strings.
- **Intent separated from observation:** digital twins track desired state and reported telemetry orthogonally with causal vector-clock conflict policies and no implicit physical actuation.
- **GC and `-gc none`:** built over `base`, `storage`, `flow`, `security`, `syncdata`, `observations`, and `wire`; Linux CI checks 0 leaks under ASan/LSan/UBSan.

## Installation

Install into `VMODULES` (`v install https://github.com/radoxv/iot`), or declare
direct dependencies in `v.mod` (exact tested refs including transitive deps
live in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

<details>
<summary><code>v.mod</code> dependencies (13 entries)</summary>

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

</details>

For verified multi-module installation from pinned release tarballs, see the
[organization distribution guide](https://github.com/radoxv/.github/blob/main/README.md#ecosystem-bill-of-materials-bom-and-clean-room-smoke-test)
([`ecosystem/versions.json`](https://github.com/radoxv/.github/blob/main/ecosystem/versions.json)
and [`tools/bootstrap_vmodules.py`](https://github.com/radoxv/.github/blob/main/tools/bootstrap_vmodules.py)).

## Quick Start

Create a versioned `DeviceProfile`, check that a discovery hint cannot
impersonate an authenticated device, and evaluate status freshness on a manual
clock:

```v
module main

import base.clock
import base.errors
import iot
import observations.provenance
import observations.quality
import security.updates
import time

fn run() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1_700_000_000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}

	mut hint := iot.new_discovery_hint('tenant-acme', 'pump-01', 'mdns')!
	defer {
		hint.destroy()
	}
	assert !hint.is_authenticated()

	mut profile := iot.new_device_profile(iot.DeviceProfileConfig{
		profile_version:  1
		model:            'pump-v2'
		hardware_rev:     'rev-b'
		firmware:         iot.FirmwareVersion{
			semver:         updates.SemVer{ major: 1, minor: 2, patch: 0 }
			security_epoch: 3
		}
		capabilities:     [iot.CapabilitySpec{ name: 'telemetry.pressure', major: 1 }]
		max_capabilities: 8
	})!
	defer {
		profile.destroy()
	}
	assert profile.has_capability('telemetry.pressure', 1)

	t0 := provenance.from_instant(mc.monotonic_now()!)!
	status := iot.new_device_status(iot.DeviceStatusConfig{
		connectivity:    .online
		quality:         quality.valid()
		observed_at:     t0
		max_age:         30 * time.second
		status_revision: 1
	})!
	mc.advance(45 * time.second)!
	expired := status.evaluate_at(provenance.from_instant(mc.monotonic_now()!)!)!
	assert expired.connectivity() == .unknown
}

fn main() {
	run() or {
		errors.destroy_error(err)
		eprintln('iot quick start failed')
		exit(1)
	}
}
```

See [`examples/basic/main.v`](examples/basic/main.v) for JWT-authenticated
`Device` creation and end-to-end fleet flows (verified leak-free under
`-gc none` with `make lsan`).

## Modules

| Module | Import | Summary |
| :--- | :--- | :--- |
| [IoT](docs/modules/iot.md) | `import iot` | Tenant-scoped `DeviceId`, `DeviceProfile`, freshness-checked `DeviceStatus`, `Device` |
| [Registry](docs/modules/registry.md) | `import iot.registry` | Capability-gated device registry and groups with monotonic revisions |
| [Provision](docs/modules/provision.md) | `import iot.provision` | Bootstrap enrollment via `TrustProviderRef`, `SecretStore` credentials, audit log |
| [Twin](docs/modules/twin.md) | `import iot.twin` | Orthogonal `DesiredState`/`ReportedState`, vector-clock conflict policies, `TwinDiff` |
| [Firmware](docs/modules/firmware.md) | `import iot.firmware` | Board-bound signed A/B updates (`stage_for_trial` → `confirm_boot` / `recover`) |
| [Fleet](docs/modules/fleet.md) | `import iot.fleet` | Approval-gated, rate-limited fleet rollouts over `DeviceGroup` |
| [Gateway](docs/modules/gateway.md) | `import iot.gateway` | Backpressure-bounded `flow.Channel` routing, adaptive age/size batching, and quality normalization |
| [Offline](docs/modules/offline.md) | `import iot.offline` | `storage.journal` spool with dedup, attempt tracking, atomic checkpoints, and opt-in sliding-bitmap sequence dedup |
| [Health](docs/modules/health.md) | `import iot.health` | Redacted device health diagnostics without automatic remediation commands |
| [Management](docs/modules/management.md) | `import iot.management` | Schema-versioned LwM2M object adapters and reported-only twin sync |
| [RobotFleet](docs/modules/robotfleet.md) | `import iot.robotfleet` | Operational fleet views gated by an external `SafetyAuthorityRef` |

## Scope & Limits

- **No bundled CA, bootloader, flash driver, or LwM2M stack:** provisioning, firmware flashing, gateway listeners, and LwM2M wire transport plug in via provider vtables.
- **No implicit actuation or physical safety authority:** digital twins, health monitors, and `iot.robotfleet` never trigger physical motion or override an external safety supervisor.
- **Bounded offline loss:** under `.drop_oldest_unacked`, `iot.offline` evicts old records and counts drops explicitly rather than claiming lossless buffering.

## Documentation

- [Architecture & Import DAG](docs/architecture.md) · [API Design](docs/api-design.md) · [Ownership & Lifetime (`-gc none`)](docs/ownership-lifetime.md)
- [Mathematical Laws](docs/laws.md) · [Behaviour Contracts (DRIFT)](docs/contract.md) · [Testing](docs/testing.md)
- [Governance](docs/governance.md) · [Evidence](docs/evidence.md) · [Release Checklist](docs/release.md) · [Changelog](CHANGELOG.md)

## Verification & Development

Pins live in [`.v-version`](.v-version), [`tools/v-commit`](tools/v-commit),
[`vlint.toml`](vlint.toml), [`tools/drift/cli-version`](tools/drift/cli-version),
and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (11 contracts / 132
cases, owner-approved before release).

```sh
V_C_ERROR_BUG_REPORT_DISABLED=1 make check     # local verification gate (excludes TSan)
V_C_ERROR_BUG_REPORT_DISABLED=1 make check-ci  # Linux CI parity (runs make check && make tsan)
make package                                   # reproducible source archive and SHA256SUMS in .build/dist
```

<details>
<summary>Individual verification targets</summary>

`make check-imports`, `make check-docs`, `make ext-probe`, `make fmt`, `make vet`, `make test`, `make lsan`, `make tsan`, `make check-ci`, `make lint`, `make bridge-provenance`, `make drift-check`, and `make drift-gate`.

</details>

Shared CI in [`radoxv/.github`](https://github.com/radoxv/.github) runs docs
checks, native Linux/Windows tests, Linux ASan/LSan/UBSan and TSan checks,
`vlint`, and DRIFT schema validation. The mutation-backed DRIFT gate runs
locally and on protected releases.

## Community & Support

- [Contributing](https://github.com/radoxv/.github/blob/main/CONTRIBUTING.md) · [Code of Conduct](https://github.com/radoxv/.github/blob/main/CODE_OF_CONDUCT.md)
- [Support](https://github.com/radoxv/.github/blob/main/SUPPORT.md) · [Security reporting](.github/SECURITY.md) · [Changelog](CHANGELOG.md)
- Sponsor development on GitHub Sponsors: [rad-ox](https://github.com/sponsors/rad-ox)

## License

MIT — see [`LICENSE`](LICENSE).
