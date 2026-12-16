# Behavioural Contract & Assurance — `radoxv/iot`

[DRIFT](https://github.com/rad-ox/drift) schema 0.3 contracts under
`.drift/contracts/iot-*.toml` are the sole authoritative behavioural contracts
for `radoxv/iot`. README and module specifications explain, never override,
approved contracts.

## Contract Coverage (11 Contracts / 132 Cases)

Each of the 11 modules owns a dedicated contract bound via `bind.code`, with
explicit `scope.indirect` dependency lists (`"none"` for root `iot`, explicit
file globs for Layer 1–3 consumers) and 10 high-signal positive, negative,
boundary, law, security-boundary, and error-atomicity cases per contract (22
cases in `iot-gateway.toml`, 20 cases in `iot-offline.toml`, 132 cases total):

- `iot-device.toml` (`iot.v`)
- `iot-registry.toml` (`registry/*.v`)
- `iot-provision.toml` (`provision/*.v`)
- `iot-twin.toml` (`twin/*.v`)
- `iot-firmware.toml` (`firmware/*.v`)
- `iot-fleet.toml` (`fleet/*.v`)
- `iot-gateway.toml` (`gateway/*.v`)
- `iot-offline.toml` (`offline/*.v`)
- `iot-health.toml` (`health/*.v`)
- `iot-management.toml` (`management/*.v`)
- `iot-robotfleet.toml` (`robotfleet/*.v`)

## Assurance Semantics

- `error_code` observations record decimal numeric codes from the repository's
  disjoint range `140000..141999` (empty string on success), never fragile
  diagnostic text.
- Owner review and explicit `drift approve` are mandatory before release;
  agents never self-approve contracts.
- `verified` establishes scoped contract conformance; `killed` measures
  sensitivity to contract mutants, not implementation mutation coverage.
