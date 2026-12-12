# Module `iot` (V6 Surface: `iot.device`)

- **Layer:** 0 (root module, `iot.v`)
- **Error range:** `140000..140099`
- **DRIFT contract:** [`.drift/contracts/iot-device.toml`](../../.drift/contracts/iot-device.toml)

## Responsibility

Defines tenant-scoped device identity (`DeviceId`), versioned hardware/firmware
and capability metadata (`DeviceProfile`, `FirmwareVersion`, `CapabilitySpec`),
clock-domain freshness-checked `DeviceStatus`, and the composed `Device` record.

## Key Types & Signatures

- `pub const version = '0.1.0'`
- `pub fn discovery_is_authenticated() bool` (always `false`)
- `pub enum IdentityTrust { unset, unverified_discovery_hint, authenticated_credential, attested_hardware }`
- `pub enum ConnectivityState { unset, online, degraded, offline, unknown }`
- `DeviceId`: `new_discovery_hint(tenant_id, device_key, issuer) !DeviceId`,
  `device_id_from_identity(&identity.Identity) !DeviceId`,
  `device_id_from_attestation(&identity.Identity, &attestation.AttestationResult) !DeviceId`,
  `is_authenticated()`, `require_authenticated() !`, `require_tenant(tenant_id) !`,
  `same_device(&DeviceId) bool`, `format_canonical_into(mut dst []u8) !int`, `clone()`, `destroy()`
- `FirmwareVersion` (0-heap, composes `updates.SemVer` + `security_epoch`):
  `validate() !`, `compare_semver(other) int`, `compare_security_epoch(other) int`
- `CapabilitySpec`: `validate() !`
- `DeviceProfile`: `new_device_profile(DeviceProfileConfig) !DeviceProfile`,
  `profile_version()`, `firmware()`, `capability_count()`, `capability_at(i)`,
  `has_capability(name, min_major)`, `clone()`, `destroy()`
- `DeviceStatus` (0-heap): `new_device_status(DeviceStatusConfig) !DeviceStatus`,
  `is_fresh_at(now) !bool`, `evaluate_at(now) !DeviceStatus`
- `Device`: `new_device(&DeviceId, &DeviceProfile, DeviceStatus) !Device`,
  `id_clone() !DeviceId`, `profile() !DeviceProfile`, `status() !DeviceStatus`,
  `evaluate_status_at(now) !DeviceStatus`, `update_profile(&DeviceProfile) !`,
  `update_status(DeviceStatus) !`, `destroy()`

## Invariants & Honest Boundaries

- **Authenticated identity distinct from discovery:** `new_discovery_hint`
  always tags `.unverified_discovery_hint` and can never satisfy
  `require_authenticated()` or construct a `Device`. Authenticated identities
  are derived exclusively from verified `security.identity.Identity`
  (`.authenticated_credential`) or `security.identity.Identity` paired with a
  trusted `security.attestation.AttestationResult` (`.attested_hardware`).
- **Canonical identifiers:** `tenant_id` and `device_key` reject empty strings,
  whitespace, control bytes, path separators (`/`, `\`), wildcards (`*`, `+`,
  `#`), and `..` traversal segments.
- **Same-domain freshness:** `DeviceStatus.evaluate_at(now)` rejects mismatched
  clock domains and future `observed_at > now`; when `age > max_age`, it returns
  explicit `.stale(.expired)` quality and `.unknown` connectivity.
- **Monotonic updates & error atomicity:** `update_profile` and `update_status`
  require strictly increasing versions/revisions; rejected calls leave `Device`
  and `dst` buffers untouched.
