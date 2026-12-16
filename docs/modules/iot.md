# Module `iot` (V6 Surface: `iot.device`)

- **Layer:** 0 (root module, `iot.v`)
- **Error range:** `140000..140099`
- **DRIFT contract:** [`.drift/contracts/iot-device.toml`](../../.drift/contracts/iot-device.toml)

## Responsibility

Defines tenant-scoped device identity (`DeviceId`), versioned hardware/firmware
and capability metadata (`DeviceProfile`, `FirmwareVersion`, `CapabilitySpec`),
clock-domain freshness-checked `DeviceStatus`, and the composed `Device` record.

## Key Types & Signatures

- `pub const version = '0.3.0'`
- `pub const persisted_monotonic_domain_mask = u64(3) << 62`,
  `pub const persisted_monotonic_local_clock_id = u64(1) << 62`,
  `pub const persisted_monotonic_manual_prefix = u64(1) << 63`
- `pub fn discovery_is_authenticated() bool` (always `false`)
- `pub enum IdentityTrust { unset, unverified_discovery_hint, authenticated_credential, attested_hardware }`
- `pub enum ConnectivityState { unset, online, degraded, offline, unknown }`
- `DeviceId`: `new_discovery_hint(tenant_id, device_key, issuer) !DeviceId`,
  `device_id_from_identity(&identity.Identity) !DeviceId`,
  `device_id_from_attestation(&identity.Identity, &attestation.AttestationResult) !DeviceId`,
  `is_authenticated()`, `require_authenticated() !`, `require_tenant(tenant_id) !`,
  `same_device(&DeviceId) bool`, `format_canonical_into(mut dst []u8) !int`,
  `seal_persisted_into(&primitives.Key, mut dst []u8) !int`,
  `unseal_persisted_device_id(src []u8, &primitives.Key) !(DeviceId, int)`,
  `clone()`, `destroy()`
- Persisted local-storage codecs: `encode_quality_into`/`decode_quality`,
  `encode_sample_time_into`/`decode_sample_time` (36-byte codec: v1 domain tag
  `4` for low-bit `external_device` IDs below `1 << 62`, canonical v2 domain tag
  `5` for high-bit `external_device` IDs and re-persisted rehydrated monotonic
  domains; low-bit `external_device` IDs stay disjoint from rehydrated
  `monotonic_local` (`1 << 62`) and `monotonic_manual` (`(1 << 63) | low62`),
  while high-bit `external_device` IDs share bits `62..63` with rehydrated
  monotonic domains, `monotonic_manual` IDs project modulo `2^62`, and wall
  timestamps preserve exact UTC instant, offset, kind, and source with
  `frac_digits` normalized to `0`),
  `DeviceProfile.encode_persisted_into`/`decode_persisted_device_profile`,
  `DeviceStatus.encode_persisted_into`/`decode_persisted_device_status`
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
  trusted `security.attestation.AttestationResult` (`.attested_hardware`; callers
  must bind `AttestationEvidence.nonce` to the device identity/session prior to
  appraisal). Persisted `DeviceId` rehydration requires a 256-bit HMAC-SHA256
  `security.primitives.Key` (`seal_persisted_into` / `unseal_persisted_device_id`)
  verified in constant time.
- **Canonical identifiers:** `tenant_id` and `device_key` reject empty strings,
  whitespace, control bytes, path separators (`/`, `\`), wildcards (`*`, `+`,
  `#`), and `..` traversal segments.
- **Same-domain freshness:** `DeviceStatus.evaluate_at(now)` rejects mismatched
  clock domains and future `observed_at > now`; when `age > max_age`, it sets
  `.unknown` connectivity and transitions `.valid`/`.uncertain` qualities to
  `.stale(.expired)` via `mark_stale(.expired)` while never upgrading `.unknown`
  or `.bad` qualities.
- **Monotonic updates & error atomicity:** `update_profile` and `update_status`
  require strictly increasing versions/revisions; rejected calls leave `Device`
  and `dst` buffers untouched.
