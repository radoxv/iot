# Module `iot.management` (V6 Surface: `iot.management`)

- **Layer:** 2 (`management/management.v`, imports `iot`, `iot.registry`, `iot.provision`, `iot.twin`)
- **Error range:** `140900..140999`
- **DRIFT contract:** [`.drift/contracts/iot-management.toml`](../../.drift/contracts/iot-management.toml)

## Responsibility

Provides a standardized LwM2M-aligned remote management adapter
(`ManagementClient`, `ObjectRef`, `Report`, `ManagementProviderRef`) enforcing
versioned object/instance/resource addressing, registry membership, active
credential verification, capability authorization, freshness-checked reports,
and reported-only twin synchronization.

## Key Types & Signatures

- `pub fn has_builtin_lwm2m_stack() bool` (always `false`)
- `pub const right_read`, `pub const right_write`, `pub const right_exec`, `pub fn scope_for_object(tenant_id, object_id) !string` (`/iot/management/<tenant_id>/<object_id>`)
- `pub enum CredentialPolicy { unset, require_active_enrollment, skip_provisioner_check }`
- `pub enum ManagementOp { unset, read, write, execute }`
- `pub enum ReportStatus { unset, ok, not_found, provider_error, stale }`
- `ObjectRef` (0-heap): `new_object_ref(...)`, `parse_object_ref(...)`, `validate() !`, `format_into(mut dst []u8) !int`
- Opaque owned types: `ProviderResponse` (`new_provider_response`), `Report` (`device_id_clone()`, `matches_device(&DeviceId)`)
- `ManagementProviderRef`, `ManagementConfig`: `validate() !`
- `ManagementClient`: `new_management_client(ManagementConfig, ManagementProviderRef, mut cap_reg, mut reg, mut prov) !ManagementClient`,
  `read(mut ctx, actor, cap_tok, &DeviceId, ObjectRef, now) !Report`,
  `write(...) !Report`, `execute(...) !Report`, `close()`, `destroy()`
- `pub fn sync_report_to_twin(report &Report, mut tw twin.Twin, property_key string, value_kind twin.ValueKind, source provenance.Source) !u64`

## Invariants & Honest Boundaries

- **Canonical LwM2M addressing:** `ObjectRef` requires `schema_version > 0` and
  strict `/<obj>/<inst>` or `/<obj>/<inst>/<res>` grammar without trailing
  slashes, non-canonical leading zeros, or overflow beyond `u16`.
- **Construction-bound least-privilege security gate:** `CapabilityRegistry`,
  `Registry`, and `Provisioner` are tenant-verified and bound at construction.
  Every operation validates `ctx`, tenant match, canonical scope
  `'/iot/management/<tenant_id>/<object_id>'`, narrow registration check via
  `reg.has_device`, and (under `.require_active_enrollment`) active enrollment
  via `prov.has_active_enrollment` before invoking `ManagementProviderRef`.
- **Freshness & device-verified reported-only twin sync:** stale provider
  observations are classified `.stale`; `sync_report_to_twin` verifies
  `tw.matches_device` and `report.status() == .ok`, decodes payload per
  `value_kind`, and updates ONLY `twin.ReportedState`.
- **Delegated LwM2M wire stack:** CoAP/DTLS transport belongs to
  `ManagementProviderRef` (`has_builtin_lwm2m_stack() == false`).
