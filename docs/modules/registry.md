# Module `iot.registry` (V6 Surface: `iot.registry`)

- **Layer:** 1 (`registry/registry.v`, imports `iot`)
- **Error range:** `140100..140199`
- **DRIFT contract:** [`.drift/contracts/iot-registry.toml`](../../.drift/contracts/iot-registry.toml)

## Responsibility

Provides a tenant-isolated, capability-authorized, revisioned device inventory
(`Registry`), versioned membership groups (`DeviceGroup`), provenance-annotated
records (`DeviceRecord`), bounded cursor pagination (`QueryPage`), and optional
CRC32C `storage.journal.Journal` persistence with deterministic crash recovery.

## Key Types & Signatures

- `pub fn enforces_os_isolation() bool` (always `false`)
- `pub const right_read = capabilities.right_read`, `pub const right_write = capabilities.right_write`
- `pub fn scope_for_tenant(tenant_id string) !string` (`/iot/registry/<tenant_id>`)
- `pub enum PersistenceMode { unset, memory_only, memory_journal, file_journal }`
- `Registry`: `open_memory(RegistryConfig, mut cap_reg) !Registry`,
  `open_file(path, RegistryConfig, mut cap_reg) !Registry`, `insert(...) !u64`,
  `get(...) !DeviceRecord`, `has_device(ctx, &iot.DeviceId) !bool`,
  `resolve_device_id(ctx, device_key) !iot.DeviceId`,
  `replace(..., expected_revision) !u64`, `update_status(..., expected_revision) !u64`,
  `remove(..., expected_revision) !`, `query(..., QueryOptions) !QueryPage`,
  `set_group(..., expected_revision) !DeviceGroup`, `get_group(...) !DeviceGroup`,
  `len()`, `sync() !`, `close() !`, `destroy()`

## Invariants & Honest Boundaries

- **Construction-bound tenant & capability gate:** `CapabilityRegistry` is bound
  at construction; every client-facing operation (`insert`, `get`, `replace`,
  `update_status`, `remove`, `query`, `set_group`, `get_group`) validates `ctx`,
  `security.Principal`, `actor.tenant_id == cfg.tenant_id`, and canonical scope
  `'/iot/registry/<tenant_id>'` with `right_read`/`right_write` (rejecting
  foreign-store tokens and cross-tenant actors). `has_device` and
  `resolve_device_id` are narrow trusted intra-tenant coordinator methods used
  by construction-bound `iot.fleet`, `iot.management`, and `iot.robotfleet`.
- **Authenticated journal storage:** `.memory_journal` and `.file_journal`
  require a 32-byte `storage_mac_key` in `RegistryConfig` to HMAC-SHA256
  seal/unseal every persisted `DeviceId` and reject tampered/corrupt replay.
- **Monotonic per-key revisions across delete/reinsert:** `insert` assigns
  `last_seen_revision + 1` (starting at `1`); deleting and reinserting a key
  never resets its revision, preventing stale CAS collisions.
- **Referential group membership:** `set_group` validates that every member
  exists in the registry, and `remove` rejects deleting devices still
  referenced by any `DeviceGroup` (`err_conflict`).
- **Bounded pagination:** `query` caps results at `min(opts.limit, cfg.max_page_size)`
  in deterministic lexicographic `device_key` order.
- **In-process boundary:** isolation is enforced in-process by tenant/capability
  checks (`enforces_os_isolation() == false`).
