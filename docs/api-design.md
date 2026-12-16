# API Design Standard — `radoxv/iot`

`radoxv/iot` adheres strictly to **V6 Design Standard 0.2**:

## 1. Core Conventions

- **Native first & dogfooding:** uses V `[]T`, `string`, `?T`, `!T`, `IError`,
  and lower-layer V6 primitives (`base.errors`, `base.context as bctx`,
  `memory`, `codec`, `storage.journal`, `storage.pages`, `flow`,
  `observations.provenance`, `observations.quality`, `observe`, `state`,
  `inspect`, `security`, `security.capabilities`, `security.identity`,
  `security.secrets`, `security.updates`, `syncdata.clock`, `wire`) rather than
  duplicating core types.
- **No `vlib` or sibling-repo shadowing:** root `iot.v` implements `iot.device`
  and the 10 submodules (`registry`, `provision`, `twin`, `firmware`, `fleet`,
  `gateway`, `offline`, `health`, `management`, `robotfleet`) avoid every
  `vlib` name and sibling `radoxv/*` module (`robotfleet` instead of `robotics`).
- **Canonical naming:** English `snake_case` functions/fields, `PascalCase`
  types, `new_<type>` / `open_memory` / `open_file` / `open` constructors,
  idempotent `destroy()` for `-gc none` teardown, public `validate() !` on
  every `*Config`, `*Policy`, `*Spec`, `*Options`, and `*Request`/`*Input`
  struct, and diagnostic-free `is_valid() bool`.
- **No `pub: valid` or `pub: initialized` input fields:** validity is always
  verified through `validate() !` or `is_valid() bool`.
- **Fail-closed enums:** every policy, trust, mode, state, severity, outcome,
  and status enum starts with `.unset` (`0`) so zero-initialized values fail
  closed.
- **`*_into` convention:** caller-supplied output buffers use canonical
  parameter name `mut dst []u8` (and typed output slices such as
  `mut dst []SeqDedupOutcome` follow the same `mut dst` contract) in
  `(inputs..., mut dst, policy/limits...)` order and leave every element of
  `dst` untouched on rejection.
- **Context alias:** `import base.context as bctx`; cancellable or blocking
  operations accept `mut ctx bctx.Context` (or `ctx &bctx.Context` for
  non-blocking checks) as the first parameter after the receiver. Pure parsers
  and evaluators omit context.
- **Callback vtables (`*Ref`):** provider vtables place `self voidptr` first;
  user-supplied callbacks place `user_data voidptr` last.
- **Catalog-mandated `*Ref` naming note:** while provider/adapter vtables
  (`TrustProviderRef`, `BootloaderProviderRef`, `RolloutExecutorRef`,
  `ChangePolicyRef`, `ProtocolAdapterRef`, `ManagementProviderRef`,
  `RobotFleetProviderRef`, `SafetyAuthorityRef`) are borrowed handles, the
  four V6 catalog-mandated domain types `CredentialRef`, `FirmwareRef`,
  `ObjectRef` (0-heap value), and `RobotRef` are domain identifier references
  whose owning instances (`CredentialRef`, `FirmwareRef`, `RobotRef`) expose
  idempotent `destroy()` under `-gc none`.
- **Opaque owned outputs:** heap-owning return types (`ProviderResponse`,
  `FirmwareRef`, `DesiredProperty`, `ReportedProperty`, `PropertyDelta`,
  `DesiredUpdate`, `TwinConflict`, `DeviceRolloutOutcome`, `FleetHealthReport`,
  `NormalizedPayload`, `NormalizedMessage`, `ServiceStatus`, etc.) keep their
  owned fields private and require construction via `new_*` so borrowed caller
  literals can never be double-freed under `-gc none`.
- **Construction-bound authorities:** trusted verifiers (`CapabilityRegistry`,
  `ClockRef`, `ChangePolicyRef`, `SafetyAuthorityRef`, `Registry`, `Provisioner`)
  are bound at construction rather than accepted from untrusted per-operation
  callers.
- **Disjoint error code block (`140000..141999`):** every module owns an
  exclusive 100-code sub-block (`140000..141099` allocated for `0.1.0`),
  constructed via `base.errors.new_literal(code, category, '...')`. Control flow
  inspects numeric codes or `base.errors.category_of(err)`, never message text.

## 2. Public API Review Checklist

- [ ] Every `pub struct`, `pub enum`, `pub type`, and `pub fn` carries a concise docstring.
- [ ] Every `*Config`, `*Policy`, `*Spec`, and `*Options` exposes `validate() !` and rejects `.unset` / zero values.
- [ ] No input struct exposes `pub: valid` or `pub: initialized` bool fields.
- [ ] All `*_into` functions use `mut dst []u8` and preserve `dst` untouched on error.
- [ ] Ownership, borrowing, invalidation, buffer caps, and concurrency are documented.
- [ ] `iot.fleet` reuses `iot.registry.DeviceGroup` directly without defining a duplicate group type.
- [ ] Non-universal guarantees expose honest epistemic predicates (`discovery_is_authenticated`, `enforces_os_isolation`, `exposes_raw_credentials`, `has_builtin_ca`, `has_implicit_physical_side_effects`, `owns_hardware_secure_boot`, `implements_flash_driver`, `executes_unapproved_changes`, `implements_network_listener`, `is_lossless_under_drop_oldest`, `issues_automatic_commands`, `has_builtin_lwm2m_stack`, `enforces_physical_safety`, `has_motion_actuation_authority`).
- [ ] Behavioural changes are captured in `.drift/contracts/iot-*.toml` and approved by the owner.
