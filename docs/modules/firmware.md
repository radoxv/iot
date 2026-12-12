# Module `iot.firmware` (V6 Surface: `iot.firmware`)

- **Layer:** 1 (`firmware/firmware.v`, imports `iot`)
- **Error range:** `140400..140499`
- **DRIFT contract:** [`.drift/contracts/iot-firmware.toml`](../../.drift/contracts/iot-firmware.toml)

## Responsibility

Provides a SUIT-aligned firmware lifecycle adapter (`FirmwareRef`, A/B
`PartitionInfo`, `UpdateStatus`, `FirmwareManager`) delegating signature
verification, monotonic `security_epoch` anti-rollback, signed rollback tickets,
and crash-recoverable journaling to `security.updates.Updater`, and slot
flashing/switching to `BootloaderProviderRef`.

## Key Types & Signatures

- `pub fn owns_hardware_secure_boot() bool` (always `false`)
- `pub fn implements_flash_driver() bool` (always `false`)
- `pub enum PartitionSlot { unset, slot_a, slot_b }`
- `pub enum PartitionState { unset, active_confirmed, pending_trial, staged, inactive, corrupt }`
- `pub enum UpdateOutcome { unset, idle, staged, trial_active, confirmed, rolled_back, recovery_required, failed }`
- `BootloaderProviderRef`: `validate() !` (`stage_fn`, `activate_fn`, `confirm_fn`, `read_partitions_fn`)
- `canonical_target_payload(ver, epoch, board, digest) ![]u8`
- `FirmwareRef`: `new_firmware_ref(ver, epoch, board, digest, target_sig) !FirmwareRef`, getters + `clone()` + `destroy()`
- `PartitionInfo` (0-heap): `validate() !`; `UpdateStatus` (0-heap)
- `FirmwareManager`: `open_memory(FirmwareConfig, BootloaderProviderRef) !FirmwareManager`,
  `open_file(path, FirmwareConfig, BootloaderProviderRef) !FirmwareManager`,
  `status() !UpdateStatus`, `partitions() !(PartitionInfo, PartitionInfo)`,
  `stage_for_trial(mut ctx, &FirmwareRef, updates.ReleasePackage, artifact) !UpdateStatus`,
  `confirm_boot(mut ctx, updates.ReleasePackage, artifact) !UpdateStatus`,
  `rollback(mut ctx, updates.RollbackTicket) !UpdateStatus`,
  `recover() !UpdateStatus`, `close() !`, `destroy()`

## Invariants & Honest Boundaries

- **Cryptographic target binding:** verifies `target_signature` over
  `canonical_target_payload` using the bound release signing key plus exact
  `FirmwareRef` vs `ReleasePackage` parity before any slot staging.
- **Two-phase trial/confirm lifecycle:** `stage_for_trial` journals an
  uncommitted stage record via `Updater.stage_only` and activates trial boot
  without advancing `highest_epoch`; `confirm_boot` commits via `Updater.install`
  and confirms the slot; `recover()` reconciles failed/interrupted trials back
  to the prior confirmed slot without consuming a `RollbackTicket`.
- **No hardware anchor claim:** root-of-trust and physical flash I/O remain
  external (`owns_hardware_secure_boot() == false`, `implements_flash_driver() == false`).
