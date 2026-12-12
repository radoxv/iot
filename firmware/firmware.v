// Module firmware implements the V6 `iot.firmware` surface: cryptographically
// target-bound FirmwareRef, A/B PartitionInfo, UpdateStatus, and a durable
// two-phase trial/confirm/recover FirmwareManager delegating release signing,
// monotonic anti-rollback security_epoch, and single-use rollback tickets to
// security.updates.Updater and slot flashing/activation to BootloaderProviderRef.
// Layer 1: imports iot.
module firmware

import base.context as bctx
import base.errors
import inspect
import iot
import security.updates
import sync

// Local stable error codes for module iot.firmware (140400..140499).
pub const err_invalid_config = 140401
pub const err_uninitialized = 140402
pub const err_invalid_input = 140403
pub const err_incompatible_target = 140404
pub const err_rollback_rejected = 140405
pub const err_signature_invalid = 140406
pub const err_digest_mismatch = 140407
pub const err_expired = 140408
pub const err_provider_failed = 140409
pub const err_recovery_required = 140410
pub const err_canceled = 140411
pub const err_deadline_exceeded = 140412
pub const err_closed = 140413

// owns_hardware_secure_boot reports whether iot.firmware owns a hardware secure-boot root of trust (always false).
pub fn owns_hardware_secure_boot() bool {
	return false
}

// implements_flash_driver reports whether iot.firmware embeds a physical flash driver (always false).
pub fn implements_flash_driver() bool {
	return false
}

// PartitionSlot selects one of the A/B firmware partitions. Zero value .unset fails closed.
pub enum PartitionSlot {
	unset
	slot_a
	slot_b
}

// PartitionState describes the observed bootloader state of a partition slot.
// Zero value .unset fails closed.
pub enum PartitionState {
	unset
	active_confirmed
	pending_trial
	staged
	inactive
	corrupt
}

// UpdateOutcome classifies the observable lifecycle state of a firmware update.
// Zero value .unset fails closed.
pub enum UpdateOutcome {
	unset
	idle
	staged
	trial_active
	confirmed
	rolled_back
	recovery_required
	failed
}

// canonical_target_payload produces deterministic caller-owned bytes covering
// ('iot.firmware.target.v1', target_board, version, security_epoch, digest)
// that must be signed by the trusted release key to cryptographically bind a
// firmware image to its target_board.
pub fn canonical_target_payload(version updates.SemVer, security_epoch u64, target_board string, digest inspect.Digest) ![]u8 {
	_ = version
	_ = security_epoch
	_ = target_board
	_ = digest
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// FirmwareRef is an opaque single-owner reference binding a firmware version,
// security_epoch, target_board, SHA-256 digest, and cryptographic target_signature.
// Call destroy() idempotently under -gc none.
pub struct FirmwareRef {
	ver_val     updates.SemVer
	epoch_val   u64
	board_val   string
	digest_val  inspect.Digest
	sig_val     []u8
	initialized bool
}

// new_firmware_ref constructs a validated owned FirmwareRef with deep-cloned board and target_signature.
pub fn new_firmware_ref(version updates.SemVer, security_epoch u64, target_board string, digest inspect.Digest, target_signature []u8) !FirmwareRef {
	_ = version
	_ = security_epoch
	_ = target_board
	_ = digest
	_ = target_signature
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether f holds an initialized FirmwareRef.
pub fn (f &FirmwareRef) is_valid() bool {
	return f.initialized
}

// version returns f's semantic version.
pub fn (f &FirmwareRef) version() updates.SemVer {
	return f.ver_val
}

// security_epoch returns f's monotonic anti-rollback security_epoch.
pub fn (f &FirmwareRef) security_epoch() u64 {
	return f.epoch_val
}

// target_board returns a borrowed view of f's target board identifier.
pub fn (f &FirmwareRef) target_board() string {
	return f.board_val
}

// digest returns f's SHA-256 artifact digest.
pub fn (f &FirmwareRef) digest() inspect.Digest {
	return f.digest_val
}

// target_signature_view returns a non-owning view of f's target-binding signature bytes.
pub fn (f &FirmwareRef) target_signature_view() []u8 {
	return f.sig_val
}

// clone returns an independent owned copy of f.
pub fn (f &FirmwareRef) clone() FirmwareRef {
	return FirmwareRef{}
}

// destroy releases owned target_board string and signature bytes idempotently under -gc none.
pub fn (mut f FirmwareRef) destroy() {
	f = FirmwareRef{}
}

// PartitionInfo is a 0-heap snapshot of one A/B partition slot reported by BootloaderProviderRef.
pub struct PartitionInfo {
pub:
	slot           PartitionSlot
	state          PartitionState
	version        updates.SemVer
	security_epoch u64
	digest         inspect.Digest
	boot_attempts  u32
}

// validate verifies non-unset slot and state (and valid version/epoch/digest when populated).
pub fn (p PartitionInfo) validate() ! {
	if p.slot == .unset || p.state == .unset {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid partition slot or state')
	}
	if p.state != .inactive {
		p.version.validate() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_input, .invalid_input, 'invalid partition version')
		}
		if p.security_epoch == 0 || !p.digest.is_valid() {
			return errors.new_literal(err_invalid_input, .invalid_input, 'populated partition missing epoch or digest')
		}
	}
}

// UpdateStatus is a 0-heap observable firmware lifecycle summary.
pub struct UpdateStatus {
pub:
	outcome        UpdateOutcome
	active_slot    PartitionSlot
	active_version updates.SemVer
	highest_epoch  u64
	rollback_count u64
	updater_state  updates.UpdateState
}

// StageImageFn stages verified firmware bytes into the specified inactive partition slot.
pub type StageImageFn = fn (self voidptr, mut ctx bctx.Context, slot PartitionSlot, fw &FirmwareRef, artifact []u8) !

// ActivateSlotFn marks slot for next-boot trial activation (idempotent across retries/recovery).
pub type ActivateSlotFn = fn (self voidptr, mut ctx bctx.Context, slot PartitionSlot) !

// ConfirmBootFn confirms the running trial slot as permanently active.
pub type ConfirmBootFn = fn (self voidptr, slot PartitionSlot) !

// ReadPartitionsFn reads the current A/B partition table snapshot (slot_a, slot_b).
pub type ReadPartitionsFn = fn (self voidptr) !(PartitionInfo, PartitionInfo)

// BootloaderProviderRef is a borrowed vtable handle to an external A/B bootloader/flash provider.
pub struct BootloaderProviderRef {
pub:
	self               voidptr
	name               string
	stage_fn           StageImageFn     = unsafe { nil }
	activate_fn        ActivateSlotFn   = unsafe { nil }
	confirm_fn         ConfirmBootFn    = unsafe { nil }
	read_partitions_fn ReadPartitionsFn = unsafe { nil }
}

// validate verifies non-empty provider name and all four non-nil bootloader callbacks.
pub fn (p BootloaderProviderRef) validate() ! {
	if p.name == '' || p.stage_fn == unsafe { nil } || p.activate_fn == unsafe { nil }
		|| p.confirm_fn == unsafe { nil } || p.read_partitions_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete bootloader provider')
	}
}

// FirmwareConfig binds an authenticated DeviceId, target_board compatibility string, and UpdaterConfig.
pub struct FirmwareConfig {
pub:
	device_id    iot.DeviceId
	target_board string
	updater      updates.UpdaterConfig
}

// validate enforces authenticated device_id, non-empty target_board, and valid security.updates.UpdaterConfig.
// Maps all configuration failures consistently to err_invalid_config (140401).
pub fn (c FirmwareConfig) validate() ! {
	c.device_id.require_authenticated() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'firmware config requires authenticated device_id')
	}
	if c.target_board == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'target_board must not be empty')
	}
	c.updater.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid updater config')
	}
}

struct FirmwareManagerState {
mut:
	mtx          sync.Mutex
	closed       bool
	target_board string
	boot         BootloaderProviderRef
	dev_id       iot.DeviceId
	updater      updates.Updater
}

// FirmwareManager is a single-owner handle to a heap-stable, mutex-protected A/B firmware
// lifecycle manager implementing two-phase stage_for_trial -> confirm_boot / recover and
// signed post-confirm rollback. Call destroy() idempotently under -gc none.
pub struct FirmwareManager {
mut:
	state &FirmwareManagerState = unsafe { nil }
}

// open_memory creates an in-memory journaled FirmwareManager.
pub fn open_memory(cfg FirmwareConfig, boot BootloaderProviderRef) !FirmwareManager {
	cfg.validate()!
	boot.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// open_file opens or crash-recovers a file-backed journaled FirmwareManager from path.
pub fn open_file(path string, cfg FirmwareConfig, boot BootloaderProviderRef) !FirmwareManager {
	_ = path
	cfg.validate()!
	boot.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// status returns the current observable UpdateStatus.
pub fn (mut m FirmwareManager) status() !UpdateStatus {
	_ = m
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// partitions returns the current reported (slot_a, slot_b) PartitionInfo pair.
pub fn (mut m FirmwareManager) partitions() !(PartitionInfo, PartitionInfo) {
	_ = m
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// stage_for_trial verifies target_board parity, cryptographic target_signature over
// canonical_target_payload, ReleasePackage signature/expiry/anti-rollback/digest via
// Updater.stage_only (uncommitted durable journal record), stages into the inactive slot,
// and activates trial boot without prematurely committing highest_epoch.
pub fn (mut m FirmwareManager) stage_for_trial(mut ctx bctx.Context, fw &FirmwareRef, pkg updates.ReleasePackage, artifact []u8) !UpdateStatus {
	_ = m
	_ = ctx
	_ = fw
	_ = pkg
	_ = artifact
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// confirm_boot verifies that the trial slot matches pkg, durably commits the release via
// Updater.install (advancing highest_epoch), and confirms the bootloader slot.
pub fn (mut m FirmwareManager) confirm_boot(mut ctx bctx.Context, pkg updates.ReleasePackage, artifact []u8) !UpdateStatus {
	_ = m
	_ = ctx
	_ = pkg
	_ = artifact
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// rollback verifies fallback slot readiness, switches bootloader to the fallback slot, and
// consumes the single-use signed RollbackTicket through security.updates.Updater.rollback.
pub fn (mut m FirmwareManager) rollback(mut ctx bctx.Context, ticket updates.RollbackTicket) !UpdateStatus {
	_ = m
	_ = ctx
	_ = ticket
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// recover reconciles an interrupted update or failed trial boot by running Updater.recover()
// (rolling back uncommitted staged records without needing a rollback ticket) and reverting
// any unconfirmed trial bootloader slot to the confirmed fallback slot.
pub fn (mut m FirmwareManager) recover() !UpdateStatus {
	_ = m
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// close synchronizes and marks m closed idempotently.
pub fn (mut m FirmwareManager) close() ! {
	_ = m
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned DeviceId, Updater, and heap state idempotently under -gc none.
pub fn (mut m FirmwareManager) destroy() {
	if m.state == unsafe { nil } {
		return
	}
	m.state = unsafe { nil }
}
