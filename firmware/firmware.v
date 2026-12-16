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
import security.primitives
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

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn clone_bytes(src []u8) []u8 {
	mut out := []u8{len: src.len, cap: src.len}
	unsafe { out.flags.set(.noslices) }
	for i := 0; i < src.len; i++ {
		out[i] = src[i]
	}
	return out
}

fn append_u32_be(mut dst []u8, v u32) {
	dst << u8((v >> 24) & u32(0xff))
	dst << u8((v >> 16) & u32(0xff))
	dst << u8((v >> 8) & u32(0xff))
	dst << u8(v & u32(0xff))
}

fn append_u64_be(mut dst []u8, v u64) {
	dst << u8((v >> 56) & u64(0xff))
	dst << u8((v >> 48) & u64(0xff))
	dst << u8((v >> 40) & u64(0xff))
	dst << u8((v >> 32) & u64(0xff))
	dst << u8((v >> 24) & u64(0xff))
	dst << u8((v >> 16) & u64(0xff))
	dst << u8((v >> 8) & u64(0xff))
	dst << u8(v & u64(0xff))
}

fn append_len_str(mut dst []u8, s string) {
	append_u32_be(mut dst, u32(s.len))
	for i := 0; i < s.len; i++ {
		dst << s[i]
	}
}

// canonical_target_payload produces deterministic caller-owned bytes covering
// ('iot.firmware.target.v1', target_board, version, security_epoch, digest)
// that must be signed by the trusted release key to cryptographically bind a
// firmware image to its target_board.
pub fn canonical_target_payload(version updates.SemVer, security_epoch u64, target_board string, digest inspect.Digest) ![]u8 {
	version.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid firmware version')
	}
	if security_epoch == 0 || target_board == '' || !digest.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid target payload parameters')
	}
	tag := 'iot.firmware.target.v1'
	total := tag.len + 4 + target_board.len + 12 + 8 + 32
	mut out := []u8{cap: total}
	unsafe { out.flags.set(.noslices) }
	for i := 0; i < tag.len; i++ {
		out << tag[i]
	}
	append_len_str(mut out, target_board)
	append_u32_be(mut out, version.major)
	append_u32_be(mut out, version.minor)
	append_u32_be(mut out, version.patch)
	append_u64_be(mut out, security_epoch)
	dbytes := digest.bytes()
	for i := 0; i < 32; i++ {
		out << dbytes[i]
	}
	return out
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
	version.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid firmware version')
	}
	if security_epoch == 0 || target_board == '' || !digest.is_valid() || target_signature.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid firmware reference parameters')
	}
	return FirmwareRef{
		ver_val:     version
		epoch_val:   security_epoch
		board_val:   clone_str(target_board)
		digest_val:  digest
		sig_val:     clone_bytes(target_signature)
		initialized: true
	}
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
	if !f.initialized {
		return FirmwareRef{}
	}
	return FirmwareRef{
		ver_val:     f.ver_val
		epoch_val:   f.epoch_val
		board_val:   clone_str(f.board_val)
		digest_val:  f.digest_val
		sig_val:     clone_bytes(f.sig_val)
		initialized: true
	}
}

// destroy releases owned target_board string and signature bytes idempotently under -gc none.
pub fn (mut f FirmwareRef) destroy() {
	if !f.initialized {
		return
	}
	if f.board_val.len > 0 {
		unsafe { f.board_val.free() }
	}
	if f.sig_val.cap > 0 {
		unsafe { f.sig_val.free() }
	}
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
	if p.state != .inactive && p.state != .corrupt {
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
	mtx              sync.Mutex
	closed           bool
	in_progress      bool
	target_board     string
	trusted_pub_key  []u8
	sig_provider     primitives.SignatureProvider
	updater_cfg      updates.UpdaterConfig
	consumed_tickets []string
	has_prev_known   bool
	has_prev         bool
	prev_version     updates.SemVer
	prev_epoch       u64
	prev_digest      inspect.Digest
	boot             BootloaderProviderRef
	dev_id           iot.DeviceId
	updater          updates.Updater
	bg_ctx           bctx.Context = bctx.background()
	outcome          UpdateOutcome
	active_slot      PartitionSlot
	confirmed_slot   PartitionSlot
	confirmed_digest inspect.Digest
	trial_slot       PartitionSlot
	has_trial        bool
	rollback_count   u64
}

// FirmwareManager is a single-owner handle to a heap-stable, mutex-protected A/B firmware
// lifecycle manager implementing two-phase stage_for_trial -> confirm_boot / recover and
// signed post-confirm rollback. Call destroy() idempotently under -gc none.
pub struct FirmwareManager {
mut:
	state &FirmwareManagerState = unsafe { nil }
}

fn check_ctx(ctx &bctx.Context) ! {
	if !ctx.is_initialized() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized context')
	}
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'firmware operation canceled')
		}
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'firmware operation deadline exceeded')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid context')
	}
}

fn check_manager_open(m &FirmwareManager) !&FirmwareManagerState {
	if m.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized firmware manager')
	}
	return m.state
}

fn map_open_updater_error(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == updates.err_invalid_config || code == updates.err_provider_unavailable {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid updater configuration')
	}
	return errors.new_literal(err_provider_failed, .unavailable, 'failed to open updater')
}

fn map_updater_error(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == updates.err_rollback_rejected || code == updates.err_rollback_unauthorized {
		return errors.new_literal(err_rollback_rejected, .conflict, 'firmware rollback rejected')
	}
	if code == updates.err_signature_invalid {
		return errors.new_literal(err_signature_invalid, .conflict, 'firmware signature invalid')
	}
	if code == updates.err_digest_mismatch {
		return errors.new_literal(err_digest_mismatch, .corrupt, 'firmware artifact digest mismatch')
	}
	if code == updates.err_release_expired {
		return errors.new_literal(err_expired, .conflict, 'firmware release expired')
	}
	if code == updates.err_incompatible_version {
		return errors.new_literal(err_invalid_input, .invalid_input, 'incompatible firmware version')
	}
	if code == updates.err_canceled {
		return errors.new_literal(err_canceled, .canceled, 'firmware update canceled')
	}
	if code == updates.err_closed {
		return errors.new_literal(err_closed, .closed, 'firmware updater closed')
	}
	return errors.new_literal(err_provider_failed, .unavailable, 'firmware updater failed')
}

fn read_validated_partitions(boot BootloaderProviderRef) !(PartitionInfo, PartitionInfo) {
	sa, sb := boot.read_partitions_fn(boot.self) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'failed to read bootloader partitions')
	}
	sa.validate()!
	sb.validate()!
	if sa.slot != .slot_a || sb.slot != .slot_b {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid bootloader slot layout')
	}
	return sa, sb
}

fn init_firmware_manager(cfg FirmwareConfig, boot BootloaderProviderRef, mut up updates.Updater, fresh_memory bool) !FirmwareManager {
	sa, sb := read_validated_partitions(boot)!
	cur_ver := up.current_version()
	cur_epoch := up.current_epoch()
	sa_confirmed := sa.state == .active_confirmed
	sb_confirmed := sb.state == .active_confirmed
	sa_matches := sa.state != .unset && sa.state != .corrupt && sa.version == cur_ver
		&& sa.security_epoch == cur_epoch
	sb_matches := sb.state != .unset && sb.state != .corrupt && sb.version == cur_ver
		&& sb.security_epoch == cur_epoch

	mut confirmed := PartitionSlot.slot_a
	mut confirmed_digest := inspect.Digest{}
	mut slot_journal_mismatch := false
	if sa_confirmed && !sb_confirmed {
		confirmed = .slot_a
		if sa_matches {
			confirmed_digest = sa.digest
		} else {
			slot_journal_mismatch = true
		}
	} else if sb_confirmed && !sa_confirmed {
		confirmed = .slot_b
		if sb_matches {
			confirmed_digest = sb.digest
		} else {
			slot_journal_mismatch = true
		}
	} else if sa_confirmed && sb_confirmed {
		slot_journal_mismatch = true
		if sa_matches && !sb_matches {
			confirmed = .slot_a
			confirmed_digest = sa.digest
		} else if sb_matches && !sa_matches {
			confirmed = .slot_b
			confirmed_digest = sb.digest
		}
	}

	mut active := confirmed
	mut trial := PartitionSlot.unset
	mut has_trial := false
	mut outcome := UpdateOutcome.idle
	up_state := up.state()
	if up_state == .staged && !slot_journal_mismatch
		&& ((sa.state == .pending_trial) != (sb.state == .pending_trial)) {
		has_trial = true
		trial = if sa.state == .pending_trial {
			PartitionSlot.slot_a
		} else {
			PartitionSlot.slot_b
		}
		active = trial
		outcome = .trial_active
	} else if sa.state == .pending_trial || sb.state == .pending_trial {
		has_trial = true
		trial = if sa.state == .pending_trial {
			PartitionSlot.slot_a
		} else {
			PartitionSlot.slot_b
		}
		active = trial
		outcome = .recovery_required
	} else if slot_journal_mismatch || sa.state == .staged || sb.state == .staged
		|| up_state == .staged || up_state == .recovery_required
		|| (!sa_confirmed && !sb_confirmed) {
		outcome = .recovery_required
	}
	mut consumed := []string{cap: 8}
	unsafe { consumed.flags.set(.noslices) }
	owned_up_cfg := updates.UpdaterConfig{
		...cfg.updater
		updater_id:         clone_str(cfg.updater.updater_id)
		trusted_key_id:     clone_str(cfg.updater.trusted_key_id)
		trusted_public_key: []u8{}
	}
	mut st := &FirmwareManagerState{
		target_board:     clone_str(cfg.target_board)
		trusted_pub_key:  clone_bytes(cfg.updater.trusted_public_key)
		sig_provider:     cfg.updater.sig_provider
		updater_cfg:      owned_up_cfg
		consumed_tickets: consumed
		has_prev_known:   fresh_memory
		has_prev:         false
		boot:             boot
		dev_id:           cfg.device_id.clone()
		updater:          up
		outcome:          outcome
		active_slot:      active
		confirmed_slot:   confirmed
		confirmed_digest: confirmed_digest
		trial_slot:       trial
		has_trial:        has_trial
	}
	st.mtx.init()
	return FirmwareManager{
		state: st
	}
}

fn build_status_locked(mut st FirmwareManagerState) UpdateStatus {
	return UpdateStatus{
		outcome:        st.outcome
		active_slot:    st.active_slot
		active_version: st.updater.current_version()
		highest_epoch:  st.updater.highest_epoch()
		rollback_count: st.rollback_count
		updater_state:  st.updater.state()
	}
}

// open_memory creates an in-memory journaled FirmwareManager.
pub fn open_memory(cfg FirmwareConfig, boot BootloaderProviderRef) !FirmwareManager {
	cfg.validate()!
	boot.validate()!
	mut up := updates.open_memory(cfg.updater) or { return map_open_updater_error(err) }
	mut ok := false
	defer {
		if !ok {
			up.destroy()
		}
	}
	mgr := init_firmware_manager(cfg, boot, mut up, true)!
	ok = true
	return mgr
}

// open_file opens or crash-recovers a file-backed journaled FirmwareManager from path.
pub fn open_file(path string, cfg FirmwareConfig, boot BootloaderProviderRef) !FirmwareManager {
	cfg.validate()!
	boot.validate()!
	if path == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'firmware journal path must not be empty')
	}
	mut up := updates.open_file(path, cfg.updater) or { return map_open_updater_error(err) }
	mut ok := false
	defer {
		if !ok {
			up.destroy()
		}
	}
	mgr := init_firmware_manager(cfg, boot, mut up, false)!
	ok = true
	return mgr
}

// status returns the current observable UpdateStatus.
pub fn (mut m FirmwareManager) status() !UpdateStatus {
	mut st := check_manager_open(m)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
	}
	return build_status_locked(mut st)
}

fn slot_matches_committed(p PartitionInfo, ver updates.SemVer, epoch u64, digest inspect.Digest) bool {
	if p.state == .unset || p.state == .corrupt {
		return false
	}
	if p.version != ver || p.security_epoch != epoch {
		return false
	}
	if digest.is_valid() && !p.digest.equal(digest) {
		return false
	}
	return true
}

fn (mut st FirmwareManagerState) clear_in_progress() {
	st.mtx.lock()
	st.in_progress = false
	st.mtx.unlock()
}

// partitions returns the current reported (slot_a, slot_b) PartitionInfo pair.
pub fn (mut m FirmwareManager) partitions() !(PartitionInfo, PartitionInfo) {
	mut st := check_manager_open(m)!
	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
	}
	boot := st.boot
	st.mtx.unlock()
	return read_validated_partitions(boot)
}

// stage_for_trial verifies target_board parity, cryptographic target_signature over
// canonical_target_payload, ReleasePackage signature/expiry/anti-rollback/digest via
// Updater.stage_only (uncommitted durable journal record), stages into the inactive slot,
// and activates trial boot without prematurely committing highest_epoch.
pub fn (mut m FirmwareManager) stage_for_trial(mut ctx bctx.Context, fw &FirmwareRef, pkg updates.ReleasePackage, artifact []u8) !UpdateStatus {
	mut st := check_manager_open(m)!
	check_ctx(ctx)!
	if !fw.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid firmware reference')
	}
	pkg.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid release package')
	}
	if fw.version() != pkg.version || fw.security_epoch() != pkg.security_epoch
		|| !fw.digest().equal(pkg.artifact_digest) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'firmware ref does not match release package')
	}

	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
	}
	if st.in_progress {
		st.mtx.unlock()
		return errors.new_literal(err_recovery_required, .conflict, 'firmware operation already in progress')
	}
	if st.outcome == .recovery_required {
		st.mtx.unlock()
		return errors.new_literal(err_recovery_required, .conflict, 'firmware manager requires recovery')
	}
	if st.has_trial {
		st.mtx.unlock()
		return errors.new_literal(err_invalid_input, .invalid_input, 'trial boot already active')
	}
	if fw.target_board() != st.target_board {
		st.mtx.unlock()
		return errors.new_literal(err_incompatible_target, .invalid_input, 'firmware target_board mismatch')
	}
	mut tpay := canonical_target_payload(fw.version(), fw.security_epoch(), fw.target_board(),
		fw.digest()) or {
		st.mtx.unlock()
		return err
	}
	defer {
		unsafe { tpay.free() }
	}
	st.sig_provider.verify(st.trusted_pub_key, tpay, fw.target_signature_view()) or {
		errors.destroy_error(err)
		st.mtx.unlock()
		return errors.new_literal(err_incompatible_target, .invalid_input, 'firmware target_signature invalid')
	}

	st.updater.stage_only(mut ctx, pkg, artifact) or {
		st.mtx.unlock()
		return map_updater_error(err)
	}

	inactive_slot := if st.confirmed_slot == .slot_a {
		PartitionSlot.slot_b
	} else {
		PartitionSlot.slot_a
	}
	boot := st.boot
	st.in_progress = true
	st.mtx.unlock()
	defer {
		st.clear_in_progress()
	}

	boot.stage_fn(boot.self, mut ctx, inactive_slot, fw, artifact) or {
		errors.destroy_error(err)
		st.mtx.lock()
		st.outcome = .recovery_required
		st.mtx.unlock()
		return errors.new_literal(err_provider_failed, .unavailable, 'bootloader stage failed')
	}
	boot.activate_fn(boot.self, mut ctx, inactive_slot) or {
		errors.destroy_error(err)
		st.mtx.lock()
		st.outcome = .recovery_required
		st.mtx.unlock()
		return errors.new_literal(err_provider_failed, .unavailable, 'bootloader activate failed')
	}
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
	}
	st.trial_slot = inactive_slot
	st.has_trial = true
	st.active_slot = inactive_slot
	st.outcome = .trial_active
	return build_status_locked(mut st)
}

// confirm_boot verifies that the trial slot matches pkg, durably commits the release via
// Updater.install (advancing highest_epoch), and confirms the bootloader slot.
pub fn (mut m FirmwareManager) confirm_boot(mut ctx bctx.Context, pkg updates.ReleasePackage, artifact []u8) !UpdateStatus {
	mut st := check_manager_open(m)!
	check_ctx(ctx)!
	pkg.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid release package')
	}

	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
	}
	if st.in_progress {
		st.mtx.unlock()
		return errors.new_literal(err_recovery_required, .conflict, 'firmware operation already in progress')
	}
	if !st.has_trial || st.outcome != .trial_active {
		st.mtx.unlock()
		return errors.new_literal(err_invalid_input, .invalid_input, 'no active trial boot to confirm')
	}
	boot := st.boot
	trial_slot := st.trial_slot
	st.in_progress = true
	st.mtx.unlock()
	defer {
		st.clear_in_progress()
	}

	sa, sb := read_validated_partitions(boot)!
	trial_part := if trial_slot == .slot_a { sa } else { sb }
	if (trial_part.state != .pending_trial && trial_part.state != .active_confirmed)
		|| trial_part.version != pkg.version || trial_part.security_epoch != pkg.security_epoch
		|| !trial_part.digest.equal(pkg.artifact_digest) {
		st.mtx.lock()
		st.outcome = .recovery_required
		st.mtx.unlock()
		return errors.new_literal(err_recovery_required, .conflict, 'trial partition does not match release package')
	}

	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
	}
	prev_ver := st.updater.current_version()
	prev_epoch := st.updater.current_epoch()
	prev_dig := st.confirmed_digest
	st.updater.install(mut ctx, pkg, artifact) or {
		st.mtx.unlock()
		return map_updater_error(err)
	}
	// Journal durably committed pkg; record previous slot and committed digest immediately
	// so recover() reconciles to trial_slot if boot.confirm_fn fails.
	st.has_prev_known = true
	st.has_prev = true
	st.prev_version = prev_ver
	st.prev_epoch = prev_epoch
	st.prev_digest = prev_dig
	st.confirmed_digest = pkg.artifact_digest
	st.mtx.unlock()

	boot.confirm_fn(boot.self, trial_slot) or {
		errors.destroy_error(err)
		st.mtx.lock()
		st.outcome = .recovery_required
		st.mtx.unlock()
		return errors.new_literal(err_provider_failed, .unavailable, 'bootloader confirm failed')
	}
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	st.confirmed_slot = trial_slot
	st.active_slot = trial_slot
	st.confirmed_digest = pkg.artifact_digest
	st.trial_slot = .unset
	st.has_trial = false
	st.outcome = .confirmed
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
	}
	return build_status_locked(mut st)
}

fn precheck_rollback_state_locked(mut st FirmwareManagerState, ticket updates.RollbackTicket) ! {
	if st.updater_cfg.version_policy.rollback_mode != .signed_rollback_ticket {
		return errors.new_literal(err_rollback_rejected, .conflict, 'firmware rollback forbidden by policy')
	}
	cur_ver := st.updater.current_version()
	cur_epoch := st.updater.current_epoch()
	if ticket.updater_id != st.updater_cfg.updater_id || ticket.from_version != cur_ver
		|| ticket.from_epoch != cur_epoch
		|| ticket.target_epoch < st.updater_cfg.version_policy.min_security_epoch {
		return errors.new_literal(err_rollback_rejected, .conflict, 'rollback ticket does not match active release')
	}
	if st.has_prev_known {
		if !st.has_prev || ticket.target_version != st.prev_version
			|| ticket.target_epoch != st.prev_epoch
			|| (st.prev_digest.is_valid() && !ticket.target_digest.equal(st.prev_digest)) {
			return errors.new_literal(err_rollback_rejected, .conflict, 'rollback ticket does not match previous slot')
		}
	}
	for tid in st.consumed_tickets {
		if tid == ticket.ticket_id {
			return errors.new_literal(err_rollback_rejected, .conflict, 'rollback ticket already consumed')
		}
	}
	if ticket.key_id != st.updater_cfg.trusted_key_id {
		return errors.new_literal(err_signature_invalid, .conflict, 'rollback ticket key_id mismatch')
	}
}

// rollback verifies ticket authorization/signature/expiry and fallback slot readiness BEFORE
// activating the fallback bootloader slot, then consumes the single-use signed RollbackTicket
// through Updater.rollback and confirms the fallback slot. Any post-activation failure enters
// .recovery_required. Note: BootloaderProviderRef callbacks may re-enter read-only manager
// methods; UpdaterConfig.clock / sig_provider callbacks must not re-enter FirmwareManager
// because security.updates.Updater holds its own internal mutex during verification.
pub fn (mut m FirmwareManager) rollback(mut ctx bctx.Context, ticket updates.RollbackTicket) !UpdateStatus {
	mut st := check_manager_open(m)!
	check_ctx(ctx)!
	ticket.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid rollback ticket')
	}

	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
	}
	if st.in_progress {
		st.mtx.unlock()
		return errors.new_literal(err_recovery_required, .conflict, 'firmware operation already in progress')
	}
	precheck_rollback_state_locked(mut st, ticket) or {
		st.mtx.unlock()
		return err
	}
	boot := st.boot
	confirmed_slot := st.confirmed_slot
	clk := st.updater_cfg.clock
	sig_prov := st.sig_provider
	mut pub_key := clone_bytes(st.trusted_pub_key)
	st.in_progress = true
	st.mtx.unlock()
	defer {
		unsafe { pub_key.free() }
		st.clear_in_progress()
	}

	now_ts := clk.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'firmware updater clock failed')
	}
	if now_ts.unix_seconds() >= ticket.expires_at_unix {
		return errors.new_literal(err_expired, .conflict, 'rollback ticket expired')
	}
	mut tpay := ticket.canonical_payload() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid rollback ticket payload')
	}
	defer {
		unsafe { tpay.free() }
	}
	sig_prov.verify(pub_key, tpay, ticket.signature) or {
		errors.destroy_error(err)
		return errors.new_literal(err_signature_invalid, .conflict, 'rollback ticket signature invalid')
	}

	sa, sb := read_validated_partitions(boot)!
	fallback_slot := if confirmed_slot == .slot_a {
		PartitionSlot.slot_b
	} else {
		PartitionSlot.slot_a
	}
	fallback_part := if fallback_slot == .slot_a { sa } else { sb }
	if fallback_part.state == .unset || fallback_part.state == .corrupt
		|| fallback_part.version != ticket.target_version
		|| fallback_part.security_epoch != ticket.target_epoch
		|| !fallback_part.digest.equal(ticket.target_digest) {
		return errors.new_literal(err_rollback_rejected, .conflict, 'fallback partition does not match rollback ticket')
	}

	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
	}
	st.mtx.unlock()

	boot.activate_fn(boot.self, mut ctx, fallback_slot) or {
		errors.destroy_error(err)
		st.mtx.lock()
		st.outcome = .recovery_required
		st.mtx.unlock()
		return errors.new_literal(err_provider_failed, .unavailable, 'bootloader activate fallback failed')
	}

	st.mtx.lock()
	if st.closed {
		st.outcome = .recovery_required
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
	}
	st.updater.rollback(mut ctx, ticket) or {
		// Bootloader already activated fallback_slot; enter recovery_required so recover() reconciles it.
		st.outcome = .recovery_required
		st.mtx.unlock()
		return map_updater_error(err)
	}
	st.consumed_tickets << clone_str(ticket.ticket_id)
	st.confirmed_digest = ticket.target_digest
	st.has_prev_known = true
	st.has_prev = false
	st.prev_version = updates.SemVer{}
	st.prev_epoch = 0
	st.prev_digest = inspect.Digest{}
	st.mtx.unlock()

	boot.confirm_fn(boot.self, fallback_slot) or {
		errors.destroy_error(err)
		st.mtx.lock()
		st.outcome = .recovery_required
		st.mtx.unlock()
		return errors.new_literal(err_provider_failed, .unavailable, 'bootloader confirm fallback failed')
	}
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	st.confirmed_slot = fallback_slot
	st.active_slot = fallback_slot
	st.confirmed_digest = ticket.target_digest
	st.trial_slot = .unset
	st.has_trial = false
	st.rollback_count++
	st.outcome = .rolled_back
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
	}
	return build_status_locked(mut st)
}

// recover reconciles an interrupted update, failed trial boot, or bootloader/journal mismatch
// by running Updater.recover() and aligning the bootloader to the single partition matching
// the durably committed release. Fails closed with err_recovery_required if neither partition
// matches the committed release.
pub fn (mut m FirmwareManager) recover() !UpdateStatus {
	mut st := check_manager_open(m)!
	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
	}
	if st.in_progress {
		st.mtx.unlock()
		return errors.new_literal(err_recovery_required, .conflict, 'firmware operation already in progress')
	}
	rep := st.updater.recover() or {
		st.mtx.unlock()
		return map_updater_error(err)
	}
	boot := st.boot
	cur_ver := st.updater.current_version()
	cur_epoch := st.updater.current_epoch()
	up_state := st.updater.state()
	cur_digest := st.confirmed_digest
	confirmed_slot := st.confirmed_slot
	trial_slot := st.trial_slot
	has_trial := st.has_trial
	prev_outcome := st.outcome
	st.in_progress = true
	st.mtx.unlock()
	defer {
		st.clear_in_progress()
	}

	sa, sb := read_validated_partitions(boot)!
	a_match := slot_matches_committed(sa, cur_ver, cur_epoch, cur_digest)
	b_match := slot_matches_committed(sb, cur_ver, cur_epoch, cur_digest)
	if !a_match && !b_match {
		st.mtx.lock()
		st.outcome = .recovery_required
		st.mtx.unlock()
		return errors.new_literal(err_recovery_required, .conflict, 'no partition matches committed firmware release')
	}
	mut target_slot := confirmed_slot
	if a_match && b_match {
		target_slot = if sb.state == .active_confirmed && sa.state != .active_confirmed {
			PartitionSlot.slot_b
		} else {
			PartitionSlot.slot_a
		}
	} else if a_match {
		target_slot = .slot_a
	} else {
		target_slot = .slot_b
	}

	target_part := if target_slot == .slot_a { sa } else { sb }
	other_part := if target_slot == .slot_a { sb } else { sa }
	already_reconciled := target_part.state == .active_confirmed
		&& other_part.state != .active_confirmed && other_part.state != .pending_trial
		&& other_part.state != .staged && !has_trial && !rep.fallback_triggered

	if !already_reconciled {
		is_rollback := rep.fallback_triggered || up_state == .rolled_back
			|| (has_trial && target_slot != trial_slot) || (target_part.state != .pending_trial
			&& (other_part.state == .pending_trial || other_part.state == .staged))
		boot.activate_fn(boot.self, mut st.bg_ctx, target_slot) or {
			errors.destroy_error(err)
			st.mtx.lock()
			st.outcome = .recovery_required
			st.mtx.unlock()
			return errors.new_literal(err_provider_failed, .unavailable, 'bootloader activate during recovery failed')
		}
		boot.confirm_fn(boot.self, target_slot) or {
			errors.destroy_error(err)
			st.mtx.lock()
			st.outcome = .recovery_required
			st.mtx.unlock()
			return errors.new_literal(err_provider_failed, .unavailable, 'bootloader confirm during recovery failed')
		}
		st.mtx.lock()
		defer {
			st.mtx.unlock()
		}
		if st.closed {
			return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
		}
		st.active_slot = target_slot
		st.confirmed_slot = target_slot
		st.confirmed_digest = target_part.digest
		st.trial_slot = .unset
		st.has_trial = false
		if is_rollback {
			st.rollback_count++
			st.outcome = .rolled_back
		} else {
			st.outcome = .confirmed
		}
		return build_status_locked(mut st)
	}

	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'firmware manager is closed')
	}
	st.active_slot = target_slot
	st.confirmed_slot = target_slot
	st.confirmed_digest = target_part.digest
	st.trial_slot = .unset
	st.has_trial = false
	if prev_outcome != .rolled_back {
		st.outcome = .idle
	}
	return build_status_locked(mut st)
}

// close synchronizes and marks m closed idempotently.
pub fn (mut m FirmwareManager) close() ! {
	mut st := check_manager_open(m)!
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return
	}
	st.closed = true
}

// destroy releases owned DeviceId, Updater, and heap state idempotently under -gc none.
pub fn (mut m FirmwareManager) destroy() {
	if m.state == unsafe { nil } {
		return
	}
	mut st := m.state
	m.state = unsafe { nil }
	st.mtx.lock()
	st.closed = true
	st.updater.destroy()
	st.dev_id.destroy()
	st.bg_ctx.destroy()
	if st.target_board.len > 0 {
		unsafe { st.target_board.free() }
	}
	st.target_board = ''
	if st.updater_cfg.updater_id.len > 0 {
		unsafe { st.updater_cfg.updater_id.free() }
	}
	if st.updater_cfg.trusted_key_id.len > 0 {
		unsafe { st.updater_cfg.trusted_key_id.free() }
	}
	if st.consumed_tickets.cap > 0 {
		unsafe { st.consumed_tickets.free() }
	}
	st.consumed_tickets = []string{}
	if st.trusted_pub_key.cap > 0 {
		unsafe { st.trusted_pub_key.free() }
	}
	st.trusted_pub_key = []u8{}
	st.mtx.unlock()
	st.mtx.destroy()
	unsafe { free(st) }
}
