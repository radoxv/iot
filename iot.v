// Module iot implements the V6 `iot.device` surface: tenant-scoped
// authenticated device identity derived exclusively from verified
// security.identity.Identity or security.attestation.AttestationResult
// (never forged from raw strings), versioned capability and firmware profiles,
// clock-domain freshness-checked DeviceStatus, and the composed Device aggregate.
// Layer 0: root module of radoxv/iot.
module iot

import base.clock
import base.errors
import observations.provenance
import observations.quality
import security.attestation
import security.identity
import security.primitives
import security.updates
import time

// version is the current library release version matching v.mod.
pub const version = '0.3.2'

// persisted_monotonic_domain_mask reserves the top two bits (62..63) of
// external_device clock IDs when rehydrating process-local monotonic SampleTime
// domains across restarts:
// - monotonic_local rehydrates into persisted_monotonic_local_clock_id (1 << 62)
// - monotonic_manual(d) rehydrates into persisted_monotonic_manual_prefix | (d & ((1 << 62) - 1))
// Callers mixing monotonic and external_device samples in the same store should
// keep hardware clock IDs below 1 << 62 to avoid post-restart domain aliasing;
// hardware clock IDs with bits 62..63 set (and re-persisted rehydrated monotonic
// samples) are encoded under canonical versioned domain tag 5 so every valid
// SampleTime survives close/reopen and re-persistence without err_corrupt.
pub const persisted_monotonic_domain_mask = u64(3) << 62
pub const persisted_monotonic_local_clock_id = u64(1) << 62
pub const persisted_monotonic_manual_prefix = u64(1) << 63

const persisted_dom_external_high_v2 = u8(5)

// Local stable error codes for root module iot (140000..140099).
pub const err_invalid_config = 140001
pub const err_uninitialized = 140002
pub const err_invalid_input = 140003
pub const err_unauthenticated_identity = 140004
pub const err_tenant_mismatch = 140005
pub const err_limit_exceeded = 140006
pub const err_clock_domain_mismatch = 140007
pub const err_buffer_too_small = 140009
pub const err_conflict = 140010

// discovery_is_authenticated reports whether discovery hints authenticate device identity (always false).
pub fn discovery_is_authenticated() bool {
	return false
}

// IdentityTrust distinguishes unverified discovery hints from verified device identities.
// Zero value .unset fails closed.
pub enum IdentityTrust {
	unset
	unverified_discovery_hint
	authenticated_credential
	attested_hardware
}

// ConnectivityState classifies observed reachability of a device.
// Zero value .unset fails closed.
pub enum ConnectivityState {
	unset
	online
	degraded
	offline
	unknown
}

// DeviceId is a tenant-scoped device identifier whose IdentityTrust is derived
// exclusively from its constructor (never caller-forged on authenticated paths).
// Single owner; call destroy() idempotently under -gc none.
pub struct DeviceId {
	tenant_val  string
	key_val     string
	issuer_val  string
	trust_val   IdentityTrust
	initialized bool
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn is_canonical_iot_id(s string) bool {
	if s == '' || s.len > 128 {
		return false
	}
	for i := 0; i < s.len; i++ {
		b := s[i]
		ok := (b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`) || (b >= `0` && b <= `9`)
			|| b == `.` || b == `_` || b == `:` || b == `-`
		if !ok {
			return false
		}
		if b == `.` && i + 1 < s.len && s[i + 1] == `.` {
			return false
		}
	}
	return true
}

fn is_valid_issuer(s string) bool {
	if s == '' || s.len > 256 {
		return false
	}
	for i := 0; i < s.len; i++ {
		b := s[i]
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

// new_discovery_hint constructs an unverified discovery-hint DeviceId (.unverified_discovery_hint).
// Discovery hints can never satisfy require_authenticated() or construct a Device.
pub fn new_discovery_hint(tenant_id string, device_key string, issuer string) !DeviceId {
	if !is_canonical_iot_id(tenant_id) || !is_canonical_iot_id(device_key)
		|| !is_valid_issuer(issuer) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid discovery hint identifier')
	}
	return DeviceId{
		tenant_val:  clone_str(tenant_id)
		key_val:     clone_str(device_key)
		issuer_val:  clone_str(issuer)
		trust_val:   .unverified_discovery_hint
		initialized: true
	}
}

// device_id_from_identity derives an .authenticated_credential DeviceId strictly from a verified security.identity.Identity.
pub fn device_id_from_identity(id &identity.Identity) !DeviceId {
	if !id.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized identity')
	}
	t := id.tenant_id()
	k := id.subject()
	iss := id.issuer()
	if !is_canonical_iot_id(t) || !is_canonical_iot_id(k) || !is_valid_issuer(iss) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid canonical identity fields')
	}
	return DeviceId{
		tenant_val:  clone_str(t)
		key_val:     clone_str(k)
		issuer_val:  clone_str(iss)
		trust_val:   .authenticated_credential
		initialized: true
	}
}

// device_id_from_attestation derives an .attested_hardware DeviceId from a verified
// security.identity.Identity paired with a trusted security.attestation.AttestationResult.
// Callers must bind AttestationEvidence.nonce to the device identity/session before appraisal.
pub fn device_id_from_attestation(id &identity.Identity, att &attestation.AttestationResult) !DeviceId {
	if !id.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized identity')
	}
	att.require_trusted() or {
		errors.destroy_error(err)
		return errors.new_literal(err_unauthenticated_identity, .conflict, 'untrusted hardware attestation')
	}
	if att.total_expected <= 0 || att.matched_measurements != att.total_expected {
		return errors.new_literal(err_unauthenticated_identity, .conflict, 'incomplete hardware attestation measurements')
	}
	t := id.tenant_id()
	k := id.subject()
	iss := id.issuer()
	if !is_canonical_iot_id(t) || !is_canonical_iot_id(k) || !is_valid_issuer(iss) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid canonical identity fields')
	}
	return DeviceId{
		tenant_val:  clone_str(t)
		key_val:     clone_str(k)
		issuer_val:  clone_str(iss)
		trust_val:   .attested_hardware
		initialized: true
	}
}

// is_valid reports whether d holds a validated, non-destroyed DeviceId.
pub fn (d &DeviceId) is_valid() bool {
	return d.initialized
}

// is_authenticated reports whether d carries .authenticated_credential or .attested_hardware trust.
pub fn (d &DeviceId) is_authenticated() bool {
	return d.initialized
		&& (d.trust_val == .authenticated_credential || d.trust_val == .attested_hardware)
}

// require_authenticated fails closed if d is uninitialized or an unverified discovery hint.
pub fn (d &DeviceId) require_authenticated() ! {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized device id')
	}
	if !d.is_authenticated() {
		return errors.new_literal(err_unauthenticated_identity, .conflict, 'unauthenticated device identity')
	}
}

// require_tenant fails closed if d is uninitialized or does not belong to tenant_id.
pub fn (d &DeviceId) require_tenant(tenant_id string) ! {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized device id')
	}
	if tenant_id == '' || d.tenant_val != tenant_id {
		return errors.new_literal(err_tenant_mismatch, .conflict, 'device tenant mismatch')
	}
}

// tenant_id returns a borrowed view of d's tenant identifier.
pub fn (d &DeviceId) tenant_id() string {
	return d.tenant_val
}

// device_key returns a borrowed view of d's tenant-scoped device key.
pub fn (d &DeviceId) device_key() string {
	return d.key_val
}

// issuer returns a borrowed view of d's identity issuer string.
pub fn (d &DeviceId) issuer() string {
	return d.issuer_val
}

// trust returns d's derived IdentityTrust classification.
pub fn (d &DeviceId) trust() IdentityTrust {
	return d.trust_val
}

// equals reports whether two valid DeviceIds share identical tenant, key, issuer, and trust.
pub fn (d &DeviceId) equals(other &DeviceId) bool {
	return d.initialized && other.initialized && d.tenant_val == other.tenant_val
		&& d.key_val == other.key_val && d.issuer_val == other.issuer_val
		&& d.trust_val == other.trust_val
}

// same_device reports whether two valid DeviceIds identify the same (tenant_id, device_key).
pub fn (d &DeviceId) same_device(other &DeviceId) bool {
	return d.initialized && other.initialized && d.tenant_val == other.tenant_val
		&& d.key_val == other.key_val
}

// format_canonical_into writes `<tenant_id>/<device_key>` into dst without mutating dst on error.
pub fn (d &DeviceId) format_canonical_into(mut dst []u8) !int {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized device id')
	}
	need := d.tenant_val.len + 1 + d.key_val.len
	if dst.len < need {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small')
	}
	mut idx := 0
	for i := 0; i < d.tenant_val.len; i++ {
		dst[idx] = d.tenant_val[i]
		idx++
	}
	dst[idx] = u8(`/`)
	idx++
	for i := 0; i < d.key_val.len; i++ {
		dst[idx] = d.key_val[i]
		idx++
	}
	return need
}

// clone returns an independent owned copy of d.
pub fn (d &DeviceId) clone() DeviceId {
	if !d.initialized {
		return DeviceId{}
	}
	return DeviceId{
		tenant_val:  clone_str(d.tenant_val)
		key_val:     clone_str(d.key_val)
		issuer_val:  clone_str(d.issuer_val)
		trust_val:   d.trust_val
		initialized: true
	}
}

// destroy releases owned strings idempotently under -gc none.
pub fn (mut d DeviceId) destroy() {
	if !d.initialized {
		d = DeviceId{}
		return
	}
	if d.tenant_val.len > 0 {
		unsafe { d.tenant_val.free() }
	}
	if d.key_val.len > 0 {
		unsafe { d.key_val.free() }
	}
	if d.issuer_val.len > 0 {
		unsafe { d.issuer_val.free() }
	}
	d = DeviceId{}
}

// FirmwareVersion is a 0-heap firmware version composing security.updates.SemVer
// with a distinct monotonic anti-rollback security_epoch.
pub struct FirmwareVersion {
pub:
	semver         updates.SemVer
	security_epoch u64
}

// validate rejects zero SemVer 0.0.0 or zero security_epoch fail-closed.
pub fn (v FirmwareVersion) validate() ! {
	v.semver.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid firmware semver')
	}
	if v.security_epoch == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'firmware security_epoch must be positive')
	}
}

// compare_semver orders two FirmwareVersions strictly by semantic version (not anti-rollback authority).
pub fn (v FirmwareVersion) compare_semver(other FirmwareVersion) int {
	return v.semver.compare(other.semver)
}

// compare_security_epoch orders two FirmwareVersions strictly by anti-rollback security_epoch,
// breaking ties by SemVer so a lower epoch never outranks a higher epoch.
pub fn (v FirmwareVersion) compare_security_epoch(other FirmwareVersion) int {
	if v.security_epoch != other.security_epoch {
		return if v.security_epoch < other.security_epoch { -1 } else { 1 }
	}
	return v.semver.compare(other.semver)
}

// CapabilitySpec declares a named, versioned device capability.
pub struct CapabilitySpec {
pub:
	name  string
	major u16
	minor u16
}

// validate rejects empty/unsafe capability names or zero version 0.0 fail-closed.
pub fn (c CapabilitySpec) validate() ! {
	if !is_canonical_iot_id(c.name) || (c.major == 0 && c.minor == 0) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid capability spec')
	}
}

// DeviceProfileConfig configures a versioned DeviceProfile with explicit capability bounds.
pub struct DeviceProfileConfig {
pub:
	profile_version  u32
	model            string
	hardware_rev     string
	firmware         FirmwareVersion
	capabilities     []CapabilitySpec
	max_capabilities int
}

// validate verifies non-zero profile_version, model, hardware_rev, firmware, and capability bounds (<= 1024).
pub fn (c DeviceProfileConfig) validate() ! {
	if c.profile_version == 0 || !is_canonical_iot_id(c.model)
		|| !is_canonical_iot_id(c.hardware_rev) || c.max_capabilities <= 0
		|| c.max_capabilities > 1024 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid device profile config')
	}
	if c.capabilities.len > c.max_capabilities {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'capabilities exceed max_capabilities')
	}
	c.firmware.validate()!
	for cap in c.capabilities {
		cap.validate()!
	}
}

// DeviceProfile stores immutable versioned hardware, firmware, and capability declarations.
// Single owner; call destroy() idempotently under -gc none.
pub struct DeviceProfile {
	version_val  u32
	model_val    string
	hw_rev_val   string
	fw_val       FirmwareVersion
	caps         []CapabilitySpec
	max_caps_val int
	initialized  bool
}

// new_device_profile constructs a validated, canonically ordered DeviceProfile.
pub fn new_device_profile(cfg DeviceProfileConfig) !DeviceProfile {
	cfg.validate()!
	for i := 0; i < cfg.capabilities.len; i++ {
		for j := i + 1; j < cfg.capabilities.len; j++ {
			if cfg.capabilities[i].name == cfg.capabilities[j].name {
				return errors.new_literal(err_conflict, .conflict, 'duplicate capability name')
			}
		}
	}
	mut caps := []CapabilitySpec{cap: cfg.capabilities.len}
	unsafe { caps.flags.set(.noslices) }
	for cap in cfg.capabilities {
		caps << CapabilitySpec{
			name:  clone_str(cap.name)
			major: cap.major
			minor: cap.minor
		}
	}
	for i := 1; i < caps.len; i++ {
		key := caps[i]
		mut j := i - 1
		for j >= 0 && caps[j].name > key.name {
			caps[j + 1] = caps[j]
			j--
		}
		caps[j + 1] = key
	}
	return DeviceProfile{
		version_val:  cfg.profile_version
		model_val:    clone_str(cfg.model)
		hw_rev_val:   clone_str(cfg.hardware_rev)
		fw_val:       cfg.firmware
		caps:         caps
		max_caps_val: cfg.max_capabilities
		initialized:  true
	}
}

// is_valid reports whether p is initialized and not destroyed.
pub fn (p &DeviceProfile) is_valid() bool {
	return p.initialized
}

// profile_version returns the monotonic profile schema/revision number.
pub fn (p &DeviceProfile) profile_version() u32 {
	return p.version_val
}

// model returns a borrowed view of the device model identifier.
pub fn (p &DeviceProfile) model() string {
	return p.model_val
}

// hardware_rev returns a borrowed view of the hardware revision identifier.
pub fn (p &DeviceProfile) hardware_rev() string {
	return p.hw_rev_val
}

// firmware returns the declared FirmwareVersion of p.
pub fn (p &DeviceProfile) firmware() FirmwareVersion {
	return p.fw_val
}

// capability_count returns the number of declared capabilities.
pub fn (p &DeviceProfile) capability_count() int {
	return p.caps.len
}

// capability_at returns a borrowed view of the capability at index, or none if out of range.
pub fn (p &DeviceProfile) capability_at(index int) ?CapabilitySpec {
	if !p.initialized || index < 0 || index >= p.caps.len {
		return none
	}
	return p.caps[index]
}

// has_capability reports whether p declares name with major version >= min_major.
pub fn (p &DeviceProfile) has_capability(name string, min_major u16) bool {
	if !p.initialized || name == '' {
		return false
	}
	mut lo := 0
	mut hi := p.caps.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		if p.caps[mid].name == name {
			return p.caps[mid].major >= min_major
		}
		if p.caps[mid].name < name {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return false
}

// clone returns an independent owned copy of p.
pub fn (p &DeviceProfile) clone() DeviceProfile {
	if !p.initialized {
		return DeviceProfile{}
	}
	mut caps := []CapabilitySpec{cap: p.caps.len}
	unsafe { caps.flags.set(.noslices) }
	for cap in p.caps {
		caps << CapabilitySpec{
			name:  clone_str(cap.name)
			major: cap.major
			minor: cap.minor
		}
	}
	return DeviceProfile{
		version_val:  p.version_val
		model_val:    clone_str(p.model_val)
		hw_rev_val:   clone_str(p.hw_rev_val)
		fw_val:       p.fw_val
		caps:         caps
		max_caps_val: p.max_caps_val
		initialized:  true
	}
}

// destroy releases owned strings and capability entries idempotently under -gc none.
pub fn (mut p DeviceProfile) destroy() {
	if !p.initialized {
		p = DeviceProfile{}
		return
	}
	for mut cap in p.caps {
		if cap.name.len > 0 {
			unsafe { cap.name.free() }
		}
	}
	if p.caps.cap > 0 {
		unsafe { p.caps.free() }
	}
	if p.model_val.len > 0 {
		unsafe { p.model_val.free() }
	}
	if p.hw_rev_val.len > 0 {
		unsafe { p.hw_rev_val.free() }
	}
	p = DeviceProfile{}
}

// DeviceStatusConfig configures a freshness-bounded DeviceStatus observation.
pub struct DeviceStatusConfig {
pub:
	connectivity    ConnectivityState
	quality         quality.Quality
	observed_at     provenance.SampleTime
	max_age         time.Duration
	status_revision u64
}

// validate verifies non-unset connectivity, valid Quality and SampleTime, positive max_age, and non-zero revision.
pub fn (c DeviceStatusConfig) validate() ! {
	if c.connectivity == .unset || !c.quality.is_valid() || !c.observed_at.is_valid()
		|| c.max_age <= 0 || c.status_revision == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid device status config')
	}
}

// DeviceStatus is a 0-heap freshness-bounded health and connectivity observation.
pub struct DeviceStatus {
	conn_val    ConnectivityState
	qual_val    quality.Quality
	obs_at      provenance.SampleTime
	max_age_val time.Duration
	rev_val     u64
	initialized bool
}

// new_device_status constructs a validated DeviceStatus value.
pub fn new_device_status(cfg DeviceStatusConfig) !DeviceStatus {
	cfg.validate()!
	return DeviceStatus{
		conn_val:    cfg.connectivity
		qual_val:    cfg.quality
		obs_at:      cfg.observed_at
		max_age_val: cfg.max_age
		rev_val:     cfg.status_revision
		initialized: true
	}
}

// is_valid reports whether s holds a validated DeviceStatus.
pub fn (s DeviceStatus) is_valid() bool {
	return s.initialized
}

// connectivity returns the recorded ConnectivityState.
pub fn (s DeviceStatus) connectivity() ConnectivityState {
	return s.conn_val
}

// quality returns the recorded observations.quality.Quality.
pub fn (s DeviceStatus) quality() quality.Quality {
	return s.qual_val
}

// observed_at returns the SampleTime at which s was observed.
pub fn (s DeviceStatus) observed_at() provenance.SampleTime {
	return s.obs_at
}

// max_age returns the freshness window duration of s.
pub fn (s DeviceStatus) max_age() time.Duration {
	return s.max_age_val
}

// status_revision returns the monotonic status revision counter.
pub fn (s DeviceStatus) status_revision() u64 {
	return s.rev_val
}

// is_fresh_at checks whether s is within max_age at now in the same clock domain.
pub fn (s DeviceStatus) is_fresh_at(now provenance.SampleTime) !bool {
	if !s.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized device status')
	}
	if !now.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid evaluation timestamp')
	}
	if !s.obs_at.same_domain(now) {
		return errors.new_literal(err_clock_domain_mismatch, .invalid_input, 'clock domain mismatch')
	}
	age := s.obs_at.age_at(now) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'observed_at is in the future or overflows')
	}
	return age <= s.max_age_val
}

// evaluate_at evaluates freshness at now, transitioning expired nominal/uncertain statuses
// to .stale(.expired) and .unknown connectivity without upgrading .unknown or .bad qualities.
pub fn (s DeviceStatus) evaluate_at(now provenance.SampleTime) !DeviceStatus {
	fresh := s.is_fresh_at(now)!
	if fresh {
		return s
	}
	eval_q := s.qual_val.mark_stale(.expired)!
	return DeviceStatus{
		conn_val:    .unknown
		qual_val:    eval_q
		obs_at:      s.obs_at
		max_age_val: s.max_age_val
		rev_val:     s.rev_val
		initialized: true
	}
}

// Device composes an authenticated DeviceId, versioned DeviceProfile, and latest DeviceStatus.
// Single owner; call destroy() idempotently under -gc none.
pub struct Device {
mut:
	id_val      DeviceId
	prof_val    DeviceProfile
	stat_val    DeviceStatus
	initialized bool
}

// new_device constructs a Device after requiring id.require_authenticated() and valid profile/status.
pub fn new_device(id &DeviceId, profile &DeviceProfile, status DeviceStatus) !Device {
	id.require_authenticated()!
	if !profile.is_valid() || !status.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid profile or status')
	}
	mut ok := false
	mut id_copy := id.clone()
	mut prof_copy := profile.clone()
	defer {
		if !ok {
			id_copy.destroy()
			prof_copy.destroy()
		}
	}
	ok = true
	return Device{
		id_val:      id_copy
		prof_val:    prof_copy
		stat_val:    status
		initialized: true
	}
}

// is_valid reports whether d is initialized and not destroyed.
pub fn (d &Device) is_valid() bool {
	return d.initialized
}

// id_clone returns an independent owned copy of d's DeviceId.
pub fn (d &Device) id_clone() !DeviceId {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized device')
	}
	return d.id_val.clone()
}

// profile returns an independent owned copy of d's DeviceProfile.
pub fn (d &Device) profile() !DeviceProfile {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized device')
	}
	return d.prof_val.clone()
}

// status returns d's latest recorded DeviceStatus.
pub fn (d &Device) status() !DeviceStatus {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized device')
	}
	return d.stat_val
}

// evaluate_status_at evaluates d's latest status freshness at now in the same clock domain.
pub fn (d &Device) evaluate_status_at(now provenance.SampleTime) !DeviceStatus {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized device')
	}
	return d.stat_val.evaluate_at(now)
}

// update_profile replaces d's profile only when profile.profile_version() > current version.
// Fails atomically without mutating d on rejection.
pub fn (mut d Device) update_profile(profile &DeviceProfile) ! {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized device')
	}
	if !profile.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device profile')
	}
	if profile.profile_version() <= d.prof_val.profile_version() {
		return errors.new_literal(err_conflict, .conflict, 'profile_version must be strictly increasing')
	}
	new_prof := profile.clone()
	d.prof_val.destroy()
	d.prof_val = new_prof
}

// update_status replaces d's status only when status.status_revision() > current revision.
// Fails atomically without mutating d on rejection.
pub fn (mut d Device) update_status(status DeviceStatus) ! {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized device')
	}
	if !status.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device status')
	}
	if status.status_revision() <= d.stat_val.status_revision() {
		return errors.new_literal(err_conflict, .conflict, 'status_revision must be strictly increasing')
	}
	d.stat_val = status
}

// destroy releases owned DeviceId and DeviceProfile idempotently under -gc none.
pub fn (mut d Device) destroy() {
	d.id_val.destroy()
	d.prof_val.destroy()
	d = Device{}
}

fn put_u16_le(mut dst []u8, off int, v u16) {
	dst[off] = u8(v & u16(0xff))
	dst[off + 1] = u8((v >> 8) & u16(0xff))
}

fn put_u32_le(mut dst []u8, off int, v u32) {
	dst[off] = u8(v & u32(0xff))
	dst[off + 1] = u8((v >> 8) & u32(0xff))
	dst[off + 2] = u8((v >> 16) & u32(0xff))
	dst[off + 3] = u8((v >> 24) & u32(0xff))
}

fn put_u64_le(mut dst []u8, off int, v u64) {
	for i := 0; i < 8; i++ {
		dst[off + i] = u8((v >> u64(i * 8)) & u64(0xff))
	}
}

fn get_u16_le(src []u8, off int) u16 {
	return u16(src[off]) | (u16(src[off + 1]) << 8)
}

fn get_u32_le(src []u8, off int) u32 {
	return u32(src[off]) | (u32(src[off + 1]) << 8) | (u32(src[off + 2]) << 16) | (u32(src[off + 3]) << 24)
}

fn get_u64_le(src []u8, off int) u64 {
	mut v := u64(0)
	for i := 0; i < 8; i++ {
		v |= u64(src[off + i]) << u64(i * 8)
	}
	return v
}

fn put_str_at(mut dst []u8, off int, s string) int {
	put_u16_le(mut dst, off, u16(s.len))
	mut pos := off + 2
	for i := 0; i < s.len; i++ {
		dst[pos] = s[i]
		pos++
	}
	return pos
}

fn decode_owned_str_at(src []u8, off int, max_len int) !(string, int) {
	if off < 0 || src.len - off < 2 {
		return errors.new_literal(err_invalid_input, .corrupt, 'truncated persisted string length')
	}
	n := int(get_u16_le(src, off))
	if n > max_len || src.len - off - 2 < n {
		return errors.new_literal(err_invalid_input, .corrupt, 'invalid persisted string bounds')
	}
	if n == 0 {
		return '', off + 2
	}
	mut buf := []u8{len: n, cap: n}
	unsafe { buf.flags.set(.noslices) }
	for i := 0; i < n; i++ {
		buf[i] = src[off + 2 + i]
	}
	s := buf.bytestr()
	unsafe { buf.free() }
	return s, off + 2 + n
}

fn write_quality_at(q quality.Quality, mut dst []u8, off int) {
	dst[off] = u8(q.status())
	dst[off + 1] = u8(q.reason())
	put_u32_le(mut dst, off + 2, q.flags())
}

// encode_quality_into writes a 6-byte binary representation of q into dst atomically.
pub fn encode_quality_into(q quality.Quality, mut dst []u8) !int {
	if !q.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid quality')
	}
	if dst.len < 6 {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small')
	}
	write_quality_at(q, mut dst, 0)
	return 6
}

// decode_quality decodes a 6-byte binary Quality encoded by encode_quality_into.
pub fn decode_quality(src []u8) !(quality.Quality, int) {
	if src.len < 6 {
		return errors.new_literal(err_invalid_input, .corrupt, 'truncated persisted quality')
	}
	st := match src[0] {
		1 { quality.Status.valid }
		2 { quality.Status.uncertain }
		3 { quality.Status.stale }
		4 { quality.Status.unknown }
		5 { quality.Status.bad }
		else { quality.Status.unset }
	}
	rsn := match src[1] {
		1 { quality.Reason.ok }
		2 { quality.Reason.no_data }
		3 { quality.Reason.expired }
		4 { quality.Reason.sensor_fault }
		5 { quality.Reason.out_of_range }
		6 { quality.Reason.saturated }
		7 { quality.Reason.uncalibrated }
		8 { quality.Reason.comm_loss }
		9 { quality.Reason.clock_skew }
		10 { quality.Reason.substituted }
		11 { quality.Reason.insufficient_samples }
		12 { quality.Reason.model_diverged }
		else { quality.Reason.unset }
	}
	flags := get_u32_le(src, 2)
	q := quality.new_quality(st, rsn, flags) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .corrupt, 'corrupt persisted quality')
	}
	return q, 6
}

fn write_sample_time_at(st provenance.SampleTime, mut dst []u8, off int) {
	dom := st.domain()
	dom_id := st.domain_id()
	if dom == .external_device && (dom_id & persisted_monotonic_domain_mask) != 0 {
		dst[off] = persisted_dom_external_high_v2
	} else {
		dst[off] = u8(dom)
	}
	put_u64_le(mut dst, off + 1, dom_id)
	mono := st.monotonic_ns() or { u64(0) }
	put_u64_le(mut dst, off + 9, mono)
	if w := st.wall() {
		dst[off + 17] = u8(1)
		put_u64_le(mut dst, off + 18, u64(w.unix_seconds()))
		put_u32_le(mut dst, off + 26, u32(w.nanoseconds()))
		put_u32_le(mut dst, off + 30, u32(w.offset_minutes()))
		dst[off + 34] = u8(w.offset_kind())
		dst[off + 35] = u8(w.source())
	} else {
		dst[off + 17] = u8(0)
		for i := 18; i < 36; i++ {
			dst[off + i] = 0
		}
	}
}

// encode_sample_time_into writes a 36-byte binary representation of st into dst atomically.
// Low-bit external_device clock IDs ((dom_id & persisted_monotonic_domain_mask) == 0) use v1
// domain tag 4; high-bit external_device clock IDs (including re-persisted rehydrated monotonic
// domains) use canonical v2 domain tag 5 so every valid SampleTime round-trips and re-persists.
pub fn encode_sample_time_into(st provenance.SampleTime, mut dst []u8) !int {
	if !st.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid sample time')
	}
	if dst.len < 36 {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small')
	}
	write_sample_time_at(st, mut dst, 0)
	return 36
}

// decode_sample_time decodes a 36-byte SampleTime from trusted local storage.
// Process-local monotonic domains rehydrate into external_device with a stable
// non-zero high-bit clock_id (persisted_monotonic_local_clock_id or
// persisted_monotonic_manual_prefix | low62) so cross-restart ordering stays explicit;
// re-persisting those timestamps uses canonical v2 domain tag 5 and decodes cleanly.
pub fn decode_sample_time(src []u8) !(provenance.SampleTime, int) {
	if src.len < 36 {
		return errors.new_literal(err_invalid_input, .corrupt, 'truncated persisted sample time')
	}
	dom_code := src[0]
	dom_id := get_u64_le(src, 1)
	mono := get_u64_le(src, 9)
	if src[17] != u8(0) && src[17] != u8(1) {
		return errors.new_literal(err_invalid_input, .corrupt, 'invalid persisted wall presence flag')
	}
	has_wall := src[17] == u8(1)
	mut wall_ts := clock.Timestamp{}
	if has_wall {
		sec := i64(get_u64_le(src, 18))
		ns := int(get_u32_le(src, 26))
		off_min := int(i32(get_u32_le(src, 30)))
		okind := match src[34] {
			0 { clock.OffsetKind.utc_z }
			1 { clock.OffsetKind.fixed_offset }
			2 { clock.OffsetKind.unknown_local }
			else {
				return errors.new_literal(err_invalid_input, .corrupt, 'invalid persisted offset kind')
			}
		}
		tsrc := match src[35] {
			1 { clock.TimeSource.system_utc }
			2 { clock.TimeSource.system_local }
			3 { clock.TimeSource.manual }
			else { clock.TimeSource.unset }
		}
		wall_ts = clock.new_timestamp(sec, ns, off_min, okind, 0, tsrc) or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_input, .corrupt, 'corrupt persisted wall timestamp')
		}
	} else {
		for i := 18; i < 36; i++ {
			if src[i] != 0 {
				return errors.new_literal(err_invalid_input, .corrupt, 'non-zero wall bytes when has_wall is clear')
			}
		}
	}
	if dom_code == u8(provenance.ClockDomain.wall_utc) {
		if dom_id != 0 || mono != 0 || !has_wall {
			return errors.new_literal(err_invalid_input, .corrupt, 'wall_utc missing wall timestamp or non-zero domain_id')
		}
		st := provenance.from_wall(wall_ts) or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_input, .corrupt, 'corrupt wall sample time')
		}
		return st, 36
	}
	if dom_code == u8(provenance.ClockDomain.external_device) {
		if dom_id == 0 || (dom_id & persisted_monotonic_domain_mask) != 0 {
			return errors.new_literal(err_invalid_input, .corrupt, 'invalid persisted external device clock_id')
		}
		if has_wall {
			st := provenance.from_device_clock_with_wall(dom_id, mono, wall_ts) or {
				errors.destroy_error(err)
				return errors.new_literal(err_invalid_input, .corrupt, 'corrupt device sample time')
			}
			return st, 36
		}
		st := provenance.from_device_clock(dom_id, mono) or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_input, .corrupt, 'corrupt device sample time')
		}
		return st, 36
	}
	if dom_code == persisted_dom_external_high_v2 {
		if (dom_id & persisted_monotonic_domain_mask) == 0 {
			return errors.new_literal(err_invalid_input, .corrupt, 'non-canonical v2 external device clock_id')
		}
		if has_wall {
			st := provenance.from_device_clock_with_wall(dom_id, mono, wall_ts) or {
				errors.destroy_error(err)
				return errors.new_literal(err_invalid_input, .corrupt, 'corrupt v2 device sample time')
			}
			return st, 36
		}
		st := provenance.from_device_clock(dom_id, mono) or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_input, .corrupt, 'corrupt v2 device sample time')
		}
		return st, 36
	}
	if dom_code == u8(provenance.ClockDomain.monotonic_local) {
		if dom_id != 0 {
			return errors.new_literal(err_invalid_input, .corrupt, 'corrupt monotonic_local domain_id')
		}
		if has_wall {
			st := provenance.from_device_clock_with_wall(persisted_monotonic_local_clock_id,
				mono, wall_ts) or {
				errors.destroy_error(err)
				return errors.new_literal(err_invalid_input, .corrupt, 'corrupt monotonic sample time')
			}
			return st, 36
		}
		st := provenance.from_device_clock(persisted_monotonic_local_clock_id, mono) or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_input, .corrupt, 'corrupt monotonic sample time')
		}
		return st, 36
	}
	if dom_code == u8(provenance.ClockDomain.monotonic_manual) {
		if dom_id == 0 {
			return errors.new_literal(err_invalid_input, .corrupt, 'corrupt monotonic_manual domain_id')
		}
		reserved_id := persisted_monotonic_manual_prefix | (dom_id & ((u64(1) << 62) - 1))
		if has_wall {
			st := provenance.from_device_clock_with_wall(reserved_id, mono, wall_ts) or {
				errors.destroy_error(err)
				return errors.new_literal(err_invalid_input, .corrupt, 'corrupt monotonic sample time')
			}
			return st, 36
		}
		st := provenance.from_device_clock(reserved_id, mono) or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_input, .corrupt, 'corrupt monotonic sample time')
		}
		return st, 36
	}
	return errors.new_literal(err_invalid_input, .corrupt, 'unknown persisted clock domain')
}

const device_id_seal_tag = 'iot.device_id.seal.v1'

fn write_device_id_seal_prefix(mut msg []u8) {
	for i := 0; i < device_id_seal_tag.len; i++ {
		msg[i] = device_id_seal_tag[i]
	}
}

fn compute_device_id_seal_mac(key &primitives.Key, body []u8, for_signing bool, mut tag_dst []u8) ! {
	total := device_id_seal_tag.len + body.len
	mut msg := []u8{len: total, cap: total}
	unsafe { msg.flags.set(.noslices) }
	defer {
		unsafe { msg.free() }
	}
	write_device_id_seal_prefix(mut msg)
	for i := 0; i < body.len; i++ {
		msg[device_id_seal_tag.len + i] = body[i]
	}
	write_device_id_seal_mac(key, msg, for_signing, mut tag_dst)!
}

fn write_device_id_seal_mac(key &primitives.Key, msg []u8, for_signing bool, mut dst []u8) ! {
	_ = primitives.hmac_sha256_with_key_into(key, msg, for_signing, mut dst) or {
		errors.destroy_error(err)
		return errors.new_literal(err_unauthenticated_identity, .conflict, 'invalid device id seal key')
	}
}

// seal_persisted_into serializes d with a domain-separated HMAC-SHA256 authentication tag
// into dst without mutating dst on error. Key must be an active .hmac_sha256 / .hmac_auth Key.
pub fn (d &DeviceId) seal_persisted_into(key &primitives.Key, mut dst []u8) !int {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized device id')
	}
	body_len := 1 + 2 + d.tenant_val.len + 2 + d.key_val.len + 2 + d.issuer_val.len
	need := body_len + primitives.hmac_sha256_bytes
	if dst.len < need {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small')
	}
	prefix_len := device_id_seal_tag.len
	msg_len := prefix_len + body_len
	// vlint:allow(mem-into-direct-alloc): HMAC requires one contiguous domain-prefixed variable-length body; stage it so rejected keys leave dst unchanged.
	mut msg := []u8{len: msg_len, cap: msg_len}
	unsafe { msg.flags.set(.noslices) }
	defer {
		unsafe { msg.free() }
	}
	write_device_id_seal_prefix(mut msg)
	msg[prefix_len] = u8(d.trust_val)
	mut pos := put_str_at(mut msg, prefix_len + 1, d.tenant_val)
	pos = put_str_at(mut msg, pos, d.key_val)
	put_str_at(mut msg, pos, d.issuer_val)
	mut tag := [primitives.hmac_sha256_bytes]u8{}
	mut tag_view := unsafe { (&u8(&tag[0])).vbytes(tag.len) }
	unsafe { tag_view.flags.set(.nogrow | .nofree) }
	write_device_id_seal_mac(key, msg, true, mut tag_view)!
	for i := 0; i < body_len; i++ {
		dst[i] = msg[prefix_len + i]
	}
	for i := 0; i < tag.len; i++ {
		dst[body_len + i] = tag[i]
	}
	return need
}

// unseal_persisted_device_id verifies the HMAC-SHA256 authentication tag using key in constant time
// before rehydrating a persisted DeviceId. Fails closed on missing/wrong key or any byte tamper.
pub fn unseal_persisted_device_id(src []u8, key &primitives.Key) !(DeviceId, int) {
	if src.len < 7 + primitives.hmac_sha256_bytes {
		return errors.new_literal(err_invalid_input, .corrupt, 'truncated sealed device id')
	}
	trust := match src[0] {
		1 { IdentityTrust.unverified_discovery_hint }
		2 { IdentityTrust.authenticated_credential }
		3 { IdentityTrust.attested_hardware }
		else { IdentityTrust.unset }
	}
	if trust == .unset {
		return errors.new_literal(err_invalid_input, .corrupt, 'invalid persisted identity trust')
	}
	mut ok := false
	mut t, p1 := decode_owned_str_at(src, 1, 128)!
	defer {
		if !ok && t.len > 0 {
			unsafe { t.free() }
		}
	}
	mut k, p2 := decode_owned_str_at(src, p1, 128)!
	defer {
		if !ok && k.len > 0 {
			unsafe { k.free() }
		}
	}
	mut iss, p3 := decode_owned_str_at(src, p2, 256)!
	defer {
		if !ok && iss.len > 0 {
			unsafe { iss.free() }
		}
	}
	if src.len - p3 < primitives.hmac_sha256_bytes {
		return errors.new_literal(err_invalid_input, .corrupt, 'truncated device id seal mac')
	}
	mut expected := []u8{len: primitives.hmac_sha256_bytes, cap: primitives.hmac_sha256_bytes}
	unsafe { expected.flags.set(.noslices) }
	defer {
		unsafe { expected.free() }
	}
	compute_device_id_seal_mac(key, src[..p3], false, mut expected)!
	if !primitives.constant_time_equal(src[p3..p3 + primitives.hmac_sha256_bytes], expected) {
		return errors.new_literal(err_unauthenticated_identity, .corrupt, 'device id seal authentication failed')
	}
	if !is_canonical_iot_id(t) || !is_canonical_iot_id(k) || !is_valid_issuer(iss) {
		return errors.new_literal(err_invalid_input, .corrupt, 'corrupt persisted device id fields')
	}
	ok = true
	return DeviceId{
		tenant_val:  t
		key_val:     k
		issuer_val:  iss
		trust_val:   trust
		initialized: true
	}, p3 + primitives.hmac_sha256_bytes
}

// encode_persisted_into serializes p for trusted local storage replay without mutating dst on error.
pub fn (p &DeviceProfile) encode_persisted_into(mut dst []u8) !int {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized device profile')
	}
	mut need := 4 + 2 + p.model_val.len + 2 + p.hw_rev_val.len + 12 + 8 + 4 + 2
	for c in p.caps {
		need += 2 + c.name.len + 4
	}
	if dst.len < need {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small')
	}
	put_u32_le(mut dst, 0, p.version_val)
	mut pos := put_str_at(mut dst, 4, p.model_val)
	pos = put_str_at(mut dst, pos, p.hw_rev_val)
	put_u32_le(mut dst, pos, p.fw_val.semver.major)
	put_u32_le(mut dst, pos + 4, p.fw_val.semver.minor)
	put_u32_le(mut dst, pos + 8, p.fw_val.semver.patch)
	put_u64_le(mut dst, pos + 12, p.fw_val.security_epoch)
	put_u32_le(mut dst, pos + 20, u32(p.max_caps_val))
	put_u16_le(mut dst, pos + 24, u16(p.caps.len))
	pos += 26
	for c in p.caps {
		pos = put_str_at(mut dst, pos, c.name)
		put_u16_le(mut dst, pos, c.major)
		put_u16_le(mut dst, pos + 2, c.minor)
		pos += 4
	}
	return pos
}

// decode_persisted_device_profile rehydrates a DeviceProfile from trusted local storage.
pub fn decode_persisted_device_profile(src []u8) !(DeviceProfile, int) {
	if src.len < 34 {
		return errors.new_literal(err_invalid_input, .corrupt, 'truncated persisted device profile')
	}
	ver := get_u32_le(src, 0)
	mut model, p1 := decode_owned_str_at(src, 4, 128)!
	defer {
		if model.len > 0 {
			unsafe { model.free() }
		}
	}
	mut hw, p2 := decode_owned_str_at(src, p1, 128)!
	defer {
		if hw.len > 0 {
			unsafe { hw.free() }
		}
	}
	if p2 < 0 || src.len - p2 < 26 {
		return errors.new_literal(err_invalid_input, .corrupt, 'truncated persisted profile header')
	}
	maj := get_u32_le(src, p2)
	min := get_u32_le(src, p2 + 4)
	pat := get_u32_le(src, p2 + 8)
	epoch := get_u64_le(src, p2 + 12)
	max_caps := int(get_u32_le(src, p2 + 20))
	n_caps := int(get_u16_le(src, p2 + 24))
	if max_caps <= 0 || n_caps > max_caps || n_caps > 1024 {
		return errors.new_literal(err_invalid_input, .corrupt, 'invalid persisted capability count')
	}
	mut pos := p2 + 26
	mut caps := []CapabilitySpec{cap: n_caps}
	unsafe { caps.flags.set(.noslices) }
	defer {
		for mut c in caps {
			if c.name.len > 0 {
				unsafe { c.name.free() }
			}
		}
		if caps.cap > 0 {
			unsafe { caps.free() }
		}
	}
	for i := 0; i < n_caps; i++ {
		mut cname, next_p := decode_owned_str_at(src, pos, 128)!
		if next_p < 0 || src.len - next_p < 4 {
			if cname.len > 0 {
				unsafe { cname.free() }
			}
			return errors.new_literal(err_invalid_input, .corrupt, 'truncated persisted capability')
		}
		cmaj := get_u16_le(src, next_p)
		cmin := get_u16_le(src, next_p + 2)
		caps << CapabilitySpec{
			name:  cname
			major: cmaj
			minor: cmin
		}
		pos = next_p + 4
	}
	prof := new_device_profile(DeviceProfileConfig{
		profile_version:  ver
		model:            model
		hardware_rev:     hw
		firmware:         FirmwareVersion{
			semver:         updates.SemVer{
				major: maj
				minor: min
				patch: pat
			}
			security_epoch: epoch
		}
		capabilities:     caps
		max_capabilities: max_caps
	})!
	return prof, pos
}

// encode_persisted_into writes a 59-byte binary representation of s into dst atomically.
pub fn (s DeviceStatus) encode_persisted_into(mut dst []u8) !int {
	if !s.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized device status')
	}
	if dst.len < 59 {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small')
	}
	dst[0] = u8(s.conn_val)
	write_quality_at(s.qual_val, mut dst, 1)
	write_sample_time_at(s.obs_at, mut dst, 7)
	put_u64_le(mut dst, 43, u64(s.max_age_val))
	put_u64_le(mut dst, 51, s.rev_val)
	return 59
}

// decode_persisted_device_status decodes a 59-byte DeviceStatus from trusted local storage.
pub fn decode_persisted_device_status(src []u8) !(DeviceStatus, int) {
	if src.len < 59 {
		return errors.new_literal(err_invalid_input, .corrupt, 'truncated persisted device status')
	}
	conn := match src[0] {
		1 { ConnectivityState.online }
		2 { ConnectivityState.degraded }
		3 { ConnectivityState.offline }
		4 { ConnectivityState.unknown }
		else { ConnectivityState.unset }
	}
	q, _ := decode_quality(src[1..7])!
	st, _ := decode_sample_time(src[7..43])!
	max_age := time.Duration(i64(get_u64_le(src, 43)))
	rev := get_u64_le(src, 51)
	ds := new_device_status(DeviceStatusConfig{
		connectivity:    conn
		quality:         q
		observed_at:     st
		max_age:         max_age
		status_revision: rev
	})!
	return ds, 59
}
