// Module iot implements the V6 `iot.device` surface: tenant-scoped
// authenticated device identity derived exclusively from verified
// security.identity.Identity or security.attestation.AttestationResult
// (never forged from raw strings), versioned capability and firmware profiles,
// clock-domain freshness-checked DeviceStatus, and the composed Device aggregate.
// Layer 0: root module of radoxv/iot.
module iot

import base.errors
import observations.provenance
import observations.quality
import security.attestation
import security.identity
import security.updates
import time

// version is the current library release version matching v.mod.
pub const version = '0.1.0'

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

// new_discovery_hint constructs an unverified discovery-hint DeviceId (.unverified_discovery_hint).
// Discovery hints can never satisfy require_authenticated() or construct a Device.
pub fn new_discovery_hint(tenant_id string, device_key string, issuer string) !DeviceId {
	_ = tenant_id
	_ = device_key
	_ = issuer
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// device_id_from_identity derives an .authenticated_credential DeviceId strictly from a verified security.identity.Identity.
pub fn device_id_from_identity(id &identity.Identity) !DeviceId {
	_ = id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// device_id_from_attestation derives an .attested_hardware DeviceId from a verified
// security.identity.Identity paired with a trusted security.attestation.AttestationResult.
pub fn device_id_from_attestation(id &identity.Identity, att &attestation.AttestationResult) !DeviceId {
	_ = id
	_ = att
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	_ = d
	_ = dst
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// clone returns an independent owned copy of d.
pub fn (d &DeviceId) clone() DeviceId {
	return DeviceId{}
}

// destroy releases owned strings idempotently under -gc none.
pub fn (mut d DeviceId) destroy() {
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
	if c.name == '' || (c.major == 0 && c.minor == 0) {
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

// validate verifies non-zero profile_version, model, hardware_rev, firmware, and capability bounds.
pub fn (c DeviceProfileConfig) validate() ! {
	if c.profile_version == 0 || c.model == '' || c.hardware_rev == '' || c.max_capabilities <= 0 {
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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	_ = p
	_ = name
	_ = min_major
	return false
}

// clone returns an independent owned copy of p.
pub fn (p &DeviceProfile) clone() DeviceProfile {
	return DeviceProfile{}
}

// destroy releases owned strings and capability entries idempotently under -gc none.
pub fn (mut p DeviceProfile) destroy() {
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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	_ = s
	_ = now
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// evaluate_at evaluates freshness at now, transitioning expired statuses to .stale(.expired) and .unknown connectivity.
pub fn (s DeviceStatus) evaluate_at(now provenance.SampleTime) !DeviceStatus {
	_ = s
	_ = now
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether d is initialized and not destroyed.
pub fn (d &Device) is_valid() bool {
	return d.initialized
}

// id_clone returns an independent owned copy of d's DeviceId.
pub fn (d &Device) id_clone() !DeviceId {
	_ = d
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// profile returns an independent owned copy of d's DeviceProfile.
pub fn (d &Device) profile() !DeviceProfile {
	_ = d
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// status returns d's latest recorded DeviceStatus.
pub fn (d &Device) status() !DeviceStatus {
	_ = d
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// evaluate_status_at evaluates d's latest status freshness at now in the same clock domain.
pub fn (d &Device) evaluate_status_at(now provenance.SampleTime) !DeviceStatus {
	_ = d
	_ = now
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// update_profile replaces d's profile only when profile.profile_version() > current version.
// Fails atomically without mutating d on rejection.
pub fn (mut d Device) update_profile(profile &DeviceProfile) ! {
	_ = d
	_ = profile
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// update_status replaces d's status only when status.status_revision() > current revision.
// Fails atomically without mutating d on rejection.
pub fn (mut d Device) update_status(status DeviceStatus) ! {
	_ = d
	_ = status
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned DeviceId and DeviceProfile idempotently under -gc none.
pub fn (mut d Device) destroy() {
	d.id_val.destroy()
	d.prof_val.destroy()
	d = Device{}
}
