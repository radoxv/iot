// Module provision implements the V6 `iot.provision` surface: device enrollment
// lifecycle, delegated bootstrap trust via TrustProviderRef returning verified
// security.identity.Identity / security.attestation.AttestationResult, opaque
// non-logging CredentialRef handles backed by security.secrets.SecretStore,
// idempotent enrollment replay/conflict detection, credential verification,
// rotation, irreversible revocation, and inspectable redacted security.AuditLog.
// Layer 1: imports iot.
module provision

import base.context as bctx
import base.errors
import inspect
import iot
import observe
import security
import security.attestation
import security.capabilities
import security.identity
import security.secrets
import sync

// Local stable error codes for module iot.provision (140200..140299).
pub const err_invalid_config = 140201
pub const err_uninitialized = 140202
pub const err_invalid_input = 140203
pub const err_not_found = 140204
pub const err_conflict = 140205
pub const err_unauthorized = 140206
pub const err_tenant_mismatch = 140207
pub const err_expired = 140208
pub const err_revoked = 140209
pub const err_attestation_failed = 140210
pub const err_limit_exceeded = 140211
pub const err_closed = 140212
pub const err_canceled = 140213
pub const err_deadline_exceeded = 140214
pub const err_provider_failed = 140215

// Capability rights required for Provisioner operations.
pub const right_read = capabilities.right_read
pub const right_write = capabilities.right_write

// exposes_raw_credentials reports whether CredentialRef, requests, or logs expose raw secret bytes (always false).
pub fn exposes_raw_credentials() bool {
	return false
}

// has_builtin_ca reports whether iot.provision embeds a built-in CA or hardware attestation engine (always false).
pub fn has_builtin_ca() bool {
	return false
}

// scope_for_tenant builds the canonical capability path `/iot/provision/<tenant_id>`.
// Caller owns the returned string under -gc none.
pub fn scope_for_tenant(tenant_id string) !string {
	_ = tenant_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// EnrollmentState tracks the lifecycle state of a device enrollment. Zero value .unset fails closed.
pub enum EnrollmentState {
	unset
	pending
	provisioned
	rotated
	revoked
	expired
}

// BootstrapMode selects the explicit trust verification model used during enrollment.
// Zero value .unset fails closed.
pub enum BootstrapMode {
	unset
	attested_provider
	preshared_token_provider
}

// VerifiedBootstrap carries the verified security.identity.Identity (and optional
// security.attestation.AttestationResult under .attested_provider) returned by TrustProviderRef.
// Single owner; construct via new_verified_bootstrap and call destroy() under -gc none.
pub struct VerifiedBootstrap {
mut:
	ident       identity.Identity
	has_att     bool
	att         attestation.AttestationResult
	initialized bool
}

// new_verified_bootstrap wraps a verified security.identity.Identity (and optional trusted AttestationResult).
// Transfers ownership of ident and att into the returned VerifiedBootstrap on success.
pub fn new_verified_bootstrap(ident identity.Identity, has_attestation bool, att attestation.AttestationResult) !VerifiedBootstrap {
	_ = ident
	_ = has_attestation
	_ = att
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned Identity and AttestationResult idempotently under -gc none.
pub fn (mut v VerifiedBootstrap) destroy() {
	if !v.initialized {
		return
	}
	v.initialized = false
	v.ident.destroy()
	if v.has_att {
		v.att.destroy()
	}
	v = VerifiedBootstrap{}
}

// VerifyBootstrapFn verifies caller-supplied bootstrap evidence and returns a VerifiedBootstrap.
pub type VerifyBootstrapFn = fn (self voidptr, mut ctx bctx.Context, tenant_id string, device_key string, evidence []u8) !VerifiedBootstrap

// MintCredentialFn writes newly minted credential material into dst and returns the written byte count.
pub type MintCredentialFn = fn (self voidptr, mut ctx bctx.Context, tenant_id string, device_key string, version u64, mut dst []u8) !int

// TrustProviderRef is a borrowed vtable handle to an external attestation and credential-minting provider.
pub struct TrustProviderRef {
pub:
	self      voidptr
	name      string
	verify_fn VerifyBootstrapFn = unsafe { nil }
	mint_fn   MintCredentialFn  = unsafe { nil }
}

// validate verifies non-empty provider name and non-nil verify_fn and mint_fn callbacks.
pub fn (p TrustProviderRef) validate() ! {
	if p.name == '' || p.verify_fn == unsafe { nil } || p.mint_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete trust provider')
	}
}

// ProvisionerConfig configures tenant scope, bootstrap policy, bounds, clock, SecretStore, and AuditLog.
pub struct ProvisionerConfig {
pub:
	tenant_id            string
	bootstrap_mode       BootstrapMode
	max_enrollments      int
	max_idempotency_keys int
	max_credential_bytes int
	max_evidence_bytes   int
	max_ttl_sec          i64
	clock                observe.ClockRef
	secret_store         secrets.SecretStoreConfig
	audit_log            security.AuditConfig
}

// validate verifies all ProvisionerConfig policies, positive bounds, clock, SecretStoreConfig, and AuditConfig.
pub fn (c ProvisionerConfig) validate() ! {
	if c.tenant_id == '' || c.bootstrap_mode == .unset || c.max_enrollments <= 0
		|| c.max_idempotency_keys <= 0 || c.max_credential_bytes <= 0 || c.max_evidence_bytes <= 0
		|| c.max_ttl_sec <= 0 || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid provisioner config')
	}
	if c.secret_store.allowed_tenant != c.tenant_id {
		return errors.new_literal(err_invalid_config, .invalid_input, 'secret store tenant must match provisioner tenant')
	}
	c.secret_store.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid secret store config')
	}
	c.audit_log.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid audit log config')
	}
}

// EnrollmentRequest supplies inputs for an idempotent device enrollment.
// str() always returns a redacted placeholder so attestation/preshared tokens never leak into logs.
pub struct EnrollmentRequest {
pub:
	device_key           string
	idempotency_key      string
	attestation_evidence []u8
	ttl_sec              i64
}

// str always returns a constant redaction placeholder so bootstrap evidence never leaks in logs.
pub fn (r EnrollmentRequest) str() string {
	return '[ENROLLMENT_REQUEST REDACTED]'
}

// validate verifies non-empty keys, non-empty evidence, and strictly positive ttl_sec.
pub fn (r EnrollmentRequest) validate() ! {
	if r.device_key == '' || r.idempotency_key == '' || r.attestation_evidence.len == 0
		|| r.ttl_sec <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid enrollment request')
	}
}

// CredentialRef is an opaque, non-logging handle referencing a versioned device credential in SecretStore.
// Single owner; call destroy() idempotently under -gc none.
pub struct CredentialRef {
	cred_id     string
	tenant_val  string
	device_val  string
	secret_val  string
	ver_val     u64
	issued_at   i64
	expires_at  i64
	revoked_val bool
	initialized bool
}

// str always returns a constant redaction placeholder so credentials are never leaked in logs.
pub fn (c CredentialRef) str() string {
	return '[CREDENTIAL_REF REDACTED]'
}

// is_valid reports whether c holds an initialized CredentialRef.
pub fn (c &CredentialRef) is_valid() bool {
	return c.initialized
}

// credential_id returns a borrowed view of c's opaque credential identifier.
pub fn (c &CredentialRef) credential_id() string {
	return c.cred_id
}

// tenant_id returns a borrowed view of c's tenant identifier.
pub fn (c &CredentialRef) tenant_id() string {
	return c.tenant_val
}

// device_key returns a borrowed view of c's device key.
pub fn (c &CredentialRef) device_key() string {
	return c.device_val
}

// secret_name returns a borrowed view of c's SecretStore handle key.
pub fn (c &CredentialRef) secret_name() string {
	return c.secret_val
}

// version returns c's monotonic credential version number.
pub fn (c &CredentialRef) version() u64 {
	return c.ver_val
}

// expires_at_unix returns c's Unix expiration timestamp in seconds.
pub fn (c &CredentialRef) expires_at_unix() i64 {
	return c.expires_at
}

// is_revoked reports whether c has been revoked.
pub fn (c &CredentialRef) is_revoked() bool {
	return c.revoked_val
}

// is_expired_at reports whether c is expired at now_unix.
pub fn (c &CredentialRef) is_expired_at(now_unix i64) bool {
	return !c.initialized || now_unix >= c.expires_at
}

// clone returns an independent owned copy of c.
pub fn (c &CredentialRef) clone() CredentialRef {
	return CredentialRef{}
}

// destroy releases owned strings idempotently under -gc none.
pub fn (mut c CredentialRef) destroy() {
	c = CredentialRef{}
}

// Enrollment describes a device's current enrollment state, expiration, and active CredentialRef.
// Single owner; call destroy() idempotently under -gc none.
pub struct Enrollment {
	tenant_val  string
	device_val  string
	state_val   EnrollmentState
	expires_at  i64
	rotations   u64
	cred_val    CredentialRef
	has_cred    bool
	initialized bool
}

// is_valid reports whether e holds an initialized Enrollment.
pub fn (e &Enrollment) is_valid() bool {
	return e.initialized
}

// state returns the current EnrollmentState.
pub fn (e &Enrollment) state() EnrollmentState {
	return e.state_val
}

// expires_at_unix returns the enrollment's Unix expiration timestamp in seconds.
pub fn (e &Enrollment) expires_at_unix() i64 {
	return e.expires_at
}

// rotation_count returns the number of completed credential rotations.
pub fn (e &Enrollment) rotation_count() u64 {
	return e.rotations
}

// credential_clone returns an independent owned copy of e's CredentialRef.
pub fn (e &Enrollment) credential_clone() !CredentialRef {
	_ = e
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// clone returns an independent owned deep copy of e.
pub fn (e &Enrollment) clone() Enrollment {
	return Enrollment{}
}

// destroy releases owned resources idempotently under -gc none.
pub fn (mut e Enrollment) destroy() {
	e = Enrollment{}
}

// ProvisionResult captures the verified outcome of an enroll or rotate operation.
// Single owner; call destroy() idempotently under -gc none.
pub struct ProvisionResult {
	dev_id      iot.DeviceId
	cred_val    CredentialRef
	state_val   EnrollmentState
	replay_val  bool
	audit_val   u64
	initialized bool
}

// is_valid reports whether r holds an initialized ProvisionResult.
pub fn (r &ProvisionResult) is_valid() bool {
	return r.initialized
}

// device_id_clone returns an independent owned copy of the authenticated DeviceId.
pub fn (r &ProvisionResult) device_id_clone() iot.DeviceId {
	return r.dev_id.clone()
}

// credential_clone returns an independent owned copy of the opaque CredentialRef.
pub fn (r &ProvisionResult) credential_clone() CredentialRef {
	return r.cred_val.clone()
}

// state returns the resulting EnrollmentState.
pub fn (r &ProvisionResult) state() EnrollmentState {
	return r.state_val
}

// idempotent_replay reports whether this result was served from a matching prior idempotency key.
pub fn (r &ProvisionResult) idempotent_replay() bool {
	return r.replay_val
}

// audit_seq returns the hash-chained security.AuditLog sequence number for this action.
pub fn (r &ProvisionResult) audit_seq() u64 {
	return r.audit_val
}

// destroy releases owned resources idempotently under -gc none.
pub fn (mut r ProvisionResult) destroy() {
	r = ProvisionResult{}
}

struct ProvisionerState {
mut:
	mtx        sync.Mutex
	closed     bool
	tenant_val string
	cap_reg    &capabilities.CapabilityRegistry = unsafe { nil }
	store      secrets.SecretStore
	audit      security.AuditLog
}

// Provisioner is a single-owner handle to a heap-stable, mutex-protected provisioning engine
// bound at construction to a trusted CapabilityRegistry, TrustProviderRef, SecretStore, and AuditLog.
// Call destroy() idempotently under -gc none.
pub struct Provisioner {
mut:
	state &ProvisionerState = unsafe { nil }
}

// new_provisioner constructs a validated Provisioner bound to provider and trusted cap_reg.
pub fn new_provisioner(cfg ProvisionerConfig, provider TrustProviderRef, mut cap_reg capabilities.CapabilityRegistry) !Provisioner {
	cfg.validate()!
	provider.validate()!
	if !cap_reg.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'uninitialized capability registry')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_valid reports whether p holds an initialized Provisioner handle.
pub fn (p &Provisioner) is_valid() bool {
	return p.state != unsafe { nil }
}

// tenant_id returns a borrowed view of p's bound tenant identifier.
pub fn (p &Provisioner) tenant_id() string {
	if p.state == unsafe { nil } {
		return ''
	}
	return p.state.tenant_val
}

// enroll verifies bootstrap evidence, enforces idempotency with evidence-digest binding,
// stores minted secret bytes in SecretStore, zeroizes scratch memory, and appends a redacted audit event.
pub fn (mut p Provisioner) enroll(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, req EnrollmentRequest) !ProvisionResult {
	_ = p
	_ = ctx
	_ = actor
	_ = cap_tok
	req.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// status returns the current Enrollment evaluated against the bound provisioner clock.
pub fn (mut p Provisioner) status(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_key string) !Enrollment {
	_ = p
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = device_key
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// rotate atomically mints and activates the next credential version for an active, non-revoked enrollment.
// Audit capacity and clock readiness are pre-validated before mutating SecretStore.
pub fn (mut p Provisioner) rotate(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_key string, new_ttl_sec i64) !ProvisionResult {
	_ = p
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = device_key
	_ = new_ttl_sec
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// revoke irreversibly revokes all credential versions for device_key and records a redacted audit entry.
// Pre-validates audit capacity and clock readiness; if vault teardown fails mid-flight, enrollment state fails closed.
pub fn (mut p Provisioner) revoke(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_key string, reason string) !u64 {
	_ = p
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = device_key
	_ = reason
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// verify_credential checks presented secret bytes in constant time against the active SecretStore version
// for device_key without ever returning raw secret bytes to the caller.
pub fn (mut p Provisioner) verify_credential(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_key string, presented []u8) !bool {
	_ = p
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = device_key
	_ = presented
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// has_active_enrollment reports whether (tenant_id, device_key) currently has a non-revoked, non-expired enrollment.
pub fn (mut p Provisioner) has_active_enrollment(tenant_id string, device_key string) !bool {
	_ = p
	_ = tenant_id
	_ = device_key
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// is_credential_version_active reports whether exact credential version (> 0) is currently active and non-expired for (tenant_id, device_key).
pub fn (mut p Provisioner) is_credential_version_active(tenant_id string, device_key string, version u64) !bool {
	_ = p
	_ = tenant_id
	_ = device_key
	_ = version
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// audit_len returns the number of entries recorded in the backing security.AuditLog.
pub fn (mut p Provisioner) audit_len() int {
	if p.state == unsafe { nil } {
		return 0
	}
	return p.state.audit.len()
}

// audit_entry_at returns an owned copy of the hash-chained security.AuditEntry at index.
pub fn (mut p Provisioner) audit_entry_at(index int) !security.AuditEntry {
	_ = p
	_ = index
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// audit_head_digest returns the current SHA-256 head digest of the backing security.AuditLog.
pub fn (mut p Provisioner) audit_head_digest() inspect.Digest {
	if p.state == unsafe { nil } {
		return inspect.Digest{}
	}
	return p.state.audit.head_digest()
}

// verify_audit_chain verifies the full hash chain integrity of the backing security.AuditLog.
pub fn (mut p Provisioner) verify_audit_chain() ! {
	_ = p
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// close synchronizes and marks the Provisioner closed idempotently.
pub fn (mut p Provisioner) close() {
	if p.state == unsafe { nil } {
		return
	}
	p.state.mtx.lock()
	p.state.closed = true
	p.state.mtx.unlock()
}

// destroy releases SecretStore, AuditLog, enrollment tables, and heap state idempotently under -gc none.
pub fn (mut p Provisioner) destroy() {
	if p.state == unsafe { nil } {
		return
	}
	p.state = unsafe { nil }
}
