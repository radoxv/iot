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
import memory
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

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn is_canonical_id(s string) bool {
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

// scope_for_tenant builds the canonical capability path `/iot/provision/<tenant_id>`.
// Caller owns the returned string under -gc none.
pub fn scope_for_tenant(tenant_id string) !string {
	if !is_canonical_id(tenant_id) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid tenant_id for provision scope')
	}
	return '/iot/provision/' + tenant_id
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
	if !ident.is_valid() {
		return errors.new_literal(err_attestation_failed, .conflict, 'uninitialized bootstrap identity')
	}
	if has_attestation {
		att.require_trusted() or {
			errors.destroy_error(err)
			return errors.new_literal(err_attestation_failed, .conflict, 'untrusted bootstrap attestation')
		}
	}
	return VerifiedBootstrap{
		ident:       ident
		has_att:     has_attestation
		att:         att
		initialized: true
	}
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
	if !is_canonical_id(c.tenant_id) || c.bootstrap_mode == .unset || c.max_enrollments <= 0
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
	if !c.initialized {
		return CredentialRef{}
	}
	return CredentialRef{
		cred_id:     clone_str(c.cred_id)
		tenant_val:  clone_str(c.tenant_val)
		device_val:  clone_str(c.device_val)
		secret_val:  clone_str(c.secret_val)
		ver_val:     c.ver_val
		issued_at:   c.issued_at
		expires_at:  c.expires_at
		revoked_val: c.revoked_val
		initialized: true
	}
}

// destroy releases owned strings idempotently under -gc none.
pub fn (mut c CredentialRef) destroy() {
	if !c.initialized {
		c = CredentialRef{}
		return
	}
	if c.cred_id.len > 0 {
		unsafe { c.cred_id.free() }
	}
	if c.tenant_val.len > 0 {
		unsafe { c.tenant_val.free() }
	}
	if c.device_val.len > 0 {
		unsafe { c.device_val.free() }
	}
	if c.secret_val.len > 0 {
		unsafe { c.secret_val.free() }
	}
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
	if !e.initialized || !e.has_cred || !e.cred_val.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'enrollment has no credential')
	}
	return e.cred_val.clone()
}

// clone returns an independent owned deep copy of e.
pub fn (e &Enrollment) clone() Enrollment {
	if !e.initialized {
		return Enrollment{}
	}
	return Enrollment{
		tenant_val:  clone_str(e.tenant_val)
		device_val:  clone_str(e.device_val)
		state_val:   e.state_val
		expires_at:  e.expires_at
		rotations:   e.rotations
		cred_val:    if e.has_cred { e.cred_val.clone() } else { CredentialRef{} }
		has_cred:    e.has_cred
		initialized: true
	}
}

// destroy releases owned resources idempotently under -gc none.
pub fn (mut e Enrollment) destroy() {
	if !e.initialized {
		e = Enrollment{}
		return
	}
	if e.tenant_val.len > 0 {
		unsafe { e.tenant_val.free() }
	}
	if e.device_val.len > 0 {
		unsafe { e.device_val.free() }
	}
	if e.has_cred {
		e.cred_val.destroy()
	}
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

fn (r &ProvisionResult) clone_with_replay(replay bool) ProvisionResult {
	if !r.initialized {
		return ProvisionResult{}
	}
	return ProvisionResult{
		dev_id:      r.dev_id.clone()
		cred_val:    r.cred_val.clone()
		state_val:   r.state_val
		replay_val:  replay
		audit_val:   r.audit_val
		initialized: true
	}
}

// destroy releases owned resources idempotently under -gc none.
pub fn (mut r ProvisionResult) destroy() {
	if !r.initialized {
		r = ProvisionResult{}
		return
	}
	r.dev_id.destroy()
	r.cred_val.destroy()
	r = ProvisionResult{}
}

struct StoredEnrollment {
mut:
	dev_id         iot.DeviceId
	enr            Enrollment
	revoke_pending bool
}

fn (mut s StoredEnrollment) destroy() {
	s.dev_id.destroy()
	s.enr.destroy()
}

fn enrollment_marked_revoked(enr Enrollment) Enrollment {
	return Enrollment{
		tenant_val:  enr.tenant_val
		device_val:  enr.device_val
		state_val:   .revoked
		expires_at:  enr.expires_at
		rotations:   enr.rotations
		cred_val:    CredentialRef{
			cred_id:     enr.cred_val.cred_id
			tenant_val:  enr.cred_val.tenant_val
			device_val:  enr.cred_val.device_val
			secret_val:  enr.cred_val.secret_val
			ver_val:     enr.cred_val.ver_val
			issued_at:   enr.cred_val.issued_at
			expires_at:  enr.cred_val.expires_at
			revoked_val: true
			initialized: enr.cred_val.initialized
		}
		has_cred:    enr.has_cred
		initialized: enr.initialized
	}
}

struct IdempotencyEntry {
mut:
	device_key string
	ev_digest  inspect.Digest
	res        ProvisionResult
}

fn (mut e IdempotencyEntry) destroy() {
	if e.device_key.len > 0 {
		unsafe { e.device_key.free() }
	}
	e.res.destroy()
	e = IdempotencyEntry{}
}

struct VerifyCmpCtx {
	presented []u8
mut:
	matched bool
}

fn verify_cmp_cb(raw []u8, user_data voidptr) ! {
	mut c := unsafe { &VerifyCmpCtx(user_data) }
	mut diff := u8(0)
	if raw.len != c.presented.len {
		diff = u8(1)
	}
	min_len := if raw.len < c.presented.len { raw.len } else { c.presented.len }
	for i := 0; i < min_len; i++ {
		diff |= raw[i] ^ c.presented[i]
	}
	c.matched = diff == 0
}

struct ProvisionerState {
mut:
	mtx         sync.Mutex
	closed      bool
	tenant_val  string
	cfg         ProvisionerConfig
	provider    TrustProviderRef
	cap_reg     &capabilities.CapabilityRegistry = unsafe { nil }
	store       secrets.SecretStore
	audit       security.AuditLog
	enrollments map[string]StoredEnrollment
	idempotency map[string]IdempotencyEntry
	cred_seq    u64
}

fn check_ctx(ctx &bctx.Context) ! {
	if !ctx.is_initialized() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'uninitialized context')
	}
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'provision operation canceled')
		}
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'provision operation deadline exceeded')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid context')
	}
}

fn authorize_locked(mut st ProvisionerState, ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, required_right u32) ! {
	check_ctx(ctx)!
	actor.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid actor principal')
	}
	if actor.tenant_id != st.tenant_val {
		return errors.new_literal(err_tenant_mismatch, .conflict, 'actor tenant mismatch')
	}
	scope := scope_for_tenant(st.tenant_val)!
	defer {
		if scope.len > 0 {
			unsafe { scope.free() }
		}
	}
	mut cap_reg := st.cap_reg
	cap_reg.check(cap_tok, required_right, scope) or {
		errors.destroy_error(err)
		return errors.new_literal(err_unauthorized, .conflict, 'capability check failed')
	}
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
	mut store := secrets.new_secret_store(cfg.secret_store) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to initialize secret store')
	}
	mut store_ok := false
	defer {
		if !store_ok {
			store.destroy()
		}
	}
	mut audit := security.new_audit_log(cfg.audit_log) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to initialize audit log')
	}
	mut st := &ProvisionerState{
		tenant_val:  clone_str(cfg.tenant_id)
		cfg:         cfg
		provider:    provider
		cap_reg:     cap_reg
		store:       store
		audit:       audit
		enrollments: map[string]StoredEnrollment{}
		idempotency: map[string]IdempotencyEntry{}
	}
	st.mtx.init()
	store_ok = true
	return Provisioner{
		state: st
	}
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

fn verify_and_derive_device_id(provider TrustProviderRef, mode BootstrapMode, mut ctx bctx.Context, tenant_id string, device_key string, evidence []u8) !iot.DeviceId {
	vb := provider.verify_fn(provider.self, mut ctx, tenant_id, device_key, evidence) or {
		errors.destroy_error(err)
		return errors.new_literal(err_attestation_failed, .conflict, 'bootstrap verification failed')
	}
	mut vb_ptr := &VerifiedBootstrap{}
	unsafe {
		*vb_ptr = vb
	}
	dev_id := derive_device_id_from_bootstrap(mode, tenant_id, device_key, vb_ptr) or {
		vb_ptr.destroy()
		unsafe { free(vb_ptr) }
		return err
	}
	vb_ptr.destroy()
	unsafe { free(vb_ptr) }
	return dev_id
}

fn derive_device_id_from_bootstrap(mode BootstrapMode, tenant_id string, device_key string, vb &VerifiedBootstrap) !iot.DeviceId {
	if !vb.initialized || !vb.ident.is_valid() || vb.ident.tenant_id() != tenant_id
		|| vb.ident.subject() != device_key {
		return errors.new_literal(err_attestation_failed, .conflict, 'bootstrap identity mismatch')
	}
	if mode == .attested_provider {
		if !vb.has_att {
			return errors.new_literal(err_attestation_failed, .conflict, 'missing hardware attestation result')
		}
		return iot.device_id_from_attestation(&vb.ident, &vb.att) or {
			errors.destroy_error(err)
			return errors.new_literal(err_attestation_failed, .conflict, 'attestation device id derivation failed')
		}
	}
	return iot.device_id_from_identity(&vb.ident) or {
		errors.destroy_error(err)
		return errors.new_literal(err_attestation_failed, .conflict, 'identity device id derivation failed')
	}
}

fn prevalidate_audit_locked(st &ProvisionerState, ev security.AuditEventInput) ! {
	ev.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid audit event input')
	}
	if ev.category.len > st.cfg.audit_log.max_identifier_bytes
		|| ev.actor_subject.len > st.cfg.audit_log.max_identifier_bytes
		|| ev.tenant_id.len > st.cfg.audit_log.max_identifier_bytes
		|| ev.action.len > st.cfg.audit_log.max_identifier_bytes
		|| ev.resource.len > st.cfg.audit_log.max_identifier_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'audit identifier exceeds max_identifier_bytes')
	}
	if st.audit.len() >= st.cfg.audit_log.max_entries {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'audit log capacity exceeded')
	}
	sanitized, _ := st.cfg.audit_log.redactor.sanitize_text(ev.detail, st.cfg.audit_log.max_detail_bytes,
		.reject) or {
		cat := errors.category_of(err)
		errors.destroy_error(err)
		if cat == .limit_exceeded {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'audit detail exceeds max_detail_bytes')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'audit detail rejected by redactor')
	}
	if sanitized.len > 0 {
		unsafe { sanitized.free() }
	}
	_ = st.cfg.audit_log.clock.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'audit clock failed')
	}
}

fn build_replay_result(s &StoredEnrollment, now_unix i64, audit_seq u64) ProvisionResult {
	cur_state := if now_unix >= s.enr.expires_at {
		EnrollmentState.expired
	} else {
		s.enr.state_val
	}
	return ProvisionResult{
		dev_id:      s.dev_id.clone()
		cred_val:    s.enr.cred_val.clone()
		state_val:   cur_state
		replay_val:  true
		audit_val:   audit_seq
		initialized: true
	}
}

fn replay_idempotent_locked(st &ProvisionerState, device_key string, audit_seq u64) !ProvisionResult {
	if device_key !in st.enrollments {
		return errors.new_literal(err_not_found, .not_found, 'enrollment not found')
	}
	stored := unsafe { &st.enrollments[device_key] }
	if stored.revoke_pending || stored.enr.state_val == .revoked
		|| (stored.enr.has_cred && stored.enr.cred_val.revoked_val) {
		return errors.new_literal(err_revoked, .conflict, 'enrollment has been revoked')
	}
	now_ts := st.cfg.clock.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'provisioner clock failed')
	}
	return build_replay_result(stored, now_ts.unix_seconds(), audit_seq)
}

// enroll verifies bootstrap evidence, enforces idempotency with evidence-digest binding,
// stores minted secret bytes in SecretStore, zeroizes scratch memory, and appends a redacted audit event.
pub fn (mut p Provisioner) enroll(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, req EnrollmentRequest) !ProvisionResult {
	if p.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized provisioner')
	}
	mut st := p.state
	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'provisioner is closed')
	}
	authorize_locked(mut st, &ctx, actor, cap_tok, right_write) or {
		st.mtx.unlock()
		return err
	}
	req.validate() or {
		st.mtx.unlock()
		return err
	}
	if !is_canonical_id(req.device_key) {
		st.mtx.unlock()
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device_key')
	}
	if req.attestation_evidence.len > st.cfg.max_evidence_bytes {
		st.mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'attestation evidence exceeds max_evidence_bytes')
	}
	if req.ttl_sec > st.cfg.max_ttl_sec {
		st.mtx.unlock()
		return errors.new_literal(err_invalid_input, .invalid_input, 'ttl_sec exceeds max_ttl_sec')
	}

	ev_digest := inspect.sha256_bytes(req.attestation_evidence)
	if entry := st.idempotency[req.idempotency_key] {
		if entry.device_key == req.device_key && entry.ev_digest.equal(ev_digest) {
			res := replay_idempotent_locked(st, req.device_key, entry.res.audit_val) or {
				st.mtx.unlock()
				return err
			}
			st.mtx.unlock()
			return res
		}
		st.mtx.unlock()
		return errors.new_literal(err_conflict, .conflict, 'idempotency key conflict')
	}
	if req.device_key in st.enrollments {
		st.mtx.unlock()
		return errors.new_literal(err_conflict, .conflict, 'device already enrolled')
	}
	if st.enrollments.len >= st.cfg.max_enrollments
		|| st.idempotency.len >= st.cfg.max_idempotency_keys {
		st.mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'provisioner capacity exceeded')
	}

	audit_ev := security.AuditEventInput{
		severity:      .info
		category:      'iot.provision'
		actor_subject: actor.subject
		tenant_id:     st.tenant_val
		action:        'enroll'
		resource:      req.device_key
		outcome:       .allow
		detail:        'enrolled device'
	}
	prevalidate_audit_locked(st, audit_ev) or {
		st.mtx.unlock()
		return err
	}
	pre_ts := st.cfg.clock.now_wall() or {
		errors.destroy_error(err)
		st.mtx.unlock()
		return errors.new_literal(err_provider_failed, .unavailable, 'provisioner clock failed')
	}
	pre_now := pre_ts.unix_seconds()
	if pre_now > 0 && req.ttl_sec > i64(0x7fffffffffffffff) - pre_now {
		st.mtx.unlock()
		return errors.new_literal(err_invalid_input, .invalid_input, 'ttl_sec overflows timestamp')
	}

	provider := st.provider
	mode := st.cfg.bootstrap_mode
	tenant := clone_str(st.tenant_val)
	max_cred_bytes := st.cfg.max_credential_bytes
	st.mtx.unlock()

	dev_id_val := verify_and_derive_device_id(provider, mode, mut ctx, tenant, req.device_key,
		req.attestation_evidence) or {
		if tenant.len > 0 {
			unsafe { tenant.free() }
		}
		return err
	}
	mut dev_id := &iot.DeviceId{}
	unsafe {
		*dev_id = dev_id_val
	}
	defer {
		dev_id.destroy()
		unsafe { free(dev_id) }
	}

	mut scratch := []u8{len: max_cred_bytes, cap: max_cred_bytes}
	unsafe { scratch.flags.set(.noslices) }
	defer {
		memory.zeroize_bytes(mut scratch)
		unsafe { scratch.free() }
	}
	n := provider.mint_fn(provider.self, mut ctx, tenant, req.device_key, u64(1), mut
		scratch) or {
		errors.destroy_error(err)
		if tenant.len > 0 {
			unsafe { tenant.free() }
		}
		return errors.new_literal(err_provider_failed, .unavailable, 'credential minting failed')
	}
	if tenant.len > 0 {
		unsafe { tenant.free() }
	}
	if n <= 0 || n > max_cred_bytes {
		return errors.new_literal(err_provider_failed, .unavailable, 'invalid minted credential length')
	}

	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'provisioner is closed')
	}
	if entry := st.idempotency[req.idempotency_key] {
		if entry.device_key == req.device_key && entry.ev_digest.equal(ev_digest) {
			return replay_idempotent_locked(st, req.device_key, entry.res.audit_val)
		}
		return errors.new_literal(err_conflict, .conflict, 'idempotency key conflict')
	}
	if req.device_key in st.enrollments {
		return errors.new_literal(err_conflict, .conflict, 'device already enrolled')
	}
	if st.enrollments.len >= st.cfg.max_enrollments
		|| st.idempotency.len >= st.cfg.max_idempotency_keys {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'provisioner capacity exceeded')
	}
	prevalidate_audit_locked(st, audit_ev)!
	now_ts := st.cfg.clock.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'provisioner clock failed')
	}
	now := now_ts.unix_seconds()
	if now > 0 && req.ttl_sec > i64(0x7fffffffffffffff) - now {
		return errors.new_literal(err_invalid_input, .invalid_input, 'ttl_sec overflows timestamp')
	}
	if st.cred_seq == max_u64 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'credential sequence overflow')
	}
	expires_at := now + req.ttl_sec

	secret_name := 'prov:' + req.device_key
	defer {
		if secret_name.len > 0 {
			unsafe { secret_name.free() }
		}
	}
	ver := st.store.put(actor, secret_name, scratch[..n]) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'secret store put failed')
	}
	memory.zeroize_bytes(mut scratch)

	audit_seq := st.audit.append(audit_ev) or {
		errors.destroy_error(err)
		st.store.revoke_all_versions(actor, secret_name) or {
			errors.destroy_error(err)
		}
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'audit append failed')
	}

	st.cred_seq++
	cred_id := 'cred-${st.cred_seq}'
	defer {
		if cred_id != '' {
			unsafe { cred_id.free() }
		}
	}
	mut base_cred := CredentialRef{
		cred_id:     clone_str(cred_id)
		tenant_val:  clone_str(st.tenant_val)
		device_val:  clone_str(req.device_key)
		secret_val:  clone_str(secret_name)
		ver_val:     ver
		issued_at:   now
		expires_at:  expires_at
		revoked_val: false
		initialized: true
	}
	defer {
		base_cred.destroy()
	}

	enr := Enrollment{
		tenant_val:  clone_str(st.tenant_val)
		device_val:  clone_str(req.device_key)
		state_val:   .provisioned
		expires_at:  expires_at
		rotations:   0
		cred_val:    base_cred.clone()
		has_cred:    true
		initialized: true
	}
	st.enrollments[req.device_key] = StoredEnrollment{
		dev_id: dev_id.clone()
		enr:    enr
	}
	res_for_idem := ProvisionResult{
		dev_id:      dev_id.clone()
		cred_val:    base_cred.clone()
		state_val:   .provisioned
		replay_val:  false
		audit_val:   audit_seq
		initialized: true
	}
	st.idempotency[req.idempotency_key] = IdempotencyEntry{
		device_key: clone_str(req.device_key)
		ev_digest:  ev_digest
		res:        res_for_idem
	}
	return ProvisionResult{
		dev_id:      dev_id.clone()
		cred_val:    base_cred.clone()
		state_val:   .provisioned
		replay_val:  false
		audit_val:   audit_seq
		initialized: true
	}
}

// status returns the current Enrollment evaluated against the bound provisioner clock.
pub fn (mut p Provisioner) status(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_key string) !Enrollment {
	if p.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized provisioner')
	}
	mut st := p.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'provisioner is closed')
	}
	authorize_locked(mut st, ctx, actor, cap_tok, right_read)!
	if device_key == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty device_key')
	}
	if device_key !in st.enrollments {
		return errors.new_literal(err_not_found, .not_found, 'enrollment not found')
	}
	now_ts := st.cfg.clock.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'provisioner clock failed')
	}
	now := now_ts.unix_seconds()
	mut out := st.enrollments[device_key].enr.clone()
	if out.state_val != .revoked && now >= out.expires_at {
		out = Enrollment{
			tenant_val:  out.tenant_val
			device_val:  out.device_val
			state_val:   .expired
			expires_at:  out.expires_at
			rotations:   out.rotations
			cred_val:    out.cred_val
			has_cred:    out.has_cred
			initialized: out.initialized
		}
	}
	return out
}

// rotate atomically mints and activates the next credential version for an active, non-revoked enrollment.
// Audit capacity and clock readiness are pre-validated before mutating SecretStore.
pub fn (mut p Provisioner) rotate(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_key string, new_ttl_sec i64) !ProvisionResult {
	if p.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized provisioner')
	}
	mut st := p.state
	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'provisioner is closed')
	}
	authorize_locked(mut st, &ctx, actor, cap_tok, right_write) or {
		st.mtx.unlock()
		return err
	}
	if device_key == '' || new_ttl_sec <= 0 || new_ttl_sec > st.cfg.max_ttl_sec {
		st.mtx.unlock()
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device_key or new_ttl_sec')
	}
	stored := st.enrollments[device_key] or {
		st.mtx.unlock()
		return errors.new_literal(err_not_found, .not_found, 'enrollment not found')
	}
	if stored.revoke_pending || stored.enr.state_val == .revoked
		|| (stored.enr.has_cred && stored.enr.cred_val.revoked_val) {
		st.mtx.unlock()
		return errors.new_literal(err_revoked, .conflict, 'cannot rotate revoked enrollment')
	}
	audit_ev := security.AuditEventInput{
		severity:      .info
		category:      'iot.provision'
		actor_subject: actor.subject
		tenant_id:     st.tenant_val
		action:        'rotate'
		resource:      device_key
		outcome:       .allow
		detail:        'rotated credential'
	}
	prevalidate_audit_locked(st, audit_ev) or {
		st.mtx.unlock()
		return err
	}
	pre_ts := st.cfg.clock.now_wall() or {
		errors.destroy_error(err)
		st.mtx.unlock()
		return errors.new_literal(err_provider_failed, .unavailable, 'provisioner clock failed')
	}
	pre_now := pre_ts.unix_seconds()
	if pre_now > 0 && new_ttl_sec > i64(0x7fffffffffffffff) - pre_now {
		st.mtx.unlock()
		return errors.new_literal(err_invalid_input, .invalid_input, 'new_ttl_sec overflows timestamp')
	}
	if stored.enr.has_cred && stored.enr.cred_val.ver_val == max_u64 {
		st.mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'credential version overflow')
	}
	next_ver := if stored.enr.has_cred { stored.enr.cred_val.ver_val + 1 } else { u64(1) }
	provider := st.provider
	tenant := clone_str(st.tenant_val)
	max_cred_bytes := st.cfg.max_credential_bytes
	st.mtx.unlock()

	mut scratch := []u8{len: max_cred_bytes, cap: max_cred_bytes}
	unsafe { scratch.flags.set(.noslices) }
	defer {
		memory.zeroize_bytes(mut scratch)
		unsafe { scratch.free() }
	}
	n := provider.mint_fn(provider.self, mut ctx, tenant, device_key, next_ver, mut scratch) or {
		errors.destroy_error(err)
		if tenant.len > 0 {
			unsafe { tenant.free() }
		}
		return errors.new_literal(err_provider_failed, .unavailable, 'credential minting failed')
	}
	if tenant.len > 0 {
		unsafe { tenant.free() }
	}
	if n <= 0 || n > max_cred_bytes {
		return errors.new_literal(err_provider_failed, .unavailable, 'invalid minted credential length')
	}

	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'provisioner is closed')
	}
	mut stored2 := st.enrollments[device_key] or {
		return errors.new_literal(err_not_found, .not_found, 'enrollment not found')
	}
	if stored2.revoke_pending || stored2.enr.state_val == .revoked
		|| (stored2.enr.has_cred && stored2.enr.cred_val.revoked_val) {
		return errors.new_literal(err_revoked, .conflict, 'cannot rotate revoked enrollment')
	}
	cur_ver2 := if stored2.enr.has_cred { stored2.enr.cred_val.ver_val } else { u64(0) }
	if cur_ver2 == max_u64 || cur_ver2 + 1 != next_ver {
		return errors.new_literal(err_conflict, .conflict, 'concurrent credential rotation conflict')
	}
	if st.cred_seq == max_u64 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'credential sequence overflow')
	}
	prevalidate_audit_locked(st, audit_ev)!
	now_ts := st.cfg.clock.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'provisioner clock failed')
	}
	now := now_ts.unix_seconds()
	if now > 0 && new_ttl_sec > i64(0x7fffffffffffffff) - now {
		return errors.new_literal(err_invalid_input, .invalid_input, 'new_ttl_sec overflows timestamp')
	}
	expires_at := now + new_ttl_sec

	secret_name := 'prov:' + device_key
	defer {
		if secret_name.len > 0 {
			unsafe { secret_name.free() }
		}
	}
	ver := st.store.rotate(actor, secret_name, scratch[..n]) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'secret store rotate failed')
	}
	memory.zeroize_bytes(mut scratch)

	audit_seq := st.audit.append(audit_ev) or {
		errors.destroy_error(err)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'audit append failed')
	}

	st.cred_seq++
	cred_id := 'cred-${st.cred_seq}'
	defer {
		if cred_id != '' {
			unsafe { cred_id.free() }
		}
	}
	mut new_cred := CredentialRef{
		cred_id:     clone_str(cred_id)
		tenant_val:  clone_str(st.tenant_val)
		device_val:  clone_str(device_key)
		secret_val:  clone_str(secret_name)
		ver_val:     ver
		issued_at:   now
		expires_at:  expires_at
		revoked_val: false
		initialized: true
	}
	defer {
		new_cred.destroy()
	}

	if stored2.enr.has_cred {
		stored2.enr.cred_val.destroy()
	}
	stored2.enr = Enrollment{
		tenant_val:  stored2.enr.tenant_val
		device_val:  stored2.enr.device_val
		state_val:   .rotated
		expires_at:  expires_at
		rotations:   stored2.enr.rotations + 1
		cred_val:    new_cred.clone()
		has_cred:    true
		initialized: true
	}
	st.enrollments[device_key] = stored2
	return ProvisionResult{
		dev_id:      stored2.dev_id.clone()
		cred_val:    new_cred.clone()
		state_val:   .rotated
		replay_val:  false
		audit_val:   audit_seq
		initialized: true
	}
}

// revoke irreversibly revokes all credential versions for device_key and records a redacted audit entry.
// Pre-validates full audit input before mutating SecretStore; if vault teardown fails mid-flight,
// enrollment fails closed with revoke_pending = true and revoke may be retried cleanly.
pub fn (mut p Provisioner) revoke(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_key string, reason string) !u64 {
	if p.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized provisioner')
	}
	mut st := p.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'provisioner is closed')
	}
	authorize_locked(mut st, &ctx, actor, cap_tok, right_write)!
	if device_key == '' || reason == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty device_key or reason')
	}
	mut stored := st.enrollments[device_key] or {
		return errors.new_literal(err_not_found, .not_found, 'enrollment not found')
	}
	if !stored.revoke_pending && (stored.enr.state_val == .revoked
		|| (stored.enr.has_cred && stored.enr.cred_val.revoked_val)) {
		return errors.new_literal(err_revoked, .conflict, 'enrollment already revoked')
	}
	audit_ev := security.AuditEventInput{
		severity:      .notice
		category:      'iot.provision'
		actor_subject: actor.subject
		tenant_id:     st.tenant_val
		action:        'revoke'
		resource:      device_key
		outcome:       .allow
		detail:        reason
	}
	prevalidate_audit_locked(st, audit_ev)!
	_ = st.cfg.clock.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'provisioner clock failed')
	}

	secret_name := 'prov:' + device_key
	defer {
		if secret_name.len > 0 {
			unsafe { secret_name.free() }
		}
	}
	st.store.revoke_all_versions(actor, secret_name) or {
		errors.destroy_error(err)
		stored.revoke_pending = true
		stored.enr = enrollment_marked_revoked(stored.enr)
		st.enrollments[device_key] = stored
		return errors.new_literal(err_provider_failed, .unavailable, 'secret store revocation failed')
	}

	stored.revoke_pending = false
	stored.enr = enrollment_marked_revoked(stored.enr)
	st.enrollments[device_key] = stored

	audit_seq := st.audit.append(audit_ev) or {
		errors.destroy_error(err)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'audit append failed')
	}
	return audit_seq
}

// verify_credential checks presented secret bytes in constant time against the active SecretStore version
// for device_key without ever returning raw secret bytes to the caller.
pub fn (mut p Provisioner) verify_credential(ctx &bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_key string, presented []u8) !bool {
	if p.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized provisioner')
	}
	mut st := p.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'provisioner is closed')
	}
	authorize_locked(mut st, ctx, actor, cap_tok, right_read)!
	if device_key == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty device_key')
	}
	stored := st.enrollments[device_key] or {
		return errors.new_literal(err_not_found, .not_found, 'enrollment not found')
	}
	if stored.revoke_pending || stored.enr.state_val == .revoked
		|| (stored.enr.has_cred && stored.enr.cred_val.revoked_val) {
		return false
	}
	now_ts := st.cfg.clock.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'provisioner clock failed')
	}
	if now_ts.unix_seconds() >= stored.enr.expires_at {
		return false
	}
	if presented.len == 0 {
		return false
	}
	secret_name := 'prov:' + device_key
	defer {
		if secret_name.len > 0 {
			unsafe { secret_name.free() }
		}
	}
	mut sb := st.store.get(actor, secret_name) or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'secret store get failed')
	}
	defer {
		sb.destroy()
	}
	mut cmp_ctx := VerifyCmpCtx{
		presented: presented
		matched:   false
	}
	sb.expose(verify_cmp_cb, voidptr(&cmp_ctx))!
	return cmp_ctx.matched
}

// has_active_enrollment reports whether (tenant_id, device_key) currently has a non-revoked, non-expired enrollment.
pub fn (mut p Provisioner) has_active_enrollment(tenant_id string, device_key string) !bool {
	if p.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized provisioner')
	}
	mut st := p.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'provisioner is closed')
	}
	if tenant_id != st.tenant_val {
		return errors.new_literal(err_tenant_mismatch, .conflict, 'tenant mismatch')
	}
	if device_key == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty device_key')
	}
	stored := st.enrollments[device_key] or { return false }
	if stored.revoke_pending || stored.enr.state_val == .revoked || !stored.enr.has_cred
		|| stored.enr.cred_val.revoked_val {
		return false
	}
	now_ts := st.cfg.clock.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'provisioner clock failed')
	}
	return now_ts.unix_seconds() < stored.enr.expires_at
}

// is_credential_version_active reports whether exact credential version (> 0) is currently active and non-expired for (tenant_id, device_key).
pub fn (mut p Provisioner) is_credential_version_active(tenant_id string, device_key string, version u64) !bool {
	if p.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized provisioner')
	}
	mut st := p.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'provisioner is closed')
	}
	if tenant_id != st.tenant_val {
		return errors.new_literal(err_tenant_mismatch, .conflict, 'tenant mismatch')
	}
	if device_key == '' || version == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device_key or version')
	}
	stored := st.enrollments[device_key] or { return false }
	if stored.revoke_pending || stored.enr.state_val == .revoked || !stored.enr.has_cred
		|| stored.enr.cred_val.revoked_val {
		return false
	}
	now_ts := st.cfg.clock.now_wall() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'provisioner clock failed')
	}
	if now_ts.unix_seconds() >= stored.enr.expires_at {
		return false
	}
	return stored.enr.cred_val.ver_val == version
}

// audit_len returns the number of entries recorded in the backing security.AuditLog.
pub fn (mut p Provisioner) audit_len() int {
	if p.state == unsafe { nil } {
		return 0
	}
	mut st := p.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return 0
	}
	return st.audit.len()
}

// audit_entry_at returns an owned copy of the hash-chained security.AuditEntry at index.
pub fn (mut p Provisioner) audit_entry_at(index int) !security.AuditEntry {
	if p.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized provisioner')
	}
	mut st := p.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'provisioner is closed')
	}
	return st.audit.entry_at(index)
}

// audit_head_digest returns the current SHA-256 head digest of the backing security.AuditLog.
pub fn (mut p Provisioner) audit_head_digest() inspect.Digest {
	if p.state == unsafe { nil } {
		return inspect.Digest{}
	}
	mut st := p.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return inspect.Digest{}
	}
	return st.audit.head_digest()
}

// verify_audit_chain verifies the full hash chain integrity of the backing security.AuditLog.
pub fn (mut p Provisioner) verify_audit_chain() ! {
	if p.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized provisioner')
	}
	mut st := p.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'provisioner is closed')
	}
	st.audit.verify_chain()!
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
	mut st := p.state
	p.state = unsafe { nil }
	st.mtx.lock()
	st.closed = true
	st.mtx.unlock()

	for _, mut se in st.enrollments {
		se.destroy()
	}
	unsafe { st.enrollments.free() }
	for _, mut ie in st.idempotency {
		ie.destroy()
	}
	unsafe { st.idempotency.free() }
	st.store.destroy()
	st.audit.destroy()
	if st.tenant_val.len > 0 {
		unsafe { st.tenant_val.free() }
	}
	st.mtx.destroy()
	unsafe { free(st) }
}
