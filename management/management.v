// Module management implements the V6 `iot.management` surface: LwM2M-aligned
// versioned ObjectRef addressing, ManagementClient bound at construction to
// trusted CapabilityRegistry, Registry, Provisioner, and ManagementProviderRef,
// fail-closed CredentialPolicy, freshness-checked Reports, and device-verified
// reported-only Twin synchronization.
// Layer 2: imports iot, iot.registry, iot.provision, iot.twin.
module management

import base.context as bctx
import base.errors
import iot
import iot.provision
import iot.registry
import iot.twin
import observations.provenance
import observations.quality
import security
import security.capabilities
import sync
import time

// Local stable error codes for module iot.management (140900..140999).
pub const err_invalid_config = 140901
pub const err_uninitialized = 140902
pub const err_invalid_input = 140903
pub const err_invalid_object_ref = 140904
pub const err_unauthorized = 140905
pub const err_tenant_mismatch = 140906
pub const err_device_not_registered = 140907
pub const err_credential_inactive = 140908
pub const err_provider_failed = 140909
pub const err_canceled = 140911
pub const err_deadline_exceeded = 140912
pub const err_closed = 140913
pub const err_buffer_too_small = 140914
pub const err_device_mismatch = 140915

// Capability rights required for ManagementClient operations.
pub const right_read = capabilities.right_read
pub const right_write = capabilities.right_write
pub const right_exec = capabilities.right_exec

// has_builtin_lwm2m_stack reports whether iot.management embeds a CoAP/DTLS LwM2M wire stack (always false).
pub fn has_builtin_lwm2m_stack() bool {
	return false
}

// scope_for_object builds the canonical capability path `/iot/management/<tenant_id>/<object_id>`.
// Caller owns the returned string under -gc none.
pub fn scope_for_object(tenant_id string, object_id u16) !string {
	_ = tenant_id
	_ = object_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// CredentialPolicy selects whether ManagementClient requires active enrollment verification via Provisioner.
// Zero value .unset fails closed (no fail-open boolean default).
pub enum CredentialPolicy {
	unset
	require_active_enrollment
	skip_provisioner_check
}

// ManagementOp identifies a remote LwM2M operation. Zero value .unset fails closed.
pub enum ManagementOp {
	unset
	read
	write
	execute
}

// ReportStatus classifies the observed outcome of a ManagementClient operation.
// Zero value .unset fails closed.
pub enum ReportStatus {
	unset
	ok
	not_found
	provider_error
	stale
}

// ObjectRef is a 0-heap schema-versioned LwM2M `/<obj>/<inst>` or `/<obj>/<inst>/<res>` reference.
pub struct ObjectRef {
pub:
	object_id      u16
	instance_id    u16
	resource_id    u16
	has_resource   bool
	schema_version u32
}

// new_object_ref constructs a validated ObjectRef with strictly positive schema_version.
pub fn new_object_ref(object_id u16, instance_id u16, resource_id u16, has_resource bool, schema_version u32) !ObjectRef {
	obj := ObjectRef{
		object_id:      object_id
		instance_id:    instance_id
		resource_id:    resource_id
		has_resource:   has_resource
		schema_version: schema_version
	}
	obj.validate()!
	return obj
}

// parse_object_ref strictly parses `/<obj>/<inst>` or `/<obj>/<inst>/<res>` into a validated ObjectRef.
pub fn parse_object_ref(path string, schema_version u32) !ObjectRef {
	_ = path
	_ = schema_version
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// validate verifies non-zero schema_version (and resource_id == 0 when !has_resource).
pub fn (o ObjectRef) validate() ! {
	if o.schema_version == 0 || (!o.has_resource && o.resource_id != 0) {
		return errors.new_literal(err_invalid_object_ref, .invalid_input, 'invalid lwm2m object ref')
	}
}

// format_into writes the canonical LwM2M path into dst without mutating dst on error.
pub fn (o ObjectRef) format_into(mut dst []u8) !int {
	_ = o
	_ = dst
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// ProviderResponse is an opaque single-owner provider execution outcome returned by ManagementProviderRef.
// Must be constructed via new_provider_response so payload ownership is unambiguous under -gc none.
pub struct ProviderResponse {
	status_val  ReportStatus
	payload     []u8
	obs_at      provenance.SampleTime
	qual_val    quality.Quality
	err_val     int
	initialized bool
}

// new_provider_response constructs an owned, validated ProviderResponse with deep-cloned payload bytes.
pub fn new_provider_response(status ReportStatus, payload []u8, observed_at provenance.SampleTime, qual quality.Quality, provider_error_code int) !ProviderResponse {
	_ = status
	_ = payload
	_ = observed_at
	_ = qual
	_ = provider_error_code
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// status returns r's ReportStatus.
pub fn (r &ProviderResponse) status() ReportStatus {
	return r.status_val
}

// payload_view returns a non-owning view of r's payload bytes.
pub fn (r &ProviderResponse) payload_view() []u8 {
	return r.payload
}

// observed_at returns r's SampleTime.
pub fn (r &ProviderResponse) observed_at() provenance.SampleTime {
	return r.obs_at
}

// quality returns r's observations.quality.Quality.
pub fn (r &ProviderResponse) quality() quality.Quality {
	return r.qual_val
}

// provider_error_code returns r's provider diagnostic error code.
pub fn (r &ProviderResponse) provider_error_code() int {
	return r.err_val
}

// destroy releases owned payload bytes idempotently under -gc none.
pub fn (mut r ProviderResponse) destroy() {
	r = ProviderResponse{}
}

// ExecuteOpFn executes a single authorized LwM2M operation on an external management provider.
pub type ExecuteOpFn = fn (self voidptr, mut ctx bctx.Context, device_id &iot.DeviceId, obj ObjectRef, op ManagementOp, write_payload []u8) !ProviderResponse

// ManagementProviderRef is a borrowed vtable handle to an external LwM2M management transport provider.
pub struct ManagementProviderRef {
pub:
	self       voidptr
	name       string
	execute_fn ExecuteOpFn = unsafe { nil }
}

// validate verifies non-empty provider name and non-nil execute_fn.
pub fn (p ManagementProviderRef) validate() ! {
	if p.name == '' || p.execute_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete management provider')
	}
}

// ManagementConfig configures tenant scope, payload limits, freshness window, and fail-closed CredentialPolicy.
pub struct ManagementConfig {
pub:
	tenant_id         string
	max_payload_bytes int
	max_report_age    time.Duration
	credential_policy CredentialPolicy
}

// validate verifies non-empty tenant_id, positive limits, and non-unset credential_policy.
pub fn (c ManagementConfig) validate() ! {
	if c.tenant_id == '' || c.max_payload_bytes <= 0 || c.max_report_age <= 0
		|| c.credential_policy == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid management config')
	}
}

// Report captures the freshness-evaluated outcome of a remote LwM2M operation bound to its DeviceId.
// Single owner; call destroy() idempotently under -gc none.
pub struct Report {
	dev_id      iot.DeviceId
	obj_val     ObjectRef
	op_val      ManagementOp
	status_val  ReportStatus
	payload     []u8
	obs_at      provenance.SampleTime
	qual_val    quality.Quality
	err_val     int
	initialized bool
}

// device_id_clone returns an independent owned copy of r's target DeviceId.
pub fn (r &Report) device_id_clone() iot.DeviceId {
	return r.dev_id.clone()
}

// matches_device reports whether r targets the same (tenant_id, device_key) as id.
pub fn (r &Report) matches_device(id &iot.DeviceId) bool {
	return r.initialized && r.dev_id.same_device(id)
}

// status returns r's evaluated ReportStatus.
pub fn (r &Report) status() ReportStatus {
	return r.status_val
}

// object returns r's ObjectRef.
pub fn (r &Report) object() ObjectRef {
	return r.obj_val
}

// op returns r's ManagementOp.
pub fn (r &Report) op() ManagementOp {
	return r.op_val
}

// payload_view returns a non-owning view of r's response payload bytes.
pub fn (r &Report) payload_view() []u8 {
	return r.payload
}

// observed_at returns the SampleTime reported by the provider.
pub fn (r &Report) observed_at() provenance.SampleTime {
	return r.obs_at
}

// quality returns r's evaluated observations.quality.Quality.
pub fn (r &Report) quality() quality.Quality {
	return r.qual_val
}

// error_code returns the provider diagnostic error code (0 on success).
pub fn (r &Report) error_code() int {
	return r.err_val
}

// destroy releases owned DeviceId and payload bytes idempotently under -gc none.
pub fn (mut r Report) destroy() {
	r = Report{}
}

struct ManagementClientState {
mut:
	mtx     sync.Mutex
	closed  bool
	cap_reg &capabilities.CapabilityRegistry = unsafe { nil }
	reg     &registry.Registry               = unsafe { nil }
	prov    &provision.Provisioner           = unsafe { nil }
}

// ManagementClient is a single-owner handle to a heap-stable, mutex-protected LwM2M management
// client bound at construction to trusted CapabilityRegistry, Registry, and Provisioner instances.
// Call destroy() idempotently under -gc none.
pub struct ManagementClient {
mut:
	state &ManagementClientState = unsafe { nil }
}

// new_management_client constructs a validated ManagementClient bound to tenant-matching trusted authorities.
pub fn new_management_client(cfg ManagementConfig, provider ManagementProviderRef, mut cap_reg capabilities.CapabilityRegistry, mut reg registry.Registry, mut prov provision.Provisioner) !ManagementClient {
	cfg.validate()!
	provider.validate()!
	if !cap_reg.is_valid() || !reg.is_valid() || reg.tenant_id() != cfg.tenant_id {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid or tenant-mismatched capability/device registry')
	}
	if cfg.credential_policy == .require_active_enrollment
		&& (!prov.is_valid() || prov.tenant_id() != cfg.tenant_id) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'active credential policy requires tenant-matching provisioner')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// read executes an authorized LwM2M Read operation and evaluates Report freshness at now.
pub fn (mut c ManagementClient) read(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_id &iot.DeviceId, obj ObjectRef, now provenance.SampleTime) !Report {
	_ = c
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = device_id
	obj.validate()!
	_ = now
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// write executes an authorized LwM2M Write operation and evaluates Report freshness at now.
pub fn (mut c ManagementClient) write(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_id &iot.DeviceId, obj ObjectRef, payload []u8, now provenance.SampleTime) !Report {
	_ = c
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = device_id
	obj.validate()!
	_ = payload
	_ = now
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// execute invokes an authorized LwM2M Execute operation and evaluates Report freshness at now.
pub fn (mut c ManagementClient) execute(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_id &iot.DeviceId, obj ObjectRef, args []u8, now provenance.SampleTime) !Report {
	_ = c
	_ = ctx
	_ = actor
	_ = cap_tok
	_ = device_id
	obj.validate()!
	_ = args
	_ = now
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// sync_report_to_twin projects a fresh, status-.ok Read Report into tw's ReportedState ONLY
// after verifying exact DeviceId identity match and decoding payload according to value_kind.
// Never mutates tw's DesiredState; rejects stale, non-read, or wrong-device reports atomically.
pub fn sync_report_to_twin(report &Report, mut tw twin.Twin, property_key string, value_kind twin.ValueKind, source provenance.Source) !u64 {
	_ = report
	_ = tw
	_ = property_key
	_ = value_kind
	_ = source
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// close synchronizes and marks c closed idempotently.
pub fn (mut c ManagementClient) close() {
	if c.state == unsafe { nil } {
		return
	}
	c.state.mtx.lock()
	c.state.closed = true
	c.state.mtx.unlock()
}

// destroy releases heap state idempotently under -gc none.
pub fn (mut c ManagementClient) destroy() {
	if c.state == unsafe { nil } {
		return
	}
	c.state = unsafe { nil }
}
