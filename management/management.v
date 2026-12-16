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
import strconv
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
	if !is_canonical_id(tenant_id) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid tenant_id for management scope')
	}
	obj_s := object_id.str()
	p1 := '/iot/management/' + tenant_id
	p2 := '/' + obj_s
	res := p1 + p2
	unsafe {
		obj_s.free()
		p1.free()
		p2.free()
	}
	return res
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

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn clone_bytes_noslices(src []u8) []u8 {
	if src.len == 0 {
		return []u8{}
	}
	mut out := []u8{len: src.len, cap: src.len}
	unsafe { out.flags.set(.noslices) }
	for i := 0; i < src.len; i++ {
		out[i] = src[i]
	}
	return out
}

fn decimal_len_u16(v u16) int {
	if v >= 10000 {
		return 5
	}
	if v >= 1000 {
		return 4
	}
	if v >= 100 {
		return 3
	}
	if v >= 10 {
		return 2
	}
	return 1
}

fn write_u16_decimal(mut dst []u8, pos int, v u16) int {
	dlen := decimal_len_u16(v)
	mut rem := v
	for i := pos + dlen - 1; i >= pos; i-- {
		dst[i] = u8(`0`) + u8(rem % 10)
		rem /= 10
	}
	return pos + dlen
}

fn parse_u16_segment(s string, start int) !(u16, int) {
	if start >= s.len {
		return errors.new_literal(err_invalid_object_ref, .invalid_input, 'empty lwm2m object ref segment')
	}
	mut end := start
	for end < s.len && s[end] != u8(`/`) {
		end++
	}
	seg_len := end - start
	if seg_len == 0 || seg_len > 5 {
		return errors.new_literal(err_invalid_object_ref, .invalid_input, 'invalid lwm2m object ref segment length')
	}
	if seg_len > 1 && s[start] == u8(`0`) {
		return errors.new_literal(err_invalid_object_ref, .invalid_input, 'lwm2m object ref segment must not have leading zeros')
	}
	mut val := u32(0)
	for k := start; k < end; k++ {
		b := s[k]
		if b < u8(`0`) || b > u8(`9`) {
			return errors.new_literal(err_invalid_object_ref, .invalid_input, 'lwm2m object ref segment must be ascii digits')
		}
		val = val * 10 + u32(b - u8(`0`))
	}
	if val > 65535 {
		return errors.new_literal(err_invalid_object_ref, .invalid_input, 'lwm2m object ref segment exceeds u16')
	}
	return u16(val), end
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
	// Maximum valid LwM2M object path is `/65535/65535/65535` (18 bytes).
	if schema_version == 0 || path == '' || path.len > 18 || path[0] != u8(`/`)
		|| path[path.len - 1] == u8(`/`) {
		return errors.new_literal(err_invalid_object_ref, .invalid_input, 'invalid lwm2m object ref path')
	}
	obj_id, p1 := parse_u16_segment(path, 1)!
	if p1 >= path.len || path[p1] != u8(`/`) {
		return errors.new_literal(err_invalid_object_ref, .invalid_input, 'lwm2m object ref requires instance id')
	}
	inst_id, p2 := parse_u16_segment(path, p1 + 1)!
	if p2 == path.len {
		return new_object_ref(obj_id, inst_id, 0, false, schema_version)
	}
	if path[p2] != u8(`/`) {
		return errors.new_literal(err_invalid_object_ref, .invalid_input, 'invalid lwm2m object ref separator')
	}
	res_id, p3 := parse_u16_segment(path, p2 + 1)!
	if p3 != path.len {
		return errors.new_literal(err_invalid_object_ref, .invalid_input, 'lwm2m object ref has trailing segments')
	}
	return new_object_ref(obj_id, inst_id, res_id, true, schema_version)
}

// validate verifies non-zero schema_version (and resource_id == 0 when !has_resource).
pub fn (o ObjectRef) validate() ! {
	if o.schema_version == 0 || (!o.has_resource && o.resource_id != 0) {
		return errors.new_literal(err_invalid_object_ref, .invalid_input, 'invalid lwm2m object ref')
	}
}

// format_into writes the canonical LwM2M path into dst without mutating dst on error.
pub fn (o ObjectRef) format_into(mut dst []u8) !int {
	o.validate()!
	mut need := 1 + decimal_len_u16(o.object_id) + 1 + decimal_len_u16(o.instance_id)
	if o.has_resource {
		need += 1 + decimal_len_u16(o.resource_id)
	}
	if dst.len < need {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small')
	}
	mut pos := 0
	dst[pos] = u8(`/`)
	pos++
	pos = write_u16_decimal(mut dst, pos, o.object_id)
	dst[pos] = u8(`/`)
	pos++
	pos = write_u16_decimal(mut dst, pos, o.instance_id)
	if o.has_resource {
		dst[pos] = u8(`/`)
		pos++
		pos = write_u16_decimal(mut dst, pos, o.resource_id)
	}
	return need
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
	if status == .unset || !observed_at.is_valid() || !qual.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid provider response')
	}
	return ProviderResponse{
		status_val:  status
		payload:     clone_bytes_noslices(payload)
		obs_at:      observed_at
		qual_val:    qual
		err_val:     provider_error_code
		initialized: true
	}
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
	if r.initialized && r.payload.cap > 0 {
		unsafe { r.payload.free() }
	}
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
	if r.initialized {
		r.dev_id.destroy()
		if r.payload.cap > 0 {
			unsafe { r.payload.free() }
		}
	}
	r = Report{}
}

struct ManagementClientState {
mut:
	mtx      sync.Mutex
	closed   bool
	cfg      ManagementConfig
	provider ManagementProviderRef
	cap_reg  &capabilities.CapabilityRegistry = unsafe { nil }
	reg      &registry.Registry               = unsafe { nil }
	prov     &provision.Provisioner           = unsafe { nil }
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
	mut st := &ManagementClientState{
		cfg:      ManagementConfig{
			tenant_id:         clone_str(cfg.tenant_id)
			max_payload_bytes: cfg.max_payload_bytes
			max_report_age:    cfg.max_report_age
			credential_policy: cfg.credential_policy
		}
		provider: ManagementProviderRef{
			self:       provider.self
			name:       clone_str(provider.name)
			execute_fn: provider.execute_fn
		}
		cap_reg:  unsafe { &cap_reg }
		reg:      unsafe { &reg }
		prov:     unsafe { &prov }
	}
	st.mtx.init()
	return ManagementClient{
		state: st
	}
}

fn check_ctx(ctx &bctx.Context) ! {
	if !ctx.is_initialized() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'uninitialized context')
	}
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'management operation canceled')
		}
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'management operation deadline exceeded')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid context')
	}
}

fn require_reg_has_device(mut reg registry.Registry, ctx &bctx.Context, device_id &iot.DeviceId) ! {
	ok := reg.has_device(ctx, device_id) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == registry.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'management operation canceled')
		}
		if code == registry.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'management operation deadline exceeded')
		}
		if code == registry.err_tenant_mismatch {
			return errors.new_literal(err_tenant_mismatch, .conflict, 'tenant mismatch')
		}
		if code == registry.err_closed {
			return errors.new_literal(err_closed, .conflict, 'backing registry is closed')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'registry lookup failed')
	}
	if !ok {
		return errors.new_literal(err_device_not_registered, .not_found, 'device is not registered')
	}
}

fn require_prov_active(mut prov provision.Provisioner, tenant_id string, device_key string) ! {
	ok := prov.has_active_enrollment(tenant_id, device_key) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == provision.err_tenant_mismatch {
			return errors.new_literal(err_tenant_mismatch, .conflict, 'tenant mismatch')
		}
		if code == provision.err_closed {
			return errors.new_literal(err_closed, .conflict, 'backing provisioner is closed')
		}
		return errors.new_literal(err_credential_inactive, .conflict, 'credential check failed')
	}
	if !ok {
		return errors.new_literal(err_credential_inactive, .conflict, 'device credential is not active')
	}
}

fn (mut c ManagementClient) execute_op(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_id &iot.DeviceId, obj ObjectRef, op ManagementOp, payload []u8, now provenance.SampleTime, required_right u32) !Report {
	if c.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized management client')
	}
	check_ctx(&ctx)!
	mut st := c.state
	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .conflict, 'management client is closed')
	}
	cfg := st.cfg
	provider := st.provider
	mut cap_reg := st.cap_reg
	mut reg := st.reg
	mut prov := st.prov
	st.mtx.unlock()

	actor.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid principal')
	}
	obj.validate()!
	if !now.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid evaluation time')
	}
	if unsafe { device_id == nil } {
		return errors.new_literal(err_invalid_input, .invalid_input, 'nil device id')
	}
	device_id.require_authenticated() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'device id is not authenticated')
	}
	if payload.len > cfg.max_payload_bytes {
		return errors.new_literal(err_invalid_input, .invalid_input, 'payload exceeds max_payload_bytes')
	}
	if actor.tenant_id != cfg.tenant_id || device_id.tenant_id() != cfg.tenant_id {
		return errors.new_literal(err_tenant_mismatch, .conflict, 'tenant mismatch')
	}

	scope := scope_for_object(cfg.tenant_id, obj.object_id)!
	defer {
		unsafe { scope.free() }
	}
	cap_reg.check(cap_tok, required_right, scope) or {
		errors.destroy_error(err)
		return errors.new_literal(err_unauthorized, .conflict, 'unauthorized management operation')
	}

	require_reg_has_device(mut reg, &ctx, device_id)!

	if cfg.credential_policy == .require_active_enrollment {
		require_prov_active(mut prov, cfg.tenant_id, device_id.device_key())!
	}

	mut resp := &ProviderResponse{}
	unsafe {
		*resp = provider.execute_fn(provider.self, mut ctx, device_id, obj, op, payload) or {
			errors.destroy_error(err)
			free(resp)
			return errors.new_literal(err_provider_failed, .unavailable, 'management provider execution failed')
		}
	}
	defer {
		resp.destroy()
		unsafe { free(resp) }
	}
	if resp.status() == .unset || !resp.observed_at().is_valid() || !resp.quality().is_valid() {
		return errors.new_literal(err_provider_failed, .unavailable, 'invalid provider response')
	}
	resp_payload := resp.payload_view()
	if resp_payload.len > cfg.max_payload_bytes {
		return errors.new_literal(err_provider_failed, .unavailable, 'provider response payload exceeds max_payload_bytes')
	}

	same_domain := resp.observed_at().same_domain(now)
	mut is_fresh := false
	if same_domain {
		age := resp.observed_at().age_at(now) or {
			errors.destroy_error(err)
			time.Duration(-1)
		}
		if age >= 0 && age <= cfg.max_report_age {
			is_fresh = true
		}
	}
	mut status_val := resp.status()
	mut qual_val := resp.quality()
	if status_val == .ok && (!same_domain || !is_fresh || qual_val.is_stale()) {
		status_val = .stale
		qual_val = qual_val.mark_stale(.expired) or {
			errors.destroy_error(err)
			return errors.new_literal(err_provider_failed, .unavailable, 'failed to mark stale quality')
		}
	}

	return Report{
		dev_id:      device_id.clone()
		obj_val:     obj
		op_val:      op
		status_val:  status_val
		payload:     clone_bytes_noslices(resp_payload)
		obs_at:      resp.observed_at()
		qual_val:    qual_val
		err_val:     resp.provider_error_code()
		initialized: true
	}
}

// read executes an authorized LwM2M Read operation and evaluates Report freshness at now.
pub fn (mut c ManagementClient) read(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_id &iot.DeviceId, obj ObjectRef, now provenance.SampleTime) !Report {
	return c.execute_op(mut ctx, actor, cap_tok, device_id, obj, .read, []u8{}, now,
		right_read)
}

// write executes an authorized LwM2M Write operation and evaluates Report freshness at now.
pub fn (mut c ManagementClient) write(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_id &iot.DeviceId, obj ObjectRef, payload []u8, now provenance.SampleTime) !Report {
	return c.execute_op(mut ctx, actor, cap_tok, device_id, obj, .write, payload, now,
		right_write)
}

// execute invokes an authorized LwM2M Execute operation and evaluates Report freshness at now.
pub fn (mut c ManagementClient) execute(mut ctx bctx.Context, actor security.Principal, cap_tok capabilities.CapabilityToken, device_id &iot.DeviceId, obj ObjectRef, args []u8, now provenance.SampleTime) !Report {
	return c.execute_op(mut ctx, actor, cap_tok, device_id, obj, .execute, args, now,
		right_exec)
}

fn parse_i64_ascii(raw []u8) !i64 {
	if raw.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty integer payload')
	}
	mut idx := 0
	mut neg := false
	if raw[0] == u8(`-`) {
		neg = true
		idx = 1
	}
	if idx >= raw.len {
		return errors.new_literal(err_invalid_input, .invalid_input, 'missing integer digits')
	}
	limit := if neg { u64(1) << 63 } else { (u64(1) << 63) - 1 }
	mut acc := u64(0)
	for idx < raw.len {
		b := raw[idx]
		if b < u8(`0`) || b > u8(`9`) {
			return errors.new_literal(err_invalid_input, .invalid_input, 'invalid integer digit')
		}
		d := u64(b - u8(`0`))
		if acc > (limit - d) / 10 {
			return errors.new_literal(err_invalid_input, .invalid_input, 'integer payload overflow')
		}
		acc = acc * 10 + d
		idx++
	}
	if neg {
		if acc == (u64(1) << 63) {
			return i64(-9223372036854775807 - 1)
		}
		return -i64(acc)
	}
	return i64(acc)
}

fn parse_f64_ascii(raw []u8) !f64 {
	if raw.len == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'empty float payload')
	}
	mut idx := 0
	if raw[0] == u8(`-`) || raw[0] == u8(`+`) {
		idx = 1
	}
	if idx >= raw.len {
		return errors.new_literal(err_invalid_input, .invalid_input, 'missing float digits')
	}
	mut digits := 0
	for idx < raw.len && raw[idx] >= u8(`0`) && raw[idx] <= u8(`9`) {
		digits++
		idx++
	}
	if idx < raw.len && raw[idx] == u8(`.`) {
		idx++
		for idx < raw.len && raw[idx] >= u8(`0`) && raw[idx] <= u8(`9`) {
			digits++
			idx++
		}
	}
	if digits == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'missing float mantissa digits')
	}
	if idx < raw.len && (raw[idx] == u8(`e`) || raw[idx] == u8(`E`)) {
		idx++
		if idx < raw.len && (raw[idx] == u8(`-`) || raw[idx] == u8(`+`)) {
			idx++
		}
		if idx >= raw.len || raw[idx] < u8(`0`) || raw[idx] > u8(`9`) {
			return errors.new_literal(err_invalid_input, .invalid_input, 'invalid float exponent')
		}
		for idx < raw.len && raw[idx] >= u8(`0`) && raw[idx] <= u8(`9`) {
			idx++
		}
	}
	if idx != raw.len {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid float payload')
	}
	view := unsafe { tos(&raw[0], raw.len) }
	val := strconv.atof64(view) or {
		mut msg := err.msg()
		errors.destroy_error(err)
		unsafe { msg.free() }
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid float payload')
	}
	if val != val || (val - val) != 0.0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'non-finite float payload')
	}
	return val
}

fn is_valid_utf8(raw []u8) bool {
	mut i := 0
	for i < raw.len {
		b0 := raw[i]
		if b0 <= 0x7F {
			i++
			continue
		}
		if b0 >= 0xC2 && b0 <= 0xDF {
			if raw.len - i < 2 || (raw[i + 1] & 0xC0) != 0x80 {
				return false
			}
			i += 2
			continue
		}
		if b0 == 0xE0 {
			if raw.len - i < 3 || raw[i + 1] < 0xA0 || raw[i + 1] > 0xBF
				|| (raw[i + 2] & 0xC0) != 0x80 {
				return false
			}
			i += 3
			continue
		}
		if (b0 >= 0xE1 && b0 <= 0xEC) || (b0 >= 0xEE && b0 <= 0xEF) {
			if raw.len - i < 3 || (raw[i + 1] & 0xC0) != 0x80 || (raw[i + 2] & 0xC0) != 0x80 {
				return false
			}
			i += 3
			continue
		}
		if b0 == 0xED {
			if raw.len - i < 3 || raw[i + 1] < 0x80 || raw[i + 1] > 0x9F
				|| (raw[i + 2] & 0xC0) != 0x80 {
				return false
			}
			i += 3
			continue
		}
		if b0 == 0xF0 {
			if raw.len - i < 4 || raw[i + 1] < 0x90 || raw[i + 1] > 0xBF
				|| (raw[i + 2] & 0xC0) != 0x80 || (raw[i + 3] & 0xC0) != 0x80 {
				return false
			}
			i += 4
			continue
		}
		if b0 >= 0xF1 && b0 <= 0xF3 {
			if raw.len - i < 4 || (raw[i + 1] & 0xC0) != 0x80 || (raw[i + 2] & 0xC0) != 0x80
				|| (raw[i + 3] & 0xC0) != 0x80 {
				return false
			}
			i += 4
			continue
		}
		if b0 == 0xF4 {
			if raw.len - i < 4 || raw[i + 1] < 0x80 || raw[i + 1] > 0x8F
				|| (raw[i + 2] & 0xC0) != 0x80 || (raw[i + 3] & 0xC0) != 0x80 {
				return false
			}
			i += 4
			continue
		}
		return false
	}
	return true
}

fn decode_payload_to_property_value(raw []u8, value_kind twin.ValueKind) !twin.PropertyValue {
	match value_kind {
		.unset {
			return errors.new_literal(err_invalid_input, .invalid_input, 'value_kind must not be unset')
		}
		.bool_val {
			if (raw.len == 4 && raw[0] == u8(`t`) && raw[1] == u8(`r`) && raw[2] == u8(`u`)
				&& raw[3] == u8(`e`)) || (raw.len == 1 && raw[0] == u8(`1`)) {
				return twin.new_bool_value(true)
			}
			if (raw.len == 5 && raw[0] == u8(`f`) && raw[1] == u8(`a`) && raw[2] == u8(`l`)
				&& raw[3] == u8(`s`) && raw[4] == u8(`e`)) || (raw.len == 1 && raw[0] == u8(`0`)) {
				return twin.new_bool_value(false)
			}
			return errors.new_literal(err_invalid_input, .invalid_input, 'invalid boolean payload')
		}
		.int_val {
			v := parse_i64_ascii(raw)!
			return twin.new_i64_value(v)
		}
		.float_val {
			v := parse_f64_ascii(raw)!
			pv := twin.new_f64_value(v) or {
				errors.destroy_error(err)
				return errors.new_literal(err_invalid_input, .invalid_input, 'invalid float property value')
			}
			return pv
		}
		.string_val {
			if raw.len == 0 {
				return twin.new_string_value('', 1)
			}
			if !is_valid_utf8(raw) {
				return errors.new_literal(err_invalid_input, .invalid_input, 'invalid utf-8 string payload')
			}
			view := unsafe { tos(&raw[0], raw.len) }
			return twin.new_string_value(view, raw.len)
		}
	}
}

// sync_report_to_twin projects a fresh, status-.ok Read Report into tw's ReportedState ONLY
// after verifying exact DeviceId identity match and decoding payload according to value_kind.
// Never mutates tw's DesiredState; rejects stale, non-read, or wrong-device reports atomically.
pub fn sync_report_to_twin(report &Report, mut tw twin.Twin, property_key string, value_kind twin.ValueKind, source provenance.Source) !u64 {
	if !report.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized management report')
	}
	if report.op_val != .read {
		return errors.new_literal(err_invalid_input, .invalid_input, 'only read reports can sync to twin')
	}
	if property_key == '' || value_kind == .unset || !source.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid twin sync arguments')
	}
	mut rid := &iot.DeviceId{}
	unsafe {
		*rid = report.device_id_clone()
	}
	defer {
		rid.destroy()
		unsafe { free(rid) }
	}
	if !tw.matches_device(rid) {
		return errors.new_literal(err_device_mismatch, .conflict, 'report device does not match twin')
	}
	if report.status_val != .ok {
		return errors.new_literal(err_invalid_input, .invalid_input, 'only ok reports can sync to twin')
	}
	mut pv := &twin.PropertyValue{}
	unsafe {
		*pv = decode_payload_to_property_value(report.payload_view(), value_kind) or {
			free(pv)
			return err
		}
	}
	defer {
		pv.destroy()
		unsafe { free(pv) }
	}
	return tw.report_observed(property_key, pv, report.obs_at, report.qual_val, source)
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
	c.state.mtx.lock()
	c.state.closed = true
	if c.state.cfg.tenant_id.len > 0 {
		unsafe { c.state.cfg.tenant_id.free() }
	}
	if c.state.provider.name.len > 0 {
		unsafe { c.state.provider.name.free() }
	}
	c.state.mtx.unlock()
	c.state.mtx.destroy()
	unsafe { free(c.state) }
	c.state = unsafe { nil }
}
