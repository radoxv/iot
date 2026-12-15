// Module gateway implements the V6 `iot.gateway` surface: bounded edge Gateway
// with flow.Channel backpressure, capability-authorized wire.Endpoint Routes,
// IdentityPolicy enforcement, gateway-stamped provenance/identity metadata,
// and ProtocolAdapterRef normalization enforcing conservative quality non-upgrade.
// Layer 1: imports iot.
module gateway

import base.clock
import base.context as bctx
import base.errors
import flow
import iot
import observations.provenance
import observations.quality
import security
import security.capabilities
import sync
import wire

// Local stable error codes for module iot.gateway (140600..140699).
pub const err_invalid_config = 140601
pub const err_uninitialized = 140602
pub const err_invalid_input = 140603
pub const err_route_denied = 140604
pub const err_unauthorized = 140605
pub const err_backpressure_full = 140606
pub const err_quality_upgrade_forbidden = 140607
pub const err_limit_exceeded = 140608
pub const err_closed = 140609
pub const err_canceled = 140610
pub const err_deadline_exceeded = 140611
pub const err_adapter_failed = 140612
pub const err_not_found = 140613
pub const err_clock_domain_mismatch = 140614
pub const err_clock_regression = 140615
pub const err_overflow = 140616

// Capability rights required for Gateway route management.
pub const right_write = capabilities.right_write

// implements_network_listener reports whether Gateway binds raw OS network sockets (always false).
pub fn implements_network_listener() bool {
	return false
}

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn free_str_only(s string) {
	if s != '' {
		unsafe { s.free() }
	}
}

fn clone_bytes(src []u8) []u8 {
	if src.len == 0 {
		mut empty := []u8{}
		unsafe { empty.flags.set(.noslices) }
		return empty
	}
	mut out := []u8{len: src.len}
	unsafe {
		out.flags.set(.noslices)
		vmemcpy(out.data, src.data, src.len)
	}
	return out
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

// scope_for_tenant builds the canonical capability path `/iot/gateway/<tenant_id>`.
// Caller owns the returned string under -gc none.
pub fn scope_for_tenant(tenant_id string) !string {
	if !is_canonical_id(tenant_id) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid tenant_id for gateway scope')
	}
	return '/iot/gateway/' + tenant_id
}

// IdentityPolicy selects whether a Route requires authenticated DeviceIds or permits discovery hints.
// Zero value .unset fails closed.
pub enum IdentityPolicy {
	unset
	authenticated_only
	allow_discovery_hint
}

// IngressOutcome reports exact queue acceptance, eviction, or backpressure drop status.
// Zero value .unset fails closed.
pub enum IngressOutcome {
	unset
	routed
	routed_evicted_oldest
	dropped_backpressure
}

// RoutePolicy configures identity, minimum quality usability, and payload ceiling for a Route.
pub struct RoutePolicy {
pub:
	identity_policy   IdentityPolicy
	min_usability     quality.UsabilityPolicy
	max_payload_bytes int
}

// validate rejects .unset policies or non-positive max_payload_bytes fail-closed.
pub fn (p RoutePolicy) validate() ! {
	if p.identity_policy == .unset || p.min_usability == .unset || p.max_payload_bytes <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid route policy')
	}
}

// RouteSpec defines an authorized ingress-to-destination route validated via wire.parse_endpoint.
pub struct RouteSpec {
pub:
	route_id        string
	tenant_id       string
	topic_prefix    string
	protocol        string
	destination_uri string
	allowed_schemes []string
	policy          RoutePolicy
}

// validate verifies non-empty route fields, RoutePolicy, and strict wire.parse_endpoint validation.
pub fn (s RouteSpec) validate() ! {
	if s.route_id == '' || s.tenant_id == '' || s.topic_prefix == '' || s.protocol == ''
		|| s.destination_uri == '' || s.allowed_schemes.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid route spec')
	}
	s.policy.validate()!
	mut ep := wire.parse_endpoint(s.destination_uri, s.allowed_schemes, 512) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid route destination uri')
	}
	ep.destroy()
}

// Route represents an installed, authorized destination route inside a Gateway.
// Single owner; call destroy() idempotently under -gc none.
pub struct Route {
	route_id_val string
	tenant_val   string
	prefix_val   string
	proto_val    string
	dest_uri_val string
	policy_val   RoutePolicy
	initialized  bool
mut:
	endpoint wire.Endpoint
}

// route_id returns a borrowed view of r's route identifier.
pub fn (r &Route) route_id() string {
	return r.route_id_val
}

// tenant_id returns a borrowed view of r's tenant identifier.
pub fn (r &Route) tenant_id() string {
	return r.tenant_val
}

// destination_uri returns a borrowed view of r's validated canonical destination URI.
pub fn (r &Route) destination_uri() string {
	return r.dest_uri_val
}

// policy returns r's RoutePolicy.
pub fn (r &Route) policy() RoutePolicy {
	return r.policy_val
}

// destroy releases owned strings and wire.Endpoint idempotently under -gc none.
pub fn (mut r Route) destroy() {
	if !r.initialized {
		r = Route{}
		return
	}
	free_str_only(r.route_id_val)
	free_str_only(r.tenant_val)
	free_str_only(r.prefix_val)
	free_str_only(r.proto_val)
	free_str_only(r.dest_uri_val)
	r.endpoint.destroy()
	r = Route{}
}

// IngressEnvelope supplies a raw protocol message arriving at Gateway.ingest.
pub struct IngressEnvelope {
pub:
	device_id   iot.DeviceId
	protocol    string
	topic       string
	payload     []u8
	observed_at provenance.SampleTime
	quality     quality.Quality
}

// validate verifies valid DeviceId, non-empty protocol/topic, and valid SampleTime/Quality.
pub fn (e IngressEnvelope) validate() ! {
	if !e.device_id.is_valid() || e.protocol == '' || e.topic == '' || !e.observed_at.is_valid()
		|| !e.quality.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid ingress envelope')
	}
}

// NormalizedPayload carries only the protocol-normalized content returned by ProtocolAdapterRef.
// Gateway itself stamps authorized route_id, destination_uri, DeviceId/IdentityTrust, and sequence.
// Single owner; construct via new_normalized_payload and call destroy() under -gc none.
pub struct NormalizedPayload {
	topic_val   string
	payload     []u8
	obs_at      provenance.SampleTime
	qual_val    quality.Quality
	initialized bool
}

// new_normalized_payload constructs a validated owned NormalizedPayload for adapter callbacks.
pub fn new_normalized_payload(topic string, payload []u8, observed_at provenance.SampleTime, qual quality.Quality) !NormalizedPayload {
	if topic == '' || !observed_at.is_valid() || !qual.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid normalized payload inputs')
	}
	return NormalizedPayload{
		topic_val:   clone_str(topic)
		payload:     clone_bytes(payload)
		obs_at:      observed_at
		qual_val:    qual
		initialized: true
	}
}

// destroy releases owned topic string and payload bytes idempotently under -gc none.
pub fn (mut p NormalizedPayload) destroy() {
	if !p.initialized {
		p = NormalizedPayload{}
		return
	}
	free_str_only(p.topic_val)
	if p.payload.cap > 0 {
		unsafe { p.payload.free() }
	}
	p = NormalizedPayload{}
}

fn free_normalized_payload_fields(topic string, payload []u8) {
	free_str_only(topic)
	if payload.cap > 0 {
		unsafe { payload.free() }
	}
}

// NormalizedMessage is an opaque single-owner gateway-stamped message drained via try_receive.
// Preserves full iot.DeviceId (including IdentityTrust), destination_uri, SampleTime, and Quality.
// Call destroy() idempotently under -gc none.
pub struct NormalizedMessage {
	route_val   string
	dest_val    string
	dev_id      iot.DeviceId
	topic_val   string
	payload     []u8
	obs_at      provenance.SampleTime
	qual_val    quality.Quality
	seq_val     u64
	initialized bool
}

// is_valid reports whether m holds an initialized NormalizedMessage.
pub fn (m &NormalizedMessage) is_valid() bool {
	return m.initialized
}

// route_id returns a borrowed view of m's matched route identifier.
pub fn (m &NormalizedMessage) route_id() string {
	return m.route_val
}

// destination_uri returns a borrowed view of m's authorized destination endpoint URI.
pub fn (m &NormalizedMessage) destination_uri() string {
	return m.dest_val
}

// tenant_id returns a borrowed view of m's stamped tenant identifier.
pub fn (m &NormalizedMessage) tenant_id() string {
	return m.dev_id.tenant_id()
}

// device_key returns a borrowed view of m's stamped device key.
pub fn (m &NormalizedMessage) device_key() string {
	return m.dev_id.device_key()
}

// device_trust returns m's stamped IdentityTrust (distinguishing authenticated devices from discovery hints).
pub fn (m &NormalizedMessage) device_trust() iot.IdentityTrust {
	return m.dev_id.trust()
}

// device_id_clone returns an independent owned copy of m's stamped iot.DeviceId.
pub fn (m &NormalizedMessage) device_id_clone() iot.DeviceId {
	return m.dev_id.clone()
}

// topic returns a borrowed view of m's normalized topic.
pub fn (m &NormalizedMessage) topic() string {
	return m.topic_val
}

// payload_view returns a non-owning view of m's normalized payload bytes.
pub fn (m &NormalizedMessage) payload_view() []u8 {
	return m.payload
}

// observed_at returns m's preserved SampleTime.
pub fn (m &NormalizedMessage) observed_at() provenance.SampleTime {
	return m.obs_at
}

// quality returns m's preserved or conservatively degraded observations.quality.Quality.
pub fn (m &NormalizedMessage) quality() quality.Quality {
	return m.qual_val
}

// sequence returns m's gateway-assigned monotonic sequence number.
pub fn (m &NormalizedMessage) sequence() u64 {
	return m.seq_val
}

// clone returns an independent owned copy of m (or an invalid zero value if m is uninitialized).
pub fn (m &NormalizedMessage) clone() NormalizedMessage {
	if !m.initialized {
		return NormalizedMessage{}
	}
	return NormalizedMessage{
		route_val:   clone_str(m.route_val)
		dest_val:    clone_str(m.dest_val)
		dev_id:      m.dev_id.clone()
		topic_val:   clone_str(m.topic_val)
		payload:     clone_bytes(m.payload)
		obs_at:      m.obs_at
		qual_val:    m.qual_val
		seq_val:     m.seq_val
		initialized: true
	}
}

// destroy releases owned strings, DeviceId, and payload bytes idempotently under -gc none.
pub fn (mut m NormalizedMessage) destroy() {
	if !m.initialized {
		m = NormalizedMessage{}
		return
	}
	free_str_only(m.route_val)
	free_str_only(m.dest_val)
	m.dev_id.destroy()
	free_str_only(m.topic_val)
	if m.payload.cap > 0 {
		unsafe { m.payload.free() }
	}
	m = NormalizedMessage{}
}

// NormalizeFn normalizes raw into an owned NormalizedPayload without upgrading quality.
pub type NormalizeFn = fn (self voidptr, raw &IngressEnvelope, max_payload_bytes int) !NormalizedPayload

// ProtocolAdapterRef is a borrowed vtable handle to an external protocol normalization adapter.
pub struct ProtocolAdapterRef {
pub:
	self         voidptr
	name         string
	protocol     string
	normalize_fn NormalizeFn = unsafe { nil }
}

// validate verifies non-empty name/protocol and non-nil normalize_fn.
pub fn (a ProtocolAdapterRef) validate() ! {
	if a.name == '' || a.protocol == '' || a.normalize_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'incomplete protocol adapter')
	}
}

// GatewayConfig configures gateway identity, budgets, and explicit flow.BackpressurePolicy.
pub struct GatewayConfig {
pub:
	gateway_id        string
	max_routes        int
	max_adapters      int
	max_inflight      int
	max_payload_bytes int
	backpressure      flow.BackpressurePolicy
}

// validate verifies non-empty gateway_id, positive ceilings, and non-unset backpressure policy.
pub fn (c GatewayConfig) validate() ! {
	if c.gateway_id == '' || c.max_routes <= 0 || c.max_adapters <= 0 || c.max_inflight <= 0
		|| c.max_payload_bytes <= 0 || c.backpressure == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid gateway config')
	}
}

// GatewayStats reports descriptive ingress, routing, and backpressure counters.
pub struct GatewayStats {
pub:
	accepted              u64
	evicted_oldest        u64
	dropped_backpressure  u64
	rejected_unauthorized u64
	rejected_quality      u64
	routed_bytes          u64
	inflight              int
}

struct GatewayState {
mut:
	mtx                   sync.Mutex
	closed                bool
	cfg                   GatewayConfig
	cap_reg               &capabilities.CapabilityRegistry = unsafe { nil }
	adapters              map[string]ProtocolAdapterRef
	routes                []Route
	ch                    flow.Channel[NormalizedMessage]
	next_seq              u64
	accepted              u64
	evicted_oldest        u64
	dropped_backpressure  u64
	rejected_unauthorized u64
	rejected_quality      u64
	routed_bytes          u64
}

// Gateway is a single-owner handle to a heap-stable, mutex-protected bounded edge gateway
// bound at construction to a trusted CapabilityRegistry and flow.Channel.
// destroy() closes, drains and destroys all queued NormalizedMessages before releasing the channel.
pub struct Gateway {
mut:
	state &GatewayState = unsafe { nil }
}

fn check_ctx(ctx &bctx.Context) ! {
	if !ctx.is_initialized() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'uninitialized context')
	}
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'gateway operation canceled')
		}
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'gateway operation deadline exceeded')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid context')
	}
}

// new_gateway constructs a validated bounded Gateway bound to trusted cap_reg.
pub fn new_gateway(cfg GatewayConfig, mut cap_reg capabilities.CapabilityRegistry) !Gateway {
	cfg.validate()!
	if !cap_reg.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'uninitialized capability registry')
	}
	ch := flow.new_channel[NormalizedMessage](flow.ChannelConfig{
		capacity:     cfg.max_inflight
		backpressure: cfg.backpressure
	}) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid gateway channel config')
	}
	init_routes := if cfg.max_routes < 64 { cfg.max_routes } else { 64 }
	mut routes := []Route{cap: init_routes}
	unsafe { routes.flags.set(.noslices) }
	mut st := &GatewayState{
		cfg:      GatewayConfig{
			gateway_id:        clone_str(cfg.gateway_id)
			max_routes:        cfg.max_routes
			max_adapters:      cfg.max_adapters
			max_inflight:      cfg.max_inflight
			max_payload_bytes: cfg.max_payload_bytes
			backpressure:      cfg.backpressure
		}
		cap_reg:  &cap_reg
		adapters: map[string]ProtocolAdapterRef{}
		routes:   routes
		ch:       ch
		next_seq: 1
	}
	st.mtx.init()
	return Gateway{
		state: st
	}
}

// register_adapter binds a ProtocolAdapterRef for its declared protocol name.
pub fn (mut g Gateway) register_adapter(adapter ProtocolAdapterRef) ! {
	if g.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized gateway')
	}
	adapter.validate()!
	g.state.mtx.lock()
	defer {
		g.state.mtx.unlock()
	}
	if g.state.closed {
		return errors.new_literal(err_closed, .closed, 'gateway is closed')
	}
	if adapter.protocol in g.state.adapters {
		return errors.new_literal(err_invalid_input, .invalid_input, 'duplicate protocol adapter')
	}
	if g.state.adapters.len >= g.state.cfg.max_adapters {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'gateway adapter limit exceeded')
	}
	g.state.adapters[adapter.protocol] = ProtocolAdapterRef{
		self:         adapter.self
		name:         clone_str(adapter.name)
		protocol:     clone_str(adapter.protocol)
		normalize_fn: adapter.normalize_fn
	}
}

// add_route installs an authorized destination Route after checking tenant and capability scope.
pub fn (mut g Gateway) add_route(actor security.Principal, cap_tok capabilities.CapabilityToken, spec RouteSpec) ! {
	if g.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized gateway')
	}
	actor.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid actor principal')
	}
	spec.validate()!
	if actor.tenant_id != spec.tenant_id {
		return errors.new_literal(err_unauthorized, .conflict, 'actor tenant mismatch for route')
	}
	scope := scope_for_tenant(spec.tenant_id)!
	defer {
		free_str_only(scope)
	}
	g.state.cap_reg.check(cap_tok, right_write, scope) or {
		errors.destroy_error(err)
		return errors.new_literal(err_unauthorized, .conflict, 'unauthorized gateway route write')
	}
	mut ep := wire.parse_endpoint(spec.destination_uri, spec.allowed_schemes, 512) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid route destination uri')
	}
	mut buf := []u8{len: 512}
	n := ep.format_into(mut buf) or {
		unsafe { buf.free() }
		ep.destroy()
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'failed to format route destination uri')
	}
	mut exact := []u8{len: n}
	unsafe {
		exact.flags.set(.noslices)
		if n > 0 {
			vmemcpy(exact.data, buf.data, n)
		}
		buf.free()
	}
	dest_uri := exact.bytestr()
	unsafe { exact.free() }

	g.state.mtx.lock()
	if g.state.closed {
		g.state.mtx.unlock()
		free_str_only(dest_uri)
		ep.destroy()
		return errors.new_literal(err_closed, .closed, 'gateway is closed')
	}
	for r in g.state.routes {
		if r.tenant_val == spec.tenant_id && r.route_id_val == spec.route_id {
			g.state.mtx.unlock()
			free_str_only(dest_uri)
			ep.destroy()
			return errors.new_literal(err_invalid_input, .invalid_input, 'duplicate route_id')
		}
	}
	if g.state.routes.len >= g.state.cfg.max_routes {
		g.state.mtx.unlock()
		free_str_only(dest_uri)
		ep.destroy()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'gateway route limit exceeded')
	}
	g.state.routes << Route{
		route_id_val: clone_str(spec.route_id)
		tenant_val:   clone_str(spec.tenant_id)
		prefix_val:   clone_str(spec.topic_prefix)
		proto_val:    clone_str(spec.protocol)
		dest_uri_val: dest_uri
		policy_val:   spec.policy
		initialized:  true
		endpoint:     ep
	}
	g.state.mtx.unlock()
}

// remove_route removes an installed Route for actor's tenant after capability authorization.
pub fn (mut g Gateway) remove_route(actor security.Principal, cap_tok capabilities.CapabilityToken, route_id string) ! {
	if g.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized gateway')
	}
	actor.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid actor principal')
	}
	if route_id == '' {
		return errors.new_literal(err_invalid_input, .invalid_input, 'route_id must not be empty')
	}
	scope := scope_for_tenant(actor.tenant_id)!
	defer {
		free_str_only(scope)
	}
	g.state.cap_reg.check(cap_tok, right_write, scope) or {
		errors.destroy_error(err)
		return errors.new_literal(err_unauthorized, .conflict, 'unauthorized gateway route removal')
	}
	g.state.mtx.lock()
	defer {
		g.state.mtx.unlock()
	}
	if g.state.closed {
		return errors.new_literal(err_closed, .closed, 'gateway is closed')
	}
	mut idx := -1
	for i := 0; i < g.state.routes.len; i++ {
		if g.state.routes[i].route_id_val == route_id
			&& g.state.routes[i].tenant_val == actor.tenant_id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errors.new_literal(err_not_found, .not_found, 'route not found')
	}
	mut removed := g.state.routes[idx]
	g.state.routes.delete(idx)
	removed.destroy()
}

// route_count returns the number of currently installed routes.
pub fn (mut g Gateway) route_count() int {
	if g.state == unsafe { nil } {
		return 0
	}
	g.state.mtx.lock()
	n := g.state.routes.len
	g.state.mtx.unlock()
	return n
}

fn (mut g Gateway) prepare_normalized_message(mut ctx bctx.Context, env &IngressEnvelope) !NormalizedMessage {
	if g.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized gateway')
	}
	check_ctx(&ctx)!
	env.validate()!
	mut st := g.state
	if env.payload.len > st.cfg.max_payload_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'ingress payload exceeds gateway max_payload_bytes')
	}

	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'gateway is closed')
	}
	env_tenant := env.device_id.tenant_id()
	mut best_idx := -1
	mut best_prefix_len := -1
	for i := 0; i < st.routes.len; i++ {
		r := st.routes[i]
		if r.tenant_val == env_tenant && r.proto_val == env.protocol
			&& env.topic.starts_with(r.prefix_val) {
			if r.prefix_val.len > best_prefix_len {
				best_idx = i
				best_prefix_len = r.prefix_val.len
			}
		}
	}
	if best_idx < 0 {
		st.rejected_unauthorized = sat_add_u64(st.rejected_unauthorized, 1)
		st.mtx.unlock()
		return errors.new_literal(err_route_denied, .conflict, 'no authorized route matches ingress envelope')
	}
	matched := st.routes[best_idx]
	if env.payload.len > matched.policy_val.max_payload_bytes {
		st.mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'ingress payload exceeds route max_payload_bytes')
	}
	if matched.policy_val.identity_policy == .authenticated_only
		&& !env.device_id.is_authenticated() {
		st.rejected_unauthorized = sat_add_u64(st.rejected_unauthorized, 1)
		st.mtx.unlock()
		return errors.new_literal(err_unauthorized, .conflict, 'route requires authenticated device identity')
	}
	adapter := st.adapters[env.protocol] or {
		st.mtx.unlock()
		return errors.new_literal(err_not_found, .not_found, 'protocol adapter not registered')
	}
	if st.next_seq == max_u64 {
		st.mtx.unlock()
		return errors.new_literal(err_overflow, .invalid_input, 'gateway sequence overflow')
	}
	route_id := clone_str(matched.route_id_val)
	dest_uri := clone_str(matched.dest_uri_val)
	policy := matched.policy_val
	seq := st.next_seq
	st.next_seq++
	gw_max_bytes := st.cfg.max_payload_bytes
	st.mtx.unlock()

	max_bytes := if policy.max_payload_bytes < gw_max_bytes {
		policy.max_payload_bytes
	} else {
		gw_max_bytes
	}

	np := adapter.normalize_fn(adapter.self, env, max_bytes) or {
		free_str_only(route_id)
		free_str_only(dest_uri)
		errors.destroy_error(err)
		return errors.new_literal(err_adapter_failed, .unavailable, 'protocol adapter normalization failed')
	}
	if !np.initialized || np.topic_val == '' || !np.obs_at.is_valid() || !np.qual_val.is_valid() {
		free_normalized_payload_fields(np.topic_val, np.payload)
		free_str_only(route_id)
		free_str_only(dest_uri)
		return errors.new_literal(err_adapter_failed, .unavailable, 'protocol adapter returned invalid normalized payload')
	}
	if np.payload.len > max_bytes {
		free_normalized_payload_fields(np.topic_val, np.payload)
		free_str_only(route_id)
		free_str_only(dest_uri)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'normalized payload exceeds max_payload_bytes')
	}
	if np.qual_val.severity() < env.quality.severity()
		|| (np.qual_val.flags() & env.quality.flags()) != env.quality.flags() {
		free_normalized_payload_fields(np.topic_val, np.payload)
		free_str_only(route_id)
		free_str_only(dest_uri)
		st.mtx.lock()
		st.rejected_quality = sat_add_u64(st.rejected_quality, 1)
		st.mtx.unlock()
		return errors.new_literal(err_quality_upgrade_forbidden, .invalid_input, 'adapter attempted quality upgrade or flag strip')
	}
	usable := np.qual_val.is_usable(policy.min_usability) or {
		free_normalized_payload_fields(np.topic_val, np.payload)
		free_str_only(route_id)
		free_str_only(dest_uri)
		errors.destroy_error(err)
		st.mtx.lock()
		st.rejected_quality = sat_add_u64(st.rejected_quality, 1)
		st.mtx.unlock()
		return errors.new_literal(err_quality_upgrade_forbidden, .invalid_input, 'invalid quality usability policy')
	}
	if !usable {
		free_normalized_payload_fields(np.topic_val, np.payload)
		free_str_only(route_id)
		free_str_only(dest_uri)
		st.mtx.lock()
		st.rejected_quality = sat_add_u64(st.rejected_quality, 1)
		st.mtx.unlock()
		return errors.new_literal(err_quality_upgrade_forbidden, .invalid_input, 'normalized quality does not meet route min_usability')
	}

	return NormalizedMessage{
		route_val:   route_id
		dest_val:    dest_uri
		dev_id:      env.device_id.clone()
		topic_val:   np.topic_val
		payload:     np.payload
		obs_at:      np.obs_at
		qual_val:    np.qual_val
		seq_val:     seq
		initialized: true
	}
}

// ingest validates budgets, matches an authorized Route, runs ProtocolAdapterRef without holding
// the gateway mutex across blocking channel sends, enforces quality non-upgrade, stamps identity
// and route metadata, and enqueues under flow.BackpressurePolicy.
pub fn (mut g Gateway) ingest(mut ctx bctx.Context, env &IngressEnvelope) !IngressOutcome {
	msg := g.prepare_normalized_message(mut ctx, env)!
	payload_len := msg.payload.len
	mut st := g.state

	res := st.ch.send(mut ctx, msg) or {
		mut m := msg
		m.destroy()
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == flow.err_full {
			return errors.new_literal(err_backpressure_full, .limit_exceeded, 'gateway backpressure queue is full')
		}
		if code == flow.err_closed {
			return errors.new_literal(err_closed, .closed, 'gateway is closed')
		}
		if code == flow.err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'gateway ingest canceled')
		}
		if code == flow.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'gateway ingest deadline exceeded')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'gateway channel send failed')
	}

	match res.status {
		.accepted {
			st.mtx.lock()
			st.accepted = sat_add_u64(st.accepted, 1)
			st.routed_bytes = sat_add_u64(st.routed_bytes, u64(payload_len))
			st.mtx.unlock()
			return .routed
		}
		.dropped_oldest {
			if res.has_evicted {
				mut ev := res.evicted
				ev.destroy()
			}
			st.mtx.lock()
			st.accepted = sat_add_u64(st.accepted, 1)
			st.evicted_oldest = sat_add_u64(st.evicted_oldest, 1)
			st.routed_bytes = sat_add_u64(st.routed_bytes, u64(payload_len))
			st.mtx.unlock()
			return .routed_evicted_oldest
		}
		.dropped_newest {
			mut m := msg
			m.destroy()
			st.mtx.lock()
			st.dropped_backpressure = sat_add_u64(st.dropped_backpressure, 1)
			st.mtx.unlock()
			return .dropped_backpressure
		}
		.unset {
			mut m := msg
			m.destroy()
			return errors.new_literal(err_invalid_input, .internal, 'unexpected channel send status')
		}
	}
}

// ingest_batched validates, normalizes, and stamps env identically to ingest, then pushes
// the resulting NormalizedMessage into batcher using batcher's bound monotonic clock.
//
// Accounting & ordering notes: GatewayStats.accepted and routed_bytes record messages handed
// to batcher (batch-level drops/evictions under .drop_newest/.drop_oldest are reported in
// batcher.stats()). Message sequence numbers are reserved at route admission prior to
// external adapter execution, so concurrent producers may hand off out of reservation order.
pub fn (mut g Gateway) ingest_batched(mut ctx bctx.Context, env &IngressEnvelope, mut batcher AdaptiveBatcher) !BatchPushResult {
	if g.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized gateway')
	}
	if !batcher.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	mut msg := g.prepare_normalized_message(mut ctx, env)!
	payload_len := msg.payload.len
	res := batcher.push(mut ctx, mut msg) or {
		msg.destroy()
		return err
	}
	mut st := g.state
	st.mtx.lock()
	st.accepted = sat_add_u64(st.accepted, 1)
	st.routed_bytes = sat_add_u64(st.routed_bytes, u64(payload_len))
	st.mtx.unlock()
	return res
}

// ingest_batched_at validates, normalizes, and stamps env identically to ingest, then pushes
// the resulting NormalizedMessage into batcher at explicit monotonic Instant now.
//
// Performs a fast prevalidation of now (domain and current monotonicity) before invoking the
// external adapter; authoritative serialized monotonicity is enforced inside batcher.push_at
// (concurrent callers capturing instants out of order may still fail push_at after adapter execution).
pub fn (mut g Gateway) ingest_batched_at(mut ctx bctx.Context, env &IngressEnvelope, mut batcher AdaptiveBatcher, now clock.Instant) !BatchPushResult {
	if g.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized gateway')
	}
	if !batcher.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized adaptive batcher')
	}
	batcher.check_instant(now)!
	mut msg := g.prepare_normalized_message(mut ctx, env)!
	payload_len := msg.payload.len
	res := batcher.push_at(mut ctx, mut msg, now) or {
		msg.destroy()
		return err
	}
	mut st := g.state
	st.mtx.lock()
	st.accepted = sat_add_u64(st.accepted, 1)
	st.routed_bytes = sat_add_u64(st.routed_bytes, u64(payload_len))
	st.mtx.unlock()
	return res
}

// try_receive drains the next gateway-stamped NormalizedMessage without blocking.
pub fn (mut g Gateway) try_receive() !(NormalizedMessage, bool) {
	if g.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized gateway')
	}
	r := g.state.ch.try_recv() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == flow.err_closed {
			return errors.new_literal(err_closed, .closed, 'gateway is closed')
		}
		return errors.new_literal(err_uninitialized, .invalid_input, 'gateway channel uninitialized')
	}
	match r.status {
		.item {
			return r.value, true
		}
		.empty {
			return NormalizedMessage{}, false
		}
		.closed {
			return errors.new_literal(err_closed, .closed, 'gateway is closed')
		}
		.unset {
			return NormalizedMessage{}, false
		}
	}
}

// stats returns descriptive GatewayStats counters.
pub fn (mut g Gateway) stats() GatewayStats {
	if g.state == unsafe { nil } {
		return GatewayStats{}
	}
	g.state.mtx.lock()
	s := GatewayStats{
		accepted:              g.state.accepted
		evicted_oldest:        g.state.evicted_oldest
		dropped_backpressure:  g.state.dropped_backpressure
		rejected_unauthorized: g.state.rejected_unauthorized
		rejected_quality:      g.state.rejected_quality
		routed_bytes:          g.state.routed_bytes
		inflight:              g.state.ch.len()
	}
	g.state.mtx.unlock()
	return s
}

// close synchronizes, marks the Gateway closed, and closes the underlying flow.Channel idempotently.
pub fn (mut g Gateway) close() {
	if g.state == unsafe { nil } {
		return
	}
	g.state.mtx.lock()
	g.state.closed = true
	g.state.ch.close()
	g.state.mtx.unlock()
}

// destroy closes, drains and destroys every queued NormalizedMessage, frees routes/channel,
// and releases heap state idempotently under -gc none.
pub fn (mut g Gateway) destroy() {
	if g.state == unsafe { nil } {
		return
	}
	mut st := g.state
	g.state = unsafe { nil }
	st.mtx.lock()
	st.closed = true
	st.ch.close()
	st.mtx.unlock()

	for {
		r := st.ch.try_recv() or {
			errors.destroy_error(err)
			break
		}
		if r.status == .item {
			mut m := r.value
			m.destroy()
		} else {
			break
		}
	}
	st.ch.destroy()

	for i := 0; i < st.routes.len; i++ {
		st.routes[i].destroy()
	}
	if st.routes.cap > 0 {
		unsafe { st.routes.free() }
	}
	akeys := st.adapters.keys()
	for ak in akeys {
		if a := st.adapters[ak] {
			free_str_only(a.name)
			free_str_only(a.protocol)
		}
	}
	if akeys.cap > 0 {
		unsafe { akeys.free() }
	}
	unsafe { st.adapters.free() }
	free_str_only(st.cfg.gateway_id)
	st.mtx.destroy()
	unsafe { free(st) }
}
