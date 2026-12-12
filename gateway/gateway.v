// Module gateway implements the V6 `iot.gateway` surface: bounded edge Gateway
// with flow.Channel backpressure, capability-authorized wire.Endpoint Routes,
// IdentityPolicy enforcement, gateway-stamped provenance/identity metadata,
// and ProtocolAdapterRef normalization enforcing conservative quality non-upgrade.
// Layer 1: imports iot.
module gateway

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

// Capability rights required for Gateway route management.
pub const right_write = capabilities.right_write

// implements_network_listener reports whether Gateway binds raw OS network sockets (always false).
pub fn implements_network_listener() bool {
	return false
}

// scope_for_tenant builds the canonical capability path `/iot/gateway/<tenant_id>`.
// Caller owns the returned string under -gc none.
pub fn scope_for_tenant(tenant_id string) !string {
	_ = tenant_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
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
	_ = topic
	_ = payload
	_ = observed_at
	_ = qual
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned topic string and payload bytes idempotently under -gc none.
pub fn (mut p NormalizedPayload) destroy() {
	p = NormalizedPayload{}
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

// destroy releases owned strings, DeviceId, and payload bytes idempotently under -gc none.
pub fn (mut m NormalizedMessage) destroy() {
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
	mtx     sync.Mutex
	closed  bool
	cap_reg &capabilities.CapabilityRegistry = unsafe { nil }
	ch      flow.Channel[NormalizedMessage]
}

// Gateway is a single-owner handle to a heap-stable, mutex-protected bounded edge gateway
// bound at construction to a trusted CapabilityRegistry and flow.Channel.
// destroy() closes, drains and destroys all queued NormalizedMessages before releasing the channel.
pub struct Gateway {
mut:
	state &GatewayState = unsafe { nil }
}

// new_gateway constructs a validated bounded Gateway bound to trusted cap_reg.
pub fn new_gateway(cfg GatewayConfig, mut cap_reg capabilities.CapabilityRegistry) !Gateway {
	cfg.validate()!
	if !cap_reg.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'uninitialized capability registry')
	}
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// register_adapter binds a ProtocolAdapterRef for its declared protocol name.
pub fn (mut g Gateway) register_adapter(adapter ProtocolAdapterRef) ! {
	_ = g
	adapter.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// add_route installs an authorized destination Route after checking tenant and capability scope.
pub fn (mut g Gateway) add_route(actor security.Principal, cap_tok capabilities.CapabilityToken, spec RouteSpec) ! {
	_ = g
	_ = actor
	_ = cap_tok
	spec.validate()!
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// remove_route removes an installed Route for actor's tenant after capability authorization.
pub fn (mut g Gateway) remove_route(actor security.Principal, cap_tok capabilities.CapabilityToken, route_id string) ! {
	_ = g
	_ = actor
	_ = cap_tok
	_ = route_id
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// route_count returns the number of currently installed routes.
pub fn (mut g Gateway) route_count() int {
	_ = g
	return 0
}

// ingest validates budgets, matches an authorized Route, runs ProtocolAdapterRef without holding
// the gateway mutex across blocking channel sends, enforces quality non-upgrade, stamps identity
// and route metadata, and enqueues under flow.BackpressurePolicy.
pub fn (mut g Gateway) ingest(mut ctx bctx.Context, env &IngressEnvelope) !IngressOutcome {
	_ = g
	_ = ctx
	_ = env
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// try_receive drains the next gateway-stamped NormalizedMessage without blocking.
pub fn (mut g Gateway) try_receive() !(NormalizedMessage, bool) {
	_ = g
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// stats returns descriptive GatewayStats counters.
pub fn (mut g Gateway) stats() GatewayStats {
	_ = g
	return GatewayStats{}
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
	g.state = unsafe { nil }
}
