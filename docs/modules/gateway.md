# Module `iot.gateway` (V6 Surface: `iot.gateway`)

- **Layer:** 1 (`gateway/gateway.v`, imports `iot`)
- **Error range:** `140600..140699`
- **DRIFT contract:** [`.drift/contracts/iot-gateway.toml`](../../.drift/contracts/iot-gateway.toml)

## Responsibility

Implements a bounded edge gateway (`Gateway`), authorized destination routing
(`Route`, `RouteSpec`, `RoutePolicy` backed by `wire.Endpoint`), explicit
backpressure via `flow.Channel`, and protocol normalization (`ProtocolAdapterRef`)
preserving observation quality without loss.

## Key Types & Signatures

- `pub fn implements_network_listener() bool` (always `false`)
- `pub const right_write`, `pub fn scope_for_tenant(tenant_id) !string` (`/iot/gateway/<tenant_id>`)
- `pub enum IdentityPolicy { unset, authenticated_only, allow_discovery_hint }`
- `pub enum IngressOutcome { unset, routed, routed_evicted_oldest, dropped_backpressure }`
- `ProtocolAdapterRef`: `validate() !` (`normalize_fn` -> `!NormalizedPayload`)
- `RoutePolicy`, `RouteSpec`, `GatewayConfig`, `IngressEnvelope`: `validate() !`
- `NormalizedPayload`: `new_normalized_payload(...) !NormalizedPayload`, `destroy()`
- `NormalizedMessage`: gateway-stamped `route_id()`, `destination_uri()`,
  `tenant_id()`, `device_key()`, `device_trust()`, `device_id_clone()`,
  `topic()`, `payload_view()`, `observed_at()`, `quality()`, `sequence()`, `destroy()`
- `Gateway`: `new_gateway(GatewayConfig, mut cap_reg) !Gateway`,
  `register_adapter(ProtocolAdapterRef) !`,
  `add_route(actor, cap_tok, RouteSpec) !`,
  `remove_route(actor, cap_tok, route_id) !`, `route_count()`,
  `ingest(mut ctx, &IngressEnvelope) !IngressOutcome`,
  `try_receive() !(NormalizedMessage, bool)`, `stats() GatewayStats`,
  `close()`, `destroy()`

## Invariants & Honest Boundaries

- **Authorized routes & gateway-stamped identity:** every `Route` parses and
  validates its destination via `wire.parse_endpoint` and requires canonical
  scope `'/iot/gateway/<tenant_id>'` against the construction-bound
  `CapabilityRegistry`. `Gateway` itself stamps authorized route, destination
  URI, full `DeviceId`/`IdentityTrust`, and sequence onto `NormalizedMessage`.
- **Conservative quality non-upgrade law:** normalization may preserve or
  conservatively degrade `observations.quality.Quality`, never reduce severity
  or strip caveat flags (`err_quality_upgrade_forbidden`).
- **Explicit backpressure:** delegates inflight queuing to `flow.Channel` under
  an explicit non-unset `flow.BackpressurePolicy`.
- **No built-in socket listener:** physical protocol framing/sockets stay in
  external adapters (`implements_network_listener() == false`).
