// Module health implements the V6 `iot.health` surface: privacy-aware device
// diagnostics and maintenance logging reusing observations.quality.Quality and
// iot.DeviceStatus, explicit stale/unknown classification, observe.RedactorRef
// sanitization, bounded identifier ceilings, and zero automatic remediation commands.
// Layer 1: imports iot.
module health

import base.errors
import iot
import observations.provenance
import observations.quality
import observe
import security
import sync

// Local stable error codes for module iot.health (140800..140899).
pub const err_invalid_config = 140801
pub const err_uninitialized = 140802
pub const err_invalid_input = 140803
pub const err_not_found = 140804
pub const err_tenant_mismatch = 140805
pub const err_limit_exceeded = 140806
pub const err_clock_domain_mismatch = 140807

// issues_automatic_commands reports whether iot.health triggers automatic remediation commands (always false).
pub fn issues_automatic_commands() bool {
	return false
}

// HealthState classifies evaluated device health with explicit stale and unknown states.
// Zero value .unset fails closed.
pub enum HealthState {
	unset
	healthy
	degraded
	stale
	unknown
	faulty
}

// DiagnosticSeverity classifies the severity of a Diagnostic record.
// Zero value .unset fails closed.
pub enum DiagnosticSeverity {
	unset
	info
	warning
	error
	critical
}

// MaintenanceKind classifies a recorded MaintenanceEvent fact.
// Zero value .unset fails closed.
pub enum MaintenanceKind {
	unset
	inspection
	calibration
	firmware_service
	replacement
	incident_note
}

// HistoryOverflowPolicy selects behaviour when per-device diagnostic/maintenance buffers reach capacity.
// Zero value .unset fails closed.
pub enum HistoryOverflowPolicy {
	unset
	reject_new
	drop_oldest
}

// HealthConfig configures tenant binding, history and identifier bounds, overflow policy, and mandatory redactor.
pub struct HealthConfig {
pub:
	tenant_id                  string
	max_devices                int
	max_diagnostics_per_device int
	max_maintenance_events     int
	max_identifier_bytes       int
	max_detail_bytes           int
	overflow                   HistoryOverflowPolicy
	redactor                   observe.RedactorRef
}

// validate verifies non-empty tenant_id, positive bounds, non-unset overflow policy, and valid redactor.
pub fn (c HealthConfig) validate() ! {
	if c.tenant_id == '' || c.max_devices <= 0 || c.max_diagnostics_per_device <= 0
		|| c.max_maintenance_events <= 0 || c.max_identifier_bytes <= 0 || c.max_detail_bytes <= 0
		|| c.overflow == .unset || !c.redactor.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid health monitor config')
	}
}

// DiagnosticInput supplies a diagnostic observation to be redacted and recorded.
pub struct DiagnosticInput {
pub:
	code        string
	source_id   string
	severity    DiagnosticSeverity
	detail      string
	observed_at provenance.SampleTime
	quality     quality.Quality
}

// validate enforces non-empty code/source, non-unset severity, and valid SampleTime/Quality.
pub fn (d DiagnosticInput) validate() ! {
	if d.code == '' || d.source_id == '' || d.severity == .unset || !d.observed_at.is_valid()
		|| !d.quality.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid diagnostic input')
	}
}

// Diagnostic is an opaque single-owner, privacy-redacted diagnostic entry with code, time, quality, and provenance.
// Call destroy() idempotently under -gc none.
pub struct Diagnostic {
	code_val     string
	source_val   string
	sev_val      DiagnosticSeverity
	detail_val   string
	redacted_val bool
	obs_at       provenance.SampleTime
	qual_val     quality.Quality
	initialized  bool
}

// code returns a borrowed view of d's diagnostic code.
pub fn (d &Diagnostic) code() string {
	return d.code_val
}

// source_id returns a borrowed view of d's source identifier.
pub fn (d &Diagnostic) source_id() string {
	return d.source_val
}

// severity returns d's DiagnosticSeverity.
pub fn (d &Diagnostic) severity() DiagnosticSeverity {
	return d.sev_val
}

// detail returns a borrowed view of d's redacted diagnostic detail text.
pub fn (d &Diagnostic) detail() string {
	return d.detail_val
}

// was_redacted reports whether observe.RedactorRef sanitized d's detail text.
pub fn (d &Diagnostic) was_redacted() bool {
	return d.redacted_val
}

// observed_at returns the SampleTime recorded with d.
pub fn (d &Diagnostic) observed_at() provenance.SampleTime {
	return d.obs_at
}

// quality returns the observations.quality.Quality recorded with d.
pub fn (d &Diagnostic) quality() quality.Quality {
	return d.qual_val
}

// clone returns an independent owned copy of d.
pub fn (d &Diagnostic) clone() Diagnostic {
	if !d.initialized {
		return Diagnostic{}
	}
	return Diagnostic{
		code_val:     d.code_val.clone()
		source_val:   d.source_val.clone()
		sev_val:      d.sev_val
		detail_val:   d.detail_val.clone()
		redacted_val: d.redacted_val
		obs_at:       d.obs_at
		qual_val:     d.qual_val
		initialized:  true
	}
}

// destroy releases owned strings idempotently under -gc none.
pub fn (mut d Diagnostic) destroy() {
	if !d.initialized {
		d = Diagnostic{}
		return
	}
	if d.code_val.len > 0 {
		unsafe { d.code_val.free() }
	}
	if d.source_val.len > 0 {
		unsafe { d.source_val.free() }
	}
	if d.detail_val.len > 0 {
		unsafe { d.detail_val.free() }
	}
	d = Diagnostic{}
}

// MaintenanceEventInput supplies a maintenance fact attributed to a validated security.Principal.
pub struct MaintenanceEventInput {
pub:
	kind              MaintenanceKind
	actor             security.Principal
	provenance_source string
	note              string
	occurred_at       provenance.SampleTime
}

// validate enforces non-unset kind, valid actor Principal, non-empty provenance_source, and valid SampleTime.
pub fn (m MaintenanceEventInput) validate() ! {
	if m.kind == .unset || m.provenance_source == '' || !m.occurred_at.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid maintenance event input')
	}
	m.actor.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid maintenance actor principal')
	}
}

// MaintenanceEvent is an opaque single-owner, privacy-redacted maintenance history record.
// Call destroy() idempotently under -gc none.
pub struct MaintenanceEvent {
	kind_val     MaintenanceKind
	actor_val    string
	prov_val     string
	note_val     string
	redacted_val bool
	occ_at       provenance.SampleTime
	initialized  bool
}

// kind returns m's MaintenanceKind.
pub fn (m &MaintenanceEvent) kind() MaintenanceKind {
	return m.kind_val
}

// actor_subject returns a borrowed view of the verified actor subject.
pub fn (m &MaintenanceEvent) actor_subject() string {
	return m.actor_val
}

// provenance_source returns a borrowed view of the event provenance source.
pub fn (m &MaintenanceEvent) provenance_source() string {
	return m.prov_val
}

// note returns a borrowed view of the redacted maintenance note.
pub fn (m &MaintenanceEvent) note() string {
	return m.note_val
}

// was_redacted reports whether observe.RedactorRef sanitized m's note.
pub fn (m &MaintenanceEvent) was_redacted() bool {
	return m.redacted_val
}

// occurred_at returns the SampleTime at which m occurred.
pub fn (m &MaintenanceEvent) occurred_at() provenance.SampleTime {
	return m.occ_at
}

// clone returns an independent owned copy of m.
pub fn (m &MaintenanceEvent) clone() MaintenanceEvent {
	if !m.initialized {
		return MaintenanceEvent{}
	}
	return MaintenanceEvent{
		kind_val:     m.kind_val
		actor_val:    m.actor_val.clone()
		prov_val:     m.prov_val.clone()
		note_val:     m.note_val.clone()
		redacted_val: m.redacted_val
		occ_at:       m.occ_at
		initialized:  true
	}
}

// destroy releases owned strings idempotently under -gc none.
pub fn (mut m MaintenanceEvent) destroy() {
	if !m.initialized {
		m = MaintenanceEvent{}
		return
	}
	if m.actor_val.len > 0 {
		unsafe { m.actor_val.free() }
	}
	if m.prov_val.len > 0 {
		unsafe { m.prov_val.free() }
	}
	if m.note_val.len > 0 {
		unsafe { m.note_val.free() }
	}
	m = MaintenanceEvent{}
}

// Health is a 0-heap evaluated health summary reusing quality.Quality and iot.ConnectivityState.
pub struct Health {
pub:
	state            HealthState
	quality          quality.Quality
	connectivity     iot.ConnectivityState
	observed_at      provenance.SampleTime
	diagnostic_count int
	critical_count   int
}

// HealthReport pairs an evaluated Health summary with DeviceId, evaluation time, redacted diagnostics, and maintenance history.
// Single owner; call destroy() idempotently under -gc none.
pub struct HealthReport {
	dev_id      iot.DeviceId
	health_val  Health
	diags       []Diagnostic
	maint       []MaintenanceEvent
	eval_at     provenance.SampleTime
	initialized bool
}

// device_id_clone returns an independent owned copy of r's DeviceId.
pub fn (r &HealthReport) device_id_clone() iot.DeviceId {
	return r.dev_id.clone()
}

// evaluated_at returns the SampleTime at which r was evaluated.
pub fn (r &HealthReport) evaluated_at() provenance.SampleTime {
	return r.eval_at
}

// health returns the evaluated Health value.
pub fn (r &HealthReport) health() Health {
	return r.health_val
}

// diagnostic_count returns the number of diagnostics included in r.
pub fn (r &HealthReport) diagnostic_count() int {
	return r.diags.len
}

// diagnostic_at returns an owned clone of the Diagnostic at index.
pub fn (r &HealthReport) diagnostic_at(index int) !Diagnostic {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized health report')
	}
	if index < 0 || index >= r.diags.len {
		return errors.new_literal(err_invalid_input, .invalid_input, 'diagnostic index out of bounds')
	}
	return r.diags[index].clone()
}

// maintenance_count returns the number of maintenance events included in r.
pub fn (r &HealthReport) maintenance_count() int {
	return r.maint.len
}

// maintenance_at returns an owned clone of the MaintenanceEvent at index.
pub fn (r &HealthReport) maintenance_at(index int) !MaintenanceEvent {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized health report')
	}
	if index < 0 || index >= r.maint.len {
		return errors.new_literal(err_invalid_input, .invalid_input, 'maintenance index out of bounds')
	}
	return r.maint[index].clone()
}

// destroy releases all owned report records idempotently under -gc none.
pub fn (mut r HealthReport) destroy() {
	if !r.initialized {
		r = HealthReport{}
		return
	}
	r.dev_id.destroy()
	for mut d in r.diags {
		d.destroy()
	}
	if r.diags.cap > 0 {
		unsafe { r.diags.free() }
	}
	for mut ev in r.maint {
		ev.destroy()
	}
	if r.maint.cap > 0 {
		unsafe { r.maint.free() }
	}
	r = HealthReport{}
}

struct DeviceHealthRecord {
mut:
	dev_id     iot.DeviceId
	has_status bool
	status     iot.DeviceStatus
	diags      []Diagnostic
	maint      []MaintenanceEvent
}

fn (mut r DeviceHealthRecord) destroy() {
	r.dev_id.destroy()
	for mut d in r.diags {
		d.destroy()
	}
	if r.diags.cap > 0 {
		unsafe { r.diags.free() }
	}
	for mut ev in r.maint {
		ev.destroy()
	}
	if r.maint.cap > 0 {
		unsafe { r.maint.free() }
	}
	r = DeviceHealthRecord{}
}

struct HealthMonitorState {
mut:
	mtx     sync.Mutex
	cfg     HealthConfig
	devices map[string]DeviceHealthRecord
	alive   bool
}

// HealthMonitor is a single-owner handle to a heap-stable, mutex-protected health monitor
// storing bounded, privacy-redacted device diagnostics and maintenance history.
// Call destroy() idempotently under -gc none.
pub struct HealthMonitor {
mut:
	state &HealthMonitorState = unsafe { nil }
}

fn validate_device(st &HealthMonitorState, id &iot.DeviceId) ! {
	if id == unsafe { nil } || !id.is_valid() || !id.is_authenticated() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'unauthenticated or invalid device id')
	}
	if id.tenant_id() != st.cfg.tenant_id {
		return errors.new_literal(err_tenant_mismatch, .conflict, 'device tenant mismatch')
	}
}

fn new_device_health_record(id &iot.DeviceId, cfg &HealthConfig) DeviceHealthRecord {
	mut diags := []Diagnostic{cap: cfg.max_diagnostics_per_device}
	unsafe { diags.flags.set(.noslices) }
	mut maint := []MaintenanceEvent{cap: cfg.max_maintenance_events}
	unsafe { maint.flags.set(.noslices) }
	return DeviceHealthRecord{
		dev_id:     id.clone()
		has_status: false
		diags:      diags
		maint:      maint
	}
}

fn evaluate_locked(st &HealthMonitorState, id &iot.DeviceId, now provenance.SampleTime) !Health {
	validate_device(st, id)!
	if !now.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid evaluation sample time')
	}
	key := id.device_key()
	mut diag_count := 0
	mut crit_count := 0
	mut err_count := 0
	mut warn_count := 0
	mut has_status := false
	mut status_val := iot.DeviceStatus{}
	if rec := st.devices[key] {
		has_status = rec.has_status
		status_val = rec.status
		diag_count = rec.diags.len
		for d in rec.diags {
			match d.sev_val {
				.critical { crit_count++ }
				.error { err_count++ }
				.warning { warn_count++ }
				else {}
			}
		}
	}
	if !has_status {
		return Health{
			state:            .unknown
			quality:          quality.unknown(.no_data)!
			connectivity:     .unknown
			observed_at:      now
			diagnostic_count: diag_count
			critical_count:   crit_count
		}
	}
	eval_st := status_val.evaluate_at(now) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == iot.err_clock_domain_mismatch {
			return errors.new_literal(err_clock_domain_mismatch, .invalid_input, 'clock domain mismatch')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid status evaluation time')
	}
	eval_q := eval_st.quality()
	eval_conn := eval_st.connectivity()
	mut state := HealthState.healthy
	if eval_q.is_bad() || crit_count > 0 || err_count > 0 {
		state = .faulty
	} else if eval_q.is_stale() {
		state = .stale
	} else if eval_q.is_unknown() || eval_conn == .unknown {
		state = .unknown
	} else if eval_q.is_uncertain() || eval_conn == .degraded || eval_conn == .offline
		|| warn_count > 0 {
		state = .degraded
	}
	return Health{
		state:            state
		quality:          eval_q
		connectivity:     eval_conn
		observed_at:      eval_st.observed_at()
		diagnostic_count: diag_count
		critical_count:   crit_count
	}
}

// new_health_monitor constructs a validated HealthMonitor.
pub fn new_health_monitor(cfg HealthConfig) !HealthMonitor {
	cfg.validate()!
	owned_cfg := HealthConfig{
		tenant_id:                  cfg.tenant_id.clone()
		max_devices:                cfg.max_devices
		max_diagnostics_per_device: cfg.max_diagnostics_per_device
		max_maintenance_events:     cfg.max_maintenance_events
		max_identifier_bytes:       cfg.max_identifier_bytes
		max_detail_bytes:           cfg.max_detail_bytes
		overflow:                   cfg.overflow
		redactor:                   cfg.redactor
	}
	mut st := &HealthMonitorState{
		cfg:     owned_cfg
		devices: map[string]DeviceHealthRecord{}
		alive:   true
	}
	st.mtx.init()
	return HealthMonitor{
		state: st
	}
}

// record_status updates the latest DeviceStatus for an authenticated tenant device.
pub fn (mut m HealthMonitor) record_status(id &iot.DeviceId, status iot.DeviceStatus) ! {
	if m.state == unsafe { nil } || !m.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized health monitor')
	}
	mut st := m.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	validate_device(st, id)!
	if !status.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid device status')
	}
	key := id.device_key()
	if key in st.devices {
		if st.devices[key].has_status
			&& status.status_revision() <= st.devices[key].status.status_revision() {
			return errors.new_literal(err_invalid_input, .invalid_input, 'device status revision regression')
		}
		st.devices[key].status = status
		st.devices[key].has_status = true
		return
	}
	if st.devices.len >= st.cfg.max_devices {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'max_devices limit exceeded')
	}
	mut rec := new_device_health_record(id, &st.cfg)
	rec.has_status = true
	rec.status = status
	st.devices[key] = rec
}

fn free_str_only(s string) {
	if s != '' {
		unsafe { s.free() }
	}
}

fn sanitize_health_field(redactor observe.RedactorRef, text string, max_bytes int) !(string, bool) {
	return redactor.sanitize_text(text, max_bytes, .truncate) or {
		cat := errors.category_of(err)
		errors.destroy_error(err)
		if cat == .limit_exceeded {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'health field exceeds redactor limits')
		}
		return errors.new_literal(err_invalid_input, .invalid_input, 'health field sanitization failed')
	}
}

// record_diagnostic sanitizes input through observe.RedactorRef, stores it, and reports whether redaction occurred.
pub fn (mut m HealthMonitor) record_diagnostic(id &iot.DeviceId, input DiagnosticInput) !bool {
	if m.state == unsafe { nil } || !m.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized health monitor')
	}
	input.validate()!
	mut st := m.state
	st.mtx.lock()
	if !st.alive {
		st.mtx.unlock()
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized health monitor')
	}
	validate_device(st, id) or {
		st.mtx.unlock()
		return err
	}
	if input.code.len > st.cfg.max_identifier_bytes
		|| input.source_id.len > st.cfg.max_identifier_bytes
		|| input.detail.len > st.cfg.max_detail_bytes {
		st.mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'diagnostic input exceeds byte limits')
	}
	key := id.device_key()
	exists0 := key in st.devices
	if !exists0 && st.devices.len >= st.cfg.max_devices {
		st.mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'max_devices limit exceeded')
	}
	if exists0 && st.devices[key].diags.len >= st.cfg.max_diagnostics_per_device
		&& st.cfg.overflow == .reject_new {
		st.mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'diagnostic history limit exceeded')
	}
	redactor := st.cfg.redactor
	max_id_bytes := st.cfg.max_identifier_bytes
	max_det_bytes := st.cfg.max_detail_bytes
	st.mtx.unlock()

	clean_code, red_code := sanitize_health_field(redactor, input.code, max_id_bytes)!
	clean_source, red_source := sanitize_health_field(redactor, input.source_id, max_id_bytes) or {
		free_str_only(clean_code)
		return err
	}
	clean_detail, red_detail := sanitize_health_field(redactor, input.detail, max_det_bytes) or {
		free_str_only(clean_code)
		free_str_only(clean_source)
		return err
	}
	was_redacted := red_code || red_source || red_detail

	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if !st.alive {
		free_str_only(clean_code)
		free_str_only(clean_source)
		free_str_only(clean_detail)
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized health monitor')
	}
	exists := key in st.devices
	if !exists && st.devices.len >= st.cfg.max_devices {
		free_str_only(clean_code)
		free_str_only(clean_source)
		free_str_only(clean_detail)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'max_devices limit exceeded')
	}
	if exists && st.devices[key].diags.len >= st.cfg.max_diagnostics_per_device
		&& st.cfg.overflow == .reject_new {
		free_str_only(clean_code)
		free_str_only(clean_source)
		free_str_only(clean_detail)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'diagnostic history limit exceeded')
	}
	diag := Diagnostic{
		code_val:     clean_code
		source_val:   clean_source
		sev_val:      input.severity
		detail_val:   clean_detail
		redacted_val: was_redacted
		obs_at:       input.observed_at
		qual_val:     input.quality
		initialized:  true
	}
	if !exists {
		mut rec := new_device_health_record(id, &st.cfg)
		rec.diags << diag
		st.devices[key] = rec
		return was_redacted
	}
	if st.devices[key].diags.len >= st.cfg.max_diagnostics_per_device {
		st.devices[key].diags[0].destroy()
		for i := 1; i < st.devices[key].diags.len; i++ {
			st.devices[key].diags[i - 1] = st.devices[key].diags[i]
		}
		st.devices[key].diags[st.devices[key].diags.len - 1] = diag
	} else {
		st.devices[key].diags << diag
	}
	return was_redacted
}

// record_maintenance sanitizes input through observe.RedactorRef, stores it, and reports whether redaction occurred.
pub fn (mut m HealthMonitor) record_maintenance(id &iot.DeviceId, input MaintenanceEventInput) !bool {
	if m.state == unsafe { nil } || !m.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized health monitor')
	}
	input.validate()!
	mut st := m.state
	st.mtx.lock()
	if !st.alive {
		st.mtx.unlock()
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized health monitor')
	}
	validate_device(st, id) or {
		st.mtx.unlock()
		return err
	}
	if input.actor.tenant_id != st.cfg.tenant_id {
		st.mtx.unlock()
		return errors.new_literal(err_tenant_mismatch, .conflict, 'maintenance actor tenant mismatch')
	}
	if input.actor.subject.len > st.cfg.max_identifier_bytes
		|| input.provenance_source.len > st.cfg.max_identifier_bytes
		|| input.note.len > st.cfg.max_detail_bytes {
		st.mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'maintenance input exceeds byte limits')
	}
	key := id.device_key()
	exists0 := key in st.devices
	if !exists0 && st.devices.len >= st.cfg.max_devices {
		st.mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'max_devices limit exceeded')
	}
	if exists0 && st.devices[key].maint.len >= st.cfg.max_maintenance_events
		&& st.cfg.overflow == .reject_new {
		st.mtx.unlock()
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'maintenance history limit exceeded')
	}
	redactor := st.cfg.redactor
	max_id_bytes := st.cfg.max_identifier_bytes
	max_det_bytes := st.cfg.max_detail_bytes
	st.mtx.unlock()

	clean_actor, red_actor := sanitize_health_field(redactor, input.actor.subject, max_id_bytes)!
	clean_prov, red_prov := sanitize_health_field(redactor, input.provenance_source,
		max_id_bytes) or {
		free_str_only(clean_actor)
		return err
	}
	clean_note, red_note := sanitize_health_field(redactor, input.note, max_det_bytes) or {
		free_str_only(clean_actor)
		free_str_only(clean_prov)
		return err
	}
	was_redacted := red_actor || red_prov || red_note

	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if !st.alive {
		free_str_only(clean_actor)
		free_str_only(clean_prov)
		free_str_only(clean_note)
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized health monitor')
	}
	exists := key in st.devices
	if !exists && st.devices.len >= st.cfg.max_devices {
		free_str_only(clean_actor)
		free_str_only(clean_prov)
		free_str_only(clean_note)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'max_devices limit exceeded')
	}
	if exists && st.devices[key].maint.len >= st.cfg.max_maintenance_events
		&& st.cfg.overflow == .reject_new {
		free_str_only(clean_actor)
		free_str_only(clean_prov)
		free_str_only(clean_note)
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'maintenance history limit exceeded')
	}
	ev := MaintenanceEvent{
		kind_val:     input.kind
		actor_val:    clean_actor
		prov_val:     clean_prov
		note_val:     clean_note
		redacted_val: was_redacted
		occ_at:       input.occurred_at
		initialized:  true
	}
	if !exists {
		mut rec := new_device_health_record(id, &st.cfg)
		rec.maint << ev
		st.devices[key] = rec
		return was_redacted
	}
	if st.devices[key].maint.len >= st.cfg.max_maintenance_events {
		st.devices[key].maint[0].destroy()
		for i := 1; i < st.devices[key].maint.len; i++ {
			st.devices[key].maint[i - 1] = st.devices[key].maint[i]
		}
		st.devices[key].maint[st.devices[key].maint.len - 1] = ev
	} else {
		st.devices[key].maint << ev
	}
	return was_redacted
}

// remove_device evicts a device's tracked health, diagnostic, and maintenance history to reclaim bounded capacity.
pub fn (mut m HealthMonitor) remove_device(id &iot.DeviceId) ! {
	if m.state == unsafe { nil } || !m.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized health monitor')
	}
	mut st := m.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	validate_device(st, id)!
	key := id.device_key()
	if key !in st.devices {
		return errors.new_literal(err_not_found, .not_found, 'device not found in health monitor')
	}
	st.devices[key].destroy()
	st.devices.delete(key)
}

// evaluate computes the current Health summary at now, preserving explicit .stale and .unknown states.
pub fn (mut m HealthMonitor) evaluate(id &iot.DeviceId, now provenance.SampleTime) !Health {
	if m.state == unsafe { nil } || !m.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized health monitor')
	}
	mut st := m.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	return evaluate_locked(st, id, now)
}

// report builds an owned HealthReport containing evaluated Health, redacted diagnostics, and maintenance events.
pub fn (mut m HealthMonitor) report(id &iot.DeviceId, now provenance.SampleTime) !HealthReport {
	if m.state == unsafe { nil } || !m.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized health monitor')
	}
	mut st := m.state
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	h := evaluate_locked(st, id, now)!
	key := id.device_key()
	mut diags_copy := []Diagnostic{}
	mut maint_copy := []MaintenanceEvent{}
	if rec := st.devices[key] {
		if rec.diags.len > 0 {
			diags_copy = []Diagnostic{cap: rec.diags.len}
			unsafe { diags_copy.flags.set(.noslices) }
			for i := 0; i < rec.diags.len; i++ {
				if rec.diags[i].initialized {
					diags_copy << rec.diags[i].clone()
				}
			}
		}
		if rec.maint.len > 0 {
			maint_copy = []MaintenanceEvent{cap: rec.maint.len}
			unsafe { maint_copy.flags.set(.noslices) }
			for i := 0; i < rec.maint.len; i++ {
				if rec.maint[i].initialized {
					maint_copy << rec.maint[i].clone()
				}
			}
		}
	}
	return HealthReport{
		dev_id:      id.clone()
		health_val:  h
		diags:       diags_copy
		maint:       maint_copy
		eval_at:     now
		initialized: true
	}
}

// destroy releases all owned device histories and heap state idempotently under -gc none.
pub fn (mut m HealthMonitor) destroy() {
	if m.state == unsafe { nil } {
		return
	}
	mut st := m.state
	m.state = unsafe { nil }
	st.mtx.lock()
	st.alive = false
	for _, mut rec in st.devices {
		rec.destroy()
	}
	unsafe { st.devices.free() }
	if st.cfg.tenant_id.len > 0 {
		unsafe { st.cfg.tenant_id.free() }
	}
	st.mtx.unlock()
	st.mtx.destroy()
	unsafe { free(st) }
}
