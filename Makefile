SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
export V_C_ERROR_BUG_REPORT_DISABLED := 1

# Verified compiler baseline is pinned in .v-version and tools/v-commit.
# If bootstrapping a local compiler archive under .toolchain/v, verify its
# SHA-256 before extraction and remove .toolchain/v/AGENTS.md after unzipping.
V ?= $(or $(wildcard .toolchain/v/v),$(shell command -v v))
VLINT ?= $(shell command -v vlint)
DRIFT ?= $(shell command -v drift)
COUNTERGREEN_RUNNER ?= v-hermetic
VERSION := $(shell sed -n "s/^[[:space:]]*version: '\(.*\)'[[:space:]]*$$/\1/p" v.mod)
EPOCH := $(shell git log -1 --format=%ct 2>/dev/null || date +%s)
OUT ?= .build/dist
BIN ?=
MODULE_DIRS := registry provision twin firmware fleet gateway offline health management robotfleet
FMT_TARGETS := $(wildcard *.v) $(MODULE_DIRS) examples
VMOD_ROOT := $(CURDIR)/.build/vmodules
VMODULES_PATH := $(VMOD_ROOT):$(shell dirname '$(CURDIR)'):$(HOME)/.vmodules

COVERAGE_FILES := iot.v firmware/firmware.v fleet/fleet.v gateway/batch.v gateway/gateway.v \
	health/health.v management/management.v offline/offline.v offline/seq_dedup.v \
	provision/provision.v registry/registry.v robotfleet/robotfleet.v twin/twin.v

.PHONY: vmod-shim check check-ci check-imports check-docs ext-probe restart-check test coverage fmt vet lsan tsan lint bridge-provenance drift-check drift-gate countergreen package clean

vmod-shim:
	@mkdir -p '$(VMOD_ROOT)'
	@ln -sfn '$(CURDIR)' '$(VMOD_ROOT)/iot'

check: check-imports check-docs ext-probe fmt vet test lsan lint bridge-provenance drift-check drift-gate

check-ci: check tsan

lint:
	@test -n '$(VLINT)' || { echo 'vlint not found in PATH' >&2; exit 2; }
	'$(VLINT)' check-config --config vlint.toml .
	'$(VLINT)' --config vlint.toml --fail-on-warn --check-suppressions .

check-imports:
	python3 tools/check_imports.py

bridge-provenance:
	sha256sum -c --quiet tools/drift/bridges/drift_v/PROVENANCE.sha256

drift-check:
	@test -n '$(DRIFT)' || { echo 'drift not found in PATH' >&2; exit 2; }
	'$(DRIFT)' check .drift

drift-gate: bridge-provenance vmod-shim
	@test -n '$(DRIFT)' || { echo 'drift not found in PATH' >&2; exit 2; }
	@rm -rf .build/events .build/mut-events .build/resolved
	@mkdir -p .build/resolved .build/events .build/mut-events
	'$(DRIFT)' show .drift/contracts --as json --out .build/resolved >/dev/null
	'$(DRIFT)' mutants .drift/contracts --out .build/mutants.json >/dev/null
	VJOBS=1 VMODULES='$(VMODULES_PATH):$(CURDIR)/tools/drift/bridges' DRIFT_CLI='$(DRIFT)' \
		DRIFT_RESOLVED=.build/resolved DRIFT_EVENTS=.build/events \
		DRIFT_MUTANTS=.build/mutants.json DRIFT_MUTATION_EVENTS=.build/mut-events \
		'$(V)' -W -gc none test tools/drift/tests
	'$(DRIFT)' gate .drift/contracts --events .build/events \
		--mutants .build/mutants.json --mutation-events .build/mut-events --explain

countergreen: export CG_DIR_INPUT := $(COUNTERGREEN_DIR)
countergreen: export CG_CONFIG_INPUT := $(COUNTERGREEN_CONFIG)
countergreen: export CG_RUNNER_INPUT := $(COUNTERGREEN_RUNNER)
countergreen:
	@repo=$$(pwd -P); \
	for name in COUNTERGREEN_DIR COUNTERGREEN_CONFIG; do \
		case "$$name" in \
			COUNTERGREEN_DIR) input="$$CG_DIR_INPUT";; \
			COUNTERGREEN_CONFIG) input="$$CG_CONFIG_INPUT";; \
		esac; \
		if [[ -z "$$input" ]]; then echo "countergreen: $$name is required and must be outside the candidate repo" >&2; exit 2; fi; \
		if ! path=$$(realpath -e -- "$$input"); then echo "countergreen: invalid $$name: $$input" >&2; exit 2; fi; \
		case "$$path" in "$$repo"|"$$repo"/*) echo "countergreen: $$name must be outside the candidate repo" >&2; exit 2;; esac; \
		case "$$name" in COUNTERGREEN_DIR) cg_dir="$$path";; COUNTERGREEN_CONFIG) config="$$path";; esac; \
	done; \
	if ! replay=$$(realpath -e -- "$$cg_dir/scripts/review_replay.py") || \
	   [[ ! -f "$$config" || ! -f "$$replay" || "$$replay" == "$$repo/"* ]]; then \
		echo "countergreen: expected an external policy file and Countergreen replay script" >&2; exit 2; \
	fi; \
	cd -- "$$(dirname -- "$$config")"; \
	python3 -B "$$replay" $(COUNTERGREEN_ARGS) --config "$$config" \
		--runner "$$CG_RUNNER_INPUT" --repo-root "$$repo"

restart-check: vmod-shim
	V='$(V)' VMODULES='$(VMODULES_PATH)' python3 tools/restart_check/driver.py

check-docs: vmod-shim
	V='$(V)' VMODULES='$(VMODULES_PATH)' python3 tools/check_docs.py --check-snippets

test: vmod-shim
	V='$(V)' VMODULES='$(VMODULES_PATH)' python3 tools/test.py

coverage: vmod-shim
	rm -rf -- .build/cover
	mkdir -p .build/cover
	VMODULES='$(VMODULES_PATH)' '$(V)' -coverage .build/cover test ./*_test.v $(MODULE_DIRS)
	'$(V)' cover --json .build/cover/report.json .build/cover
	@expected=(); for file in $(COVERAGE_FILES); do \
		path=$$(realpath -e -- "$$file"); expected+=(--expect "$$path"); \
	done; python3 tools/check_v_coverage.py .build/cover/report.json --fail-under 60 "$${expected[@]}"

fmt:
	'$(V)' fmt -verify $(FMT_TARGETS)

vet: vmod-shim
	@mapfile -t v_files < <(find . \( -path './tools' -o -path './.build' -o -path './.vendor' -o -path './.drift*' -o -path './.toolchain' \) -prune -o -type f -name '*.v' -print | sed 's|^\./||' | sort); \
	if [ "$${#v_files[@]}" -eq 0 ]; then echo "no .v files found" >&2; exit 1; fi; \
	out=$$(VMODULES='$(VMODULES_PATH)' '$(V)' vet "$${v_files[@]}" 2>&1); \
	if [ -n "$$out" ]; then echo "$$out" >&2; exit 1; fi
	@shopt -s nullglob; dtests=(tools/drift/tests/*_test.v); \
	for f in "$${dtests[@]}"; do \
		out=$$(VMODULES='$(VMODULES_PATH):$(CURDIR)/tools/drift/bridges' '$(V)' vet "$$f" 2>&1); \
		if [ -n "$$out" ]; then echo "$$out" >&2; exit 1; fi; \
	done

# Compile and run every module test binary AND public example directly under
# -gc none + ASan/LSan/UBSan to verify 0 leaks without instrumenting vtest.
lsan: vmod-shim
	@mkdir -p .build/lsan
	@mapfile -t test_files < <(find . \( -path './tools' -o -path './.build' -o -path './.vendor' -o -path './.drift*' -o -path './.toolchain' \) -prune -o -type f -name '*_test.v' -print | sed 's|^\./||' | sort); \
	if [ "$${#test_files[@]}" -eq 0 ]; then echo "no *_test.v files found" >&2; exit 1; fi; \
	for f in "$${test_files[@]}"; do \
		slug="$${f%.v}"; \
		slug="$${slug//\//_}"; \
		out=".build/lsan/$$slug"; \
		echo "[lsan] $$f"; \
		VMODULES='$(VMODULES_PATH)' '$(V)' -nocache -skip-running -gc none -cc gcc -cflags '-O0 -fsanitize=address,leak,undefined' -o "$$out" "$$f"; \
		ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23 \
		UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "$$out"; \
	done
	@shopt -s nullglob; examples=(examples/*/main.v); \
	if [ "$${#examples[@]}" -eq 0 ]; then echo "no examples/*/main.v files found" >&2; exit 1; fi; \
	for f in "$${examples[@]}"; do \
		dir="$${f%/main.v}"; \
		out=".build/lsan/$${dir//\//_}"; \
		echo "[lsan] $$f"; \
		VMODULES='$(VMODULES_PATH)' '$(V)' -nocache -gc none -cc gcc -cflags '-O0 -fsanitize=address,leak,undefined' -o "$$out" "$$dir"; \
		ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23 \
		UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "$$out" >/dev/null; \
	done

# Run concurrent test binaries under Linux GCC ThreadSanitizer (-gc none).
tsan: vmod-shim
	@mkdir -p .build/tsan
	@for f in firmware/firmware_test.v fleet/fleet_test.v gateway/gateway_test.v health/health_test.v management/management_test.v offline/offline_test.v provision/provision_test.v registry/registry_test.v robotfleet/robotfleet_test.v; do \
		test -f "$$f" || { echo "missing required TSan test file: $$f" >&2; exit 1; }; \
		slug="$${f%.v}"; \
		slug="$${slug//\//_}"; \
		out=".build/tsan/$$slug"; \
		echo "[tsan] $$f"; \
		VMODULES='$(VMODULES_PATH)' '$(V)' -nocache -skip-running -gc none -cc gcc -cflags '-O1 -g -fno-omit-frame-pointer -fsanitize=thread' -o "$$out" "$$f"; \
		setarch "$$(uname -m)" -R env TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 "$$out"; \
	done

# Verify an external VMODULES consumer can import iot + all 10 submodules,
# exercise real constructors, fallible getters, and teardown cleanly under
# default GC, -no-skip-unused (catching transitive generic instantiation such as
# storage.journal -> HashMap[u64, int]), and -gc none + ASan/LSan/UBSan.
ext-probe: vmod-shim
	@tmp='$(CURDIR)/.build/ext-probe.'$$$$; mkdir -p "$$tmp"; \
	trap 'rm -rf "$$tmp"' EXIT; \
	printf 'module main\nimport base.clock\nimport base.context as bctx\nimport base.errors\nimport flow\nimport iot\nimport iot.registry\nimport iot.provision\nimport iot.twin\nimport iot.firmware\nimport iot.fleet\nimport iot.gateway\nimport iot.offline\nimport iot.health\nimport iot.management\nimport iot.robotfleet\nimport observations.provenance\nimport observations.quality\nimport observe\nimport security.identity\nimport security.primitives\nimport syncdata.clock as sclock\nimport time\nfn run_probe() ! {\n\tassert iot.version == "0.3.2"\n\tassert !iot.discovery_is_authenticated()\n\tassert !registry.enforces_os_isolation()\n\tassert !provision.exposes_raw_credentials()\n\tassert !twin.has_implicit_physical_side_effects()\n\tassert !firmware.owns_hardware_secure_boot()\n\tassert !fleet.executes_unapproved_changes()\n\tassert !gateway.implements_network_listener()\n\tassert !offline.is_lossless_under_drop_oldest()\n\tassert !health.issues_automatic_commands()\n\tassert !management.has_builtin_lwm2m_stack()\n\tassert !robotfleet.enforces_physical_safety()\n\tassert !robotfleet.has_motion_actuation_authority()\n\tmut sdw := offline.new_seq_dedup_window(offline.SeqDedupConfig{ window_bits: 64, max_exceptions: 4 })!\n\tdefer { sdw.destroy() }\n\tassert sdw.check(0)!.outcome == .accepted\n\tassert sdw.check(0)!.outcome == .duplicate\n\tsdw_len := sdw.snapshot_encoded_len()!\n\tmut sdw_buf := []u8{len: sdw_len, cap: sdw_len}\n\tdefer { unsafe { sdw_buf.free() } }\n\t_ = sdw.encode_snapshot_into(mut sdw_buf)!\n\tmut sdw_dec := offline.decode_seq_dedup_window(sdw_buf)!\n\tdefer { sdw_dec.destroy() }\n\tassert sdw_dec.peek(0)!.outcome == .duplicate\n\tmut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1_000_000)!\n\tdefer { mc.destroy() }\n\tclk := observe.manual_clock_ref(mc)!\n\tmut bctx_bg := bctx.background()\n\tdefer { bctx_bg.destroy() }\n\tmut ab := gateway.new_adaptive_batcher(gateway.AdaptiveBatchConfig{ min_items: 1, max_items: 4, initial_items: 2, max_bytes: 64, max_age_ns: 1_000_000, mode: .aimd, grow_step: 1, shrink_divisor: 2, max_ready_batches: 2, backpressure: .fail_fast, clock: mc.monotonic_source()! })!\n\tdefer { ab.destroy() }\n\t_, has_dl := ab.next_deadline_ns()!\n\tassert !has_dl\n\t_ = ab.flush_now(mut bctx_bg)!\n\tkey_bytes := [u8(`k`), `e`, `y`, `-`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`, `b`, `c`, `d`, `e`, `f`, `0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `a`, `b`]\n\tdefer { unsafe { key_bytes.free() } }\n\tmut hk := primitives.new_key(primitives.KeyConfig{ key_id: "k1", algorithm: .hmac_sha256, usage: .hmac_auth, policy_mode: .standard_approved_only }, key_bytes)!\n\tdefer { hk.destroy() }\n\tmut tok := identity.sign_hs256_token(identity.ClaimsInput{ key_id: "k1", sub: "d1", iss: "idp.test", aud: "iot", tenant: "t1", jti: "j1", nonce: "n1", exp_unix: 1700003600 }, &hk, 2048)!\n\tdefer { unsafe { tok.free() } }\n\tmut iss := []string{cap: 1}\n\tunsafe { iss.flags.set(.noslices) }\n\tiss << "idp.test".clone()\n\tdefer { unsafe { iss.free() } }\n\tmut algs := []identity.TokenAlg{cap: 1}\n\tunsafe { algs.flags.set(.noslices) }\n\talgs << identity.TokenAlg.hs256\n\tdefer { unsafe { algs.free() } }\n\tmut ver := identity.new_token_verifier(identity.VerifierConfig{ allowed_issuers: iss, expected_audience: "iot", allowed_algs: algs, max_clock_skew_sec: 10, max_token_bytes: 2048, require_nonce: true, require_jti: true, clock: clk })!\n\tdefer { ver.destroy() }\n\tmut cl := ver.verify_hs256(tok, "idp.test", &hk, "n1")!\n\tdefer { cl.destroy() }\n\tmut idn := cl.to_identity()!\n\tdefer { idn.destroy() }\n\tmut did := iot.device_id_from_identity(&idn)!\n\tdefer { did.destroy() }\n\tr1 := sclock.new_replica_id(1)!\n\tmut tw := twin.new_twin(twin.TwinConfig{ device_id: did, local_replica: r1, conflict_policy: .reject_concurrent, max_properties: 8, max_key_bytes: 32, max_value_bytes: 64, max_age: 30 * time.second, vector_clock: sclock.VectorClockConfig{ max_replicas: 4, max_counter: 100 } })!\n\tdefer { tw.destroy() }\n\tmut pv := twin.new_i64_value(7)\n\tdefer { pv.destroy() }\n\t_ = tw.set_desired("rpm", &pv, 0)!\n\tmut df := tw.diff()!\n\tdefer { df.destroy() }\n\tassert df.blocking_delta_count() == 1\n\tmut d0 := df.at(0)!\n\tdefer { d0.destroy() }\n\tassert d0.kind() == .missing_reported\n\tobj := management.parse_object_ref("/3303/0/5700", 1)!\n\tmut obuf := []u8{len: 32, cap: 32}\n\tdefer { unsafe { obuf.free() } }\n\ton := obj.format_into(mut obuf)!\n\tassert on == 12\n\tt0 := provenance.from_instant(mc.monotonic_now()!)!\n\t_ = quality.valid()\n\t_ = t0\n\t_ = flow.BackpressurePolicy.fail_fast\n}\nfn main() {\n\trun_probe() or {\n\t\terrors.destroy_error(err)\n\t\texit(1)\n\t}\n}\n' > "$$tmp/import_probe.v"; \
	VMODULES='$(VMODULES_PATH)' '$(V)' -W -o "$$tmp/imp_gc" "$$tmp/import_probe.v"; \
	"$$tmp/imp_gc"; \
	VMODULES='$(VMODULES_PATH)' '$(V)' -W -no-skip-unused -o "$$tmp/imp_nsu" "$$tmp/import_probe.v"; \
	"$$tmp/imp_nsu"; \
	VMODULES='$(VMODULES_PATH)' '$(V)' -W -nocache -gc none -cc gcc -cflags '-O0 -fsanitize=address,leak,undefined' -o "$$tmp/imp_lsan" "$$tmp/import_probe.v"; \
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "$$tmp/imp_lsan"; \
	cp examples/basic/main.v "$$tmp/ext_probe.v"; \
	VMODULES='$(VMODULES_PATH)' '$(V)' -W -o "$$tmp/ext_gc" "$$tmp/ext_probe.v"; \
	"$$tmp/ext_gc" >/dev/null; \
	VMODULES='$(VMODULES_PATH)' '$(V)' -W -nocache -gc none -cc gcc -cflags '-O0 -fsanitize=address,leak,undefined' -o "$$tmp/ext_lsan" "$$tmp/ext_probe.v"; \
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "$$tmp/ext_lsan" >/dev/null

package:
	tools/package.sh iot '$(VERSION)' '$(EPOCH)' '$(OUT)' $(if $(BIN),'$(BIN)')

clean:
	rm -rf .build dist
