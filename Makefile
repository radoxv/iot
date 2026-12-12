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

.PHONY: vmod-shim check check-imports check-docs ext-probe test fmt vet lsan lint bridge-provenance drift-check drift-gate countergreen package clean

vmod-shim:
	@mkdir -p '$(VMOD_ROOT)'
	@ln -sfn '$(CURDIR)' '$(VMOD_ROOT)/iot'

check: check-imports check-docs ext-probe fmt vet test lsan lint bridge-provenance drift-check drift-gate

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

check-docs: vmod-shim
	V='$(V)' VMODULES='$(VMODULES_PATH)' python3 tools/check_docs.py --check-snippets

test: vmod-shim
	V='$(V)' VMODULES='$(VMODULES_PATH)' python3 tools/test.py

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

# Verify an external VMODULES consumer can import iot + all 10 submodules
# cleanly under default GC, -no-skip-unused (catching transitive generic
# instantiation such as storage.journal -> HashMap[u64, int]), and -gc none + LSan.
ext-probe: vmod-shim
	@tmp='$(CURDIR)/.build/ext-probe.'$$$$; mkdir -p "$$tmp"; \
	trap 'rm -rf "$$tmp"' EXIT; \
	printf 'module main\nimport iot\nimport iot.registry\nimport iot.provision\nimport iot.twin\nimport iot.firmware\nimport iot.fleet\nimport iot.gateway\nimport iot.offline\nimport iot.health\nimport iot.management\nimport iot.robotfleet\nfn main() {\n\tassert iot.version == "0.1.0"\n\tassert !iot.discovery_is_authenticated()\n\tassert !registry.enforces_os_isolation()\n\tassert !provision.exposes_raw_credentials()\n\tassert !twin.has_implicit_physical_side_effects()\n\tassert !firmware.owns_hardware_secure_boot()\n\tassert !fleet.executes_unapproved_changes()\n\tassert !gateway.implements_network_listener()\n\tassert !offline.is_lossless_under_drop_oldest()\n\tassert !health.issues_automatic_commands()\n\tassert !management.has_builtin_lwm2m_stack()\n\tassert !robotfleet.enforces_physical_safety()\n}\n' > "$$tmp/import_probe.v"; \
	VMODULES='$(VMODULES_PATH)' '$(V)' -W -o "$$tmp/imp_gc" "$$tmp/import_probe.v"; \
	"$$tmp/imp_gc"; \
	VMODULES='$(VMODULES_PATH)' '$(V)' -W -no-skip-unused -o "$$tmp/imp_nsu" "$$tmp/import_probe.v"; \
	"$$tmp/imp_nsu"; \
	cp examples/basic/main.v "$$tmp/ext_probe.v"; \
	VMODULES='$(VMODULES_PATH)' '$(V)' -W -o "$$tmp/ext_gc" "$$tmp/ext_probe.v"; \
	"$$tmp/ext_gc" >/dev/null; \
	VMODULES='$(VMODULES_PATH)' '$(V)' -W -nocache -gc none -cc gcc -cflags '-O0 -fsanitize=address,leak,undefined' -o "$$tmp/ext_lsan" "$$tmp/ext_probe.v"; \
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 LSAN_OPTIONS=exitcode=23 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "$$tmp/ext_lsan" >/dev/null

package:
	tools/package.sh iot '$(VERSION)' '$(EPOCH)' '$(OUT)' $(if $(BIN),'$(BIN)')

clean:
	rm -rf .build dist
