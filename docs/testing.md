# Testing & Verification Strategy — `radoxv/iot`

Every module carries three complementary verification layers:

1. **Native unit, negative, boundary, and error-atomicity suites (`*_test.v`):**
   exercise all public APIs, `.unset`/zero-value rejection, cross-tenant
   rejection, capability/credential/safety-clearance gating, exact capacity
   ceilings, crash recovery, and unchanged-state invariants on error.
2. **Mathematical law and model-based suites (`*_laws_test.v`):**
   verify round-trip, semilattice, conservation, circuit-breaker, freshness,
   and state-machine refinement invariants against independent reference oracles
   with pinned deterministic seeds (see [`docs/laws.md`](laws.md)).
3. **DRIFT behavioural contract & mutant suites (`tools/drift/tests/*_drift_test.v`):**
   execute all 110 cases in `.drift/contracts/iot-*.toml` under `-W -gc none`
   using the vendored `drift_v` bridge (`tools/drift/bridges/drift_v`),
   verifying both `verified` observations and `0 survived` contract mutants.

## Local & CI Verification Gates

| Target | Checks |
| --- | --- |
| `make check-imports` | Strict Phase-05 DAG allow-list, acyclicity, zero `drift_v`/`vlib/log` imports |
| `make check-docs` | Version parity, module doc links, DRIFT count parity, Markdown links, Quick Start `-W -gc none -check` |
| `make ext-probe` | External `VMODULES` consumer importing `iot` + all 10 submodules under GC, `-no-skip-unused`, and `-gc none` ASan/LSan/UBSan |
| `make fmt` | `v fmt -verify` across root, all 10 submodules, and `examples/` |
| `make vet` | `v vet` across every `.v` file including `*_test.v` and DRIFT bridge tests (nonzero on any output) |
| `make test` | Native unit + law suites + runnable examples via `tools/test.py` |
| `make lsan` | Every `*_test.v` and `examples/*/main.v` compiled and executed under `-gc none` GCC ASan/LSan/UBSan (0 leaks) |
| `make tsan` | Concurrent module `*_test.v` binaries (9 mutex-bearing suites) compiled and executed under `-gc none` Linux GCC TSan (`setarch -R`, 0 races; enabled in CI via `run_tsan: true`) |
| `make lint` | `vlint` schema v2 config check + full-tree zero-diagnostic scan (`--check-suppressions`) |
| `make bridge-provenance` | SHA-256 verification of vendored `drift_v` bridge |
| `make drift-check` / `make drift-gate` | DRIFT config/contract integrity and full contract + mutant gate |
| `make check-ci` | Full Linux CI parity: `make check && make tsan` (`make check` keeps `tsan` separate so environments without Linux GCC TSan see zero drift) |
| `v -os windows -check` | Cross-OS Windows check (plus native Windows CI runner) |

For full Linux CI parity locally, run:

```sh
V_C_ERROR_BUG_REPORT_DISABLED=1 make check-ci
```

For an opt-in [Countergreen](https://github.com/rad-ox/countergreen) test-adequacy
replay before merge, invoke `make countergreen` with external `COUNTERGREEN_DIR`
and `COUNTERGREEN_CONFIG` paths outside the checkout. This target is opt-in and
never blocks local pushes.
