# DRIFT Harness for `radoxv/iot`

- Contracts live in `.drift/contracts/iot-*.toml` (profile `iot-api@1`).
- Vendored bridge `tools/drift/bridges/drift_v` is integrity-checked against
  `tools/drift/bridges/drift_v/PROVENANCE.sha256` before every run.
- Bridge tests live under `tools/drift/tests/` and import `iot` and
  `iot.<submod>` with fully qualified module paths.
- Run `make drift-check` and `make drift-gate` locally, or
  `tools/drift/run-drift.sh [pilot|release]` for archived evidence runs.
- Never self-approve contracts or fabricate proof artifacts; approval seals
  are applied exclusively by the owner via `drift approve`.
