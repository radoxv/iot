# Evidence & Reproducibility — `radoxv/iot`

- `make drift-gate` builds fresh resolved contract views (`.build/resolved`),
  contract mutants (`.build/mutants.json`), and JSONL proof shards
  (`.build/events`, `.build/mut-events`) under `-W -gc none` after verifying
  `tools/drift/bridges/drift_v/PROVENANCE.sha256`.
- `tools/drift/run-drift.sh [pilot|release]` retains an isolated timestamped
  directory under `.drift-work/run.*` containing the phase, DRIFT revision,
  HEAD commit SHA, V version, runner log, resolved views, events, and exit code.
- Authenticated DRIFT CLI verification uses an owner-created
  `tools/drift/cli.sha256` validated by `tools/verify_drift.py`.
- Never mix evidence shards across runs, never fabricate observations, and
  never cite stale runs after source or contract edits. Redact confidential
  inputs before uploading diagnostic artifacts.
- Local pilot runs do not substitute for protected CI or independent acceptance.
  Before release handoff, verify all completion claims against current HEAD
  receipts with [Assertide](https://github.com/rad-ox/assertide).
