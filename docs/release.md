# Release Checklist — `radoxv/iot`

1. Verify `v.mod` version matches `iot.v` (`pub const version`), clean
   `CHANGELOG.md` heading `## X.Y.Z` (without date), and pinned `v_deps` tags
   in `.github/workflows/ci.yml`.
2. Obtain explicit owner approval on `.drift/config.toml` and all 11
   `.drift/contracts/iot-*.toml` files (`drift check .drift` and
   `drift sweep .drift/contracts --root . --json` clean).
3. Run full local pre-flight: `V_C_ERROR_BUG_REPORT_DISABLED=1 make check`
   (`check-imports`, `check-docs`, `ext-probe`, `fmt`, `vet`, `test`, `lsan`
   0 leaks, `lint` 0 diagnostics, `bridge-provenance`, `drift-check`,
   `drift-gate` 0 survived mutants) plus `v -os windows -check`.
4. Optionally run a [Countergreen](https://github.com/rad-ox/countergreen)
   test-adequacy review on the implementation diff against the Phase-3 base SHA.
5. Push to `main` and verify green GitHub Actions CI on both Linux and Windows
   (`ci / ci-gate`).
6. Harden the GitHub repository via
   `tools/harden-github-repo.sh --repo radoxv/iot --ci-check "ci / ci-gate" --topics "vlang,library,gc-none,iot,device,twin,firmware,fleet,gateway,offline" --discussions`.
7. Build and verify reproducible source archive and inner/outer `SHA256SUMS`
   with `make package`.
8. Push annotated tag `vX.Y.Z` and confirm `.github/workflows/release.yml`
   publishes the GitHub Release, verified assets, and SLSA provenance
   attestation.
9. Run `python3 industrial_plan/release-closeout.py --repo radoxv/iot --tag vX.Y.Z --trust-config industrial_plan/assertide-trust-config.json`
   (using [Assertide](https://github.com/rad-ox/assertide)) to verify post-release
   evidence receipts.
