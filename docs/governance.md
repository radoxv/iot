# Governance & Trust Roots — `radoxv/iot`

Behavioural approval and repository hardening remain exclusively owner-controlled:

- **Owner-only DRIFT approval:** `.drift/config.toml` and `.drift/contracts/*.toml`
  are approved solely by the repository owner (`Lukasz Radkiewicz`) via explicit
  `drift approve`. Agents may draft contracts and run `drift check` / `drift gate`,
  never seal approvals.
- **Pinned toolchain & bridge integrity:**
  - V compiler version and commit: `.v-version`, `tools/v-commit`
  - Static analyzer policy: `vlint.toml` (`version = 2`)
  - Shared CI and Release workflows: pinned by identical immutable 40-char commit
    SHA in `.github/workflows/ci.yml` and `.github/workflows/release.yml`
  - DRIFT CLI version, source revision, and vendored bridge hashes:
    `tools/drift/cli-version`, `tools/drift/revision`,
    `tools/drift/bridges/drift_v/PROVENANCE.sha256`
- **Repository protection:** enforce branch rulesets, required status check
  `ci / ci-gate`, and protected release tags via `tools/harden-github-repo.sh`.
  Never execute untrusted PR code with secrets.
- **Security disclosures:** handled privately per [`.github/SECURITY.md`](../.github/SECURITY.md).
