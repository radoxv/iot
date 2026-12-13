# Security policy

## Supported versions

| Version | Security support |
| --- | --- |
| Current development branch | Best-effort triage only |
| Tagged prototype releases | Not supported |

This is a prototype, not a security boundary. Before a stable release, publish
an explicit version support policy. No response-time SLA is promised.

## Reporting a vulnerability

Use [GitHub Private Vulnerability Reporting](https://github.com/radoxv/iot/security/advisories/new).
If private reporting is unavailable, follow the organization-level
[Security Policy](https://github.com/radoxv/.github/blob/main/SECURITY.md);
do not disclose vulnerability details in public issues or pull requests.

Include the affected version, platform and V revision, minimal reproduction,
impact and prerequisites, and any suggested mitigation. Sanitize attachments
and logs. Do not disclose secrets or vulnerability details in public issues.

## Security model

- Native verification is designed to work offline with an installed V compiler.
  Set `V_C_ERROR_BUG_REPORT_DISABLED=1` for direct V builds so C compile snippets
  are not sent to V's bug-reporting service.
- Verify SHA-256 for pinned toolchains and release artifacts. Fail closed if a
  required checksum, approval, or evidence record is missing or invalid.
- Review untrusted input bounds, resource caps, unsafe/FFI ownership, dependencies,
  and permissions. Never execute untrusted native plugins in-process. Use vetted
  cryptographic providers and standard formats.

See the [release checklist](../docs/release.md) and [governance guide](../docs/governance.md) for repository controls.
