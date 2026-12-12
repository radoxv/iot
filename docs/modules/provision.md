# Module `iot.provision` (V6 Surface: `iot.provision`)

- **Layer:** 1 (`provision/provision.v`, imports `iot`)
- **Error range:** `140200..140299`
- **DRIFT contract:** [`.drift/contracts/iot-provision.toml`](../../.drift/contracts/iot-provision.toml)

## Responsibility

Manages authenticated device enrollment (`Enrollment`), opaque non-logging
credential handles (`CredentialRef`), idempotent verified provisioning outcomes
(`ProvisionResult`), delegated bootstrap trust (`TrustProviderRef`), credential
rotation, irreversible revocation, and redacted hash-chained audit logging via
`security.AuditLog` and `security.secrets.SecretStore`.

## Key Types & Signatures

- `pub fn exposes_raw_credentials() bool` (always `false`)
- `pub fn has_builtin_ca() bool` (always `false`)
- `pub enum EnrollmentState { unset, pending, provisioned, rotated, revoked, expired }`
- `pub enum BootstrapMode { unset, attested_provider, preshared_token_provider }`
- `pub const right_read`, `pub const right_write`, `pub fn scope_for_tenant(tenant_id) !string` (`/iot/provision/<tenant_id>`)
- `VerifiedBootstrap`: `new_verified_bootstrap(identity.Identity, bool, attestation.AttestationResult) !VerifiedBootstrap`, `destroy()`
- `TrustProviderRef`: `validate() !` (`verify_fn` -> `!VerifiedBootstrap`, `mint_fn`)
- `ProvisionerConfig`: `validate() !` (`max_ttl_sec`); `EnrollmentRequest`: `validate() !`, `str()` (always `'[ENROLLMENT_REQUEST REDACTED]'`)
- `Provisioner`: `new_provisioner(ProvisionerConfig, TrustProviderRef, mut cap_reg) !Provisioner`,
  `enroll(...) !ProvisionResult`, `status(...) !Enrollment`,
  `rotate(...) !ProvisionResult`, `revoke(...) !u64`,
  `verify_credential(..., presented []u8) !bool`,
  `has_active_enrollment(tenant_id, device_key) !bool`,
  `is_credential_version_active(tenant_id, device_key, version) !bool`,
  `audit_len()`, `audit_entry_at(i)`, `audit_head_digest()`, `verify_audit_chain() !`,
  `close()`, `destroy()`

## Invariants & Honest Boundaries

- **Zero raw secrets in handles or logs:** minted credentials are zeroized in
  scratch buffers immediately after storage in `security.secrets.SecretStore`;
  `CredentialRef` stores only opaque handle metadata and `str()` always redacts.
- **Idempotency & conflict detection:** repeating `enroll` with the same
  `(device_key, idempotency_key, evidence)` returns the existing result with
  `idempotent_replay == true`; reusing `idempotency_key` with different inputs
  fails closed with `err_conflict`.
- **Irreversible revocation & expiry:** revoked credentials cannot rotate or
  become active again; expired enrollments report `.expired` and fail active checks.
- **Delegated CA/trust:** hardware attestation and credential minting delegate
  exclusively to `TrustProviderRef` (`has_builtin_ca() == false`).
