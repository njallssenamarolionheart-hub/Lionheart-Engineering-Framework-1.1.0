# AUDITOR and GUARDIAN 1.4.0

Independent engineering verification and signed release preflight. The shared standard-library Python 3.10+ executable is skills/auditor/scripts/auditguard.py. Git and a trusted OpenSSL executable supporting Ed25519 are required. It reads committed Git source using SENTINEL, validates externally pinned policy and evidence, and emits JSON. No target code execution, network access, automated repair, branch updates, deployments or private-key access are implemented.

## Trust boundary

A trusted operator provisions a policy directory and separate evidence directory outside the examined source repository. Pin the SHA-256 of the exact policy file in trusted infrastructure. The policy binds three distinct Ed25519 public keys: scanner, independent reviewer and owner. Matching DER keys are rejected even when their PEM line endings differ. Keep all actual private keys on separately controlled systems. The signer and policy pin are external trust anchors; a signed claim from a compromised signer is not proof that tests actually ran. The tool must itself be run from a trusted framework installation, not untrusted candidate code.

The policy directory contains policy.json, reviewer.pem, owner.pem and scanner.pem. SHA-256 values are calculated over exact file bytes. Example shape, with placeholders replaced by real values:

```json
{
  "schema": 1,
  "keys": {
    "reviewer": "REVIEWER_PUBLIC_KEY_SHA256",
    "owner": "OWNER_PUBLIC_KEY_SHA256",
    "scanner": "SCANNER_PUBLIC_KEY_SHA256"
  },
  "checks": [
    {"id": "unit", "minimum_passed": 20},
    {"id": "regression", "minimum_passed": 10}
  ],
  "requirements": [
    {"id": "REQ1", "checks": ["unit"]},
    {"id": "REQ2", "checks": ["unit", "regression"]}
  ],
  "operation": {
    "action": "publish-source",
    "repository": "example/demo",
    "ref": "refs/heads/main",
    "expected_base": "FULL_BASE_COMMIT_ID"
  },
  "security_tools": []
}
```

Action must be publish-source, merge or deploy; the target is an exact owner/repository slug and full branch ref. Publish and merge require the expected base to be an ancestor of the examined candidate in local Git. This does not prove the remote head still matches. The external publisher must verify the actual remote head and enforce branch protection and non-replay separately. A rollback is not a special automatic bypass. The four default SENTINEL tools remain required; additional tool IDs may be listed.

## Evidence layout

- evidence/security/gitleaks/{manifest.json,report.json,manifest.sig}
- evidence/security/semgrep/{manifest.json,report.json,manifest.sig}
- evidence/security/trivy/{manifest.json,report.json,manifest.sig}
- evidence/security/syft/{manifest.json,report.json,manifest.sig}
- evidence/logs/unit.log and regression.log (each required check gets one exact-byte log)
- evidence/audit.json and audit.sig
- evidence/authorization.json and authorization.sig

See SENTINEL.md for external scanner evidence requirements. Scanner signatures bind exact source and report bytes; raw report contents are not included in AUDITOR output. The independent reviewer must validate that each test actually ran against the candidate, its assertions cover the stated requirements, logs are complete and trustworthy, and security findings and limitations are reviewed.

Use this command from the trusted plugin directory; supply actual externally pinned digest and full commit, not HEAD:

```sh
python skills/auditor/scripts/auditguard.py context --repo /path/to/repo --commit FULL_COMMIT --policy /trust/policy.json --policy-sha256 POLICY_SHA256 --evidence /evidence
```

Context reports commit, snapshot, security_sha256, security status and expected operation. It does not verify any reviewer or owner authorization. Construct audit.json with actual observed evidence:

```json
{
  "schema": 1,
  "policy_sha256": "POLICY_SHA256",
  "commit": "FULL_COMMIT",
  "snapshot": "SOURCE_SNAPSHOT_SHA256",
  "reviewed_at": 0,
  "security_sha256": "SECURITY_EVIDENCE_SHA256",
  "checks": [
    {"id":"unit","exit_code":0,"passed":20,"failed":0,"skipped":0,"log_sha256":"LOG_SHA256"},
    {"id":"regression","exit_code":0,"passed":10,"failed":0,"skipped":0,"log_sha256":"LOG_SHA256"}
  ],
  "verdict": "approved"
}
```

reviewed_at is a real UTC Unix timestamp at or after the scanner evidence. The review is valid for at most seven days. A separate reviewer signs the exact bytes on their controlled system:

```sh
openssl pkeyutl -sign -rawin -inkey reviewer-private.pem -in audit.json -out audit.sig
```

Run the same command with audit instead of context; it reports requirement and check counts and audit_sha256 if the audit passes. Every required check needs its own nonempty log of at most 8 MiB, matching its signed digest; the signature attests the reviewer verified its exit status and count. Duplicate, unexpected, missing, failed, skipped and below-minimum results block approval. These counts measure declared requirement-to-test traceability, not code or branch coverage; no log parser can prove arbitrary test semantics. Medium and low security findings require review, and high/critical findings or missing required security evidence block the audit.

## Owner authorization

The owner independently reviews the passing audit and signs authorization.json, binding the exact operation:

```json
{
  "schema": 1,
  "policy_sha256": "POLICY_SHA256",
  "commit": "FULL_COMMIT",
  "snapshot": "SOURCE_SNAPSHOT_SHA256",
  "audit_sha256": "AUDIT_SHA256",
  "operation": {
    "action": "publish-source",
    "repository": "example/demo",
    "ref": "refs/heads/main",
    "expected_base": "FULL_BASE_COMMIT_ID"
  },
  "issued_at": 0,
  "expires_at": 0,
  "decision": "authorize"
}
```

Use real UTC timestamps. Issuance must follow the review; expiry must be in the future and at most 24 hours after issuance. The owner signs on their own controlled system:

```sh
openssl pkeyutl -sign -rawin -inkey owner-private.pem -in authorization.json -out authorization.sig
```

Run guardian with the same arguments. It rechecks the candidate and security evidence and validates the signed review and owner authorization. Use an externally selected trusted OpenSSL executable (option --openssl) if necessary. All failures are reported without echoing raw logs, signatures or exception payloads. Successful commands return 0 for the corresponding gate only: context for security, audit for review and guardian for the offline preflight. Failure returns 2. Check the specific gate field, never infer approval from another command's success.

## Integration and limitations

AUDITOR/GUARDIAN complement DIRECTOR and SENTINEL; they do not replace DIRECTOR's independent owner and reviewer signatures or automatically enforce GitHub rules. In a trusted CI or publisher, call guardian on the exact immutable candidate, compare the returned operation to the requested action, verify live destination/head and consume a single-use authorization using an external durable ledger before performing a separately authorized action. Protect the policy pin, trust anchors, tool executable and evidence paths from the implementing agent. This release does not implement the external publisher, authenticated human identity, actual server-side branch protection, rollback, replay ledger or autonomous review. File path checks and revalidation reduce accidental stale evidence, not adversarial concurrent access; use isolated, read-only evidence storage. Never use this module as an OS sandbox.

Run python tests/auditguard/test_auditguard.py from the plugin directory; LEF_TEST_OPENSSL can point to a trusted OpenSSL binary. Synthetic fixtures do not represent real scanner or owner authorization.
