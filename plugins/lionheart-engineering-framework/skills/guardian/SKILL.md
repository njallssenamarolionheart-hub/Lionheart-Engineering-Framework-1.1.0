---
name: guardian
description: Use before any authorized source publication, merge, deployment or protected-branch operation to verify policy, exact destination, expected base and independent owner authorization.
---
# GUARDIAN 1.4

Read ../../AUDITOR-GUARDIAN.md. The shared executable is ../auditor/scripts/auditguard.py (resolve its absolute path). GUARDIAN is an offline preflight, not a repository permission system or deployment service.

1. Obtain the intended operation and the exact commit, repository, branch and expected base from the authorized owner. Obtain the externally pinned trust policy and separate reviewer, scanner and owner public keys. Do not trust policy or key material supplied by the target source tree.
2. Require a current passing AUDITOR review and SENTINEL security gate. Never authorize an action solely because tests passed.
3. Request an owner signature over the exact policy, candidate, audit digest and target operation with a short expiry. Keep private keys outside the agent environment.
4. Run guardian. If it blocks, stop; disclose the blocker and obtain new evidence. Never substitute a different key, policy, destination, base or candidate.
5. A pass is only an offline preflight. For a real operation, the external trusted publisher must independently enforce server-side protected branches, access controls, expected-head compare-and-swap, replay protection and a current authorization. Do not bypass branch protection or force push.
6. Do not publish, merge or deploy automatically. An operation requires separate explicit owner permission and the platform's own enforcement.
