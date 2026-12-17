---
name: sentinel
description: Use for authorized defensive security reviews, committed-source scanning, scanner report normalization, dependency inventory, credential exposure checks and independent security qualification.
---
# SENTINEL 1.3

Read ../../SENTINEL.md before using the executable at scripts/sentinel.py. Obtain explicit authorization for the selected repository and exact commit. Never inspect unrelated files, execute target code, install scanners, transmit source or run network scans automatically.

1. Select the release commit; run the native scan with --repo and --commit. This reads committed regular Git objects only. Record the commit, SHA-256 snapshot, coverage gaps and severity counts. Uncommitted, ignored and historical data are not covered.
2. Treat heuristic findings as leads, not proof of exploitability; investigate without disclosing credentials. Keep all evidence outside the source tree. Missing, unsupported or oversized content must not be described as clean.
3. Ask the operator to run separately authorized, reviewed scanners in a controlled environment against that exact source snapshot. Use only redacted reports and trusted versions. The gate requires Gitleaks, Semgrep, Trivy and Syft CycloneDX evidence; optional OSV and Bandit reports can add coverage. No automatic network access, download or scanning provider connection.
4. An independently controlled reviewer verifies tool identity, versions, coverage, errors, timestamps, findings and report SHA-256, then signs the exact manifest bytes on a separate signing device. Do not create, access or use the reviewer's private key. Pin the trusted public key fingerprint outside the project. See the technical guide.
5. Run gate with all current signed evidence. Never substitute the native scan exit code for the security gate. Critical/high findings, gaps, invalid signatures, stale evidence or missing required tools block the gate. Do not remove rules, hide evidence or edit tests just to clear it.
6. For authorized remediation use systematic debugging, TDD and independent code review; produce a new commit and rerun every required scanner. Review medium and low findings too. Record blockers and remaining limitations.
7. A passing security gate covers its stated scope only. Use DIRECTOR for separate execution/review/owner authorization; no automatic merging, release, deployment or claims of complete security.
