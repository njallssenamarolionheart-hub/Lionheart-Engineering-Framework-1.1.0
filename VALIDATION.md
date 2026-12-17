# LEF 1.4.0 AUDITOR and GUARDIAN validation

## Observed results

- Windows, Python 3.14.7, Git and Git-bundled OpenSSL: 33 AUDITOR/GUARDIAN tests passed, zero failed, in 44.663 seconds; synthetic source, logs, policies and keys only.
- On the same Windows checkout, 34 SENTINEL regression tests passed (70.891 seconds), five benchmark tests passed, and 22 legacy engineering-control tests passed (129.119 seconds).
- All 30 DIRECTOR tests were explicitly skipped on Windows because the suite requires POSIX. The unchanged DIRECTOR source and tests from the 1.2.0 archive were rerun on Linux: 30 passed in 106.313 seconds.
- Four inherited shell suites passed in Git Bash on Windows. Graphviz is unavailable on this Windows host; the graph-rendering suite had 7 passes and 11 failures. The unchanged graph-rendering suite from the 1.2.0 archive passed all 18 assertions on Linux with Graphviz.
- These are software integration tests, not independent human approval or proof of actual scanner execution.

## Qualification boundaries

AUDITOR and GUARDIAN are offline evidence verification and authorization preflight tools, not trusted CI enforcement, actual branch protection, a replay ledger, rollback automation or deployment software. The three signing roles must be independently controlled; no real private keys, actual signed independent review or owner qualification are bundled. Live Codex, Docker, external security tools and full cross-platform qualification remain outstanding. Public source release candidate only. See AUDITOR-GUARDIAN.md for trust boundaries, usage and limitations.

## Historical validation: version 1.3.0

# LEF 1.3.0 SENTINEL validation

## Observed results

- Windows, Python 3.14.7, Git 2.54.0, Git-bundled OpenSSL: 34 SENTINEL tests passed, 0 failed, 75.495 seconds. These use synthetic repositories, reports and temporary Ed25519 keys. The first invocation stopped because PowerShell treated test-runner stderr as an error; the corrected invocation completed.
- The inherited SDD helper path, skill layout, skill size and systematic debugging shell suites passed in Git Bash on Windows after normalizing the temporary checkout. Two unchanged skills initially exceeded the byte-size limit because core.autocrlf converted LF to CRLF; the new .gitattributes enforces LF for text on fresh checkouts.
- The inherited graph-rendering suite failed 11 of 18 assertions on Windows because Graphviz was unavailable. Its unchanged 1.2.0 implementation and test suite passed all 18 assertions on Linux with Graphviz installed. Windows graph rendering remains unqualified.
- The unchanged 1.2.0 DIRECTOR and legacy controller Python suites were not rerun for this version; prior recorded results follow below.

## Qualification boundaries

Live Gitleaks, Semgrep, Trivy, Syft, OSV-Scanner and Bandit execution was not tested; import adapters were exercised with synthetic JSON and independent-signature fixtures. Cosign and CodeQL are not integrated. A native pass is not a complete security examination; actual signed external evidence is mandatory for the full security gate. No real independent signer or owner release qualification was obtained. The source is a release candidate, not a security-certified or production-qualified release. Live Codex, Docker and full cross-platform qualification remain outstanding.

## Reproduce

From the plugin directory, run python tests/sentinel/test_sentinel.py with Git and a trusted OpenSSL on PATH, or set LEF_TEST_OPENSSL to its absolute path. See SENTINEL.md for scan and gate usage.

## Historical validation: version 1.2.0

# LEF 1.2.0 DIRECTOR validation

## Observed local results

Environment: Linux, Python 3.13.5, Git 2.47.3, OpenSSL with Ed25519 support. Docker and Codex executables were absent.

| Suite | Result |
|---|---|
| DIRECTOR integration and scheduler | 30 passed, 0 failed (112.604 s) |
| Benchmark comparison | 5 passed, 0 failed (0.001 s) |
| Legacy engineering-control regression | 22 passed, 0 failed (81.142 s) |
| Inherited shell suites | 5 suites passed (including 18 graph assertions) |

The DIRECTOR tests cover end-to-end signature workflow with synthetic keys, wrong keys, separate signer keys, replay, unsigned execution, cycles and missing dependencies, dependency failure, bounded retries, budgets, timeouts, output limits, filtered environment, isolated disposable copy behavior, ignored files, symlink rejection, source invalidation, tampering, external ledger anchors, interrupted state, single-writer enforcement, opt-in requirements and missing backend behavior. Concurrent scheduling is tested using a mocked worker and barrier, not live Codex agents or Docker containers. All owner/reviewer keys in tests are temporary synthetic fixtures. The first test invocation was interrupted; the full rerun passed.

## Reproduce from plugin directory

```sh
python3 tests/director/test_director.py
python3 tests/director/test_benchmark.py
python3 tests/engineering-control/test_controller.py
for t in tests/*/*.sh; do bash "$t" || exit 1; done
```

## Release boundaries

- Native commands are explicitly trusted and not sandboxed. Container isolation flags and the Codex read-only adapter need live tests. Windows native task execution is blocked; WSL/macOS require qualification.
- The signer keys authenticate signatures relative to trusted public keys, not real-world identities or substantive review. External anchors and separate signing environments are required for stronger assurance.
- Process-group cleanup is best effort. A controller crash may leave external tasks requiring operator cleanup. Git-visible snapshots do not cover ignored files or all transient changes. The task runner does not automatically modify or merge source, and the legacy controller is still unauthenticated and unsandboxed.
- The comparative tool is unit-tested with synthetic observations. No head-to-head AI results, token savings, model coordination, full security audit or superiority claim is established.
- At the time of this 1.2.0 validation, no proprietary project connections, release publication, deployment, or host installation had been performed.
