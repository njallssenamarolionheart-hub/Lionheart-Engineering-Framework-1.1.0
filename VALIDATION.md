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
- No proprietary project connections, release publication, deployment, or host installation was performed. Release candidate only.
