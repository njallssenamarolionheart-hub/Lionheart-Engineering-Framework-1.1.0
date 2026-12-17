# LEF 1.1.0 engineering control

The new Python 3.10+ control layer complements the inherited 15 skills; it is not a replacement for code review or the actual test, security, build and acceptance tools in a project. It runs on a Git worktree and has no external dependencies or network services of its own. Use trusted commands only. On Windows use `py -3` if `python` is unavailable. The inherited Bash helpers still require Git Bash or WSL as appropriate.

## Quick start

Resolve the absolute path to `skills/engineering-control/scripts/lef.py` in the installed plugin. Inspect and adapt `examples/plan.json` to real checks in your repository. Keep the plan outside the repo unless it is intended as source. In these examples replace `PATH_TO_LEF.py`, `PATH_TO_REPO` and `PATH_TO_PLAN.json` with your own paths. Commands below are illustrative, not evidence of completed work.

```text
python PATH_TO_LEF.py --project PATH_TO_REPO start --plan PATH_TO_PLAN.json
python PATH_TO_LEF.py --project PATH_TO_REPO status
python PATH_TO_LEF.py --project PATH_TO_REPO check unit --execute
python PATH_TO_LEF.py --project PATH_TO_REPO status
```

An actual distinct reviewer reviews source and evidence and records their result. The actual owner or authorized operator then records authorization:

```text
python PATH_TO_LEF.py --project PATH_TO_REPO review --reviewer ACTUAL_REVIEWER --verdict pass --note "Actual findings"
python PATH_TO_LEF.py --project PATH_TO_REPO approve --owner ACTUAL_OWNER --note "Actual release authorization"
python PATH_TO_LEF.py --project PATH_TO_REPO gate
python PATH_TO_LEF.py --project PATH_TO_REPO audit
python PATH_TO_LEF.py --project PATH_TO_REPO history
```

A blocked gate exits 2. A qualified gate exits 0. JSON output can be consumed by CI; `status` exits 0 even when the project is blocked. `check` exits 2 on failure, timeout, launch error, or detected source change. No automatic publishing, merging, pushing, or deploying. `start --replace` explicitly supersedes the active plan while retaining prior events. Each worktree has its own ledger. No automatic migration from 1.0.0.

## What is enforced

- Every requirement must map to at least one declared check. Every check is required, and all must pass on the current fingerprint. A high-risk plan requires a declared security check as well as a test. The controller does not infer risk or validate the substantive quality of the declared tests.
- Exact argv runs with `shell=False` and explicit `--execute`; the planned executable can itself run arbitrary code. The runtime is not a sandbox. Subprocesses run under the caller's privileges and can inherit environment variables. Timeout kills the direct process; descendants may survive, especially on Windows. Use trusted tests, a separate environment and OS isolation for risky commands.
- HEAD, index and Git-visible working tree files are hashed, including untracked nonignored files and symlink path text. Submodules and symlink ancestors are rejected. Changes invalidate prior evidence; a check that alters source is rejected. Checks that produce tracked/unignored artifacts must be adjusted to use isolated output or rerun once stable. Fingerprinting is not a substitute for isolated immutable builds. Concurrent or transient modifications and ignored inputs, external link targets, dependencies, environment and remote services are not attested.
- The local SQLite event ledger lives in the worktree's Git metadata (`lef-control/evidence.sqlite3`), not in source. It records plans, latest check results, reviewer attestations, approval notes and SHA-256-linked event history. `audit` detects accidental or unsophisticated modifications; export its head to a trusted external record, then use `audit --expected-head HASH` to compare against the exact recorded head. A user with database access can rewrite or delete the entire ledger; this is not authenticated, immutable, or a hostile-user security boundary. The database is not automatically backed up, encrypted or replicated. Keep sensitive information out of plans and notes. Raw command output is not stored in the ledger; an opt-in `--show-output` prints raw output to stderr, potentially exposing secrets. Only a digest and byte count are retained by default.
- The review label must differ from the implementer label, but actual identity and independence require external verification. Never treat a different string as proof of independent review. Any check rerun invalidates prior review and approval. Any source change makes evidence stale until rechecked. An owner approval is a local attestation, not an authenticated authorization or deployment grant.
- Reports include elapsed wall-clock seconds since run creation, per-check actual durations, requirement coverage, current blockers and ledger head. No completion estimate is fabricated. Elapsed includes idle time; it is not active labor tracking.

## Practical workflow

For a document-processing application, map extraction accuracy, data validation and privacy requirements to genuine tests. For a game, map level geometry, save/load, controller, and visual acceptance to actual test and human-reviewed evidence. For a security platform, map threat-model controls to real security verification. Use test commands that fail when their criteria fail; an exit code alone cannot prove semantic correctness. The controller is platform-agnostic and can wrap existing project-specific tools. Human visual acceptance remains human work unless a validated automated test exists.
