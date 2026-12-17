# DIRECTOR 1.2.0 — technical guide

DIRECTOR adds a separate, opt-in executable scheduler to LEF. It does not modify the original project or merge changes from task copies. Requires Python 3.10+, Git and OpenSSL with Ed25519 support (OpenSSL 3 recommended). Execution is supported by design on POSIX, tested on Linux only; use WSL for Windows experimentation. Docker and Codex are optional and must be installed and qualified separately. No dependencies are downloaded automatically.

## Authorization and execution

Create a disposable Git demo repository and run the following from it. Set `DIRECTOR` to the absolute path of `skills/director/scripts/director.py` and `PLAN` to the path of `examples/director-plan.json` outside the project. Keep all authorization artifacts outside the project. Never put private keys in an agent's accessible workspace, share them with an agent or include them in Git. In production the owner and reviewer should generate their keys independently on separately controlled signing devices. Example key creation commands (run by each human separately, on their signing device):

```sh
umask 077
openssl genpkey -algorithm ED25519 -out owner-private.pem
openssl pkey -in owner-private.pem -pubout -out owner-public.pem
# Reviewer independently creates a separate key using the same commands with reviewer filenames.
```

Transfer only public keys to the controller. Inspect the plan and public key fingerprints via independent channels.

```sh
python3 "$DIRECTOR" init --plan "$PLAN" --owner-public-key /path/to/owner-public.pem --reviewer-public-key /path/to/reviewer-public.pem
python3 "$DIRECTOR" request execute --out /path/to/execute.request
```

The owner independently validates the request (canonical JSON with exact run ID, plan digest, source fingerprint and signer fingerprints), checks the original plan and source scope, then signs on their own device:

```sh
openssl pkeyutl -sign -rawin -inkey owner-private.pem -in execute.request -out execute.sig
```

Return only the signature. On the controller:

```sh
python3 "$DIRECTOR" authorize execute --signature /path/to/execute.sig
python3 "$DIRECTOR" run --allow-trusted-local
python3 "$DIRECTOR" status
python3 "$DIRECTOR" request review --out /path/to/review.request
```

`--allow-trusted-local` is for explicitly trusted demo commands, not untrusted code. A real reviewer independently checks the source, plan, evidence and acceptance criteria before signing `review.request` with their own private key. Use the same OpenSSL signing command with reviewer filenames. Then:

```sh
python3 "$DIRECTOR" authorize review --signature /path/to/review.sig
python3 "$DIRECTOR" request release --out /path/to/release.request
```

Owner inspects the review and final evidence, signs the release request separately, and returns the signature:

```sh
python3 "$DIRECTOR" authorize release --signature /path/to/release.sig
python3 "$DIRECTOR" gate
python3 "$DIRECTOR" audit
```

Use `audit --expected-head HASH` to compare a previously exported anchor, stored outside the controller. `init --replace` creates a new run and retains history. The gate exits 2 when blocked. No push, merge, installation, release or deployment is performed. Requests use exclusive file creation to avoid overwriting files. Signatures bind purpose, unique run ID, plan, source and signer keys; review/release also bind result evidence and release binds the review signature.

## Plan schema

`title`, `max_parallel` (1–8), `budget_seconds` (1–86400), and `tasks` (1–200). Each task has `id`, `role`, `backend`, `depends_on`, `timeout` (1–1800 seconds), `attempts` (1–3). Roles: architect, forge, sentinel, auditor, medic, scholar, benchmark. These are labels and prompt context, not separately credentialed AI identities. `trusted-local` and `container` require `argv` (no shell interpretation by DIRECTOR); `container` also requires `image` pinned by SHA-256 digest. `codex-readonly` requires `prompt` instead of argv. Dependency cycles, unknown dependencies and unknown fields fail closed.

- **Container:** Docker run with read-only workspace and root filesystem, disabled network, no privilege escalation, dropped capabilities, nonroot user, memory/CPU/PID caps, no automatic image pulls. Image must be present locally and separately reviewed. No live Docker test was possible in the packaging environment. Docker configuration/daemon security is outside LEF; use a trusted local daemon, never an untrusted remote one. This is not a guarantee of containment.
- **Trusted local:** explicit `--allow-trusted-local`; filtered environment and disposable workspace. These subprocesses are serialized, use the same OS account, can access host files/network and can escape process groups. Never run untrusted commands or repositories with this backend. POSIX process-group cleanup is best effort.
- **Codex read-only:** explicit `--allow-codex-provider`; uses the installed `codex exec --json --sandbox read-only` CLI with no approval prompts, a copy of selected source, and the operator's existing Codex configuration/environment. Source may be sent to the provider and configured tools may have additional access. Review Codex configuration, MCP servers and credentials before use; the prompt is not a security boundary. No live Codex execution was performed. See https://developers.openai.com/blog/codex-as-a-platform and https://developers.openai.com/blog/eval-skills . The adapter currently records process evidence, not semantic grading or token usage.

## Persistence and limitations

The scheduler uses worktree-local Git metadata (`lef-director/director.sqlite3`) with a hash-linked journal and an OS writer lock. Status can be read during execution. Each launch reserves the full timeout against a cumulative budget, even on crash. The budget is reserved task-seconds, not billed tokens, peak memory or a hard wall-clock budget. Failed or timed-out tasks may retry unchanged within signed limits. Downstream tasks require passing dependencies. Each task has a separate disposable copy of Git-visible regular files; symlinks and submodules are rejected, ignored files and Git metadata are not copied. Source changes invalidate the run; only Git-visible state is covered. No shared worktree writes or automatic patch application. A crash leaves running tasks marked interrupted on the next attempt; a new signed run is required, and external processes may need manual cleanup.

Output is capped at 256 KiB; only a digest, size, duration, exit code and outcome are retained. This avoids persisting raw potentially sensitive output, but is insufficient for substantive review on its own. Actual checks, independent review and external evidence are essential. The controller cannot prove who holds the private key or that an independent review was performed. Public-key trust is bootstrapped by the operator; an attacker with write access to the state directory could replace keys and rewrite the ledger unless external trust anchors are checked. Never give executing agents access to signing keys. Use separate OS accounts or a separate signing device for stronger assurance.

Legacy `lef.py` remains compatible with 1.1.0, uses its own local ledger, executes native commands without containment, and records unauthenticated labels. Its gate is not equivalent to DIRECTOR's signed gate. The new controller does not automatically intercept all Codex actions.

## Benchmarks

`python3 skills/director/scripts/benchmark.py manifest.json baseline.json candidate.json` compares complete paired observations from independently graded runs. Manifest: `schema: 1`, `configuration` with model, revision, token_budget, time_budget_seconds, grader_revision, environment, and `tasks` containing unique IDs. Each run contains `manifest_sha256` (SHA-256 of UTF-8 JSON sorted keys, separators comma/colon), `system`, and `observations` keyed by every task ID. Observations include boolean `passed`, nonnegative `seconds`, integer `tokens` and integer `regressions`. No actual comparison with Superpowers is bundled. The comparison tool validates input completeness, not truth, fair execution or statistical significance. Preserve grader provenance externally.

No telemetry is introduced by DIRECTOR. All examples are synthetic. Do not publish local ledgers or task inputs, or connect private projects without explicit owner permission.
