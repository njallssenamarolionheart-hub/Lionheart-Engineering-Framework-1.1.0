# M.O.L.E. 0.1.0
**Malware Observation, Lockdown & Exposure**  
Stand-alone open-source defensive preflight for AI-agent and software-supply-chain attacks.

Status: experimental release candidate. MIT-licensed. No third-party Python dependencies, telemetry, credential collection, target execution, automatic deletion, or attacker interaction.

## The approach
M.O.L.E. inspects repository control files before a trusted developer or AI agent opens them. This is a scoped static scanner, not an antivirus, sandbox, secret scanner, package advisory database, or proof of safety. The initial threat model is AI Hulud / Shai-Hulud, which can modify agent hooks and CI definitions using stolen identities.

| Layer | What this version provides |
|---|---|
| Observe | Targeted loader, related filename, known campaign marker and execution-control checks |
| Lock down | Exit codes, externally stored hash baselines, and opt-in CI example |
| Exposure | Structured findings with rule, severity and path only; no raw matching lines |
| Recovery | Manual incident response sequence; no destructive or credential-revoking actions |

## Safe operation
Run M.O.L.E. itself from a separately trusted directory, preferably a clean machine or isolated read-only inspection environment. Do **not** start an AI coding session, IDE, package installation, build, checkout filter or other automation in a suspected repository.

Python 3.10 or newer:
```sh
python /trusted/mole.py local /path/to/repository
python /trusted/mole.py --strict local /path/to/repository
python /trusted/mole.py github OWNER/REPO --ref main
```

The GitHub API mode reads immutable commit/tree/blob data without a checkout. It supports ordinary GitHub SHA-1 repositories and uses only the GitHub API host; redirects are refused. For private repositories or elevated API limits, supply a minimal read-only token through the `MOLE_GITHUB_TOKEN` environment variable on a clean machine. Do not paste the token into the CLI, report or a repository. If a fetch fails, the result is incomplete. No request to a reported malicious domain is made.

Exit codes: **0** no high-severity targeted rule match (review findings may exist); **1** high-severity finding or any review finding with `--strict`; **2** incomplete scan. Inspect JSON results even when the exit code is zero. A match is an investigation lead, not proof of infection.

After independent review of a clean trusted snapshot, an operator may capture a hash baseline outside the target:
```sh
python /trusted/mole.py local /path/to/repository --write-baseline /trusted/baseline.json
python /trusted/mole.py --baseline /trusted/baseline.json --strict local /path/to/repository
```
Baseline creation refuses existing files, high severity matches and incomplete scans; ordinary review matches still require operator judgment. Never trust a baseline provided by the untrusted target.

## GitHub integration
1. Audit the repository, its existing pipelines, account activity and machines before pushing anything. Disable suspicious automation through GitHub on a clean device as appropriate.
2. Copy the reviewed scanner to `.mole/mole.py` and the example workflow to `.github/workflows/mole.yml` via a reviewed change. The example targets a base branch named `main`; adapt to your actual protected default branch.
3. Protect the default branch and other privileged branches, require independent code review (including workflow and scanner changes), restrict bypass and direct writes, and require the M.O.L.E. check after a successful pilot. Use minimal read-only credentials, pin external actions to reviewed commit SHAs, and avoid broad deployment secrets.
4. Review all existing CI workflows independently. The example executes only a scanner fetched from the trusted base commit. It never checks out a pull request or runs its code. It uses a read-only token and no third-party actions. The example uses `pull_request_target` deliberately for base-trusted execution; do not change it to run untrusted PR scripts, interpolate PR text into commands, or add secrets.
5. Initial CI policy blocks high findings and incomplete scans, reports review findings. Only after reviewing routine review findings enable strict mode or introduce a trusted external baseline. A PR check cannot prevent an administrator or stolen write token from bypassing it, and an already-compromised base can defeat trust.

## Scope and limitations
Selected paths and indicators only: AI agent/editor configuration, instructions, workflow and action definitions, package manifests, related loader names and certain execution configuration files. The scanner does not check all source code, package versions or lockfiles, history, all encoding/obfuscation tricks, dependencies in ignored directories, host persistence, network traffic, secrets, GitHub audit events, or actual malware execution. It does not follow linked directories or scan submodules. Size, count, decoding and API limits are reported as incomplete when applicable. Local scans are not a secure sandbox; use a static snapshot with no concurrent file modification. Unknown variants and novel paths may evade detection. Normal configs may trigger review or known-string findings. Treat every result as one part of your defense, never a clean bill of health.

## Qualification
```sh
python -m unittest discover -s tests -v
```
Tests use inert synthetic data and mocked API responses. Live GitHub API behavior, Windows/macOS operation, and hosted CI enforcement require qualification. Do not consider production-ready until independently reviewed and tested.

See [incident response](docs/incident-response.md), [threat model](docs/threat-model.md), [SECURITY.md](SECURITY.md), and [LICENSE](LICENSE).
