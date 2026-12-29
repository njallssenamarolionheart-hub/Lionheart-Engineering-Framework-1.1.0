# M.O.L.E. 0.3.0
**Malware Observation, Lockdown & Exposure**  
Stand-alone open-source defensive preflight for AI-agent and software-supply-chain attacks.

Status: experimental source release candidate; not production-qualified. MIT-licensed. No third-party Python dependencies, telemetry, credential collection, target execution, automatic deletion, or attacker interaction.

## The approach
M.O.L.E. inspects repository control files before a trusted developer or AI agent opens them. This is a scoped static scanner, not an antivirus, sandbox, secret scanner, package advisory database, or proof of safety. The initial threat model is AI Hulud / Shai-Hulud, which can modify agent hooks and CI definitions using stolen identities.

| Layer | What this version provides |
|---|---|
| Observe | Targeted loader, exact published Git blob fingerprints, related filenames, campaign markers and expanded execution-control checks |
| Lock down | Exit codes, external hash baselines, immutable base/candidate comparisons, optional drift blocking, and opt-in CI example |
| Exposure | Structured findings with rule, severity and path only; no raw matching lines |
| Recovery | Manual incident response sequence; no destructive or credential-revoking actions |

## What's new in 0.3.0
- A separate read-only GitHub inventory monitor tracks branch identities, head changes, additions/removals, default branch changes and reported protection changes.
- Two matching observations are required before an inventory is considered stable. A change during inspection yields incomplete coverage.
- Opt-in static inspection of immutable default or changed branch heads, with bounded work and explicit uninspected branches.
- Versioned, checksummed, non-overwriting observation snapshots and safe incident triage. A checksum does not authenticate or approve a snapshot.
- Optional policy exit codes for inventory drift and unprotected branches. No automatic GitHub or endpoint mutations.

## 0.2.0 capabilities
- Five exact published AI Hulud Git blob fingerprints (AIR Security, December 10, 2026). GitHub mode checks every returned blob identity, including renamed artifacts, and only downloads selected control files. Local mode fingerprints selected files only.
- Expanded agent/MCP/IDE, build, lockfile and package-control coverage. JSON structures are inspected without invoking tools; JSONC or malformed agent JSON receives a review finding, not automatic malware attribution.
- Change intelligence: added, modified and removed control files, including M.O.L.E.'s own deployment files, can be compared against a reviewed immutable base commit or an external baseline. Self-rule literals are not content-matched in `.mole/`; exact known-blob fingerprinting and drift coverage still apply.
- Checks Git tree path uniqueness, commit identity, selected blob integrity, response size, and scanner bootstrap integrity in the example CI. Known artifact matches are blocking; heuristics are review findings. Exact hash matches are still investigation leads.
- No malicious files are distributed; fingerprints and inert fixtures only.

## Repository monitoring

Run the monitor from a separately trusted extracted source package, on a clean system. It uses the same read-only GitHub token environment variable as the scanner. Its default is metadata-only.

```sh
python /trusted/mole_monitor.py OWNER/REPO --save-observation /trusted/observation.json
python /trusted/mole_monitor.py OWNER/REPO --approved-baseline /trusted/reviewed.json --inspect changed --block-changes
python /trusted/mole_monitor.py OWNER/REPO --inspect default --require-protected-branches
```

An observation is **not an approved baseline**. Independently review the repository identity, branch heads, account activity and protection/rulesets before designating a snapshot as reviewed. Keep approved baselines outside all inspected repositories with restricted permissions. The digest protects against accidental corruption, not intentional replacement.

The monitor reports changes and recommends a response; it never disables workflows, revokes credentials, writes to GitHub, deletes or quarantines files, or contacts malicious infrastructure. Exit code 0 indicates no blocking findings within the selected scope, 1 denotes policy or high-severity findings, 2 denotes incomplete coverage. Urgent findings remain urgent even if the scan is incomplete. Use an independent scheduler if desired; no service is installed by this version. See [Monitoring operator guide](docs/monitoring.md).

## Safe operation
Run M.O.L.E. itself from a separately trusted directory, preferably a clean machine or isolated read-only inspection environment. Do **not** start an AI coding session, IDE, package installation, build, checkout filter or other automation in a suspected repository.

Python 3.10 or newer:
```sh
python /trusted/mole.py local /path/to/repository
python /trusted/mole.py --strict local /path/to/repository
python /trusted/mole.py github OWNER/REPO --ref main
python /trusted/mole.py github OWNER/REPO --ref CANDIDATE_SHA --compare-ref REVIEWED_BASE_SHA
```

The GitHub API mode reads immutable commit/tree/blob data without a checkout. It supports ordinary GitHub SHA-1 repositories and uses only the GitHub API host; redirects are refused. For private repositories or elevated API limits, supply a minimal read-only token through the `MOLE_GITHUB_TOKEN` environment variable on a clean machine. Do not paste the token into the CLI, report or a repository. If a fetch fails, the result is incomplete. No request to a reported malicious domain is made. GitHub mode disables environment proxies and redirects; use a clean network that allows direct HTTPS to GitHub. Remote mode supports GitHub SHA-1 repositories, not arbitrary Git hosts or SHA-256 object repositories.

Exit codes: **0** no high-severity targeted rule match (review findings may exist); **1** high-severity finding or any review finding with `--strict`; **2** incomplete scan. Inspect JSON results even when the exit code is zero. Optional global `--block-drift` blocks on any selected-control change; it requires an external baseline or an immutable `--compare-ref`. The comparison base must be separately trusted, fully inspectable, and free of blocking matches. A finding-free scan does not establish its provenance. A match is an investigation lead, not proof of infection.

After independent review of a clean trusted snapshot, an operator may capture a hash baseline outside the target:
```sh
python /trusted/mole.py local /path/to/repository --write-baseline /trusted/baseline.json
python /trusted/mole.py --baseline /trusted/baseline.json --block-drift local /path/to/repository
```
Baseline creation refuses existing files, high severity matches and incomplete scans. Use a new reviewed baseline after upgrading because the control-file scope changed; ordinary review matches still require operator judgment. Never trust a baseline provided by the untrusted target.

## GitHub integration
1. Audit the repository, its existing pipelines, account activity and machines before pushing anything. Disable suspicious automation through GitHub on a clean device as appropriate.
2. Copy the reviewed scanner to `.mole/mole.py` and the example workflow to `.github/workflows/mole.yml` via a reviewed change. The example targets a base branch named `main`; adapt to your actual protected default branch.
3. Protect the default branch and other privileged branches, require independent code review (including workflow and scanner changes), restrict bypass and direct writes, and require the M.O.L.E. check after a successful pilot. Use minimal read-only credentials, pin external actions to reviewed commit SHAs, and avoid broad deployment secrets.
4. Review all existing CI workflows independently. The example executes only a scanner fetched from the trusted base commit, checks its returned Git blob identity, and compares the target against the same immutable base. It never checks out a pull request or runs its code. It uses a read-only token and no third-party actions. The example uses `pull_request_target` deliberately for base-trusted execution; do not change it to run untrusted PR scripts, interpolate PR text into commands, or add secrets.
5. Initial CI policy blocks high findings and incomplete scans, reports review findings. Only after reviewing routine review findings enable strict mode or introduce a trusted external baseline. A PR check cannot prevent an administrator or stolen write token from bypassing it, and an already-compromised base can defeat trust.

## Scope and limitations
Selected content: AI agent/editor/MCP configuration, instructions, workflow/action definitions, package manifests, common lockfiles and build controls, related loader names, and M.O.L.E. deployment file fingerprints. Only GitHub mode scans every returned blob identifier; local mode does not find unknown-path exact matches. Lockfiles are fingerprinted and checked for known text markers, not compared against an advisory database. The scanner does not inspect all source contents, full history, all encoding/obfuscation tricks, ignored dependency directories, host persistence, network traffic, secrets, GitHub audit events, or actual malware execution. It does not follow linked directories or scan submodules. Size, count, decoding and API limits are reported as incomplete when applicable. Local scans are not a secure sandbox; use a static snapshot with no concurrent file modification. Unknown variants and novel paths may evade detection. Normal configs may trigger review or known-string findings. Treat every result as one part of your defense, never a clean bill of health.

## Qualification
```sh
python -m unittest discover -s tests -v
```
Tests use inert synthetic data and mocked API responses. Live GitHub API behavior, Windows/macOS operation, and hosted CI enforcement require qualification. A pull_request_target run may not be reported as a required check on a PR head; confirm hosted behavior before relying on it. Existing actions must be independently reviewed, and the guard must be isolated by protected branches and least privileges. Do not consider production-ready until independently reviewed and tested.

See [incident response](docs/incident-response.md), [threat model](docs/threat-model.md), [SECURITY.md](SECURITY.md), and [LICENSE](LICENSE).
