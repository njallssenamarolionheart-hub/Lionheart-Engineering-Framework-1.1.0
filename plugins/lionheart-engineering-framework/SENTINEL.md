# SENTINEL 1.3.0 — security evidence engine

A standard-library Python 3.10+ CLI for defensive, read-only examination of a selected Git commit. Git is required; a trusted OpenSSL executable supporting Ed25519 is required for signed evidence verification. No telemetry, scanner installation, network calls, vulnerability database updates or target-code execution are performed by SENTINEL. Run only on repositories you are authorized to inspect.

## Native examination

From the plugin directory, run:

```sh
python skills/sentinel/scripts/sentinel.py scan --repo /path/to/authorized/repo --commit HEAD
python skills/sentinel/scripts/sentinel.py gate --repo /path/to/authorized/repo --commit HEAD
```

Use a full commit ID instead of HEAD for a repeatable release candidate. Native scanning reads committed Git objects, not the working directory, using Git object IDs and an independent SHA-256 snapshot of file paths, modes and bytes. It checks common private-key and API-token patterns, selected Python AST patterns (dynamic execution, pickle calls, shell execution and explicit TLS verification disabling), and inventories recognized dependency manifest names. Finding output excludes source excerpts and matched secret values. Path metadata may still be sensitive; do not publish scan reports by default.

Limits: 10,000 entries, 2 MiB per regular file, 64 MiB total scanned bytes, 10,000 findings per report and bounded Git subprocess runtime. Symlinks, submodules, nested archives, oversized files and Python parse failures are coverage gaps and block the native baseline. Binary files receive pattern checks only. Git history, ignored/uncommitted data, runtime behavior, infrastructure, network exposure, dependency advisories and non-Python code semantics are outside native coverage. Native checks are heuristic, not comprehensive SAST or a malware scanner. Run Git only with a trusted executable and a locally authorized repository.

`scan` exits 0 when the native baseline passes, 2 when blocked. `gate` exits 0 only if the separate security gate passes, otherwise 2. JSON includes both statuses; do not confuse them. A report cannot authorize a release.

## External scanner adapters

Obtain approved scanner versions and their documentation separately. Run them against a clean, isolated checkout of the selected commit. Inspect the scanner configuration, rules, ignored paths, coverage, exit status and database freshness independently. Configure redaction and keep raw reports and keys out of Git. The engine does not invoke or install external scanners.

| Tool identifier | Accepted report shape | Role |
|---|---|---|
| gitleaks | JSON finding array | Secrets |
| semgrep | JSON results/errors | Source rules |
| trivy | JSON SchemaVersion/Results | Dependency vulnerabilities, secrets and misconfigurations |
| syft | CycloneDX JSON with components array | SBOM inventory count |
| osv | OSV-Scanner JSON results/packages | Optional dependency findings; severity conservatively high |
| bandit | JSON results/errors | Optional Python findings |

Sources for formats: https://github.com/gitleaks/gitleaks ; https://semgrep.dev/docs/ ; https://trivy.dev/docs/latest/ ; https://google.github.io/osv-scanner/output/ ; https://github.com/anchore/syft ; https://bandit.readthedocs.io/ . These are report import adapters, not live scanner integrations. Exact installed-version compatibility must be tested independently. Cosign artifact-signing integration is not implemented in this version. CodeQL and automated vulnerability remediation are future work.

## Independent signed evidence

The four default tools (Gitleaks, Semgrep, Trivy, Syft) are mandatory for the security gate. Add OSV or Bandit with --require. There is no option to weaken the required set or suppress high findings.

For each tool create an evidence directory **outside** the project with report.json, manifest.json and manifest.sig. An independently controlled human reviewer validates the complete scan (including exit status, scope, tool provenance, coverage and errors) and signs the exact manifest bytes. The controller does not establish reviewer identity or prove that a scanner actually executed. A fabricated report signed by a compromised key can still be misleading; independent review and external trust anchors are essential. Do not give the agent private keys or let it impersonate a reviewer.

Manifest schema (synthetic placeholders; fill with actual observed values):

```json
{
  "schema": 1,
  "tool": "gitleaks",
  "tool_version": "observed-version",
  "commit": "full-commit-id",
  "snapshot": "native-scan-snapshot",
  "report_sha256": "sha256-of-exact-report-bytes",
  "scanned_at": 0,
  "status": "complete",
  "scope": "committed-source"
}
```

Use UTC Unix epoch seconds for scanned_at. Evidence must be at most seven days old and not in the future. A timestamp is an assertion from the signer, not a trusted timestamp service. A reviewer on a separately controlled device can create an Ed25519 key once and sign verified manifests:

```sh
openssl genpkey -algorithm ED25519 -out reviewer-private.pem
openssl pkey -in reviewer-private.pem -pubout -out reviewer-public.pem
openssl pkeyutl -sign -rawin -inkey reviewer-private.pem -in manifest.json -out manifest.sig
```

Only the public key and signed evidence are provided to the controller; independently obtain and pin the SHA-256 of the exact public key file. Use the same authorized reviewer key for all four reports in this version. Example:

```sh
python skills/sentinel/scripts/sentinel.py gate --repo /path/to/repo --commit FULL_COMMIT \
  --trusted-key /outside/reviewer-public.pem --trusted-key-sha256 PUBLIC_KEY_SHA256 \
  --evidence gitleaks=/outside/gitleaks --evidence semgrep=/outside/semgrep \
  --evidence trivy=/outside/trivy --evidence syft=/outside/syft
```

A signed report must bind the selected commit and native snapshot, exact report SHA-256, tool, version, complete status and recent scan timestamp. Invalid/missing evidence, native gaps, or critical/high findings fail closed. Unknown severities are treated as high. External rule names are hashed except standard vulnerability IDs; raw findings, secret strings, messages and outside paths are not echoed. Review medium/low findings independently, and use a new commit and new evidence after changes. No automatic suppression, repair, push, publication or deployment is performed.

## Integration with LEF

The using-lef router directs high-risk and release reviews to SENTINEL. The native scanner may be run as a separately authorized preflight on a real Git repository. DIRECTOR disposable workspaces do not contain Git metadata; do not execute this Git-object scanner inside them. Record the SENTINEL report digest and commit in independently reviewed DIRECTOR evidence and obtain separate owner authorization for any release. SENTINEL does not automatically enforce DIRECTOR's signed release workflow.

Synthetic tests: python tests/sentinel/test_sentinel.py (run from the plugin directory). LEF_TEST_OPENSSL may select the trusted OpenSSL executable for synthetic signature fixtures. The tests do not execute real external scanners. No private project or user data is bundled.
