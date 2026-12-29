# M.O.L.E. 0.3.0 monitoring operator guide

## Trust boundary

Run the monitor and scanner from a separately trusted installation, rather than from a repository or directory under investigation. Do not open unreviewed source in an AI agent or IDE. The monitor uses only fixed GitHub API GET endpoints, rejects redirects, disables environment proxies, and never executes repository contents. Use a fine-grained credential with minimal metadata and Contents read access. No write permissions are required. Restrict network and access independently.

GitHub's reported branch protection boolean indicates the presence of branch protection or rulesets, not whether the rules provide adequate enforcement or prevent bypass. Review actual rules, privileged identities, GitHub security/activity logs and workflow configurations independently.

## Observation and comparison

1. Inspect the current inventory using the monitor in metadata-only mode. Save a new observation to a trusted directory.
2. Independently verify the repository identity and authorized branch heads, protection rules, and operational history. Designate a reviewed snapshot as a baseline only after this review. Never automatically promote a new observation.
3. Run again with the approved baseline. Select the default branch, changed branches, or all current branches for static content inspection as needed. Review additions, removals, changed heads, default-branch changes and changes in protection.
4. Store the report and snapshot privately; they contain repository and branch metadata. A snapshot's SHA-256 digest detects corruption but does **not** authenticate it against a malicious writer. Keep trusted baseline storage separate from target repositories.
5. Use `--block-changes` or `--require-protected-branches` only if those policies are intended. These change the monitor's exit status, not GitHub settings. A normal push moves a branch; drift is a review lead, not proof of compromise.

## Scope and fail-closed behavior

- Metadata can track 40- and 64-hex opaque commit identities. The static scanner only supports 40-hex Git SHA-1 object identities and reports an incomplete scan if given an unsupported format; this is not a claim that any particular GitHub repository uses SHA-256.
- The monitor reads the inventory twice and rejects a changing or incomplete observation. This cannot detect activity that starts and ends between observations, and it does not access push or account audit logs.
- It checks at most five pages (500 branches) and statically inspects at most four selected branches per invocation. Pagination, API errors, missing or inconsistent data and exceeded inspection caps are incomplete coverage. Separate scans may be needed for larger repositories.
- Inventory-only success does not imply source inspection. The output lists uninspected branches; branches attempted but incompletely scanned are marked by coverage gaps.
- A repository identity mismatch prevents comparison. A snapshot file is exclusive-create, never overwritten. New snapshots may represent suspicious observations and are not automatically clean.
- M.O.L.E. cannot see malware on workstations, credentials, private audit events, every commit in history, unreturned or unsupported objects, or all possible malware variants. Content scanning remains limited to the previously documented selected control files and known blob fingerprints.
- No background process or automatic scheduled deployment is included. Use trusted scheduling only after independent qualification and logging/privacy review.

## Triage

A known indicator is a reason to investigate urgently. Do not execute suspicious repository contents. Identify and pause affected jobs from a known-clean administrator environment. Where feasible, isolate potentially compromised endpoints and preserve evidence; coordinate with incident responders. The reported AI Hulud campaign may contain destructive behavior triggered by token invalidation, so coordinate credential revocation and rotation from a separate clean system after containment rather than automatically revoking credentials. Restore from an independently verified trusted state.

An incomplete result means there is insufficient coverage to declare the scan successful. A changed branch or missing protection is a review finding, not automatic malware attribution. The monitor provides recommendations only.

Sources:
- AIR Research Lab, AI Hulud, December 10, 2026: https://www.air.security/blog-posts/ai-hulud
- Guyana National CIRT, December 17, 2026: https://cirt.gy/article/al2026_118-ai-hulud-worm-targets-ai-coding-agents-through-compromised-github-repositories-december-17th-2026/
- GitHub REST branches: https://docs.github.com/en/rest/branches/branches
- GitHub REST pagination: https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api
