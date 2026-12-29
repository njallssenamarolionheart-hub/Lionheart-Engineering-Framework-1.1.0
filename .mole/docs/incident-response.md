# Incident response: AI Hulud

1. Stop new pulls, workspace openings, dependency installations, and automated jobs where feasible. If endpoint execution is suspected, isolate affected systems from the network. Do not interact with malicious infrastructure. Use a separate known-clean device.
2. Preserve evidence under appropriate incident-response procedures: relevant branch heads and push times, audit/activity logs, workflow run IDs, repository metadata, and endpoint forensic evidence. Keep sensitive logs encrypted and access controlled; do not post them publicly.
3. Inspect candidate repositories as static data. Assess all branches, forks, existing CI actions, package publisher activity, identity/session activity, and affected endpoints. Known indicator matches are leads, not definitive attribution.
4. Coordinate containment and credential revocation from the clean system only after addressing the suspected destructive token monitor and isolating potentially infected workloads. Do not delay engaging incident responders. Prioritize broad-reach developer, cloud and publishing credentials, sessions and affected keys. Audit access after revocation.
5. Restore from verified clean sources, rebuild affected systems and artifacts in a known-clean environment, then independently verify new credentials and protected branch rules before resuming jobs.
6. Communicate verified indicators through responsible disclosure. Never publish victim secrets, unpublished code, or identifying information without authorization.

This playbook is not an automated disinfection procedure. M.O.L.E. never kills processes, revokes tokens, deletes files or attempts counterattacks.

Sources:
- AIR Security, Dec 10, 2026: https://www.air.security/blog-posts/ai-hulud
- Guyana National CIRT, Dec 17, 2026: https://cirt.gy/article/al2026_118-ai-hulud-worm-targets-ai-coding-agents-through-compromised-github-repositories-december-17th-2026/
- Microsoft Security Research, Aug 4, 2026: https://www.microsoft.com/en-us/security/blog/2026/08/04/chaindrop-supply-chain-compromise-anatomy-self-propagating-worm/
