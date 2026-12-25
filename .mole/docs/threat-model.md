# Threat model and trust boundary

Assets: repository integrity, agent/IDE trust boundary, CI credentials, build provenance, developer workstations.

Attack surface: repository configuration can define automated commands at workspace/session startup; CI definitions and package lifecycle scripts can similarly trigger code. Stolen write credentials can place deceptive changes. Attackers may alter both a proposed change and the detection logic in it.

Trust boundary: run reviewed M.O.L.E. from outside the inspected tree. In CI, obtain scanner bytes only from the protected base commit and inspect the candidate commit as inert data. A compromised base or privileged bypass is outside the guard's protection. Use independent external snapshots/checks to identify unexpected changes.

Design requirements: no execution, no target imports, no arbitrary network destinations, no raw content in reports, no automatic changes, limits on file sizes and API reads, read-only credentials, explicit incomplete status. The scanner is signature/pattern based, not a proof of absence.

Future milestones:
- Signed, reviewed indicator updates and transparent rule provenance.
- GitHub account metadata, push-time and workflow-drift audit via least privilege.
- Package lockfile and advisory correlation (offline maintained data).
- Additional parser-aware config policies, encoding tests, signed baselines.
- Independent audit; benign test fixtures and fuzzing; hosted runner and Windows/macOS qualification.
- Versioned releases, reproducible build hashes, and a small documented adoption pilot.

## 0.2.0 coverage and rule provenance

The embedded exact Git blob fingerprints are published by AIR Research in the December 10, 2026 AI Hulud appendix: https://www.air.security/blog-posts/ai-hulud . Five fingerprints cover the specific action definition, loader, and configuration variants published in that report. The hashes are Git object IDs, not plain SHA-1 file hashes. No live C2 contact, malware download, or payload execution is needed.

In GitHub mode, all returned blob IDs are tested for the exact signatures. A renamed or relocated artifact can be identified by its stable blob ID. Only selected control files receive content review. Local mode matches hashes only for selected files (not all disk content). Novel payloads and changed hashes can evade signatures. Review findings are intentionally conservative and are not proof of malicious activity.

Protect the guard itself: compare its control-file fingerprints across independently reviewed revisions, require independent reviewer approval for guard changes, and maintain an external clean scanner/baseline. Branch-local scanning does not secure a privileged bypass or compromised default branch.
