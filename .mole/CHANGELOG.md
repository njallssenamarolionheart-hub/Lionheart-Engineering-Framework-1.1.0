# Changelog

## 0.2.0 (2026-12-24)
- Added exact known malicious Git blob fingerprint checks and all-returned-tree identity inspection for GitHub.
- Expanded agent/MCP, CI privilege, build and dependency-control review.
- Added immutable base comparison and optional drift-blocking policy. Compare additions, modifications, removals, and the guard's own hash.
- Hardened immutable reference and Git tree path checks, baseline reads, and trusted CI scanner bootstrap.
- Added 20 inert automated regression tests. No live malware or attacker infrastructure involved.
- Existing 21 tests retained. Hosted GitHub Actions and endpoint qualification are not complete.
