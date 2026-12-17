---
name: director
description: Use for authorized multi-task engineering examinations, dependency scheduling, signed approvals, resource budgets, and evidence-backed progress. Requires explicit permission before executing tasks or sending source to Codex.
---
# DIRECTOR 1.2

DIRECTOR is a bounded orchestration controller, not a replacement for engineering judgment. Use the script at `scripts/director.py`; read `../../DIRECTOR.md` for exact instructions. Use a Git workspace chosen by its owner. Never initialize, connect, or inspect unrelated projects.

1. Establish a task DAG with explicit dependencies, roles, timeout, retry limit, and aggregate reserved-seconds budget. Each task receives its own disposable copy of Git-visible source. No writes are merged back. Use normal LEF planning/TDD/review workflows for actual implementation.
2. Show the owner the complete normalized plan, backend choices, source scope and public-key fingerprints. Require an independently controlled Ed25519 owner signature on the exact execution request. Do not create, read, request or use the owner's private key yourself. Never impersonate a signer.
3. Prefer a digest-pinned container for trusted local checks; no network, no writable workspace, no automatic pull. Native commands are not sandboxed and require explicit trusted-local opt-in. The optional Codex CLI backend is read-only and requires explicit consent to send the selected source to the configured provider; do not silently fall back to another backend. All three adapters are POSIX-only in this release; live container and Codex qualification are outstanding.
4. Execute only the signed plan. Use `status` to report actual completed tasks, reserved budget, elapsed time and blockers. Treat model responses and task exit codes as observations, not independent proof of correctness. Raw task output is discarded; use separate authorized evidence collection if detailed review is needed.
5. A failed task blocks downstream tasks. Bounded retries do not alter tests or repair source. For corrective engineering, diagnose the failure, propose a new plan, implement through standard LEF workflows with owner authorization, and start a new signed run on the new snapshot. An interrupted run must be replaced; do not replay it blindly.
6. Only after all tasks pass, an independent reviewer may sign the review request, followed by the owner's separate release signature. Verify signer identity and public-key trust outside LEF. A qualified gate is only evidence for this plan, never permission to merge, publish or deploy.
7. Compare systems with `scripts/benchmark.py` using the same externally graded tasks, model, budget and environment. Report missing measurements and never invent scores.

The legacy `engineering-control` commands remain available for backward compatibility but their labels are not authenticated and their execution is not isolated. Do not represent their gate as DIRECTOR qualification.
