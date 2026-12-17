---
name: using-lef
description: Use at the start of software engineering tasks to select risk-scaled Codex workflows, implementation checks and evidence gates.
---
# LEF engineering router

Respect user and repository instructions, available tools, and permissions. Scale process to the task: simple questions and read-only inspection do not require a full development ceremony. For bounded edits use relevant verification; for multi-step changes, milestones, high-risk work, regressions, or release qualification, invoke `lef:engineering-control` and maintain its persistent evidence run. Read the actual skill before using it.

Choose only applicable workflows: brainstorming for unclear requirements, writing-plans for multi-step changes, test-driven-development for behavioral changes, systematic-debugging for defects, dispatching-parallel-agents or subagent-driven-development for genuinely independent tasks, and verification-before-completion for implementation claims. Use git worktrees only with appropriate authorization. Never create fake subagents, results, approvals, or progress. Ask for review by a genuinely distinct reviewer; if unavailable, mark it blocked. No merge, push, deployment, or publication without appropriate authorization. A passing local gate is not permission to release.

Consult `references/codex-tools.md` for platform-specific capabilities. Do not assume a tool exists. Fall back to safe sequential work when needed, and disclose loss of independent review. Provide observed elapsed time, evidence-backed progress, and exact blockers instead of predicted completion times.

For high-risk or release security examinations, invoke `lef:sentinel` on the exact authorized commit. Native baseline success is not a full security gate; require current signed external evidence and disclose blockers. Keep security reports outside the repository. For independent requirements and signed test evidence verification, invoke `lef:auditor`. Before any proposed merge, publication or deployment, invoke `lef:guardian` with the externally pinned policy and exact candidate and destination; a local preflight does not enforce remote branch rules or authorize execution. For signed multi-task examinations, explicitly invoke `lef:director`. Never substitute the legacy unsigned gate for DIRECTOR qualification. Require operator consent for trusted native commands and any provider access. Use ordinary LEF workflows for source modifications; DIRECTOR task copies are disposable.
