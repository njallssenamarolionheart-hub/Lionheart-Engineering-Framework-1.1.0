# LEF project guidance (merge into existing AGENTS.md)

For engineering tasks, use the installed Lionheart Engineering Framework `using-lef` skill when available. Select the appropriate planning, debugging, TDD, review and verification skills. Use available Codex tools only, preserve user approval gates, and never claim unrun checks passed. If skills or subagents are unavailable, report that fact and proceed with a safe sequential workflow.

For multi-step, milestone, high-risk and release work, use `lef:engineering-control`. Keep an actual requirement-to-check plan, run trusted verification commands, report measured progress, and record review and owner approval only when they actually occur. A blocked gate must be disclosed. Do not merge, push, deploy, publish or fabricate approval based on local qualification.
