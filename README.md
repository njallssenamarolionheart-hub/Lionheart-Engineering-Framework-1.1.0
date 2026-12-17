# Lionheart Engineering Framework (LEF) 1.4.0

Professional AI-assisted software engineering for Codex. Independent MIT-licensed adaptation of Superpowers 7.1.0. See the plugin folder for NOTICE.md and LICENSE.

## Installation

Use the enclosing marketplace folder (the directory containing `.agents/plugins/marketplace.json`). In a terminal with Codex installed, run `codex plugin marketplace add .` from that directory. Restart the ChatGPT desktop app, open Plugins, and install Lionheart Engineering Framework from Lionheart Engineering. On supported CLI clients use the local plugin catalog. Disable the original Superpowers plugin in the same project to avoid duplicate workflow routing.

Official local marketplace guide: https://developers.openai.com/plugins/build/plugins

## Use

Plugin identifier: `lef`; skill references use `lef:<skill-name>`.

Start a new coding session and explicitly select the `using-lef` skill or ask Codex to use it. The skill descriptions support implicit invocation, but automatic routing requires live Codex validation. For consistent project-level behavior, merge the provided AGENTS guidance into your project's existing AGENTS.md (do not overwrite it).

## New in 1.4.0: AUDITOR and GUARDIAN

Independent signed test-log verification, requirement-to-check traceability, pinned three-role trust policy, SENTINEL security evidence revalidation, and expiring authorization for an exact candidate and destination. See [AUDITOR and GUARDIAN technical guide](plugins/lionheart-engineering-framework/AUDITOR-GUARDIAN.md). Offline preflight only; no automatic publication, deployment, server-side branch enforcement or replay prevention.

## New in 1.3.0: SENTINEL

Read-only committed-source security scanning, normalized evidence from six external scanner report formats, SHA-256 snapshot binding, independent Ed25519 attestations and a fail-closed security gate. See [SENTINEL technical guide](plugins/lionheart-engineering-framework/SENTINEL.md). Native checks are heuristic; external scanners must be run and verified separately. No automatic release or deployment.

## New in 1.2.0: DIRECTOR

Signed task authorization and release gates, dependency DAG scheduling, persistent progress, bounded retries, separate workspace copies, optional isolated container/Codex adapters, and paired benchmark comparison tooling. See [DIRECTOR technical guide](plugins/lionheart-engineering-framework/DIRECTOR.md). The native trusted-local backend is not a sandbox. Live Docker, Codex and Windows qualification remain outstanding.

## Workflows

- `brainstorming`
- `diagnosing-lef`
- `director`
- `sentinel`
- `auditor`
- `guardian`
- `engineering-control`
- `dispatching-parallel-agents`
- `executing-plans`
- `finishing-a-development-branch`
- `receiving-code-review`
- `requesting-code-review`
- `subagent-driven-development`
- `systematic-debugging`
- `test-driven-development`
- `using-git-worktrees`
- `using-lef`
- `verification-before-completion`
- `writing-plans`
- `writing-skills`

## Runtime and boundaries

Git and Bash are needed for the relevant engineering helpers; Node.js is needed for the optional local visual companion. Windows users can use Git Bash or WSL where appropriate. Graphviz is optional for graph rendering. Agent delegation depends on available Codex multi-agent tools; fall back to sequential review when unavailable. No Claude lifecycle hook or non-Codex plugin manifest is included. The visual companion uses local branding and binds to loopback by default. Session exports require owner approval and are not posted automatically. Project state uses `.lef/`; design records use `docs/lef/`. Existing upstream state is not migrated.

This is a source-distributed release candidate, not an official marketplace plugin. Installation, skill routing, Windows behavior and live multi-agent operation require qualification in Codex.

## What's new in 1.1.0

- New `engineering-control` skill and executable Python evidence controller; 16 skills total.
- Persistent worktree-local SQLite ledger, SHA-256 event linkage, external anchor comparison, and machine-readable progress.
- Requirement-to-check coverage, high-risk security check policy, Git-visible snapshot invalidation, measured command durations and fail-closed release qualification.
- Risk-scaled routing instead of mandatory ceremony for every question; existing engineering workflows retained.
- Recorded reviewer and owner attestations, not authenticated signatures. No automatic release or deployment.

See [engineering control guide](plugins/lionheart-engineering-framework/ENGINEERING_CONTROL.md), [example plan](plugins/lionheart-engineering-framework/examples/plan.json), and [validation](VALIDATION.md). Python 3.10+ and Git are required for the new controller. Live Codex and Windows qualification remain outstanding.

## Project isolation

LEF is a standalone, project-agnostic framework. Do not embed private project names, source code, local machine paths, credentials, project registries, or user data in the distributed package. Only use project-specific tools and data within a workspace explicitly selected and authorized by the operator. Do not publish local evidence, diagnostic bundles, or project data without explicit authorization. Use synthetic examples in the public repository.
