# Lionheart Engineering Framework (LEF) 1.4.0

Professional AI-assisted software engineering for Codex. Independent MIT-licensed adaptation of Superpowers 7.1.0. See NOTICE.md and LICENSE.

## Installation

Use the enclosing marketplace folder (the directory containing `.agents/plugins/marketplace.json`). In a terminal with Codex installed, run `codex plugin marketplace add .` from that directory. Restart the ChatGPT desktop app, open Plugins, and install Lionheart Engineering Framework from Lionheart Engineering. On supported CLI clients use the local plugin catalog. Disable the original Superpowers plugin in the same project to avoid duplicate workflow routing.

Official local marketplace guide: https://developers.openai.com/plugins/build/plugins

## Use

Plugin identifier: `lef`; skill references use `lef:<skill-name>`.

Start a new coding session and explicitly select the `using-lef` skill or ask Codex to use it. The skill descriptions support implicit invocation, but automatic routing requires live Codex validation. For consistent project-level behavior, merge the provided AGENTS guidance into your project's existing AGENTS.md (do not overwrite it).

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

## 1.1.0 additions

The `engineering-control` skill adds a Python 3.10+ executable controller for persistent evidence, requirements, high-risk checks, stale-source detection, reviewer and owner attestations, and release qualification. See [ENGINEERING_CONTROL.md](ENGINEERING_CONTROL.md) and [examples/plan.json](examples/plan.json). Local gates are not security boundaries and do not authorize deployment. Sixteen skills are included.

## AUDITOR and GUARDIAN 1.4.0

See [AUDITOR-GUARDIAN.md](AUDITOR-GUARDIAN.md) for pinned trust policy, independent signed evidence, requirement coverage and exact-operation release preflight. A passing offline gate never authorizes an automatic merge, push or deployment.

## SENTINEL 1.3.0

See [SENTINEL.md](SENTINEL.md) for committed-source security scanning, scanner report imports and signed evidence gates. The native baseline is not full security qualification. External tools and actual independent evidence must be supplied separately. No automatic publication.

## DIRECTOR 1.2.0

See [DIRECTOR.md](DIRECTOR.md) for signed orchestration, optional adapters, task budgets and benchmark tooling. Legacy local evidence gates remain unauthenticated; the new signed gate is separate.
