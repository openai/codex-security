---
name: agent-kanban
description: Coordinate multiple agents on a persistent Kanban board. Use when asked to define a workflow, queue tickets, run workers, verify results, or resume work across sessions.
---

# Agent Kanban

Queue work on a persistent board where agents claim tickets and verifiers check their results.

If you can only open one skill at a time, use `$codex-security:security-references` to read the operator guide and examples.

Follow the [operator guide](../../references/agent-kanban.md) to use the bundled entry point at `../../mcp/kanban.cjs`. For a first run, the [example](../../examples/agent-kanban/README.md) walks through creating a board before launching any workers.

- If asked to queue a security review for every file or account for scan coverage, use [Thorough mode](../security-scan/references/thorough-mode.md).
- Inspect an existing board before changing it. Preserve the user's stage order, verifier instructions, and confidentiality settings.
- Choose a request ID for each change. Retry an interrupted write with the same ID and arguments. On a revision conflict, read the latest state before editing.
- Give workers the credentials and repository scope needed for their assigned tickets. Keep operator credentials out of agent and verifier environments and private evidence out of public tickets.
- Distinguish setting up a board from launching execution. Start workers within the scope and budget the user authorized.
- When reporting progress, include the board link and identify any held, waiting, or unverified tickets. Claim scan coverage only when evidence accounts for the full inventory the user asked to review.
