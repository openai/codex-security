# Multi-pass patching

The CLI runs the [Patch-Multipass skill](../plugins/codex-security/skills/patch-multipass/SKILL.md)
in one Codex session per finding. Use a host that supports native agents
and isolated workspaces. Run from the root of a clean Git checkout to
apply the best qualifying patch.

```bash
cs patch finding.md --mode multi-pass
cs patch finding.md --mode multi-pass --candidates 3 --allow-no-patch
```

For one local finding, the solvers start from the commit at `HEAD`.
Keep the checkout unchanged until the command finishes. The CLI skips
working-tree snapshots, so staged, unstaged and untracked changes are
absent from the baseline. It checks paths in the winning patch against
the baseline before applying it and against the reviewed tree afterward.
When there is no patch to identify the relevant files, the CLI checks all
tracked files against `HEAD` before reporting `already_fixed`. Batch patches
and `--create-pr` retain their working-tree snapshots.

Three read-only reviewers check completeness, behavior and maintainability.
The judge scores each patch. **7/10** qualifies and **9/10** or higher ends
the search early. The default limit is three rounds per finding.

- **Serial** (default) refines one patch even after rejection. After multiple
  rounds the judge reassesses earlier patches.
- **Parallel** (`--candidates N`, even `1`) starts N independent solvers.
  Later rounds refine the selected patch or restart from the base after
  rejection. There’s no final reassessment.

Add `--allow-no-patch` to a parallel run to let first-round solvers report
an existing fix. Each report needs an empty diff, an explanation and results
from a successful command. The judge checks the base even if all solvers
agree. Only a confirmed fix with no qualifying patch yields `already_fixed`.

## Propose a patch in the plugin

Select [Patch-Multipass](../plugins/codex-security/skills/patch-multipass/SKILL.md)
and give Codex a local checkout and one finding.

> Use $codex-security:patch-multipass to propose a fix for the finding in finding.md. Leave my checkout unchanged.

Codex reads the same role prompts, scoring rubric and round rules as the CLI
directly from the plugin. The skill needs a host that can run independent
agents in isolated workspaces. It requires no Codex Security CLI installation.
Ask for multiple candidates to compare independent fixes in the first round.
You get the reviewed diff, PR description and remaining risks. The skill
leaves your checkout unchanged and has no automatic checkpoint or resume.

## Review the result

Use `--json` for scores, checks and limitations. Codex manages the candidate
copies, review assignments, round history and scoring. The CLI trusts
Codex’s account of those steps. It checks the reported round and score
and replays the winning diff in a private Git index. A mismatch with the
reported tree ID stops application.

The CLI removes the temporary workspace when the session ends. Retrying
starts a new run. There are no round checkpoints to resume.

Snapshots and application bypass checkout filters. If a later patch touches
an earlier fix, the CLI rechecks it on the final tree with `verify-fix`. An
inconclusive or failed check leaves the edits for review and stops publication.

See [patch options](../sdk/typescript/docs/cli.md#choose-a-patch-mode) to
change the candidate count or round limit.
