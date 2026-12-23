# Multi-pass patching

Run these commands from the root of a clean Git checkout. The CLI enforces
a **strict 7/10 minimum** by default. If the best patch scores 6/10, the CLI
reports the score and the judge's feedback without applying or publishing
the patch. You can tune `--min-score` to match your workflow. With
`--min-score 0`, the CLI applies the best reviewed patch for each finding
regardless of its score.

```bash
cs patch finding.md --mode multi-pass
cs patch finding.md --mode multi-pass --min-score 6
cs patch finding.md --mode multi-pass --candidates 2 --allow-no-patch
```

For one local finding, the solvers start from the commit at `HEAD`.
Keep the checkout unchanged until the command finishes. The CLI skips
working-tree snapshots, so staged, unstaged and untracked changes are
absent from the baseline. It checks paths in the winning patch against
the baseline before applying it and against the reviewed tree afterward.
When there is no patch to identify the relevant files, the CLI checks all
tracked files against `HEAD` before reporting `already_fixed`. Batch patches
and `--create-pr` retain their working-tree snapshots.

Role checkouts include local submodule files. With `--create-pr`, each
initialized submodule must match the commit pinned by its parent, including
nested submodules. Extra files, even ignored ones, can affect the review.
Keep them outside the submodule or omit `--create-pr` for a local patch.

Three read-only reviewers check completeness, behavior and maintainability.
The judge selects a patch for the round if it scores at least **7/10**.
A score of **9/10** or higher ends the search early. The default limit is
three rounds. The CLI checks `--min-score` only after the last review.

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

Select [Fix Security Finding (Multipass)](../plugins/codex-security/skills/fix-finding-multipass/SKILL.md)
and give Codex a local checkout and one finding.

> Use $codex-security:fix-finding-multipass to propose a fix for the finding in finding.md. Leave my checkout unchanged.

The skill uses native Codex subagents and reads the CLI's role prompts,
scoring rubric and round rules directly from the plugin. It requires no
Codex Security CLI installation. The first round starts with three candidates
unless you request a different count. Later rounds use one solver. When
all subagent slots are busy, assignments wait for an opening. Each candidate
still gets all three reviews before the judge compares the patches.

Each solver, reviewer and judge starts in a fresh conversation with a
separate temporary copy. Each must work in isolation and inspect only the
materials the coordinator provides for that role. Reviewers get one patch
each. The judge compares all candidates and reviews. Later solvers get
completed round results without agent transcripts.

The skill also requires 7/10 by default. To lower the minimum, ask “Return
the best patch if it scores at least 6/10.” If the patch qualifies, you get
the diff, PR description, score and remaining risks. Otherwise, you get the
score and the judge's feedback. The skill leaves your checkout unchanged
and has no automatic checkpoint or resume.

## Review and resume

In the CLI, use `--json` for scores, checks and limitations. Progress goes to stderr.
Repeat the command with the same checkout and options to resume. A missing
tree check resumes at the judge, reusing completed reviews. Submodule edits
start a new checkpoint. Keep checkpoints private because they contain source
and reviews.

For each finding, the CLI creates at most one checkout per initial candidate
across all rounds. It exports the diff directly from each solver's checkout
using a private Git index. Three independent read-only reviewer sessions
share that candidate's verified files. The judge uses the same checkouts.
Later rounds reuse a checkout and retain earlier proposals as diffs.

Snapshots and application bypass checkout filters. After the last accepted
patch in a batch, the CLI rechecks all earlier accepted and existing fixes.
An edit to a shared helper can undo a fix in a different file. If a saved-scan
PR excludes local edits present during review, the CLI rechecks every
accepted and existing fix on the tree it plans to publish. Each rechecked
finding uses one additional `verify-fix` turn. An inconclusive or failed check
leaves the edits for review and stops publication.

If your own agents will perform the turns, run `cs patch run skill` for the
[resumable workflow](../sdk/typescript/docs/hosted-remediation.md#resumable-patches).
You can collect a decision and the exact diff without applying it.

See [patch options](../sdk/typescript/docs/cli.md#choose-a-patch-mode) to
change the candidate count or round limit.
