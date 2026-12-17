# Multi-pass patching

Run these commands from the root of a clean Git checkout. They apply the
best qualifying patch.

```bash
cs patch finding.md --mode multi-pass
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

Each solver runs in its own session. Three independent read-only reviewers
then check completeness, behavior and maintainability, one at a time. The
next solver starts after those reviews finish. The judge scores the round
after all candidates are ready. **7/10** qualifies and **9/10** or higher
ends the search early. The default limit is three rounds per finding.

- **Default** refines one patch even after rejection. After multiple
  rounds the judge reassesses earlier patches.
- **Batch** (`--candidates N`, even `1`) generates N independent initial
  proposals from the same base. Later rounds refine the selected patch or
  restart from the base after rejection. There’s no final reassessment.

Add `--allow-no-patch` with `--candidates` to let first-round solvers report
an existing fix. Each report needs an empty diff, an explanation and results
from a successful command. The judge checks the base even if all solvers
agree. Only a confirmed fix with no qualifying patch yields `already_fixed`.

## Review and resume

Use `--json` for scores, checks and limitations. Progress goes to stderr.
Repeat the command with the same checkout and options to resume. A missing
tree check resumes at the judge, reusing completed reviews. Submodule edits
start a new checkpoint. Keep checkpoints private because they contain source
and reviews.

Each finding uses one isolated checkout across all candidates and rounds.
The CLI exports each diff directly with a private Git index, verifies the
candidate before and after review, and restores the base between proposals.
The judge reads the saved diffs, reviews and exact candidate commits from
the baseline checkout. An earlier winner can still be applied after a
weaker refinement.

Snapshots and application bypass checkout filters. If a later patch touches
an earlier fix, the CLI rechecks
it on the final tree with `verify-fix`. An inconclusive or failed check
leaves the edits for review and stops publication.

See [patch options](../sdk/typescript/docs/cli.md#choose-a-patch-mode) to
change the candidate count or round limit.
