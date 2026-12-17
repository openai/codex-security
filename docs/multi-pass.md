# Multi-pass patching

Run these commands from the root of a clean Git checkout. They apply the
best qualifying patch.

```bash
cs patch finding.md --mode multi-pass
cs patch finding.md --mode multi-pass --candidates 2 --allow-no-patch
cs patch finding.md --mode multi-pass --candidates 3 --sequential
```

For one local finding, the solvers start from the commit at `HEAD`.
Keep the checkout unchanged until the command finishes. The CLI skips
working-tree snapshots, so staged, unstaged and untracked changes are
absent from the baseline. It checks paths in the winning patch against
the baseline before applying it and against the reviewed tree afterward.
When there is no patch to identify the relevant files, the CLI checks all
tracked files against `HEAD` before reporting `already_fixed`. Batch patches
and `--create-pr` retain their working-tree snapshots.

Solvers run in parallel by default. Each patch gets three independent,
read-only reviews for completeness, behavior and maintainability. Those
reviews can also run in parallel. Use `--sequential` to finish one solver
and its three reviews, one at a time, before starting the next solver.

The judge scores the round after all candidates are ready. **7/10** qualifies
and **9/10** or higher ends the search early. The default limit is three
rounds per finding. Scheduling does not change how the CLI selects a patch.

- **Without `--candidates`** the CLI refines one patch even after rejection.
  After multiple rounds the judge reassesses earlier patches.
- **With `--candidates N`** (even `1`) the CLI generates N independent initial
  proposals from the same base. Later rounds refine the selected patch or
  restart from the base after rejection. There’s no final reassessment.

Add `--allow-no-patch` with `--candidates` to let first-round solvers report
an existing fix. Each report needs an empty diff, an explanation and results
from a successful command. The judge checks the base even if all solvers
agree. Only a confirmed fix with no qualifying patch yields `already_fixed`.

## Review and resume

Use `--json` for scores, checks and limitations. Progress goes to stderr.
Repeat the command with the same checkout and options to resume.
Changing `--sequential` starts a separate checkpoint. A missing
tree check resumes at the judge, reusing completed reviews. Submodule edits
start a new checkpoint. Keep checkpoints private because they contain source
and reviews.

By default, each finding uses at most one isolated checkout per initial
candidate across all rounds. Reviewers and the judge reuse those checkouts.
With `--sequential`, all turns share one checkout per finding across all
rounds. The judge inspects the saved diffs and exact candidate commits
from the pinned baseline. This limits concurrent build tools and disk use
but can take longer.

Both schedules export diffs directly through a private Git index, verify
the reviewed files and retain earlier proposals as diffs. An earlier
winner can still be applied after a weaker refinement.

Snapshots and application bypass checkout filters. If a later patch touches
an earlier fix, the CLI rechecks
it on the final tree with `verify-fix`. An inconclusive or failed check
leaves the edits for review and stops publication.

If your own agents will perform the turns, run `cs patch run skill` for the
[resumable workflow](../sdk/typescript/docs/hosted-remediation.md#resumable-patches).
You can collect a decision and the exact diff without applying it.

See [patch options](../sdk/typescript/docs/cli.md#choose-a-patch-mode) to
change the candidate count or round limit.
