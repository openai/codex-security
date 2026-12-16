# Multi-pass patching

Run from the root of your Git checkout.

```bash
cs patch finding.md --mode multi-pass
```

By default, one solver works on a copy of the checkout that includes your
local edits. It refines its previous patch even after rejection. After
multiple rounds, the judge reassesses earlier patches using later feedback.

Use `--candidates N` for a parallel first round. Each solver gets a separate
checkout. Later rounds use one solver. It refines a selected patch or starts
from the common base after rejection. The judge skips final reassessment in
this mode, including with `--candidates 1`.

Read-only reviewers check each proposed patch for completeness, behavior
and maintainability. A judge scores each patch out of 10.

To let the judge confirm that the issue is already fixed, use both flags.

```bash
cs patch finding.md --mode multi-pass --candidates 2 --allow-no-patch
```

Only first-round solvers can report an existing fix. Each must explain the
fix, run a successful command, report its checks and leave an empty diff.
The judge checks the base independently, even if every solver agrees, and
scores any submitted patches. The CLI reports `already_fixed` and leaves
your checkout unchanged only if the judge confirms the fix and no patch
qualifies. Otherwise patch selection and retries continue as usual.

A score of 9 or higher ends the run early. Otherwise, Codex can propose one
patch per round for up to three rounds total. The CLI applies the best patch
that scores at least 7. If none qualifies, the CLI reports `failed` and
leaves your checkout unchanged.

For multiple findings, each result lists the files changed in that step.
The total counts the paths that still differ at the end. When a later patch
touches the same files, the CLI rechecks the earlier fix on the final tree
with read-only `verify-fix`. If it cannot confirm the fix, it keeps the edits
for review and stops before risk assessment or publication.

For supplied issues, `--create-pr` requires a clean working tree and index.
If a check fails after Git applied a patch, the JSON result reports
`applied: true` even if the CLI could not verify the changed paths.

Use `--json` for scores, feedback, checks and limitations. Progress goes to
stderr. To resume, repeat the command with the same checkout and options.
Changes to local submodule contents start a new checkpoint. Workers check copied
submodule contents against the starting snapshot, and the CLI checks the original
contents again before returning or applying a result.
Keep the printed checkpoint directory private. It contains source and reviews.

Solvers can write only within their own workspace. Patch capture copies files
through checked handles into a private snapshot before running Git. Reviewers
and judges get fresh copies of each exported patch.

Multi-pass snapshots and patch application use private Git metadata so
checkout filters cannot run while Git reads and writes the patch. The
original repository still determines which untracked files to ignore.
With `--create-pr`, the CLI creates the commit directly from the reviewed
tree using `git commit-tree`. This skips local commit hooks. Run any required
commit checks separately before publishing.

See [patch options](../sdk/typescript/docs/cli.md#choose-a-patch-mode) to
change the candidate count or round limit.
