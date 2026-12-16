# Multi-pass patching

From the Git checkout root, run one of these commands. Both include local
edits and apply the best qualifying patch.

```bash
cs patch finding.md --mode multi-pass
cs patch finding.md --mode multi-pass --candidates 2 --allow-no-patch
```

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

## Review and resume

Use `--json` for scores, checks and limitations. Progress goes to stderr.
Repeat the command with the same checkout and options to resume. A missing
tree check resumes at the judge, reusing completed reviews. Submodule edits
start a new checkpoint. Keep checkpoints private because they contain source
and reviews.

Each role gets an isolated workspace. Snapshots and application bypass
checkout filters. If a later patch touches an earlier fix, the CLI rechecks
it on the final tree with `verify-fix`. An inconclusive or failed check
leaves the edits for review and stops publication.

To run the roles with your own executor, use
[`cs patch --host`](../sdk/typescript/docs/hosted-remediation.md#hosted-multi-pass-patching)
with `"mode": "multi-pass"` in the JSON request.

See [patch options](../sdk/typescript/docs/cli.md#choose-a-patch-mode) to
change the candidate count or round limit.
