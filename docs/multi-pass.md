# Multi-pass patching

Run from the root of your Git checkout.

```bash
cs patch finding.md --mode multi-pass
```

By default, two solvers independently check the finding in separate
checkouts that include your local edits. If both find the fix already in
place, the CLI reports `already_fixed` and leaves your checkout unchanged.
Each solver must explain the existing fix, run a successful command, report
its checks and leave an empty diff. The CLI checks that a command succeeded.
The solvers assess what the checks prove, without a separate review or score.
An empty diff alone gets a retry.

Read-only reviewers check each proposed patch for completeness, behavior
and maintainability. A judge scores each patch out of 10. If the solvers
disagree about whether the issue is already fixed, the judge also receives
the evidence for the existing fix.

A score of 9 or higher ends the run early. Otherwise, Codex can propose one
patch per round for up to three rounds total. The CLI applies the best patch
that scores at least 7. If none qualifies, the CLI reports `failed` and
leaves your checkout unchanged.

Use `--json` for scores, feedback, checks and limitations. Progress goes to
stderr. To resume, repeat the command with the same checkout and options.
Changes to local submodule contents start a new checkpoint. Workers check copied
submodule contents against the starting snapshot, and the CLI checks the original
contents again before returning or applying a result.
Keep the printed checkpoint directory private. It contains source and reviews.

Solvers can write only within their own workspace. Patch capture copies files
through checked handles into a private snapshot before running Git. Reviewers
and judges get fresh copies of each exported patch.

See [patch options](../sdk/typescript/docs/cli.md#choose-a-patch-mode) to
change the candidate count or round limit.
