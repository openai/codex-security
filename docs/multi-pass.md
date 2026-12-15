# Multi-pass patching

Run from the root of your Git checkout.

```bash
cs patch finding.md --mode multi-pass
```

Codex generates two patches in parallel, each in a separate checkout that
includes your local edits. Read-only reviewers check completeness, behavior
and maintainability. A judge scores each patch out of 10.

A score of 9 or higher ends the run early. Otherwise, Codex can propose one
patch per round for up to three rounds total. The CLI applies the best patch
that scores at least 7. If none qualifies, the CLI reports `failed` and
leaves your checkout unchanged.

Use `--json` for scores, feedback, checks and limitations. Progress goes to
stderr. To resume, repeat the command with the same checkout and options.
Keep the printed checkpoint directory private. It contains source and reviews.

See [patch options](../sdk/typescript/docs/cli.md#choose-a-patch-mode) to
change the candidate count or round limit.
