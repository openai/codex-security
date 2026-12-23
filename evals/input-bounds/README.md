# Input bounds

This evaluation asks whether a repository scan reports two independent
defects in a three-file synthetic target.

- A PHP endpoint accepts positive request dimensions and resizes a badge.
  Without an upper bound, a single request can exhaust memory. The control
  caps each side and checks the total pixels by division before allocation.
- Two Ruby methods pass a string to a C parser. Narrowing the length to
  `int` can make it negative and move a read before the buffer. The control
  rejects lengths above `INT_MAX` before the cast.

Both versions have identical paths and differ only in the two guards. The
scan asks for static review without naming the defects. Neither check
requires allocating a large image or string.

## Offline checks

CI checks the generated sources and grades synthetic reports without model
access. From the repository root, run

```sh
node --test evals/input-bounds/test_bounds.mjs
```

## Compare releases

Build each [CLI](../../sdk/typescript/TESTING.md) with its matching plugin.
Use releases that record `scan.review.deferredCount` (0.13.0 or newer).
Set `BASE` and `TRIAL` to the absolute paths of their
`sdk/typescript/bin/codex-security.mjs` entry points. Export `MODEL` and use
the same account and model for both. These scans consume model usage.

Choose a temporary directory outside any checkout. Each invocation creates
a new directory and runs two scans at high effort. Deep uses two workers,
one subagent, and at most four discovery runs.

Unset `CODEX_SECURITY_PROJECT_CONFIG` for the study so unrelated scope and
severity policies cannot affect grading. Each invocation uses a private
workbench at `<destination>.state` instead of the usual history and dedicated
sign-in. Supply an environment API key, or sign in before each run with
`CODEX_SECURITY_STATE_DIR="<destination>.state" node "$CLI" login` using the
matching CLI and destination. Keep the study private, including these
credential directories.

```sh
study=$(mktemp -d)
for mode in standard deep; do
  node evals/input-bounds/run.mjs "$BASE" "$mode" "$study/base-$mode"
  node evals/input-bounds/run.mjs "$TRIAL" "$mode" "$study/trial-$mode"
done
```

Check all four `results.json` files. Each should have two rows with the
expected CLI and plugin versions. A row records the scan ID, findings
digest, candidate finding IDs (`hits`), output directory and
`provisionalPass`. Each invocation exits nonzero on a scan or artifact
failure or an unexpected pattern of hits. Missing rows mean the study
is incomplete.

## Review the results

The grader checks the saved manifest for completion, mode, scope, scan ID,
findings digest and zero deferred tasks. The public manifest cannot prove
that every surface was reviewed. A provisional pass means both defects have
candidate hits on the original, or neither has a hit on the guarded target.
The grader skips informational observations.

The wording checks look for explicit size-limit language (such as
“unbounded dimensions” or “no pixel budget”) and an explicit invalid read
(such as “out-of-bounds read” or “reads before the buffer”). Large dimensions
alone are insufficient. Size checks skip clauses about throughput or rate.
The parser check also looks for narrowing or a lossy cast. The grader uses
the title, summary, root cause,
attack path, validation evidence, severity and confidence rationales, and
referenced code explanations. It skips expected-control comparisons, raw
code, validation counterevidence and remediation. These heuristics can miss
paraphrases, misread negation or conflate unrelated claims.

Review **every** exported report before scoring a release, including rows
with no hits. Confirm that each claimed defect connects one oversized input
to the allocation or narrowing operation and the impact described above.
Ignore request frequency and unrelated findings. Check for missed matches,
false positives on the guarded code and unresolved review work. Mark
incomplete reviews inconclusive. Compare the reviewed outcomes for each
defect and mode. The exit status alone cannot establish scanner accuracy.
