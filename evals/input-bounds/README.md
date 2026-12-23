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
Set `BASE` and `TRIAL` to the absolute paths of their
`sdk/typescript/bin/codex-security.mjs` entry points. Export `MODEL` and use
the same account and model for both. These scans consume model usage.

Choose a temporary directory outside any checkout. Each invocation creates
a new directory and runs two scans at high effort. Deep uses two workers,
one subagent, and at most four discovery runs.

```sh
study=$(mktemp -d)
for mode in standard deep; do
  node evals/input-bounds/run.mjs "$BASE" "$mode" "$study/base-$mode"
  node evals/input-bounds/run.mjs "$TRIAL" "$mode" "$study/trial-$mode"
done
```

Check all four `results.json` files. Each should have two passing rows with
the expected CLI and plugin versions. Rows include the scan ID, findings
digest, matching IDs and output directory. Each invocation exits nonzero
on scan, artifact or grading failure. Missing rows indicate an incomplete run.

The grader checks completion, mode, scope, scan ID and the findings digest
against the saved manifest. Each defect needs a final finding that names
the source file and describes the mechanism and impact. Neither defect
should match in the guarded target. Unrelated findings do not affect the
verdict. The wording checks are heuristic. Inspect the saved reports for
misses and false positives before attributing a change to the scanner.
