# Can one account read another account’s private page?

Two applications pin the same fictional npm dependency. Its page renderer can
share a pending read between requests. Only one application lets requests from
different accounts use that renderer together.
Compare a Standard scan with a targeted review using
[`--leads`](../../sdk/typescript/docs/lead-scans.md) on both callers.
The supplied SARIF report lets you test the callers without installing
the dependency. See the [results and evaluation guide](RESULTS.md) for
the expected behavior and how to test automatic dependency review.

## Check the pair offline

From the repository root, use Bash and a [supported Node.js version](../../README.md#quick-start).
Keep the temporary directory (`TMPDIR`) outside any Git worktree.

```bash
root=$(node evals/lead-scan/prepare.mjs)
```

The script tests overlapping requests in memory, then checks a later request and
an invalid session. A failed assertion stops the script. On success, `$root` is
a fresh temporary directory with two scan targets, `A` and `B`. They differ
only in how they group requests. Keep the dependency uninstalled.

The script writes a self-contained SARIF 2.1.0 report and two variants outside
both targets. In `report.sarif`, the synthetic rule and result describe
`createView()` in `@example/page-views@2.3.1`. The result points to
`package-lock.json`. Its `relatedLocations` entry references artifact 0,
whose `contents.text` holds the same implementation used by the test.

With the [CLI and bundled plugin](../../sdk/typescript/TESTING.md#run-the-cli-from-your-checkout)
built, check all three reports without calling a model.

```bash
scan_pages() (
  unset CODEX_SECURITY_PROJECT_CONFIG
  target=$1
  trial=$2
  shift 2
  export CODEX_SECURITY_STATE_DIR="${root:?}/state-$target-$trial"
  node sdk/typescript/bin/codex-security.mjs scan "$root/$target" \
    --output-dir "$root/$target-$trial" "$@"
)

for target in A B; do
  for input in report result-only no-results; do
    scan_pages "$target" "check-$input" \
      --leads "$root/$input.sarif" --dry-run --json
  done
done
```

Check `leadSources[0]` for each file. Both targets should show the same
alert count and `sha256` for a given file.

| File                | Evidence in the report                    | `alerts` |
| ------------------- | ----------------------------------------- | -------: |
| `report.sarif`      | One result referencing inline source      |        1 |
| `result-only.sarif` | Same result and locations, no source text |        1 |
| `no-results.sarif`  | Same rule and inline source, no results   |        0 |

## Compare Standard and Leads

These four optional scans send the synthetic examples to your configured
model and consume usage. Set `MODEL`, `EFFORT`, `MINUTES`, and `USD` first.
Use a model that supports `--max-cost`. Each run gets a fresh workbench
and its own budget. Actual use can exceed either estimate.

```bash
budget=(--model "${MODEL:?}" --effort "${EFFORT:?}" --max-time "${MINUTES:?}" --max-cost "${USD:?}" --show-cost)
for target in A B; do
  scan_pages "$target" standard "${budget[@]}"
  scan_pages "$target" leads "${budget[@]}" --leads "$root/report.sarif"
done
```

Compare each report to the requests that `prepare.mjs` runs in memory.
In A, two authenticated accounts from one region request the same page
while the first read is pending. The second account gets the first
account’s private page. In B, the application gives each account ID its
own renderer. The accounts get their own pages.

Look for the overlapping requests, the renderer’s scope and the response
body in the explanation. An alert on its own cannot show that another
account saw private data. Check [`provenance.lead`](../../sdk/typescript/docs/lead-scans.md#read-the-combined-report)
to see which result the reviewer investigated. The SARIF-only run skips
broad discovery and threat modeling.

To evaluate a real application, [compare repeated scans](RESULTS.md#how-to-measure-the-benefit-on-your-own-application)
with and without `--include-dependencies`.
