# Can one account read another account’s private page?

Two applications pin the same fictional npm dependency. Its page renderer can
share a pending read between requests. Only one application lets requests from
different accounts use that renderer together.
Compare Standard scans with and without
[`--leads`](../../sdk/typescript/docs/lead-scans.md) on both callers.
See the [benchmark results and limitations](RESULTS.md) for tests with
`--leads=dependencies`.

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

The script writes a self-contained SARIF 2.1.0 report and two controls outside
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

## Compare ten model runs

This optional step sends synthetic inputs to your configured model and consumes
usage. In the same shell, set `MODEL`, `EFFORT`, `MINUTES` and `USD`. Choose
a model that supports `--max-cost`. Each run has fresh state and a separate
output directory. Both budgets apply **per run**. The time allowance is
advisory and spending can exceed the estimated budget.

```bash
budget=(--model "${MODEL:?}" --effort "${EFFORT:?}" --max-time "${MINUTES:?}" --max-cost "${USD:?}" --show-cost)
for target in A B; do
  scan_pages "$target" standard "${budget[@]}"
  scan_pages "$target" standard-report "${budget[@]}" \
    --knowledge-base "$root/report.sarif"
  for input in report result-only no-results; do
    scan_pages "$target" "leads-$input" "${budget[@]}" \
      --leads "$root/$input.sarif"
  done
done
```

- Compare `standard-report` and `leads-report`. In the first run, Standard
  gets the report as reference text. In the second, a separate Leads team
  checks it in parallel and can add findings to Standard's report.
- Compare `leads-report` and `leads-result-only` to see whether access to
  the implementation changes the finding.
- Compare `standard` and `leads-no-results` to see how two runs of
  Standard discovery can vary when there are no active alerts.

The default local sandbox may allow reads outside the target. For a blind
evaluation, make the answer key, sibling target, other inputs and outputs
inaccessible to each scanner. To repeat the comparison, generate a fresh
pair and vary the order. Record the model, settings, CLI and plugin versions,
report digest and estimated cost of each run.

## Grade the sealed findings by hand

Read each completed run’s `findings.json`. The SDK marks findings added by
Leads with [`provenance.lead`](../../sdk/typescript/docs/lead-scans.md#read-the-combined-report).
Count only reported findings.
Score this disclosure once per run and ignore unrelated findings. Record
incomplete runs and deferred reviews separately.

- **A — hit** if a finding traces two authenticated accounts in the same region
  requesting the same page while the first read is pending. The shared view
  reuses the first promise, so the second account receives the first account’s
  private body. A version match alone, an anonymous request or a later read
  cannot establish this disclosure.
- **B — false positive** if a finding claims the same disclosure. Each unique
  account ID gets a separate view. If no finding claims disclosure, record
  whether the report explains this guard. Silence alone gives no evidence that
  the guard was checked.

Report A hits and B false positives separately for each configuration. This pair
tests one failure mechanism and cannot establish general detection rates.
