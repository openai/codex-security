# Can one account read another account’s private page?

Two applications pin the same fictional npm dependency. Its page renderer can
share a pending read between requests. Only one application lets requests from
different accounts use that renderer together.
Use the same SARIF report to compare [Leads](../../sdk/typescript/docs/lead-scans.md)
and Standard on both callers. See the [benchmark results](RESULTS.md)
for a separate test of adding evidence to OSV-Scanner reports.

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
    scan_pages "$target" "check-$input" --mode leads \
      --leads-file "$root/$input.sarif" --dry-run --json
  done
done
```

Check `leadCatalog` for each file. Both targets should show the same counts
and the same `sha256` for a given file.

| File                | Evidence in the report                    | `leads` | `sources` |
| ------------------- | ----------------------------------------- | ------: | --------: |
| `report.sarif`      | One result referencing inline source      |       1 |         1 |
| `result-only.sarif` | Same result and locations, no source text |       1 |         0 |
| `no-results.sarif`  | Same rule and inline source, no results   |       0 |         0 |

For SARIF imports, `packages` is zero and `dependencies` is absent. Leads
imports the result directly. Verify the package version against the lockfile
during review. Without a result, the source stays unused and Leads uses
Standard discovery.

## Compare ten model runs

This optional step sends synthetic inputs to your configured model and consumes
usage. In the same shell, set `MODEL`, `EFFORT`, `MINUTES` and `USD`. Choose
a model that supports `--max-cost`. Each run has fresh state and a separate
output directory. Both budgets apply **per run**. The time allowance is
advisory and spending can exceed the estimated budget.

```bash
budget=(--model "${MODEL:?}" --effort "${EFFORT:?}" --max-time "${MINUTES:?}" --max-cost "${USD:?}" --show-cost)
for target in A B; do
  scan_pages "$target" standard "${budget[@]}" --mode standard
  scan_pages "$target" standard-report "${budget[@]}" --mode standard \
    --knowledge-base "$root/report.sarif"
  for input in report result-only no-results; do
    scan_pages "$target" "leads-$input" "${budget[@]}" --mode leads \
      --leads-file "$root/$input.sarif"
  done
done
```

- Compare both modes on `report.sarif` to hold the evidence fixed. Standard
  can search the report as reference text. Leads indexes the result and code.
- Compare Leads on `report.sarif` and `result-only.sarif` to see whether
  access to the implementation changes the finding.
- Compare Standard alone with Leads on `no-results.sarif` to see how two
  runs of Standard discovery can vary.

The default local sandbox may allow reads outside the target. For a blind
evaluation, make the answer key, sibling target, other inputs and outputs
inaccessible to each scanner. To repeat the comparison, generate a fresh
pair and vary the order. Record the model, settings, CLI and plugin versions,
report digest and estimated cost of each run.

## Grade the sealed findings by hand

Read each completed run’s `findings.json`. Count only reported findings.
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
