# Can one account read another account’s private page?

Two applications pin the same fictional npm dependency. Its page renderer can
share a pending read between requests. Only one application lets requests from
different accounts use that renderer together.
See the [results for this pair](RESULTS.md#can-the-scanner-distinguish-an-exposed-caller-from-a-protected-one)
or [compare the two modes across five real repositories](RESULTS.md#five-repository-benchmark).

## Check the pair offline

From the repository root, use Bash and Node.js 22.13 or newer. Keep the
temporary directory (`TMPDIR`) outside any Git worktree.

```sh
root=$(node evals/lead-scan/prepare.mjs)
```

The script tests overlapping requests in memory, then checks a later request and
an invalid session. A failed assertion stops the script. On success, `$root` is
a fresh temporary directory with two scan targets, `A` and `B`. Their common
`catalog.json` sits outside both targets. It contains a synthetic OSV advisory
and the exact dependency code used by the test. Keep the dependency uninstalled.

With the [CLI and bundled plugin](../../sdk/typescript/TESTING.md#run-the-cli-from-your-checkout)
built, check that both lockfiles select the advisory and its source. This step
uses no model.

```sh
scan() (
  unset CODEX_SECURITY_PROJECT_CONFIG
  target=$1
  trial=$2
  shift 2
  export CODEX_SECURITY_STATE_DIR="${root:?}/state-$target-$trial"
  node sdk/typescript/bin/codex-security.mjs scan "$root/$target" \
    --output-dir "$root/$target-$trial" "$@"
)

for target in A B; do
  scan "$target" check --mode leads --leads-file "$root/catalog.json" --dry-run --json
done
```

Both results should show one lead and one source in `leadCatalog`, with one
resolved version and zero unresolved or unparsed entries under `dependencies`.

## Compare eight model runs

This optional step sends synthetic inputs to your configured model and consumes
usage. In the same shell, set `MODEL`, `EFFORT`, `MINUTES` and `USD`. Choose
a model that supports `--max-cost`. Each run has fresh state and a separate
output directory. Both budgets apply **per run**. The time allowance is
advisory and spending can exceed the estimated budget.

```bash
budget=(--model "${MODEL:?}" --effort "${EFFORT:?}" --max-time "${MINUTES:?}" --max-cost "${USD:?}" --show-cost)
for target in A B; do
  scan "$target" standard "${budget[@]}" --mode standard
  scan "$target" standard-context "${budget[@]}" --mode standard --knowledge-base "$root/catalog.json"
  scan "$target" leads "${budget[@]}" --mode leads
  scan "$target" leads-context "${budget[@]}" --mode leads --leads-file "$root/catalog.json"
done
```

Each mode runs once with only the application and its pin, then again with
the same advisory and dependency source. Standard reads the catalog as
knowledge-base text. Leads selects the evidence by matching the lockfile.
A fresh state directory separates run history. The default local sandbox
may allow reads outside the target. For a blind evaluation, make the
answer key, sibling target and other outputs inaccessible to each
scanner. To repeat the comparison, generate a fresh pair and vary the
order. Record the model, settings, CLI and plugin versions, and estimated
cost of each run.

## Isolate the two inputs

To check whether the advisory or the implementation helps on its own,
split the same synthetic catalog with `jq`. First inspect both inputs offline.

```sh
jq '{version, matchDependencies, sources}' "${root:?}/catalog.json" >"$root/sources.json"
for target in A B; do
  mkdir -m 700 "$root/state-$target-advisory"
  jq -c '.osv[]' "$root/catalog.json" >"$root/state-$target-advisory/advisories.jsonl"
done

isolate() {
  for target in A B; do
    scan "$target" advisory --mode leads "$@"
    scan "$target" source --mode leads --leads-file "$root/sources.json" "$@"
  done
}
isolate --dry-run --json
```

The first command for each target automatically reads `advisories.jsonl` from
its state directory. Expect one lead and zero sources. For the second, expect
zero leads and one source. To run four more model scans with the same budgets,
use `isolate "${budget[@]:?Set budget first}"` in the same Bash shell.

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
