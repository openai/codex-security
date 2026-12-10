# Leads mode

Use experimental Leads mode to check whether a scanner alert describes a
vulnerability an attacker can reach in your application. For example, a
scanner might flag a decoder in a lockfile. Leads checks whether the
application uses that version, whether an upload can reach the decoder,
and whether a size limit prevents the reported impact.

## Review a SARIF report

Leads accepts only **self-contained SARIF 2.1.0 reports**. If you
already have a report, skip to the preview. To generate one with
[OSV-Scanner](https://google.github.io/osv-scanner/output/#sarif), run
this command from the checkout you want to scan.

```sh
osv-scanner scan -r --format sarif --output-file ../results.sarif .
```

OSV-Scanner can exit with code `1` when it finds vulnerabilities. Check
that it wrote the report before continuing.

Preview the alert count without calling the model, then run the scan.

```sh
cs scan . --mode leads --leads-file ../results.sarif --dry-run --json
cs scan . --mode leads --leads-file ../results.sarif
```

The preview shows the resolved report path in `leadsFile`. Check these
fields in `leadCatalog`.

- `sha256` identifies the exact file.
- `leads` counts active alerts across all runs. Several alerts can
  describe the same defect.
- `sources` counts embedded text artifacts referenced by those alerts.
  An alert can be useful even when this count is zero.
- `packages` is zero for SARIF. Leads accepts alerts at every severity
  without matching them against local manifests first.

Leads includes results of kind `fail` (the default) or `review`. It skips
results marked `absent` or suppressed. A pending or rejected suppression
keeps the alert in scope. If a valid report has no
active alerts, the scan uses Standard discovery. A missing or invalid
report fails the preview and the scan.

Leads gives the model a temporary read-only index of active alerts
and their rules. To include library source, embed `contents.text` in
the run's `artifacts` array and reference it from the result by
artifact index or the same `uri` and `uriBaseId`. A link in the
message alone won't select it. Leads never fetches files from reported
paths or URLs. Report locations
cannot expand the scan scope. Text the model reads can appear in its
context and in the scan results.

`--leads-file` overrides [`scan.leads_file`](../../../docs/project-configuration.md#settings).
In the [TypeScript SDK](sdk.md#scan-options-and-output), set `leadsFile`.

## Choose a workflow

- For a general review or a diff, start with `cs scan .` or `cs scan . --diff origin/main`.
- For alerts from another scanner or a [previous scan](cli.md#export-findings),
  use Leads with a SARIF report. Leads supports local repositories and selected paths.
- For dependency matching from an existing [local advisory cache](#match-dependency-advisories),
  run `cs scan . --mode leads` without a report.
- For a reviewed verdict on a specific CVE or package, use
  [`cs exploitability check`](dependency-exploitability.md).
- For repeated discovery across the same scope, use [Deep mode](cli.md#configure-deep-scans).

## Match dependency advisories

When you omit the SARIF report, Leads checks for an existing advisory
cache (`advisories.jsonl`) in the Codex Security state directory. Leads
does not download advisories or libraries. If the cache is
missing or nothing matches, the scan uses Standard discovery.

```sh
cs scan . --mode leads --dry-run --json
```

Only a supplied SARIF report sets `leadsFile`. If the cache exists,
`leadCatalog.dependencies` counts manifests, distinct package versions,
unparsed manifests and unresolved version comparisons. For a path scan,
include the relevant manifest or lockfile in scope. Without a cache
or report, the preview omits `leadCatalog`.

Automatic matching selects High and Critical advisories and unrated
entries that name affected functions. It checks pins in npm and pnpm
lockfiles, `uv.lock`, `requirements.txt`, `go.mod`, `Cargo.lock`,
`gradle.lockfile` and `pom.xml`. A missing pin or unsupported version
range can leave an affected dependency unmatched.

## Read the result

Leads adds focused investigation to the Standard audit. Both share the
[scan budget](cli.md#set-investigation-time). Check `report.md` for the
caller, attacker-controlled input, and impact. The scan can find issues
independently and may leave individual alerts unresolved.

In `findings.json`, `provenance.suppliedLeads` lists the IDs and origins
of leads that supported a finding. Keep the original report or cache
unchanged to [resume the scan](cli.md#resuming-an-interrupted-scan).

[Try the paired example](../../../evals/lead-scan/README.md) to compare two
applications with the same dependency. The historical
[five-repository benchmark](../../../evals/lead-scan/RESULTS.md#five-repository-benchmark)
used an earlier input format and predates SARIF support in Leads.
