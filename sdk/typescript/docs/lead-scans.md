# Leads mode

**Start with Standard for a general review.** Choose Leads when a
previous finding, advisory, or library implementation gives you a
specific behavior to investigate across the application. For example,
can an unauthenticated upload reach the affected decoder, or does a
size limit prevent the defect? Leads is experimental.

## Choose a workflow

| What do you need?                                                             | Choose                                                                         | Why                                                                                            |
| ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------- |
| Review unfamiliar code or check a Git diff                                    | `cs scan .` or `cs scan . --diff origin/main`                                  | Standard is the default for broad discovery.                                                   |
| Find where the application could trigger defects in its dependencies          | `cs scan . --mode leads` with a [local database](#match-dependency-advisories) | It matches declared versions and checks how the application uses them.                         |
| Look for variants of a known mistake or compare a library with a proposed fix | `cs scan . --mode leads --leads-file ../catalog.json`                          | You can provide an operation, supporting source, or a previous review.                         |
| Get a verdict on a particular CVE or package                                  | [`cs exploitability check`](dependency-exploitability.md)                      | Enable this separate workflow to get a reviewed result and remaining questions for each alert. |
| Repeat broad discovery on the same scope                                      | [`cs scan . --mode deep`](cli.md#configure-deep-scans)                         | Deep runs multiple discovery passes and combines their findings.                               |

**When nothing matches, Leads uses Standard discovery.** An earlier
version changed the investigation even without evidence and missed
more known bugs on some projects. The current version keeps the
Standard audit and adds a focused review when it can select hints
or source files. The two reviews share the scan budget.

When delegation is available, one reviewer examines the application
without supplied hints while another follows promising callers. Their
independence relies on instructions. On a small target or without a
spare worker, the scan coordinator can review the catalog directly.

### What does Leads add to a regular scan?

An advisory might identify a decoder that handles untrusted input.
Leads matches the version, gives the reviewer the relevant library
code if supplied, and asks which callers can reach that operation.
Findings can cite the records that helped establish the path.
Standard can also search the same evidence through `--knowledge-base`.

In a [five-repository benchmark](../../../evals/lead-scan/RESULTS.md#five-repository-benchmark)
with the same file available to both modes, 41 issues appeared in
both sets of reports, 16 only in Leads and 24 only in Standard.
Repeating Standard also changed the results. Use Leads for a
focused follow-up when you have evidence to investigate.
[Try the example](../../../evals/lead-scan/README.md) to see how
two applications with the same lockfile can face different risks.

## Check the input before scanning

Run a dry run first. It makes no model calls.

```sh
cs scan . --mode leads --dry-run --json
cs scan . --mode leads --leads-file ../catalog.json --dry-run --json
```

Check `leadsFile` and `leadCatalog` in the output.

| Dry run                             | What happens                                                                                         |
| ----------------------------------- | ---------------------------------------------------------------------------------------------------- |
| No `leadCatalog`                    | No input file was found. The scan uses Standard discovery. No CVE database is bundled.               |
| Zero `leads` and zero `sources`     | The file supplied no usable evidence. The scan uses Standard discovery and retains the input digest. |
| Zero `leads`, one or more `sources` | The scan can follow callers into the supplied library code without an advisory.                      |
| One or more `leads`                 | The scan investigates selected questions. Several records can refer to one defect.                   |

For an unexpected zero, check the selected file and the
`leadCatalog.dependencies` counts. If `manifests` is zero, include
the lockfile in scope. Inspect unparsed manifests or unresolved
version comparisons. A malformed catalog fails preflight.

Remove `--dry-run` to scan. Use the same scope and file you inspected.
For example, include the lockfile when restricting the scan to a service.

```sh
cs scan . --mode leads --path src --path package-lock.json --leads-file ../catalog.json --dry-run --json
cs scan . --mode leads --path src --path package-lock.json --leads-file ../catalog.json --max-time 10
```

Advisory matching stays local. It does not download records or libraries,
send the package list to an advisory service, install dependencies, or
run the target. During the scan, text the model reads can enter its
context and the report.
The [time budget](cli.md#set-investigation-time) is advisory. Leads supports
local repository and path scans. Diff, hosted, mock, bulk, and component
scans and custom validation prompts require a different workflow.

## Match dependency advisories

For matching on every Leads scan, save one complete
[OSV record](https://ossf.github.io/osv-schema/) per line in
`advisories.jsonl` in the Codex Security state directory.
The default is `~/.codex/state/plugins/codex-security`. If you set
`CODEX_HOME`, the directory is `$CODEX_HOME/state/plugins/codex-security`.
`CODEX_SECURITY_STATE_DIR` overrides both. You can also select a
`.jsonl` file with `--leads-file` or `scan.leads_file`. An explicit
file replaces the default database for that scan. Other modes ignore it.

For example, use `jq` to prepare a file from a local copy of the
[GitHub Advisory Database](https://github.com/github/advisory-database).
Refresh it when the published records change.

```sh
find ../advisory-database/advisories/github-reviewed -name '*.json' \
  -exec jq -c . {} + > ../advisories.jsonl
cs scan . --mode leads --leads-file ../advisories.jsonl --dry-run --json
```

To use this database automatically, keep it in the state directory
as `advisories.jsonl` and omit `--leads-file`. If an affected
transitive dependency is missing from the lockfile, you can supply a
[curated catalog](#prepare-a-lead-catalog) with its exact release,
supporting code and evidence of how it enters the build.

The SDK compares in-scope versions with the advisory's affected releases
and supported intervals. It keeps High and Critical entries by
`database_specific.severity`. A package-specific rating takes precedence
over the rating for the whole record. It also keeps unrated entries that
name affected functions using the Go or Rust fields. It does not derive
ratings from CVSS vectors. Finding severity depends on the caller's
actual exposure and impact.

- Supported inputs include npm lockfiles with a `packages` table,
  pnpm package keys of the form `name@version`, `uv.lock`, exact pins
  in `requirements.txt`, `go.mod`, `Cargo.lock`, `gradle.lockfile`
  and versions or local properties in `pom.xml`.
- For a path scan, include the manifest in scope. Exclusions also apply
  to manifests. Git inventories omit ignored, untracked files. A pin
  may describe a test, optional feature, private build or dependency
  override. Selection does not resolve the build.
- Range matching supports SemVer, PyPI and numeric Maven releases
  (including numbered `-alpha`, `-beta`, `-M` and `-rc` prereleases).
  For other schemes, an explicit affected version can still match.
  An unsupported range or missing pin can leave a gap.

In `--dry-run --json`, `leadCatalog.dependencies` counts manifests,
distinct package versions, unparsed manifests and unresolved comparisons
between eligible advisory entries and versions. A zero count of leads
does not establish that the dependencies are safe.

## Prepare a lead catalog

Keep the catalog outside the checkout so the independent review stays
separate. Use a UTF-8 JSON object with `version: 1` and any combination
of `leads`, `osv`, and `sources`.

Explicit JSON catalogs accept all ratings by default. Add
`"matchDependencies": true` to apply the automatic OSV selection.
This also skips package hints for absent packages and keeps dependency
source only when a supplied version exactly matches the spelling of
a pin, including any `v` prefix. Other supplied
releases of that package remain available for comparison. Hints
without a package always remain available.

```json
{
  "version": 1,
  "leads": [
    {
      "id": "review-17",
      "origin": "security review",
      "summary": "Check whether compressed request bodies have a size limit after expansion.",
      "paths": ["src/import.ts"],
      "symbols": ["expand"],
      "package": "npm:example-decoder",
      "affected": "<2.0.0"
    }
  ],
  "sources": [
    {
      "package": "npm:example-decoder",
      "version": "1.4.0",
      "path": "src/decode.js",
      "content": "export function expand(data) { return inflateSync(data) }\n"
    }
  ]
}
```

- Each lead needs an `id`, `origin`, and `summary`. Omit `package` for
  application leads. `paths` are relative to the checkout. `symbols` and
  `affected` are hints to investigate.
- `osv` accepts [OSV records](https://ossf.github.io/osv-schema/).
  Withdrawn records and affected entries without a package are skipped.
  To combine local records, use
  `jq -s '{version: 1, osv: .}' advisories/*.json > catalog.json`.
- In `sources`, supply the same `ecosystem:name` as the lead, the exact
  release version, the relative path in that release, and the full text.
  The scanner rejects conflicting copies of a file for the same release.

Use the lockfile or a software bill of materials to select releases.
Verify the source and include relevant wrappers and guards. With `jq`
you can pair a local OSV record with the corresponding file.

```sh
jq -n --slurpfile records advisory.json --rawfile code upstream/src/decode.js \
  '{version: 1, osv: $records, sources: [{
    package: "npm:example-decoder", version: "1.4.0",
    path: "src/decode.js", content: $code
  }]}' > catalog.json
```

Extract full records from an OSV-Scanner report. An ID alone cannot
identify the affected package.

```sh
jq '{version: 1, osv: [.results[].packages[].vulnerabilities[]?]}' \
  osv-report.json > catalog.json
```

To search for variants of previous findings, convert a reviewed
`findings.json` from the same project into leads.

```sh
jq '{version: 1, leads: [.findings[] | {
  id: .findingId, origin: "previous review",
  summary: (.title + ". " + .summary), paths: ([.locations[].path] | unique)
}]}' findings.json > previous.json
```

## Read the result

Consider the `expand` example above. A literal search with `rg` can
locate candidate callers. A matching name may refer to another library.
A wrapper or a framework default may invoke the decoder without naming
it at the entry point.

For a finding, look for all three pieces of evidence in `report.md`.

1. The application uses the affected implementation at runtime.
2. An attacker can send a compressed body to a handler in scope that
   passes it to `expand`.
3. The reachable path allows expansion large enough to exhaust memory.
   A limit on compressed bytes alone can still permit excessive expansion.
   A limit enforced during expansion may block the effect.

Check that the proposed fix enforces the limit on this path. If the
version, caller or impact remains uncertain, review the open questions
and deferred work. Leads does not return a verdict on every advisory.

The SDK gives Codex read-only access to a temporary index. Catalog
entries cannot expand the scan scope or authorize access to a path or
URL. In `findings.json`, `provenance.suppliedLeads` lists the IDs and
origins the model cites. Check them against the original records. A
finding from the independent review may have no such field.

The sealed manifest records the mode and optional catalog SHA-256 in
`scan.discovery`. `cs scans show` also shows the local catalog path.
Keep the original file to [resume](cli.md#resuming-an-interrupted-scan).
A rerun reads the file again and warns if its contents changed.

See the [SDK options](sdk.md#scan-options-and-output) and
[project settings](../../../docs/project-configuration.md#settings).
