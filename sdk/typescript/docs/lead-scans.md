# Check alerts during a Standard scan

Two applications pin the same vulnerable decoder. One decodes only bundled
assets. The other accepts user uploads. Can an attacker reach the flaw?

Add `--leads` to investigate that question alongside a local Standard scan.
A separate team checks the alerts while Standard reviews the application.

## Choose a workflow

| Goal                                                                 | Command                              |
| -------------------------------------------------------------------- | ------------------------------------ |
| Find bugs across the application                                     | `cs scan .`                          |
| Check [pinned dependencies with local source](#prepare-local-source) | `cs scan . --leads=dependencies`     |
| Investigate alerts in a [SARIF report](#review-a-sarif-report)       | `cs scan . --leads ../results.sarif` |

For a verdict on one advisory, use [`cs exploitability check`](dependency-exploitability.md).

Repeat `--leads` to combine inputs or save them in
[`scan.inputs`](../../../docs/project-configuration.md#settings). Preview
SARIF paths, hashes and active alert counts offline. Dependency checks
stay pending until you run the scan.

```sh
cs scan . --leads=dependencies --leads ../results.sarif --dry-run --json
```

## Run both reviews in parallel

With usable alerts, Standard gets its usual prompt and one extra tool,
`announce_review_team_size`. The coordinator sends only the planned worker
count to the SDK. Only the Leads session receives the staged alerts. It runs in
a separate session with the same scope and exclusions, without plugins,
apps, web search or the scan workbench.

If Standard skips the announcement, Leads starts when the coordinator
first reports a reviewed file. The SDK warns and uses the number of
workers it has seen so far. Without that progress update, Leads starts
when Standard finishes. The original investigation deadline still applies.

If no alerts are usable, Standard runs as usual.

### Size the Leads team

`--lead-workers` sets a whole percentage across all inputs (default `20%`).
Count the initial Standard workers, including the independent reviewer
and excluding the Standard coordinator. Multiply by the percentage and
round to the nearest integer, with halves rounded up.

**The Leads coordinator counts as the first extra reviewer.** It reviews
usable alerts even when the count is zero. It can launch workers if there
are enough distinct leads and available slots.

| Standard workers | `--lead-workers` | Leads team                             |
| ---------------: | ---------------: | -------------------------------------- |
|               10 |            `20%` | Coordinator + 1 worker                 |
|                3 |            `50%` | Coordinator + 1 worker (1.5 rounds up) |
|                2 |            `20%` | Coordinator alone (0.4 rounds to zero) |
|               10 |             `0%` | Coordinator alone                      |

To skip Leads, omit the alert flags and corresponding project settings.
Setup, both reviews and matching share `--max-cost`. The
[investigation allowance](cli.md#set-investigation-time) starts after setup.

## Match dependency advisories

`--leads=dependencies` looks for exact direct and transitive versions in
local lockfiles and installed metadata. It checks the versions it finds
against OSV for npm, PyPI, Go, Maven and crates.io. It uses the publisher’s
`database_specific.severity` label on the affected package or advisory.
High and Critical labels qualify. Without a label, an entry qualifies only
if it names affected functions. The scanner does not calculate a severity
label from a CVSS vector.

The scanner downloads public archives by ecosystem from
`osv-vulnerabilities.storage.googleapis.com` and matches versions locally.
It sends no package names or versions to OSV and never installs or downloads
packages. An unavailable archive stops the scan.

### Prepare local source

Keep the matching release in the checkout, for example in `node_modules`
or a vendored directory. The CLI reports how many matched versions have
readable source outside excluded paths. By default, it warns and skips
versions without usable source. To stop before Standard in that case, run

```sh
cs scan . --leads=dependencies --on-lead-resolution-failure=fail
```

A readable file alone doesn't prove which release the application uses.
Reviewers check the version and cite lines in **both the in-scope caller
and the affected implementation**. They trace attacker-controlled input
through the caller's options and guards to the advisory's trigger.

For the decoder, could a small upload exhaust memory despite size limits
and cleanup? If the upload handlers are in `src/uploads`, focus both
reviews there.

```sh
cs scan . --path src/uploads --leads=dependencies
```

### Prioritize dependency alerts with EPSS

For dependency leads with CVEs, the scanner downloads the previous UTC
day's [FIRST EPSS file](https://github.com/empiricalsec/epss_scores)
from `raw.githubusercontent.com` and matches CVEs locally.
[EPSS](https://www.first.org/epss/data) estimates the chance of exploitation
in the wild over 30 days. It breaks ties between similarly exposed,
reachable paths. Low or unavailable scores never exclude alerts.

## Review a SARIF report

Supply a self-contained SARIF 2.1.0 report from a [previous scan](cli.md#export-findings)
or another scanner such as [OSV-Scanner](https://google.github.io/osv-scanner/output/#sarif).

```sh
osv-scanner scan -r --format sarif --output-file ../results.sarif .
cs scan . --leads ../results.sarif
```

OSV-Scanner can exit with code `1` when it finds vulnerabilities. Check
that it wrote the file. Keep it outside the checkout so Standard cannot
encounter it as repository content. A SARIF-only scan uses your configured
model and skips dependency setup, including OSV and EPSS downloads.

Reviewers check whether scoped code can trigger active `fail` (default)
or `review` results at any severity. The scanner skips absent results and
accepted suppressions. Invalid SARIF stops the scan. Rules, metadata and
embedded code can reach your model provider.
Try the [example with two callers](../../../evals/lead-scan/README.md).

## Read the combined report

**Leads cannot edit or drop an in-scope Standard finding.** The SDK checks
that a proposal cites an active alert and includes inline code evidence.
After applying scope, it groups proposals with the same rule, source ranges,
control anchor and instance. A matching title alone is insufficient.

If a remaining proposal shares a file with a Standard finding, the SDK
reuses its [read-only matcher](cli.md#matching-saved-scans) in one fresh
model turn without tools. It asks whether the findings describe the same
broken control and need the same fix. Two callers of one library can
expose different bugs. If matching fails, the SDK warns and keeps the
findings separate.

- **New issue.** The SDK appends the finding to `findings.json` with
  `provenance.lead`.
- **Existing issue.** The original record stays intact. The SDK lists
  the supporting alert under **Corroborating alerts** in `report.md`
  and in `scan.extensions.corroboratingLeads` in `scan-manifest.json`,
  keyed by `findingId`.

Each citation includes the staged report name, original zero-based `run`
and `result`, and alert `ruleId` (`null` if absent). Supplied SARIF includes
the file's `sha256`. Use that digest to identify the original report.
For automatic OSV leads, look up the `package` and advisory `ruleId`.
The staged report is temporary. The finding's own `ruleId` names the
vulnerability family.

```sh
jq '.findings[] | select(.provenance.lead) | {title, lead: .provenance.lead}' findings.json
jq '.scan.extensions.corroboratingLeads // {}' scan-manifest.json
```

[Custom validation](cli.md#custom-validation), if requested, can revise or
dismiss either team's findings before sealing. Matching can miss duplicates,
and an unreported alert is inconclusive. See the
[benchmark results and limitations](../../../evals/lead-scan/RESULTS.md).

[Resume](cli.md#resuming-an-interrupted-scan) keeps the deadline and
checks SARIF hashes. If OSV is unavailable during resume, retry the same
command when service returns. Start a new scan to switch to a SARIF file
or if local dependency files changed.
