# Check alerts during a Standard scan

A dependency alert can tell you that an application uses a vulnerable
decoder. A scan can check whether an attacker can reach it through a file
upload and whether a size limit prevents the impact.

## Choose a workflow

| What you have                                         | Command                              |
| ----------------------------------------------------- | ------------------------------------ |
| No alerts                                             | `cs scan .`                          |
| A [local advisory file](#match-dependency-advisories) | `cs scan . --leads=dependencies`     |
| A [SARIF report](#review-a-sarif-report)              | `cs scan . --leads ../results.sarif` |

Repeat `--leads` to combine sources in a local Standard scan. Save them
in [`scan.inputs`](../../../docs/project-configuration.md#settings) for reuse.
Preview the inputs without calling the model or downloading scores.

```sh
cs scan . --leads=dependencies --leads ../results.sarif --dry-run --json
```

Each `leadSources` entry shows the resolved `source`, active alert count
(`alerts`) and file digest (`sha256`). A missing or invalid input stops
the scan. With no active alerts, Standard discovery continues as usual.

## Match dependency advisories

`--leads=dependencies` requires an existing `advisories.jsonl` with one
OSV record per line in the Codex Security state directory. The default is
`$CODEX_HOME/state/plugins/codex-security`, where `CODEX_HOME` defaults to
`~/.codex`. Set `CODEX_SECURITY_STATE_DIR` to use another directory.

Include the relevant manifests or lockfiles in scope. The scanner matches
pinned versions in npm and pnpm lockfiles, `uv.lock`, `requirements.txt`,
`go.mod`, `Cargo.lock`, `gradle.lockfile` and `pom.xml`. It includes High
and Critical advisories and unrated entries that name affected functions.
Check `leadSources[].dependencies` for the counts of manifests, versions,
parse failures and inconclusive version comparisons.

### Prioritize dependency alerts with EPSS

When a dependency matches a CVE, a fresh scan downloads the previous UTC
day's [FIRST EPSS file](https://github.com/empiricalsec/epss_scores) once.
The scanner matches CVEs locally. The request to `raw.githubusercontent.com`
contains only the public file path. Dry runs and SARIF-only scans skip it.

[EPSS](https://www.first.org/epss/data) estimates the probability of exploitation
in the wild in the 30 days after the score date. Investigators use it to
break ties after considering exposure and reachability. Low or missing
scores never exclude alerts. If the download fails, the scan continues
without scores.

## Review a SARIF report

Supply a self-contained SARIF 2.1.0 file from another scanner or a
[previous scan](cli.md#export-findings). For example, use
[OSV-Scanner](https://google.github.io/osv-scanner/output/#sarif) to generate
a report from the checkout.

```sh
osv-scanner scan -r --format sarif --output-file ../results.sarif .
cs scan . --leads ../results.sarif
```

OSV-Scanner can exit with code `1` when it finds vulnerabilities. Check
that it wrote the report before continuing.

The scanner keeps active `fail` (default) and `review` results at any
severity. It skips absent results and accepted suppressions. The report
retains rules, metadata and embedded code. Only supply content you can
share with the scan provider.

## How Standard assigns alerts

The coordinator starts the usual investigations before reading the alerts.
By default, it requests **20% extra workers** across all reports. It counts
the initial Standard workers, including the independent reviewer and
excluding itself, then rounds to the nearest integer with halves rounded up.

With four Standard workers, the default requests one extra investigator.
Use `--lead-workers 100%` to request four or `--lead-workers 200%` to request
eight. Use a whole percentage. If the count is zero or delegation is
unavailable, the coordinator reviews the alerts itself. Actual counts and
costs vary. All workers share the [scan budget](cli.md#set-investigation-time).

Check `report.md` for the caller, attacker-controlled input and impact.
A scan can leave individual alerts unresolved. For a verdict on a specific
CVE or package, use [`cs exploitability check`](dependency-exploitability.md).

Keep the original inputs to [resume a scan](cli.md#resuming-an-interrupted-scan).
Resume reuses the matched scores from the saved scan recipe.
