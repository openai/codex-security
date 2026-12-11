# Check alerts during a Standard scan

A dependency alert can tell you that an application uses a vulnerable
decoder. A scan can check whether an attacker can reach it through a file
upload and whether a size limit prevents the impact.

## Choose a workflow

| What you have                                       | Command                              |
| --------------------------------------------------- | ------------------------------------ |
| No alerts                                           | `cs scan .`                          |
| [Pinned dependencies](#match-dependency-advisories) | `cs scan . --leads=dependencies`     |
| A [SARIF report](#review-a-sarif-report)            | `cs scan . --leads ../results.sarif` |

Repeat `--leads` to combine sources in a local Standard scan. Save them
in [`scan.inputs`](../../../docs/project-configuration.md#settings) for reuse.
Preview the inputs without contacting OSV, FIRST or the model.

```sh
cs scan . --leads=dependencies --leads ../results.sarif --dry-run --json
```

Each `leadSources` entry shows its source and digest. For a SARIF report,
`alerts` counts active results. For dependencies, `dependencies` lists
the ecosystems and counts manifests, pinned versions and parse failures.
The scanner checks versions against OSV when you start the scan.

## Match dependency advisories

Include the relevant manifests or lockfiles in scope. The scanner reads
pinned versions in npm and pnpm lockfiles, `uv.lock`, `requirements.txt`,
`go.mod`, `Cargo.lock`, `gradle.lockfile` and `pom.xml`.

`--leads=dependencies` downloads one public OSV archive per detected
ecosystem from `osv-vulnerabilities.storage.googleapis.com`. Downloads
can be large, especially for npm. The scanner matches versions locally
and discards the archives. Requests contain no package names or versions.

The scanner includes High and Critical advisories and unrated entries
that name affected functions. If there are no matches, Standard discovery
continues as usual. If any archive fails to load, the scan stops before
starting the model. To supply advisories yourself, replace
`--leads=dependencies` with the path to a [SARIF 2.1.0 report](#review-a-sarif-report).

```sh
cs scan . --leads ./advisories.sarif
```

### Prioritize dependency alerts with EPSS

When a dependency matches a CVE, the scanner downloads the previous UTC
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
Use `--lead-workers 50%` to request two or `--lead-workers 100%` to request
four. Use a whole percentage. If the count is zero or delegation is
unavailable, the coordinator reviews the alerts itself. Actual counts and
costs vary. All workers share the [scan budget](cli.md#set-investigation-time).
See [how the three settings performed on five applications](../../../evals/lead-scan/RESULTS.md).

Check `report.md` for the caller, attacker-controlled input and impact.
A scan can leave individual alerts unresolved. For a verdict on a specific
CVE or package, use [`cs exploitability check`](dependency-exploitability.md).

Keep the original inputs to [resume a scan](cli.md#resuming-an-interrupted-scan).
Resume checks the files and matched OSV advisories against the digest in
the scan recipe. If the evidence changed, start a new scan. EPSS scores
can refresh without invalidating the scan.
