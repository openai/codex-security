# Check alerts during a Standard scan

A version match can flag the same decoder in two applications. One may use
it only for bundled assets. The other may use it for uploads from users.
Leads let you check a known alert against the application's actual use
of that code.

## Choose a workflow

Use plain Standard for a broad application review. Add leads when you
have alerts to triage or pinned dependencies with local source to check.
For a verdict on one advisory, use
[`cs exploitability check`](dependency-exploitability.md).

| Goal                                                                 | Command                              |
| -------------------------------------------------------------------- | ------------------------------------ |
| Find bugs across the application                                     | `cs scan .`                          |
| Check [pinned dependencies with local source](#prepare-local-source) | `cs scan . --leads=dependencies`     |
| Investigate alerts in a [SARIF report](#review-a-sarif-report)       | `cs scan . --leads ../results.sarif` |

Repeat `--leads` to combine sources in a local Standard scan. Save them
in [`scan.inputs`](../../../docs/project-configuration.md#settings) for reuse.
Without either input, the CLI skips dependency setup and alert review.
To preview inputs without contacting OSV, FIRST or the model, run

```sh
cs scan . --leads=dependencies --leads ../results.sarif --dry-run --json
```

In `leadSources`, each SARIF report shows its path, `sha256` and active
`alerts` count. The entry `{"source":"dependencies"}` means resolution is
pending. The preview shows the policy in `onLeadResolutionFailure`.
Dependency checks start only when you run the scan.

## Match dependency advisories

With `--leads=dependencies`, package discovery counts toward `--max-cost`
and adds to elapsed time. The [investigation allowance](cli.md#set-investigation-time)
starts after setup. Resuming a scan keeps the original deadline.

As in [exploitability analysis](dependency-exploitability.md), the agent
uses local tools. It reads the project's own lockfiles
and installed metadata to identify exact direct and transitive versions.
It can miss packages. Only the versions it identifies get checked.

The `match_dependencies` tool matches those versions locally against OSV for
npm, PyPI, Go, Maven and crates.io. It downloads public advisory archives by ecosystem
from `osv-vulnerabilities.storage.googleapis.com`. These downloads can be
large, especially for npm. Requests to OSV contain no package names or versions.

The scanner includes High and Critical advisories and unrated entries
that name affected functions. If there are no matches, Standard discovery
continues as usual.

### Prepare local source

Make the dependency implementation available inside the checkout, for
example in `node_modules` or a vendored source tree. There is no required
directory layout. The scanner never downloads or installs packages.

For each match, the agent selects an implementation file for that release.
The `check_sources` tool rejects missing, unreadable, empty or excluded
files and paths outside the checkout. It cannot establish that the file
belongs to the right package or release.

For a confirmed match, look for an **application call site**, the
corresponding implementation in the local release and evidence that the
advisory's conditions apply. A package name or version alone is insufficient.

The CLI reports on stderr how many matched package versions have readable
local source. A version counts once even if several advisories apply.
By default, `--on-lead-resolution-failure=warn` lists and skips versions
without source. Supplied SARIF reports stay active. Standard discovery
still runs even if no alerts remain.

To stop before Standard discovery if any match lacks readable source,
use `fail`.

```sh
cs scan . --leads=dependencies --on-lead-resolution-failure=fail
```

Both settings stop on an OSV archive failure. To supply
advisories yourself, replace the dependency flags with a
[SARIF 2.1.0 report](#review-a-sarif-report).

```sh
cs scan . --leads ./advisories.sarif
```

### Prioritize dependency alerts with EPSS

If any remaining dependency lead identifies a CVE, the scanner downloads
the previous UTC day’s [FIRST EPSS file](https://github.com/empiricalsec/epss_scores) once.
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
that it wrote the report before continuing. A SARIF-only scan skips the
dependency preparation step entirely. Omit `--on-lead-resolution-failure`
unless you also use `--leads=dependencies`. Invalid SARIF always stops the scan.

The scanner keeps active `fail` (default) and `review` results at any
severity. It skips absent results and accepted suppressions. The report
retains rules, metadata and embedded code. Only supply content you can
share with the scan provider.

## How Standard assigns alerts

When there are active alerts, the coordinator is instructed to make the
usual Standard assignments first, then read the reports. The default requests
**20% extra workers** across all reports. It counts
the initial Standard workers, including the independent reviewer and
excluding itself, then rounds to the nearest integer with halves rounded up.

With four Standard workers, the default requests one extra investigator.
Use `--lead-workers 50%` to request two or `--lead-workers 100%` to request
four. Use a whole percentage. If the count is zero or delegation is
unavailable, the coordinator reviews the alerts itself.

**The percentage is a request.** All reviewers share the
[scan budget](cli.md#set-investigation-time), and dependency setup shares
the coordinator's session. An alert review can change which application
issues appear in the report. See the
[five-application benchmark and limitations](../../../evals/lead-scan/RESULTS.md).

Check `findings.json` for the SARIF rule ID. The Markdown report may omit
it. An absent finding does not establish that the alert was ruled out.

[Resume](cli.md#resuming-an-interrupted-scan) reuses the saved scan settings
and checks the hashes of supplied SARIF reports. If needed, Codex resolves
dependencies again from the current checkout. Resume does not verify local
package files against a saved inventory. Start a new scan if they changed.
