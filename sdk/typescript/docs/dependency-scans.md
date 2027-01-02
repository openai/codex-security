# Scan for vulnerable dependencies

Check whether an attacker can trigger a known dependency vulnerability through
your application.

```sh
cs scan . --include-dependencies
```

Codex Security matches versions from installed packages and
[supported lockfiles](cli.md#match-dependency-advisories) against OSV advisories.
Each match with readable source becomes a [lead](lead-scans.md). An extra
reviewer traces calls from your application to the affected code and adds
findings to your Standard scan report.

Under the [bundled severity rubric](cli.md#choose-a-severity-rubric), a crash
in a dependency alone does not establish control of the calling service.
Evidence of that control can support High on the tested build. Critical also
requires evidence that an external attacker can achieve the same result on
a reachable deployment.

With a resolved dependency and a second distinct lead, the CLI saves both reviews and starts one
fresh reviewer to check for [attack chains](lead-scans.md#check-for-chains).
This uses more of the scan's time and cost budget.

On Desktop, a full-repository Standard scan checks for chains during its
attack-path review when **Dependencies** is enabled. In apps that offer
**Dependencies** with Deep Scan, the review runs after Deep Scan merges
its code findings. The report explains how issues connect or why the
reviewer ruled out a chain. For blocked checks, the report names the
unverified path and the missing evidence.
If the scanner can't tell whether an advisory applies to an installed version,
it saves the version and advisory together so you can check that comparison.

## Export matches for review

If the checkout contains a recognized but unsupported lockfile such as
`poetry.lock` or `yarn.lock`, `cs dependency alerts` warns on stderr. An
empty SARIF report does not rule out vulnerabilities in releases listed only
in those files.

To see which advisories match without calling a model, export them as SARIF.

```sh
cs dependency alerts . > ../alerts.sarif
```

This includes lockfile matches even if the source is missing. A match
alone doesn't tell you whether your application can trigger the bug.
To investigate only those results, run
`cs scan . --leads ../alerts.sarif`. Supplying a report grants no access
to external directories.

## Provide source outside the checkout

If your dependencies live in a separate environment, point Codex Security at
that directory. For example, if `uv.lock` pins a package installed in a sibling
virtual environment, run

```sh
cs scan . --include-dependencies --dependency-source ../.venv
```

Repeat `--dependency-source` for additional directories. Access is read-only.
Only exact versions matched from the checkout’s lockfiles qualify. Codex
Security never installs or downloads packages.

## Check coverage

Open `report.md` to see how many versions matched an advisory and how many
had readable source. By default, the scan warns once and skips matches without
source. Use `--on-lead-resolution-failure=fail` to stop before Standard starts
if any match lacks source.

For a relative pnpm tarball path such as `codec/download/codec-1.0.0.tgz`,
Codex checks the locked name and version against public npm advisories when
both match the path. To establish the public npm source, `resolution.registry`
must point to `https://registry.npmjs.org/` and any host in the package ID
must agree. A host alone does not identify the base URL for a relative path.
The alert flags the version if any copy with a relative tarball lacks this
evidence. Check the project's registry and confirm the installed package
matches the public release before acting on the advisory.

`uv.lock` records the index that each release came from. Only releases from PyPI
are checked, because a private index can reuse a public package name. If your
project locks through a mirror or a company index, a warning counts the skipped
releases and names the index. With `--on-lead-resolution-failure=fail`, the
scan stops if any of these releases remain unchecked. For a trusted project,
run `uv sync` inside the project. An installed copy counts toward the nearest
`uv.lock` above it. Matching names and versions in other projects do not
show which release this project installed.

To supply your own advisories, [pass a SARIF report with `--leads`](lead-scans.md#use-a-sarif-report).

[`cs validate CVE-2019-10744`](validation.md#check-a-dependency) runs an
independent dependency review for one advisory. Passing the combined
[`findings.json` to `cs validate`](validation.md#check-first-party-findings)
runs a first-party assessment of each reported issue.

## Start a scan from an app

Check `inputSchema.properties.includeDependencies` on the
`start_codex_security_scan` tool. If present, the option supports saved
full-repository Standard scans. Offer it for full-repository Deep scans only
when the property's `x-review-modes` includes `deep`. Older plugins may
support only Standard. Omit the option to keep the default scan behavior.

Pass `includeDependencies: true` at app launch. For Deep scans, hand the
returned scan ID to `start_codex_security_deep_scan` as usual. The CLI's
`--include-dependencies` option still applies to local Standard scans only.

The SDK downloads public OSV archives by ecosystem and matches versions
locally. The scan reviews matches alongside the code audit. An advisory match
alone does not establish a finding. Missing source and failed downloads are
coverage gaps. If one ecosystem's archive is unavailable, the app records
the gap and keeps matches from the other archives it checked. The code
audit can still finish. The completed report flags incomplete dependency
coverage. Check `dependency-review/index.json` in the scan directory for
the available matches and lookup diagnostics.

Repeated starts of the same scan wait for dependency preparation and reuse
its saved outcome. If the app cancels the request before that outcome is
saved, joining the scan retries preparation. Start a new scan to refresh
completed evidence or retry a recorded download failure.
