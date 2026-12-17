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

## Export matches for review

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

To supply your own advisories, [pass a SARIF report with `--leads`](lead-scans.md#use-a-sarif-report).

[`cs validate CVE-2019-10744`](validation.md#check-a-dependency) runs an
independent dependency review for one advisory. Passing the combined
[`findings.json` to `cs validate`](validation.md#check-first-party-findings)
runs a first-party assessment of each reported issue.
