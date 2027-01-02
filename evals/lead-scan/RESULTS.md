# What does an alert add to a scan?

The [two-caller example](README.md) gives the scanner the same alert
for two applications. A fictional page renderer shares an in-flight
read for a given page. Whether that exposes data depends on who can
share a renderer.

## What the example verifies

We ran the fixture and the six CLI dry runs in the example. Both
applications accepted one alert with inline source, one without source
and zero with an empty results array. The input hashes matched across
applications for each file.

| Application | Renderer shared by | Two accounts request the same page at once |
| ----------- | ------------------ | ------------------------------------------ |
| A           | Region             | Both receive the first account's page.     |
| B           | Account ID         | Each receives its own page.                |

The fixture runs the application code directly. It also verifies that
a later read returns the right page and an invalid session gets a 401.
The dry runs verify SARIF handling without calling a model.

For a full scan, look for an explanation of how requests from different
accounts can overlap in A. A report that only names the package or
predicts the same exposure in B misses the distinction.

## How to measure the benefit on your own application

For automatic dependency review, [prepare local dependency source](../../sdk/typescript/docs/cli.md#prepare-local-source).
Use the same checkout, installed packages, model and reasoning effort in
both commands. Keep outputs outside the checkout.

```sh
cs scan . --show-cost
cs scan . --include-dependencies --dependency-workers 1 --show-cost
```

Run each command several times. Keep the reports separate and record any
skipped dependencies, failed scans or changes in the advisory data.
Check each proposed issue against the caller, the affected code and the
conditions required for impact. Count duplicates once.

Measure three things.

1. **What did the dependency team add within one scan?** In the
   [combined report](../../sdk/typescript/docs/lead-scans.md#read-the-combined-report),
   check findings with `provenance.lead`. A corroborating alert supports
   an existing finding and earns no additional credit.
2. **What would a separate Standard scan have found?** Compare the
   complete reports from both commands. Track how many distinct issues
   appear only with dependency review and how often they recur. A bug
   the extra team finds today may also show up in a later Standard run.
3. **How much does the guidance help at the same cost?** Give an
   independent reviewer the same scope and additional inference budget
   without alerts. Compare each team's unique, verified additions to the
   same Standard report. Blind the grader to the source of each finding.
   Report actual spend and flag runs that exceed the intended budget.

Report the average cost per completed scan alongside those counts.
A reviewer limit controls concurrency. Token usage depends on how
much code each reviewer reads, the number of alerts and how much work
it takes to verify them.
