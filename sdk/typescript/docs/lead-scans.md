# Scan with leads

A lead gives Codex Security a starting point for an investigation. If a rule
flags a SQL query, the reviewer checks whether user input can change the
structure of that query.

With `--leads` alone, Codex Security investigates the supplied results. It
skips the general code review and threat model. Add
[`--include-dependencies`](dependency-scans.md) to run Standard alongside the
reviewer and include advisories for local dependencies.

## Use a SARIF report

Pass a SARIF 2.1.0 report from the same commit. Keep it outside the checkout.
This example runs OpenGrep and passes its matches to Codex Security.

```sh
opengrep scan --config ./rules.yml --sarif-output ../results.sarif .
cs scan . --leads ../results.sarif
```

Repeat `--leads` to include reports from other tools. You can combine it with
`--include-dependencies` in the same scan. Review any embedded source before
sharing the file with your model provider.

## Add scan instructions

The lead reviewer receives the instructions you pass with `--scan-prompt-file`.
If Standard runs too, it receives the same instructions. For example, save
this in `../instructions.md`.

> When a SQL query uses a tenant ID from the request, check whether changing
> that ID lets a user read another tenant’s data.

```sh
cs scan . --leads ../results.sarif --scan-prompt-file ../instructions.md
```

## Check for chains

The reviewer checks whether one issue supplies a missing prerequisite for
another. With `--include-dependencies`, the CLI also asks a fresh reviewer
to look for chains once both reviews finish. This requires at least two
distinct leads, including a dependency match with readable source. A CVE
and its OSV aliases count as one issue, even across releases or in a
reimported Codex Security report. For OSV-Scanner SARIF, the reviewer
uses the aliases in the rule’s `deprecatedIds` field.

The reviewer uses the same `$chain-findings` skill you can invoke directly.
It traces what the application checks and whether another issue lets the
attacker satisfy that check. It explains how fixing each step breaks the
attack. Earlier findings provide context. Each step still needs its
own SARIF citation. For example, one matched CVE plus a Standard finding
doesn't start this review unless another SARIF result is available.

When a cited result identifies source locations in the checkout, the
chain's code evidence must overlap at least one of them. OSV package
inventory locations and unresolved source locations need no overlap.
For a chain with source locations, the reviewer must correct code evidence
that names a missing file or a line past the end of a readable file.

Codex saves findings before confirming a submission. If the scan stops,
including at `--max-cost`, the report marks lead review incomplete.
After a disconnect, `scans resume` runs the reviewer again. It checks
earlier leads that still need comparison with Standard, even if the
reviewer submits only new findings or none at all. If comparison fails, the report
keeps both findings and marks lead review incomplete. A lead can repeat
a Standard finding until the comparison succeeds.

You can also ask Codex to check existing findings directly.

> Use $chain-findings with ../findings.json and this checkout. Show how each
> step enables the next and which fixes would break the path.

## Read the combined report

Check `report.md` for the review status. In `findings.json`, new findings
from this review cite their source in `provenance.lead`. If Standard found the
same bug, look for the evidence in `provenance.corroboratingLeads`.
In **Attack chains**, each entry lists the linked CVEs in attack order and
explains how one bug makes the next possible. For example, a file upload
might let an attacker replace the key a second component uses to verify
signed packages.

In JSON, the first citation holds the remaining references in `chain`,
the ordered CVE IDs in `cveIds` and the explanation in `chainDescription`.
SARIF lists the citations in order in `properties.leads`. The first citation
of each chain carries `cveIds` and `chainDescription`.

Citations with known aliases also include `advisoryAliasGroups`. Each
group lists IDs for one issue. When you reuse a SARIF export, these groups
prevent other leads for the same issue from counting as separate steps.
Older exports with only a flat list of `advisoryIds` do not distinguish
aliases from independent issues.

Suppose you reuse a Codex Security finding for a missing role check
that lets a caller reach a vulnerable decoder. If the role check has
no cited CVE, only the decoder’s CVE appears in the sequence. An
exported finding contributes a CVE only when all its citations
identify that same single CVE.

For other scanners, a cited CVE rule ID counts directly. IDs mentioned only
in prose never count.

To display the attack sequence, use `cveIds`. To recognize an advisory
you've seen before, use `advisoryIds` on the citation. This set includes
aliases and survives SARIF export and reimport.

If a chain adds evidence to an existing finding, its impact, validation
and fix appear under **Attack chains**. Follow the numbered links to the
findings it supports. The full source excerpts are in `findings.json`.

Standard can finish even if the lead review was skipped or interrupted.
To require a completed lead review in CI, run this check in the saved scan
directory.

```sh
jq -e '.scan.extensions.leadReview.status == "completed"' scan-manifest.json
```
