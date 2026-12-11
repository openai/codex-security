# Do dependency leads find more bugs?

[Usage guide](../../sdk/typescript/docs/lead-scans.md) · [Try the offline example](README.md)

**Use plain Standard for broad review.** It found more known issues per
pass at a lower cost per hit than any of the three leads settings.
**Add `--leads=dependencies` to investigate how an application uses a
vulnerable library.** Each leads setting found a fourth dependency path
that Standard missed in all five passes.

## Results on five applications

We tested [this CLI and plugin revision](https://github.com/openai/codex-security/commit/1ebf1e3057c7f966d8099c6a48bbeedc55a83e65).
One pass scanned all five checkouts. Each setting ran five passes in fresh
sessions. The percentages request extra reviewers relative to the initial
Standard team. For +20%, the only added flag was `--leads=dependencies`.

### What did an average pass find?

A hit is a reported issue that matched the reference list. Each issue
counts once per pass. Critical and High are subsets of the 37 known issues.
Costs use the CLI’s short-context token estimate and include preparation.

| Setting     | Known / 37 | App / 32 | Dependency / 5 | Critical / 2 | High / 28 | Cost / pass | Cost / hit |
| ----------- | ---------: | -------: | -------------: | -----------: | --------: | ----------: | ---------: |
| Standard    |       14.4 |     11.4 |            3.0 |          0.4 |      12.8 |      $13.75 |      $0.95 |
| Leads +20%  |       13.8 |     10.2 |            3.6 |          0.0 |      12.0 |      $17.05 |      $1.24 |
| Leads +50%  |       12.8 |      9.0 |            3.8 |          0.2 |      10.6 |      $18.07 |      $1.41 |
| Leads +100% |       12.6 |      8.8 |            3.8 |          0.0 |      10.6 |      $18.96 |      $1.50 |

At +20%, dependency hits rose by 0.6 per pass and application hits fell
by 1.2. Cost rose by 24% per pass and 29% per hit using unrounded estimates.
Leads beat Standard on total hits in two passes and trailed it in three.
Omitting either of the first two passes reverses their ranking by hit
count. Standard has the lowest cost per hit whichever pass we omit.

| Setting     | Pass 1 | Pass 2 | Pass 3 | Pass 4 | Pass 5 | Found once | All five |
| ----------- | -----: | -----: | -----: | -----: | -----: | ---------: | -------: |
| Standard    |     17 |     17 |     12 |     13 |     13 |          8 |        6 |
| Leads +20%  |     12 |     12 |     17 |     12 |     16 |          4 |        6 |
| Leads +50%  |     13 |     14 |     11 |     11 |     15 |          8 |        3 |
| Leads +100% |     12 |      6 |     15 |     14 |     16 |          4 |        3 |

The last two columns count issues found in exactly one pass or in all five.

### Did the scans find the same issues?

Each issue counts once across five passes. Shared, added and missed
compare each setting's set of issues with Standard's.

| Setting     | Distinct / 37 | App / 32 | Dependency / 5 | Critical / 2 | High / 28 | Shared | Added | Missed |
| ----------- | ------------: | -------: | -------------: | -----------: | --------: | -----: | ----: | -----: |
| Standard    |            25 |       22 |              3 |            1 |        21 |     25 |     0 |      0 |
| Leads +20%  |            23 |       19 |              4 |            0 |        19 |     19 |     4 |      6 |
| Leads +50%  |            23 |       19 |              4 |            1 |        18 |     18 |     5 |      7 |
| Leads +100% |            22 |       18 |              4 |            0 |        17 |     18 |     4 |      7 |

- **Application bugs.** At +20%, leads added three application bugs and
  missed six that Standard found, including one rated Critical.
- **Dependency paths.** Standard found the same three in every pass. The
  fourth involved a different application exposed to one of the same
  advisories. Leads found it in three, five and four passes at +20%, +50%
  and +100%. None of the scans found the fifth path.
- **Repeat scans.** Two different Standard passes covered 18.90 distinct
  issues on average. Pairing Standard with +20% covered 18.25. These
  averages reuse the same runs across 20 pairs of different pass numbers.

### What appeared in the full reports?

These totals cover 25 reports per setting. We removed exact copies within
each report and kept repeats across runs. Severity here comes from the
scanner. **Findings outside the reference list were not verified.**

| Setting     | Reported | Copies removed | Remaining | Critical | High |
| ----------- | -------: | -------------: | --------: | -------: | ---: |
| Standard    |      335 |              5 |       330 |       18 |  264 |
| Leads +20%  |      316 |              0 |       316 |       10 |  249 |
| Leads +50%  |      337 |              6 |       331 |       10 |  241 |
| Leads +100% |      321 |              5 |       316 |       15 |  223 |

## What happened when source was missing?

All four settings saw the same checkouts. Before scanning, we added cached
source for 121 of 237 package versions matched in an earlier inventory,
counting a version separately in each application. A fresh checkout may
have less source. The scanner downloaded no packages.

All 75 guided scans used the default `warn` policy. The CLI printed how
many matched versions had readable local source and listed any it skipped.
Across scans, **1,784 of 4,895 matched versions** had readable files.
The scanner skipped 3,111 versions and kept 5,497 alerts, of which 5,259
had an EPSS score. These totals include repeats across runs.

| Local source for matched versions | Scans | Known dependency hits |
| --------------------------------- | ----: | --------------------: |
| All                               |    15 |                    15 |
| Some                              |    54 |                    41 |
| None                              |     6 |                     0 |

Strict `--on-lead-resolution-failure=fail` would have stopped the last
two groups before Standard review. With the default, the six scans without
leads still reported 11 known application hits. Counts include repeats.
All 15 scans with complete coverage were of one application. We did not
vary source availability within a checkout.

The frozen OSV data covered four of the five reference paths. Each ran
15 times with leads. All 60 of those scans received the advisory and a
file from the right release. **56 reported the reference path** with
both caller and library evidence. The fifth path had no OSV entry and
remained in the score.

Search the entire finding in `findings.json` for the CVE. All 56 hits
included it somewhere, 12 in `ruleId` and 43 in `report.md`.

Readability alone cannot verify the agent’s selection. In one of the
1,784 selections across runs, the file was a maintenance script.

## How to interpret the comparison

- **Selection.** Earlier Standard scans had missed dependency paths in
  these five applications. One application accounts for 15 of the 32
  application bugs. An earlier source review identified those 32 bugs.
  The reference list is incomplete.
- **Grading.** Two AI reviewers independently checked each final report
  against the fixed list with settings hidden. Credit required the affected
  operation, call path, preconditions and impact. A third reviewer decided
  one disagreement. The scanner never saw the list. Severity for known issues
  comes from the list.
- **Inputs.** We held the checkouts, model and medium reasoning effort
  fixed and replayed the same OSV and FIRST EPSS data locally. The
  agent inventoried versions afresh for each guided scan.
- **Workers.** Ordinary assignments preceded alert review in all 69
  scans with alerts. Teams varied. Standard launched 84 ordinary workers.
  Leads launched 95, 88 and 86, plus 24, 46 and 76 extra workers.
  In the application with the most reference bugs, ordinary workers fell
  from 28 to 21 at +20%. Application hits fell from 35 to 28 there and
  rose from 22 to 23 across the other four applications. At +50%, the
  first application again had 21 ordinary reviewers and yielded 23 hits.
  Team size alone does not explain the difference. Counts include repeats.
- **Cost.** All workers shared a six-minute investigation target and a
  $12 estimated limit per scan. Preparation counted toward cost and
  preceded the investigation clock. Cost per hit divides the completed
  scans' estimated short-context token cost by their combined pass
  scores. Long-context pricing gives the same cost ranking. Costs exclude
  grading. Three +100% attempts had incomplete usage
  records and were repeated once each. Including the $12.13 of recorded
  partial usage raises +100% from $1.50 to $1.70 per hit.

For comparisons using different worker prompts or source requirements,
see the [earlier prototype results](https://github.com/openai/codex-security/blob/659c0b60bd9a0fe918984921b845b99debfeaf56/evals/lead-scan/RESULTS.md).
