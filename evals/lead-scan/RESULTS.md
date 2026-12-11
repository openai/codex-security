# Do dependency alerts improve a Standard scan?

[Review alerts](../../sdk/typescript/docs/lead-scans.md) · [Try the offline example](README.md)

**The prototypes reported more known dependency issues. Their coverage of
application bugs varied.** Keep plain Standard as the default for broad
review. Add leads when you have specific alerts to check.

These are two experiments on the same five applications. **Neither measured
the version in this PR.** The later prototype changed how the coordinator
assigned ordinary work and let extra reviewers read SARIF directly. This PR
keeps Standard's usual team planning and has the coordinator read the alerts
after the initial assignments.

## What we measured

- One pass covered five fixed checkouts. Each setting ran five passes in
  fresh sessions, for 25 completed scans per setting and 100 per experiment.
  We chose applications where previous scans had missed dependency issues.
- We held the model, medium reasoning effort, six-minute investigation
  allowance and $12 estimated cost limit per scan constant. Preparation
  counted toward cost. The investigation clock started after preparation.
- We used fixed OSV and EPSS data and local package source. Each run checked
  the versions the agent identified. With `--on-lead-resolution-failure=warn`,
  matches without source were skipped. **The stricter `fail` policy would
  have stopped 60 of 75 guided scans in the later experiment.**
- Two AI reviewers scored each completed report independently with the
  setting hidden. A hit required the operation, conditions and impact to
  match one of 32 application bugs or five dependency paths. Two paths
  involved the same library issue. The scanner never saw the list.

## Later prototype

Each figure is an average per five-application pass. Critical and High
are subsets of the 37 reference issues. The percentage is the requested
number of extra workers relative to the initial Standard team.

| Setting  | Known / 37 | App / 32 | Dependency / 5 | Critical / 2 | High / 28 | Cost / pass | Cost / hit |
| -------- | ---------: | -------: | -------------: | -----------: | --------: | ----------: | ---------: |
| Standard |       12.6 |     10.0 |            2.6 |          0.4 |      11.2 |      $13.00 |      $1.03 |
| +20%     |       13.4 |      9.8 |            3.6 |          0.0 |      11.6 |      $13.53 |      $1.01 |
| +50%     |       14.8 |     11.0 |            3.8 |          0.2 |      12.6 |      $15.64 |      $1.06 |
| +100%    |       13.2 |      9.2 |            4.0 |          0.0 |      11.0 |      $16.92 |      $1.28 |

At +20%, the prototype reported one more dependency path and 0.2 fewer
application bugs per pass. It beat Standard twice, tied twice and lost
once. Excluding pass 4 leaves both at 12.75 hits per pass. At +50%, the
prototype had the highest average. At +100%, it had the highest cost per hit.

### Which issues did the scans have in common?

Each pass counts an issue once. Distinct counts each issue once across all
five passes. Added and missed compare that set with Standard's.

| Setting  | Pass 1 | Pass 2 | Pass 3 | Pass 4 | Pass 5 | Distinct / 37 | Added | Missed |
| -------- | -----: | -----: | -----: | -----: | -----: | ------------: | ----: | -----: |
| Standard |     15 |     14 |     12 |     12 |     10 |            22 |     0 |      0 |
| +20%     |     15 |     12 |     12 |     16 |     12 |            22 |     4 |      4 |
| +50%     |     13 |     16 |     15 |     14 |     16 |            24 |     6 |      4 |
| +100%    |     12 |     12 |     14 |     15 |     13 |            23 |     5 |      4 |

Standard and +20% shared **18 of their 22 distinct issues**. The four
additions were three application bugs and one dependency path. The four
misses were application bugs, including one Critical. None of the settings
covered both Critical issues.

### What else appeared in the reports?

These are totals across 25 completed reports per setting. We removed exact
copies within a report and kept repeats across runs. Severity comes from
the scanner. **Items outside the fixed list were not independently verified.**

| Setting  | Reported | Copies removed | Remaining | Critical | High |
| -------- | -------: | -------------: | --------: | -------: | ---: |
| Standard |      319 |             21 |       298 |       24 |  234 |
| +20%     |      312 |              0 |       312 |        6 |  237 |
| +50%     |      364 |              9 |       355 |        6 |  263 |
| +100%    |      319 |              8 |       311 |       13 |  214 |

All 57 guided dependency hits cited the CVE in the saved rule ID. Only 21
displayed it in Markdown. Check `findings.json` when reviewing attribution.

### How we counted workers and cost

The coordinator launched 20 of 20 expected extra workers at +20%, 46 of
46 at +50% and 65 of 70 at +100%. We used the team size at the first
extra launch, or the full ordinary team if none launched. Ordinary worker
counts were 78 for Standard and 81, 84 and 82 for the three guided settings.
The percentage is an instruction to the coordinator.

Cost per hit divides the estimated short-context token cost of completed
scans by their combined pass scores. It includes preparation and workers.
Two +50% attempts failed the cost check and were repeated with identical
settings. Their estimated $5.79 of partial usage and all grading costs are
excluded from the table. Eight disputed grades were resolved before the
settings were revealed.

## Earlier prototype

The coordinator read the alerts. Each row again averages five passes
with EPSS enabled for dependency leads and missing source skipped.

| Setting  | Known / 37 | App / 32 | Dependency / 5 | Critical / 2 | High / 28 | Cost / pass |
| -------- | ---------: | -------: | -------------: | -----------: | --------: | ----------: |
| Standard |       13.2 |     10.4 |            2.8 |          0.2 |      11.6 |      $15.03 |
| +20%     |       10.6 |      7.2 |            3.4 |          0.2 |       8.8 |      $13.52 |
| +50%     |       11.8 |      8.0 |            3.8 |          0.0 |      10.2 |      $14.18 |
| +100%    |       11.8 |      8.0 |            3.8 |          0.0 |       9.8 |      $16.35 |

The earlier +20% runs averaged 0.6 more dependency paths and 3.2 fewer
application bugs than Standard. All requested extra workers started.
Ordinary worker counts varied, even between the two Standard samples.
These experiments changed how work was assigned and how alerts were read.
They do not isolate the effects of either change or of EPSS.
