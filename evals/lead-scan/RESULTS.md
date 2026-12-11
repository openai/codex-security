# What do dependency leads add to a Standard scan?

[Use dependency leads](../../sdk/typescript/docs/lead-scans.md) · [Try a synthetic example](README.md)

**Dependency leads found 2.0 to 2.8 more known issues per pass.** The gain
came from paths through vulnerable libraries. Standard found slightly more
application bugs per pass and had the lowest estimated cost per detection.

One pass means scanning each of five applications once with the same setting.
We ran five passes per setting, for **100 scans**. We picked applications with
dependency bugs that earlier Standard scans missed. That favors leads.

## What can I expect from one pass?

The table shows averages per pass and the cost per detection. Application
and Dependency split the 37 known issues by cause. Critical and High are
severity subsets of those same issues.

| Setting  | Known / 37 | Application / 32 | Dependency / 5 | Critical / 2 | High / 28 | Cost per pass | Cost per detection |
| -------- | ---------: | ---------------: | -------------: | -----------: | --------: | ------------: | -----------------: |
| Standard |       12.4 |             12.4 |            0.0 |          0.4 |      10.0 |        $15.34 |              $1.24 |
| +20%     |       14.4 |             11.6 |            2.8 |          0.2 |      12.4 |        $19.25 |              $1.34 |
| +50%     |       15.0 |             11.8 |            3.2 |          0.4 |      12.6 |        $19.30 |              $1.29 |
| +100%    |       15.2 |             11.6 |            3.6 |          0.2 |      12.6 |        $22.23 |              $1.46 |

The 50% setting recorded 75 detections, counting a repeat once in each pass.
That was 21% more than Standard for 26% more money. The 100% setting recorded
76 detections for another $14.64. Each guided setting averaged more hits than
Standard on the same three applications and fewer on the other two.

Cost uses the scanner’s short-context token estimates and excludes grading.
Cost per detection divides total cost by the sum of the five pass counts.
For example, Standard cost $76.69 for 62 detections.

## How much did the results vary?

Each number in the five pass columns counts distinct matches on the fixed
list. The last column shows the sample standard deviation in issues.

| Setting  | Pass 1 | Pass 2 | Pass 3 | Pass 4 | Pass 5 | Mean | Std. dev. |
| -------- | -----: | -----: | -----: | -----: | -----: | ---: | --------: |
| Standard |     15 |     13 |      9 |     13 |     12 | 12.4 |      2.19 |
| +20%     |     17 |     15 |     16 |     13 |     11 | 14.4 |      2.41 |
| +50%     |     11 |     16 |     15 |     15 |     18 | 15.0 |      2.55 |
| +100%    |     16 |     15 |     17 |     15 |     13 | 15.2 |      1.48 |

The 20% setting led after two passes. It tied Standard on pass four and
fell behind on pass five. The 100% setting beat Standard in all five
passes. All three guided settings had a median of 15, compared with 13
for Standard. The 0.2 difference between the two highest averages was
small compared with the variation between passes.

## Which issues came back?

Here each issue counts once across all five passes. The last three
columns show how often those issues appeared.

| Setting  | Distinct / 37 | Critical / 2 | High / 28 | In one pass only | In ≥3 passes | In all 5 |
| -------- | ------------: | -----------: | --------: | ---------------: | -----------: | -------: |
| Standard |            21 |            1 |        16 |                6 |           10 |        6 |
| +20%     |            25 |            1 |        20 |                6 |           15 |        3 |
| +50%     |            24 |            1 |        19 |                4 |           14 |        6 |
| +100%    |            25 |            1 |        20 |                7 |           14 |        8 |

All three guided settings found the same four dependency paths. The 100%
setting found all four in at least three passes. Standard found none in
25 scans. The fifth path went undetected in every setting.

| Setting  | Application / 32 | Dependency / 5 | Also found by Standard | Added | Missed from Standard |
| -------- | ---------------: | -------------: | ---------------------: | ----: | -------------------: |
| Standard |               21 |              0 |                     21 |     0 |                    0 |
| +20%     |               21 |              4 |                     18 |     7 |                    3 |
| +50%     |               20 |              4 |                     17 |     7 |                    4 |
| +100%    |               21 |              4 |                     18 |     7 |                    3 |

Each guided setting recovered seven issues absent from Standard’s combined
results, including four dependency paths and three application bugs. Each
also missed three or four application bugs Standard found.

## How many workers actually ran?

The percentage applies to the initial Standard team in each scan, excluding
the coordinator. We round to the nearest worker, with halves rounded up,
then sum across the 25 scans in each row. The model chose the size of each
initial team.

| Setting  | Standard workers | Extra workers by formula | Extra workers launched | Cost for 25 scans | Reviews deferred |
| -------- | ---------------: | -----------------------: | ---------------------: | ----------------: | ---------------: |
| Standard |               85 |                        0 |                      0 |            $76.69 |               92 |
| +20%     |               97 |                       25 |                     25 |            $96.23 |              118 |
| +50%     |               96 |                       52 |                     52 |            $96.52 |               94 |
| +100%    |               98 |                       98 |                     94 |           $111.16 |              114 |

All 75 guided scans launched their Standard workers before reading the
alerts. At 100%, two scans hit the agent limit after starting three of five
extra workers. At 20%, one coordinator read the assignment instructions
early and one extra worker inherited its coordinator’s conversation.
Deferred reviews are candidates the scan left unresolved.

## What else did the scanner report?

The 100 scans produced 1,394 findings, including issues outside the fixed
list. We removed 15 copies within individual reports that differed only in
identifiers, fingerprints or provenance. A finding repeated in separate scans
counts once in each. Critical and High here use the scanner’s severity labels
after removing copies. We did not independently validate every finding
outside the fixed list.

| Setting  | Raw findings | After removing copies | Critical | High |
| -------- | -----------: | --------------------: | -------: | ---: |
| Standard |          296 |                   296 |       17 |  244 |
| +20%     |          351 |                   351 |       18 |  284 |
| +50%     |          386 |                   371 |       16 |  295 |
| +100%    |          361 |                   361 |       16 |  293 |

## Evaluation setup

We ran 100 local scans on five fixed application snapshots. Each of the four
settings ran five times per application. We kept the [original two passes](https://github.com/openai/codex-security/blob/30dd07c5f41fcd58483beff7be6d1baf578a20ef/evals/lead-scan/RESULTS.md)
and their scores, then ran three more with the [same scanner build](https://github.com/openai/codex-security/commit/8c278b333f9780b9503b1b79896cbdc02624857c).
We varied launch order across applications and passes. Each scan used a fresh
session, the same model at medium reasoning effort, a six-minute investigation
target and a $12 estimated cost limit shared by all its workers.

| Setting                  | Additional CLI options                     | Example with four initial workers |
| ------------------------ | ------------------------------------------ | --------------------------------: |
| Standard                 | None                                       |                           0 extra |
| 20% (default with leads) | `--leads=dependencies --lead-workers 20%`  |                           1 extra |
| 50%                      | `--leads=dependencies --lead-workers 50%`  |                           2 extra |
| 100%                     | `--leads=dependencies --lead-workers 100%` |                           4 extra |

Standard had access to the checkout. Each guided scan also received the
**full set of matching dependency alerts** for its application. We replayed
the same OSV archives and the December 10, 2026 FIRST EPSS file. We verified
that each guided scan of a given application received an identical report.
Across the five applications, one pass included 744 alerts. The reports used
553 distinct CVEs as SARIF rule IDs. We kept all 718 alerts with EPSS scores
and the 26 without scores. The scanner chose which paths to investigate.

No scan received the answer key or a prompt naming a target issue.
Workers had read-only access to the checkout and could not browse
the web, other checkouts or earlier results.

## What counts as a discovery?

We fixed the list before scoring any of the five passes. It contains 32
application bugs from earlier source reviews and five verified paths through
vulnerable dependencies. Two applications expose the same library bug through
different callers. Each path counts separately. We kept the original severity
labels for all 37 issues (two Critical, 28 High, six Medium and one Low).

Two AI reviewers independently scored each final report with the setting and
pass labels hidden. A match required the affected operation, conditions an
attacker could satisfy and the security effect. A version match or CVE citation
alone earned no credit. We resolved 11 disagreements against the evidence
and the fixed criteria.

We also recalculated each mean twice, rejecting every disputed match and
then accepting every disputed match. That gave 12.4–12.6 for Standard,
14.2–15.0 for 20%, 14.8–15.4 for 50% and 15.0–15.6 for 100%. These ranges
measure grading sensitivity. They do not capture variation between runs.

One application accounts for 16 of the 37 checks. The comparison measures
the combined effect of providing a full report and requesting extra workers
on these five applications.
