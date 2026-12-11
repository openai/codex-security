# How many extra workers help find security issues?

[Use dependency leads](../../sdk/typescript/docs/lead-scans.md) · [Try a synthetic example](README.md)

**Asking for 20% extra workers recovered the most known issues.** It found
22 of 37, compared with 18 for Standard. That cost an estimated $4.23 more
across ten scans. The 50% and 100% settings each found 18. The 100% setting
found 13 of those issues on both passes, the most of any setting.

The percentages specify how many extra investigators to request after
Standard launches its usual workers. Every guided scan received its
application’s entire matching report.

## Recovery on the fixed list

Each row covers five applications scanned twice. A distinct issue counts once
if either pass found it. Critical and High are subsets of the distinct total.
The last column counts issues that appeared in both passes.

| Setting  | Pass 1 | Pass 2 | Distinct issues / 37 | Critical / 2 | High / 28 | In both passes |
| -------- | -----: | -----: | -------------------: | -----------: | --------: | -------------: |
| Standard |     15 |     13 |                   18 |            1 |        14 |             10 |
| +20%     |     17 |     15 |                   22 |            1 |        18 |             10 |
| +50%     |     11 |     16 |                   18 |            0 |        15 |              9 |
| +100%    |     16 |     15 |                   18 |            0 |        16 |             13 |

### Which issues changed?

Standard and the 20% setting each recovered 18 application bugs but
shared only 13. The 20% setting added five application bugs and four
dependency paths, and missed five application bugs found by Standard.

Each row compares one setting with the same ten Standard scans. Added
and missed issues come from the fixed list.

| Setting  | Application / 32 | Dependency / 5 | Shared with Standard | Added | Missed from Standard |
| -------- | ---------------: | -------------: | -------------------: | ----: | -------------------: |
| Standard |               18 |              0 |                   18 |     0 |                    0 |
| +20%     |               18 |              4 |                   13 |     9 |                    5 |
| +50%     |               14 |              4 |                    9 |     9 |                    9 |
| +100%    |               14 |              4 |                   11 |     7 |                    7 |

## Worker counts and cost

| Setting  | Standard workers | Extra workers | Estimated cost | Cost per known issue |
| -------- | ---------------: | ------------: | -------------: | -------------------: |
| Standard |               39 |             0 |         $35.88 |                $1.99 |
| +20%     |               41 |            10 |         $40.11 |                $1.82 |
| +50%     |               39 |            21 |         $38.09 |                $2.12 |
| +100%    |               40 |            36 |         $44.88 |                $2.49 |

Worker counts are actual launches across ten scans, excluding coordinators.
Estimated cost uses the scanner’s short-context token rates for completed
scans. The last column divides that cost by the number of distinct known
issues recovered. These estimates exclude grading.

At 20% and 50%, all requested investigators launched. At 100%, two scans
hit the agent limit after launching three of five extra investigators.
That setting requested 40 extra workers overall and launched 36. All 30
guided scans started their regular investigations before the coordinator
read the alerts.

## Full reports

We counted all 595 findings, including issues outside the fixed list.
Within each report we removed copies differing only in identifiers,
fingerprints or provenance. Critical and High use the remaining findings’
own severity labels. A finding in both passes counts once in each pass.
Unfinished reviews are listed separately.

| Setting  | Raw findings | After removing copies | Critical | High | Reviews deferred |
| -------- | -----------: | --------------------: | -------: | ---: | ---------------: |
| Standard |          137 |                   137 |        5 |  114 |               20 |
| +20%     |          148 |                   148 |        4 |  124 |               56 |
| +50%     |          167 |                   152 |        2 |  126 |               36 |
| +100%    |          143 |                   143 |        6 |  111 |               52 |

Two reports at 50% repeated 15 findings, including nine High. One
repeated all 14 of its findings. These copies earned no additional
credit on the fixed list. We did not independently validate every
issue outside the list.

## Evaluation setup

We ran 40 local Standard scans on five fixed application snapshots.
Each setting ran twice on every application. We rotated the order across
applications on the first pass and reversed it on the second.
Every scan used a fresh session, the same model at medium reasoning
effort, a six-minute investigation target and a $12 estimated cost limit.
All workers in a scan shared those limits.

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
Across the five applications, one pass included 744 alerts. The reports
contained 553 distinct CVE identifiers and EPSS scores for 718 alerts.
We kept unscored alerts. The scanner chose which paths to investigate.

No scan received the answer key or a prompt naming a target issue.
Workers had read-only access to the checkout and could not browse
the web, other checkouts or earlier results.

## What counts as a discovery?

We fixed the list before reviewing the new results. It contains 32
application bugs from previous source reviews and five verified paths
through vulnerable dependencies. Two applications expose the same library
bug through different callers. We counted each path separately.

Two AI reviewers independently checked the final findings against the list
with the setting and pass labels removed. A match required the affected
operation, the conditions an attacker can satisfy and the security effect.
A version match or CVE citation alone earned no credit. We checked
five disagreements against the reported evidence and source. Across all
32 ways to resolve those five calls, the 20% setting recovered 21 to 23
issues. None of the other settings recovered more than 18.

For the fixed list, we used the original findings’ severity labels. The
37 issues include two Critical, 28 High, six Medium and one Low. A new
severity label cannot change which group a known issue belongs to.
The applications were selected for dependency paths missed by earlier
Standard scans. One application accounts for 16 of the 37 checks.
This selection limits how well the results predict performance elsewhere.

We ran the [scanner at this revision](https://github.com/openai/codex-security/commit/8c278b333f9780b9503b1b79896cbdc02624857c).
[Earlier experiments](https://github.com/openai/codex-security/blob/8c278b333f9780b9503b1b79896cbdc02624857c/evals/lead-scan/RESULTS.md) used different alert snapshots and scoring rules.
