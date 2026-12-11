# Scanning with dependency alerts

[How to use alerts](../../sdk/typescript/docs/lead-scans.md) · [Run the synthetic example](README.md)

## What did the extra investigators find?

We selected five applications with known dependency paths that earlier
Standard scans had missed. We checked each path twice using a fixed
snapshot of OSV advisories. With EPSS scores and the default 20% extra
workers, the scanner found the target in **6 of 10 attempts**.
Live OSV downloads can produce a different set of alerts.
We saw no clear gain from adding the scores themselves.

| Standard scan                         | Target hits | Distinct first-party issues | Found on both passes | Estimated USD |
| ------------------------------------- | ----------: | --------------------------: | -------------------: | ------------: |
| No alerts, earlier runs               |        0/10 |                       20/32 |                    5 |        $36.49 |
| Dependency alerts, scores unavailable |        7/10 |                       17/32 |                    7 |        $39.25 |
| Dependency alerts with EPSS           |        6/10 |                       20/32 |                   11 |        $36.95 |

Both alert conditions included all 732 matching alerts per pass. EPSS
covered 681. The snapshot lacked one target, so only eight of ten
attempts in each alert condition had a matching clue. A hit required the
caller, trigger and security effect. Two applications shared a CVE.

The first-party columns track a separate set of 32 known issues. The
scored scans and the earlier Standard scans each found 20. They shared
16, with four unique to each. Repeated runs often found different issues.

We alternated the order of the two alert conditions and hid the condition
from reviewers. We reused the earlier Standard runs as a reference.
Costs cover ten completed scans per row. This small, selected test cannot
estimate general recall or isolate the effect of extra workers.

## Earlier experiments

The remaining tables cover retired prototypes. “Leads” below refers
to a separate discovery workflow with its own instructions. See the
[test conditions](#how-to-read-the-numbers) for details.

## Adding evidence to SARIF

We kept the scanner, alerts and budget fixed and changed only the evidence
in the report. Adding library source to the advisory details produced no
additional hits on the five selected paths.

| Input to Leads                   | Verified paths | Findings citing an alert | Scan USD |
| -------------------------------- | -------------: | -----------------------: | -------: |
| Original alerts and descriptions |            4/5 |                     9/59 |   $13.00 |
| Plus matched advisory details    |            5/5 |                     9/54 |   $11.36 |
| Plus matching dependency source  |            5/5 |                     9/57 |   $13.11 |

Each row covers one scan per application using the same
[SARIF reader](https://github.com/openai/codex-security/commit/f00df764dbc0ef8454688048b2d44eaecb2bc009).
We reconstructed OSV-Scanner reports from selected alerts for the five
applications below. The scanner cited the same nine application and
alert pairs across all three inputs. Credit required a verified caller,
trigger and effect.

**The gain did not repeat.** The first scan cited the right alert but
found a different trigger for one defect. Adding the version, manifest
and two advisory links surfaced the tested trigger. When we repeated
that case, the original ($4.00) and source-backed ($4.11) scans found
the tested trigger. The advisory-only scan ($7.12) left it unclear.
Source helped verify a timing condition, but two source-backed reports
recommended releases that left a trigger open.

We replayed recorded public responses. Across six checkouts, 28 advisory
requests resolved nine CVEs and matched 9 of 12 alerts. Another 45
requests supplied 20 files across five applications. The sixth checkout
blocked the tested behavior. None of its three completed scans claimed
exposure. The table excludes this control, a retry after a usage accounting
error and the follow-up scans. Reviewers could see which input was used.

All comparisons below predate SARIF support.

## Five-repository benchmark

We scanned five historical revisions twice per workflow. Standard could
search a file of advisories and library source as reference text. The Leads
prototype selected evidence from the same file by dependency version.

### Did the modes find different issues?

We grouped findings by application and primary defect across both runs.
The same missing check through two callers counts once.

| Repository | In both | Leads only | Standard only |  Leads USD | Standard USD |
| ---------- | ------: | ---------: | ------------: | ---------: | -----------: |
| 1          |       5 |          4 |             5 |      $3.02 |        $5.52 |
| 2          |       9 |          4 |             2 |      $5.32 |        $6.29 |
| 3          |      13 |          5 |            12 |      $6.74 |       $11.61 |
| 4          |       5 |          2 |             3 |      $3.47 |        $2.93 |
| 5          |       9 |          1 |             2 |      $3.46 |        $3.70 |
| **Total**  |  **41** |     **16** |        **24** | **$22.01** |   **$30.05** |

AI reviewers checked one report per unique group against the checkout.
Source supported **14/16 Leads-only** and **19/24 Standard-only** claims.
Six lacked evidence and one Standard claim overstated impact. Reviewers
saw no mode labels, though wording could give them away. Grouping used
visible labels. We excluded the 41 shared groups from this review.

**Repeating Standard also found different issues.** Relative to the
first Standard scan, another Standard scan added 17 groups. The two
Leads runs added 17 and 15, respectively. Only 2/16 Leads-only groups
and 6/24 Standard-only groups appeared on both runs of their workflow.

Compared with Standard on the checkout alone, the first Leads run with
the file shared 25 groups, added 17 and missed 36. Both the workflow
and the evidence changed.

### Did the scanner find the verified dependency paths?

We chose one path per repository **after Standard had missed it**.
Two applications share a library defect. A sixth application uses an
affected release but blocks the tested behavior. For each positive
case, reviewers checked the reported caller, attack conditions and
effect against bounded local tests. A version match alone earns no
credit.

| Mode and input                       | Run 1 | Run 2 | Total scan USD | USD per hit |
| ------------------------------------ | ----: | ----: | -------------: | ----------: |
| Standard, checkout only              |   0/5 |     — |         $13.78 |           — |
| Leads, public advisories             |   3/5 |   4/5 |         $20.95 |       $2.99 |
| Standard, curated file as text       |   5/5 |   5/5 |         $30.05 |       $3.00 |
| Leads, same file filtered by version |   5/5 |   5/5 |         $22.01 |       $2.20 |

**Both found all five paths twice with the same file.** Leads cost
27% less in total and cost less in seven of ten pairs. Neither mode
reported the tested effects on the protected application. Costs cover
positive cases only, summed before rounding. A dash means no repeat.

- The public database of 42,064 GitHub-reviewed and Go records lacked
  one relevant advisory. The curated file included 16 OSV records,
  three other hints and code from affected and replacement releases.
- Standard found 61 issues from just the checkout. Across seven other
  checked effects, Standard with the file found all seven at least
  once and Leads found five.
- Two applications shared a defect with multiple verified triggers.
  All four curated Leads reports and one of four Standard reports
  with the file explained one specific trigger. Either verified trigger
  counted if the caller and impact matched.

An earlier Leads draft scored 0/5 with the checkout, 2/5 with public
advisories, 4/5 with curated records and 4/5 with curated records and
source. The table reuses its checkout baseline and first Standard run
with the file. Standard instructions stayed the same. In a separate
trial, assigning general review before reading public advisories
scored 4/5 for $17.14.

## Older advisories and general discovery

Twelve previously tested snapshots had advisories for pinned packages
published and last modified at least 30 days before the checkout.
We excluded records naming a target ID or alias. Present-day records
cannot prove what was public at the time.

| Workflow                               | Known application bugs found | Scan USD |
| -------------------------------------- | ---------------------------: | -------: |
| Standard, checkout only                |                        11/21 |   $35.44 |
| Original Leads, checkout only          |                         9/21 |   $25.19 |
| Original Leads, advisories             |                         9/21 |   $26.53 |
| Leads, concurrent review of advisories |                         7/21 |   $26.73 |
| Leads, application review first        |                         7/21 |   $39.92 |

The last three rows used identical advisory files. Reviewing advisories
after general work began cost more and matched concurrent review on
known application bugs. We ran each configuration once, retrying one
incomplete scan in the last row. We reused these cases during development.

## Checkout-only scans

The later prototype sent the same discovery instructions as Standard on
all 19 repositories after accounting for paths, run IDs and timestamps.

| Workflow on the same 19 repositories | Known bugs found | Scan USD | USD per hit |
| ------------------------------------ | ---------------: | -------: | ----------: |
| Standard                             |           57/137 |   $47.58 |       $0.83 |
| Earlier draft of Leads without input |           54/137 |   $42.54 |       $0.79 |
| Later draft of Leads without input   |           73/137 |   $73.59 |       $1.01 |

**There were no alerts in this test.** We ran the first two rows
together and reused Standard’s scores for the third. The later run
cost 55% more even with identical instructions. Two incomplete attempts
were retried.

Earlier versions changed discovery even without alerts.

| Earlier frozen implementation                  | Standard hits | Leads hits | Standard USD per hit | Leads USD per hit |
| ---------------------------------------------- | ------------: | ---------: | -------------------: | ----------------: |
| 79 snapshots, 100 known bugs, two runs         |        98/200 |     94/200 |                $4.09 |             $3.43 |
| 19 other repositories, 137 known bugs, one run |        75/137 |     56/137 |                $0.85 |             $0.96 |

On the 68 bugs held back during development in the first sample,
Leads recovered 69/136 and Standard 68/136. A second grading reversed
the small difference. On all 79 snapshots, Leads cost 20% less. Recall
changed by −2.0 percentage points, with a descriptive 95% interval of
−8.0 to +3.6. On the other 19 repositories it cost 16% less but missed
26 bugs Standard found and added seven. Recall changed by −13.9 points
(−21.8 to −5.8). Median elapsed time was longer with Leads in both tests.

## Can the scanner distinguish an exposed caller from a protected one?

The [synthetic example](README.md) uses the same two applications.
These scans used an earlier input format.

| Mode and input                   | Disclosure in A | False claim in B | USD for both |
| -------------------------------- | --------------- | ---------------- | -----------: |
| Standard, checkout only          | Missed          | No               |        $0.56 |
| Leads, checkout only             | Missed          | No               |        $0.52 |
| Leads, advisory only             | Unconfirmed     | No               |        $0.71 |
| Leads, source only               | Found           | No               |        $0.78 |
| Standard, both as reference text | Found           | No               |        $0.68 |
| Leads, both matched to the pin   | Found           | No               |        $0.78 |

Each row covers one run per application. The advisory left the cache
key and exact trigger open. Source showed how the renderer selected
a pending read. Both full-input scans explained why B blocked disclosure.

## How to read the numbers

- We used `gpt-6.2-sol` at medium effort, six minutes for investigation
  and a $12 estimated cap per scan. Reporting can continue after the
  time allowance. Each scanner had just its assigned checkout and
  inputs. Network access was off. Grading materials stayed separate.
- For the 12-, 19- and 79-snapshot comparisons, a model judge checked
  whether fixing the reported defect would eliminate the known bug.
  AI reviewers compared the dependency and synthetic cases with
  verified effects. A version, advisory ID or deferred question alone
  earned no credit.
- USD figures apply the SDK's short-context API rates to observed
  parent and worker tokens. They exclude input preparation, retries,
  grading, compute and human review. Actual charges can differ.
  Cost per hit divides completed scan cost by known hits.
- Intervals resample whole repositories in pairs 10,000 times. They
  omit possible grading errors. Unmatched reports can contain real
  bugs. These tests do not establish overall precision, the number of
  novel bugs or the reliability of proposed fixes.

The historical results are local observations reported only in aggregate.
