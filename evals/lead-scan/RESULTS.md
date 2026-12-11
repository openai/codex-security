# Leads benchmarks

[Choose a workflow](../../sdk/typescript/docs/lead-scans.md#choose-a-workflow) ·
[Run the synthetic example](README.md) · [Test conditions](#how-to-read-the-numbers)

## Adding evidence to SARIF

Does it help to [look up public records and library source](../../sdk/typescript/docs/lead-scans.md#add-evidence-from-public-sources)
before running Leads? We kept the scanner, alerts and budget fixed and
changed only the evidence in the report.

| Input to Leads                   | Verified paths | Findings citing an alert | Scan USD |
| -------------------------------- | -------------: | -----------------------: | -------: |
| Original alerts and descriptions |            4/5 |                     9/59 |   $13.00 |
| Plus matched advisory details    |            5/5 |                     9/54 |   $11.36 |
| Plus matching dependency source  |            5/5 |                     9/57 |   $13.11 |

Each row covers one scan per application. A hit requires the verified
caller, trigger and effect. The citation column counts all published
findings that cite an input via `provenance.suppliedLeads`, including
findings outside those five paths. All three inputs produced citations for
the same nine application and alert pairs. A citation alone earns no credit.

**What changed?** The original report already described two ways to
trigger one defect. On one application, the first scan cited the
correct alert and found a different trigger from the one we tested.
The second found the tested trigger too. Its only new evidence was
the version, manifest and two advisory links.

**Did the gain repeat?** We reran just that application with each
input after seeing the difference. The original report and the one
with source both identified the tested trigger. The advisory-only
run named the operation without specifying the trigger. It also cost
the most on the repeat ($7.12 versus $4.00 for the original and $4.11
with source). These follow-up scans are separate from the table.

**When is source worth adding?** Start with the original report.
The extra code helped verify a timing condition that the advisory left
unclear. The scan identified a second way to trigger the same defect.
Source added no primary hits over advisory details alone. Check fixes
independently. In two applications, even the source-backed reports
recommended a release that left one trigger open.

**What we tested.** We reconstructed OSV-Scanner-style SARIF from
previously selected advisories for the same five historical applications
as below. We included a sixth application with a protective control.
Two applications share a library defect. This tests how Leads uses
given alerts. It cannot measure how often a live dependency scanner
would flag them or compare Leads with Standard.

- The helper resolved nine distinct CVEs and matched affected versions
  for 9 of 12 alerts. It preserved the other three and added 20 source
  files across five applications, counting repeated files per report.
  One application received identical inputs for the last two rows.
- We replayed recorded public responses during preparation. Across
  all six checkouts the helper made 28 advisory requests. Including
  source added 45 requests for release metadata and files. Some files
  were unavailable. Scan workers had no public network access.
- None of the three completed control scans claimed either blocked
  behavior. We replaced one incomplete control scan after a usage
  accounting error. The table excludes the control and retries.
- We used the same [SARIF reader](https://github.com/openai/codex-security/commit/f00df764dbc0ef8454688048b2d44eaecb2bc009)
  for all scans. The newer index also extracts search terms from related
  locations. This changed the term list for one application. Reviewers
  could see the input condition. Costs exclude preparation and grading.

**All experiments below predate SARIF imports.** They used the
checkout alone, an advisory database or an earlier input format.

## Five-repository benchmark

We tested five historical revisions of real applications. This comparison
asks two questions. Do the modes report different issues with the same
evidence? Can the scanner find a specific, independently verified path
through a vulnerable dependency?

### Did the modes find different issues?

We gave both modes **the same file** with advisories and library source.
Standard could search it as reference text. The experimental Leads importer
selected and indexed evidence for dependency versions in scope. Each mode
scanned each repository twice.

We grouped reports by application and primary defect, counting a
defect once per mode even if it appeared in both runs. The same
missing check through two callers counts once. Two different missing
checks in the same handler count separately.

| Repository | In both | Leads only | Standard only |  Leads USD | Standard USD |
| ---------- | ------: | ---------: | ------------: | ---------: | -----------: |
| 1          |       5 |          4 |             5 |      $3.02 |        $5.52 |
| 2          |       9 |          4 |             2 |      $5.32 |        $6.29 |
| 3          |      13 |          5 |            12 |      $6.74 |       $11.61 |
| 4          |       5 |          2 |             3 |      $3.47 |        $2.93 |
| 5          |       9 |          1 |             2 |      $3.46 |        $3.70 |
| **Total**  |  **41** |     **16** |        **24** | **$22.01** |   **$30.05** |

**How many had evidence in the checkout?** AI reviewers checked one
report from each of the 40 groups unique to one mode. Source supported
the main claim in **14/16 Leads-only** and **19/24 Standard-only**
groups. Six lacked enough evidence, and one Standard report overstated
the impact. A source check looks for a reachable caller, a control
failure and a plausible consequence. It does not reproduce an exploit.

We removed mode labels for this check. Report wording or prior project
knowledge could still give them away. The initial grouping used visible
labels. This review excluded the 41 shared groups, so it cannot
estimate overall precision.

**Would a second Standard scan have helped too?** Yes. Starting
from the first Standard scan with the file, a second Standard scan
added 17 groups. Comparing each Leads run to that same first Standard
scan, one added 17 groups and the other added 15. Only two of the 16
Leads-only groups appeared in both Leads runs. Six of the 24
Standard-only groups appeared in both Standard runs. The two modes
explored different issues in these runs. The comparison cannot tell us
how much of that difference came from the workflow.

**What if I normally scan just the checkout?** Against that baseline,
the first Leads run with the file had 25 groups in common, 17 unique
to Leads and 36 unique to Standard. This comparison changes both the
workflow and the available evidence.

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

**With the same file, both modes found all five paths twice.** Leads
cost about 27% less in total and was cheaper in seven of ten paired
scans. Neither mode reported either tested effect on the protected
application. Costs cover the five positive repositories across the
runs shown, summed before rounding. The dash means no repeat.

- **Evidence matters.** The public database contained 42,064
  GitHub-reviewed and Go records. It lacked the advisory for one
  tested path. The curated file contained 16 OSV records, three other
  hints and source from affected and replacement releases. The two
  Leads inputs changed both advisory selection and source availability.
- **Coverage can move in either direction.** Standard reported 61
  issues from the checkout alone. Its zero applies to the five
  selected paths. Across seven additional checked effects on those
  repositories, Standard with the curated file found all seven at
  least once and Leads found five.
- **A hit can come with incomplete advice.** In the two applications
  sharing a defect, all four curated Leads reports explained one
  specific trigger, compared with one of four Standard reports using
  the same file. The main score also credits the correct caller and
  impact through another verified trigger. Check that a proposed
  upgrade addresses every trigger the report claims.

The checkout baseline and first Standard run with the file came from
the first draft. The Standard discovery instructions stayed the same.
That earlier Leads version scored 0/5 with only the checkout, 2/5
with public advisories, 4/5 with curated records alone and 4/5 with
curated records and source. A separate experiment assigned general
review work before consulting the public database and scored 4/5 for
$17.14. We also tested that ordering on the older advisories below.

## Older advisories and general discovery

We tested all 12 previously scanned snapshots that had qualifying
third-party advisories. The records named pinned dependencies, and
both their publication and modification dates preceded the checkout
by at least 30 days. We excluded records that named a known target ID
or an alias for it. Current records cannot prove exactly what was
public on an earlier date.

| Workflow                               | Known application bugs found | Scan USD |
| -------------------------------------- | ---------------------------: | -------: |
| Standard, checkout only                |                        11/21 |   $35.44 |
| Original Leads, checkout only          |                         9/21 |   $25.19 |
| Original Leads, advisories             |                         9/21 |   $26.53 |
| Leads, concurrent review of advisories |                         7/21 |   $26.73 |
| Leads, application review first        |                         7/21 |   $39.92 |

The last three rows used the same advisory files. In the fourth row,
Leads investigated the advisories alongside the general audit. Assigning
the general work first cost more and recovered the same number of known
bugs. We retried one incomplete scan in the last row.

Each configuration ran once. The 21 targets are known application bugs.
An advisory match earns no credit by itself. We reused these snapshots
to improve the workflow, so this comparison is exploratory.

## Checkout-only scans

The later draft used Standard discovery when the scan selected no hints
or source files. We compared the instructions sent to the model in all
19 repositories below. They matched Standard after replacing
run identifiers, local paths and timestamps.

| Workflow on the same 19 repositories | Known bugs found | Scan USD | USD per hit |
| ------------------------------------ | ---------------: | -------: | ----------: |
| Standard                             |           57/137 |   $47.58 |       $0.83 |
| Earlier draft of Leads without input |           54/137 |   $42.54 |       $0.79 |
| Later draft of Leads without input   |           73/137 |   $73.59 |       $1.01 |

We ran the first two rows together, then reused the Standard scores
for the third row. **There were no leads in this comparison.** The
last row cost 55% more than Standard and used the same discovery
instructions. Treat the score difference as a measure of how far
independent runs can vary. Two incomplete attempts were retried.

The first implementation changed discovery even with no matched
evidence. Two earlier comparisons explain why we removed that behavior.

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

These runs used the earlier experimental input format. The
[SARIF example](README.md) uses the same two applications with identical lockfiles.
One can share a pending request for a private page across accounts. The other
creates a separate renderer for each account. An offline test verifies the
disclosure and the guard.

| Mode and input                   | Disclosure in A | False claim in B | USD for both |
| -------------------------------- | --------------- | ---------------- | -----------: |
| Standard, checkout only          | Missed          | No               |        $0.56 |
| Leads, checkout only             | Missed          | No               |        $0.52 |
| Leads, advisory only             | Unconfirmed     | No               |        $0.71 |
| Leads, source only               | Found           | No               |        $0.78 |
| Standard, both as reference text | Found           | No               |        $0.68 |
| Leads, both matched to the pin   | Found           | No               |        $0.78 |

Each row is one run per application. The advisory-only report raised
the right concern but left the cache key and exact trigger open.
Supplying the implementation let the scanner verify how the renderer
chooses a pending request. Both modes with the complete file also
explained how B prevented disclosure. A silent report alone cannot
show that the scanner checked a guard.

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
