# When does Leads help?

**Use Standard for broad discovery. Use Leads to follow a specific clue
into the application, especially when the relevant library code is
missing from the checkout.** In these tests, supplying evidence helped
more consistently than changing modes. Leads did not consistently lower
the cost per known bug or finish faster.

- [Checkout only](#does-leads-find-more-bugs-without-outside-evidence)
- [Selected dependency issues](#can-the-scanner-find-a-reachable-dependency-defect)
- [Reproducible example](#can-the-scanner-distinguish-an-exposed-caller-from-a-protected-one)

## Does Leads find more bugs without outside evidence?

In two comparisons, Standard found more of the known bugs overall. The
gap was largest on a separate set of projects with many known bugs.
These runs used an earlier frozen implementation before automatic
dependency matching. Scanners saw only the selected repository revision.

| Public project sample                                |  Standard hits |     Leads hits | Standard cost per hit | Leads cost per hit |
| ---------------------------------------------------- | -------------: | -------------: | --------------------: | -----------------: |
| 79 snapshots, 1–4 known bugs each, two runs          | 98/200 (49.0%) | 94/200 (47.0%) |                 $4.09 |              $3.43 |
| 19 other repositories, 5–11 known bugs each, one run | 75/137 (54.7%) | 56/137 (40.9%) |                 $0.85 |              $0.96 |

A snapshot is one repository at one commit. The first row counts 100
known bugs twice. The second counts 137 once. These local comparisons
have different selection criteria. A higher bug count alone cannot
explain the difference.

- **79 snapshots.** Leads found 14 bugs Standard missed and missed 18
  that Standard found, counting each run separately. Its total cost was
  20% lower ($323 vs. $401). Median elapsed time was 498 vs. 479 seconds.
  On the 68 bugs held back during development, the scores were 69/136 for
  Leads and 68/136 for Standard.
- **19 other repositories.** Leads found 7 bugs Standard missed and
  missed 26 that Standard found. Its total cost was 16% lower ($54 vs.
  $64), but its cost per hit was **12% higher**. Median elapsed time
  was 549 vs. 498 seconds.

The change in recall was −2.0 percentage points in the first sample
and −13.9 in the second. Resampling whole repositories in pairs 10,000
times gives descriptive 95% intervals of [−8.0, +3.6] and [−21.8, −5.8].
They do not account for grading error. A repeat grading of the held-back
subset reversed the small difference between modes.

## Can the scanner find a reachable dependency defect?

We chose five historical applications where Standard had previously
missed a verified path. Two use the same underlying library defect.
A sixth application uses an affected library but blocks the tested
behavior. We scored one effect per positive application and checked the
protected application separately. These are deliberately selected cases.

One run per application used the same scanner build for all three
configurations. The cost column covers the five positive applications.

| Mode and evidence                                          | Paths found | Scan cost |
| ---------------------------------------------------------- | ----------: | --------: |
| Standard, checkout only                                    |         0/5 |    $13.78 |
| Leads, automatic selection from a public advisory database |         2/5 |    $11.15 |
| Leads, selected records and library source                 |         4/5 |    $11.08 |

None reported either tested effect on the protected application.
The database contained 42,064 GitHub-reviewed and Go records. It
lacked the advisory for one tested path. The curated catalog had that
advisory, yet the scan still missed the path. Neither a large feed nor
a matching record guarantees discovery. The two Leads runs differed
in record selection as well as source availability.

The earlier implementation also scanned each positive application twice.
With only the checkout, both modes scored 0/10. With the same curated
records and source, Standard scored 9/10 and Leads 10/10. Both found
all five distinct paths over the two attempts. Repeating a case adds
another opportunity to find the bug without adding a new bug.

## Can the scanner distinguish an exposed caller from a protected one?

[Run the paired example](README.md). It creates two synthetic
applications with identical lockfiles. In one, a shared renderer can
return another account's private page. In the other, each account gets
its own renderer. An offline test verifies both behaviors.

We ran both modes with and without the same file containing the
advisory and exact dependency source. Standard read it as reference
text through `--knowledge-base`. Leads matched it against the lockfile.

| Mode and evidence                     | Disclosure found in A? | False disclosure claim in B? | Cost for both |
| ------------------------------------- | ---------------------- | ---------------------------- | ------------: |
| Standard, checkout only               | No                     | No                           |         $0.56 |
| Leads, checkout only                  | No                     | No                           |         $0.55 |
| Standard, same file as reference text | Yes                    | No                           |         $0.68 |
| Leads, file matched to the pin        | Yes                    | No                           |         $0.71 |

With the file, both modes explained why separating the renderers
prevents disclosure in B. With only the checkout, both identified the
account boundary but left the library behavior uncertain. **Access to
the evidence changed the outcome. Changing modes did not.**

## How to interpret the scores

- **Conditions.** We used `gpt-6.2-sol`, medium effort, a six-minute
  investigation allowance and a $12 estimated limit per scan. Reporting
  can continue after the time allowance. We disabled network access during
  review and kept grading material outside the scanner's view.
- **Grades.** A model judge compared completed reports with historical
  fixes on public projects. A hit required a reported defect whose repair
  would eliminate the known bug. For the dependency and synthetic cases,
  reviewers checked each report for the tested caller, trigger and effect.
  An advisory ID, version match or deferred question earned no credit.
- **Costs.** USD figures apply the SDK's short-context API rates to
  observed parent and worker tokens from completed scans. They exclude
  input preparation, retries, grading, compute and reviewer time. Actual
  charges can differ. Cost per hit divides total scan cost by known hits.
- **Limits.** The historical samples provide aggregate observations.
  Only the synthetic pair is included for reproduction. Unmatched reports
  can contain real bugs. These scores cannot establish overall precision,
  the rate of novel discoveries or the correctness of suggested fixes.

See the [Leads guide](../../sdk/typescript/docs/lead-scans.md) to
inspect your own input before spending a scan budget.
