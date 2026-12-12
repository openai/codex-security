# What does a second review add?

A dependency alert names a vulnerable version. An application owner
needs to know whether a user can trigger the flaw through a real call
site. Can a separate team use those alerts to find bugs that ordinary
review misses?

## Comparison

We selected 25 self-hostable applications with public source and a
commercial offering. Six use Python, six JavaScript, seven TypeScript
and six Java. We pinned each application and prepared local source for
its dependencies. Every setting sees the same files. The scanner warns
and skips alerts without usable source.

Five scans per application and setting give 625 scans. We shuffle the
order and hold the model, reasoning effort, advisory data, six-minute
investigation target and $12 estimated spending limit constant. Setup
and reporting take additional time. Actual usage can exceed the estimate.

- **Upstream** runs Standard on the base revision.
- **Standard** runs the same command on this branch.
- **Leads** adds `--leads=dependencies`. We test the default of 20% and
  two larger teams with `--lead-workers=50%` and `--lead-workers=100%`.
  The percentage sets a team allowance. The Leads coordinator counts as
  one reviewer, so small teams can have the same size at different settings.

A run with no usable alerts still counts. We make two comparisons.

1. **What did Leads contribute to this scan?** Save the ordinary team's
   draft before adding any findings. Finalize a copy through the same SDK
   and check every original finding against the combined report.
2. **Would another Standard scan do as well?** Compare the issues a
   second Standard scan and a guided scan each add to the first Standard
   report. Repeat for all 20 ordered pairs of different passes per application.

The first check catches changes during merging. It cannot tell us how
the ordinary team would have behaved without the tool that announces
its size. Independent runs help measure that difference.

## How a finding earns credit

We pool reports by application and hide the setting, pass, reviewer and
price. We group claims that share a broken control, attacker requirements
and consequence. A candidate can come from any report.

Each test runs application code in a fresh offline sandbox with synthetic
data. For example, two requests might differ only in which account owns
the requested object. The test must demonstrate the unauthorized effect
twice and show it absent in two matched controls.

Two independent model reviewers check whether the attacker can reach
the code and whether the test replaces any essential logic. A mock can
record a final outbound call. It cannot decide whether the application
authorizes that call. An outage test must show how a small input disrupts
another request or terminates the service. A callback error alone earns
no credit.

Both reviewers must agree on the demonstrated effect and the claims it
supports. This approach can miss real bugs that need a full deployment
or a sustained workload. The application set, reports and tests stay
private.

## How to read the numbers

Count each reproduced defect once per scan and once across all five
passes when measuring distinct discoveries. An alert that corroborates
an existing finding earns no additional point.

“New” means no ordinary review reported the issue in any setting or
pass. We exclude possible paraphrases in ordinary reports, even if they
were too vague to score. This comparison says nothing about prior
public knowledge.

The [two-account example](README.md) shows how the same vulnerable
release can expose data in one caller and keep it private in another.
See [when to use Leads](../../sdk/typescript/docs/lead-scans.md) for
setup and commands.
