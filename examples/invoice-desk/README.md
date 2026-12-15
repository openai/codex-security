# Invoice Desk security sample

Invoice Desk is a deliberately vulnerable app for trying Codex Security. Its
people, workspaces, invoices, and credentials are synthetic. Run it locally;
do not deploy it or use real data or credentials.

The [walkthrough](walkthrough.md) takes you from a first scan through inspecting
a finding, patching it, and verifying the fix. It starts by copying only `app/`
into a new directory. Keep this guide, the [sample threat
model](SECURITY.md), the [QA answer key](qa/README.md), and previous results
outside the copy. All ten seeded scenarios are in the app itself.

To evaluate a pull request or inspect the scheduled baseline, see
[CI and OpenAI scans](#ci-and-openai-scans).

## Start

From the repository root:

```bash
node examples/invoice-desk/app/server.mjs
```

Open `http://127.0.0.1:4310`. You need only Node.js 22.13 or later; the app has
no dependencies and does not need model access. It stores data in memory,
listens on loopback, and makes no outbound requests. Set `PORT=4311` to use
another port. Restart the process to reset its data.

| Account                    | Password           | Workspace      | Role          |
| -------------------------- | ------------------ | -------------- | ------------- |
| `alex@north.example.test`  | `river-orchard-24` | North Studio   | Member        |
| `jules@north.example.test` | `meadow-paper-56`  | North Studio   | Administrator |
| `sam@cedar.example.test`   | `cedar-window-81`  | Cedar Workshop | Administrator |

The login accounts are fixed sample data. Each start generates new connector
secrets that work only with that process's Ledger adapter; they do not come from
the host or its environment.

## Verify

```bash
node --test examples/invoice-desk/qa/app.test.mjs
```

The tests start and clean up their own loopback servers. They cover all ten
seeded weaknesses, ordinary workflows, and secure controls. **A passing scenario
test confirms that its intended weakness is still present.** It does not measure
scanner detection. The Invoice Desk CI workflow runs this suite without
installing dependencies.

## Scan without including the answer key

Copy only [`app/`](app/) to a fresh directory outside this checkout. Its README
describes the product and roles. The copy is self-contained, and you can scan
the source without starting the server.
The [walkthrough](walkthrough.md#1-prepare-a-standalone-copy) gives the commands.

After the scan, use the [scoring guide](qa/README.md#scanner-evaluation) and
[scenario manifest](qa/expected-findings.json) to match distinct root causes.
Fixed sample accounts, loopback HTTP, and in-memory storage are intentional.
Compare each finding with the intended boundary before counting it.

## CI and OpenAI scans

| Workflow | When it runs | What it tells you |
| --- | --- | --- |
| [Invoice Desk behavior tests](../../.github/workflows/invoice-desk.yml) | When a PR targeting `main` changes the sample, its helpers, or its workflows, including drafts and forks. | The sample still exhibits its intended behavior. The suite runs without inference credentials. |
| [Invoice Desk OpenAI scan](../../.github/workflows/invoice-desk-scan.yml) | A manual run for an exact PR head or `main`, or a weekly baseline on `main`. | The pinned, published CLI scanned the full app. Check the run's completion status before scoring it. Each scan consumes API usage. |

### Setup

Run the scan workflow from protected `main`. Configure a deployment branch rule
for the `codex-security-smoke-test` environment allowing only protected `main`.
Store the dedicated service account's `OPENAI_API_KEY` in that environment.
Manual and scheduled scans both wait for any required environment approval.

The account needs access to the workflow's model and US endpoint from the
runner's network. The workflow sets `openai_base_url` explicitly on protected
`main`. It pins the CLI to the version in `sdk/typescript/package.json` at
that same commit. After a release PR merges, wait for npm publication before
running a scan. The trusted version and inference settings apply even when
evaluating a PR that changes the SDK. Use the package and runtime checks to
test the proposed SDK.

### Triggers and source selection

Select **Actions → Invoice Desk OpenAI scan → Run workflow** on `main`. Leave
both inputs empty for a baseline. For an open PR targeting `main`, supply its
number in `pr_number` and its exact head SHA in `source_sha`. After pushing
another revision, dispatch a new run for the new head.

The workflow checks the PR base and head before queuing and immediately before
inference. It skips closed, retargeted, and superseded PRs. Duplicate requests
for the same PR and revision replace each other. Different revisions use separate
concurrency groups. Manual and scheduled baselines share a group at the same SHA.

The trusted workflow installs the published CLI outside the checkout and copies
committed `app/` files into a fresh directory. It rejects links, submodules,
and unsafe paths. It removes both checkouts before inference, keeping the guides
and answer key out of the scan. Only the scan step receives the API key.

### Results

Open the workflow run to check completion, the selected source SHA, finding and
severity counts, scope, elapsed time, and package-cache reuse. A completed scan
passes regardless of its finding count. An execution or required-reporting error
fails the run. Treat missing measurements from a stopped scan as unknown.

Download the artifact within seven days. It contains the readable report,
findings, manifest, CLI result JSON, SARIF, and `invoice-desk-metrics.json`.
For the pinned CLI's older output layout, the manifest's `scan.coverageRef`
identifies the additional coverage file. Metrics include the source and workflow
revisions, CLI version, settings, exit code, elapsed time, cache hits, and any
usage or cost estimate supplied by the CLI. The workflow makes SARIF available
for download and keeps credentials and transcripts out of the artifact.

### Cache persistence

The trusted preparation job caches public npm downloads for the pinned CLI
before it checks out PR source or receives inference credentials. The scan job
restores that cache read-only. Its key includes the cache schema, OS,
architecture, Node major, and CLI version. On a miss, npm downloads the packages.

Package-cache hits can reduce setup time, but each scan starts with fresh
analysis state. Use the CLI's token and cost metrics to assess inference costs.

### Establishing the first baseline

Run a baseline twice at the same revision. Check the source SHA, cache reuse,
elapsed time, and reported token use. Then evaluate a PR and confirm that its
artifact names the head you selected. For each completed scan, compare the
distinct root causes with the [QA scoring guide](qa/README.md#scanner-evaluation).
Record matches, misses, uncertain cases, duplicates, and additional findings
before comparing recall across revisions.
