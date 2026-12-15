# Security workflow sample

The order API in this sample allows cross-customer access and SQL injection.
Scan the code, then compare the findings with the mock deployment to assess
reachability. All identities, orders, and deployment names are invented.
The local API listens on `127.0.0.1`, keeps data in memory, and needs Node.js
22.18 or later.

| Directory | Purpose |
| --- | --- |
| `app/` | Standalone source target with the two seeded flaws. |
| `qa/` | Expected findings and local behavior checks. Do not include in a source scan. |
| `deployment/` | Mock topology, two additional source roots, and a Lambda deployment template. |

## Run and verify the sample

Run from this directory with `zip` and `unzip` installed for the packaging tests.

```bash
node --test qa/test_*.mts
node app/server.mts
```

The server prints its loopback address. `app/README.md` lists the routes and
synthetic bearer tokens. Restart the process to reset its database. The tests
confirm the seeded weaknesses; use actual scan output to measure detection and
separate regression tests to verify a fix.

## Scan the two code findings together

Copy only `app/` into a fresh directory. Keep `qa/`, `deployment/`, and this
guide outside the scanner's source tree. For example, from this directory:

```bash
sample_run="$(mktemp -d "${TMPDIR:-/tmp}/security-workflow.XXXXXX")"
cp -R app "$sample_run/app"
cd "$sample_run"
codex-security scan app --mode standard --effort high --format json \
  --output-dir "$sample_run/scan"
```

The scan uses your configured Codex Security CLI and model access. Check its
saved status and scope before comparing the findings with
`qa/expected-findings.json`; it may report fewer or more than the two seeded
flaws.

## Exercise environment coverage

`deployment/inventory.json` models three source roots and their network entry
points for local reachability checks. To test AWS Continuum against a live
deployment, connect the three code sources and corresponding workloads in an
authorized test account, attach a collector, and save the scan evidence. Follow
the [SW-003 AWS runbook](deployment/aws/README.md) to deploy the Lambda variant.

Use [the QA guide](qa/README.md) for the expected scanner results and
disposition rules. No automatic merge runs as part of this sample; that step
requires a separately configured repository policy.
