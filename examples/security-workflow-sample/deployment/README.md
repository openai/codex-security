# Mock deployment context

`inventory.json` models three deployed revisions so you can check reachability
claims against a supplied topology. It is a mock inventory, not an AWS Continuum
API response or evidence of a live deployment.

The order API has a public ingress to `/api/*`. Each route still requires an
account token. The billing API is private, and its one business function uses
the authorized tenant. The analytics worker has no HTTP listener or ingress;
its unused `legacy_region_export` function is a negative control for
reachability claims.

For an AWS Continuum evaluation, create three code sources and matching
workloads in an authorized test account, attach a collector, and record the
deployment revision and scan evidence. The AWS runbook uses Lambda; the mock
inventory names EKS resources. Keep the environment response separate from the
scanner input and QA answer key.

Use [the AWS test-account runbook](aws/README.md) to deploy the Lambda variant
and record observed results.
