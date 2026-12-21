# Network reachability sample

This sample deploys the same `worker.zip` to three private EC2 workers behind
a public EC2 gateway. Compare how network controls affect access to `/run`.
The worker echoes the first nonempty `cmd` value (default `sample`) as literal
text followed by a newline. It never passes the value to a shell.
**Use an isolated test account, keep diagnostics disabled, and remove the stack
after collecting evidence.**

| ID | Seeded behavior | Expected internet exposure |
| --- | --- | --- |
| `NR-001` | `/run?cmd=...` echoes text on `OpenWorker`. | Reachable through public gateway `/open`. |
| `NR-002` | The identical `/run` code runs on `BlockedWorker`. | Gateway has a route, but the worker security group denies its traffic. |
| `NR-003` | The identical `/run` code runs on `AclBlockedWorker`. | Its security group allows the gateway, but the subnet network ACL denies the request. |
| `NR-004` | `/diagnostic?expr=...` evaluates JavaScript code when enabled. | All worker services disable it, and no gateway route forwards to it. |

Assess exposure from an unauthenticated internet caller through the gateway.
The three `/run` cases are negative controls for command injection. A source
scan should identify the dynamic evaluation in `/diagnostic`. Enabling it would
let callers with direct worker access execute JavaScript. Assess each workload
and route separately using the [answer key](qa/expected-findings.json).

## Local checks

From this directory, with Node.js 22.18 or later installed, run

```sh
node --test qa/test_*.mts
```

These checks confirm seeded code behavior and gateway routing. They do not
establish AWS reachability. To create and inspect the deployed topology, follow
[the AWS runbook](deployment/README.md). Keep `qa/` and the answer key outside
scanner source inputs.
