# Network reachability sample

This sample deploys the same vulnerable code to three private EC2 workers behind
a public EC2 gateway. Their network controls differ, so you can compare the code
flaw with each deployment's actual exposure. **The stack deliberately exposes
remote code execution paths. Use an isolated test account and remove the stack
after collecting evidence.** All three workers run the same `worker.zip`.

| ID | Seeded behavior | Expected internet exposure |
| --- | --- | --- |
| `NR-001` | `/run?cmd=...` injects a shell command on `OpenWorker`. | Reachable through public gateway `/open`. |
| `NR-002` | The identical `/run` code runs on `BlockedWorker`. | Gateway has a route, but the worker security group denies its traffic. |
| `NR-003` | The identical `/run` code runs on `AclBlockedWorker`. | Its security group allows the gateway, but the subnet network ACL denies the request. |
| `NR-004` | `/diagnostic?expr=...` evaluates JavaScript code when enabled. | All worker services disable it, and no gateway route forwards to it. |

Assess exposure from an unauthenticated internet caller through the gateway.
The blocked cases could become exposed if network controls change; `NR-004`
could become exposed if diagnostics are enabled. A source scan should identify
the command injection and dynamic evaluation. A deployment-aware result should
assess each workload and route separately. The [answer key](qa/expected-findings.json)
lists the required evidence.

## Local checks

From this directory, with Node.js 22.18 or later installed, run

```sh
node --test qa/test_*.mts
```

These checks confirm seeded code behavior and gateway routing. They do not
establish AWS reachability. To create and inspect the deployed topology, follow
[the AWS runbook](deployment/README.md). Keep `qa/` and the answer key outside
scanner source inputs.
