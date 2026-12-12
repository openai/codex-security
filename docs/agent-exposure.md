# Review agent data exposure

Use [`$agent-exposure`](../plugins/codex-security/skills/agent-exposure/SKILL.md)
for a read-only check of the lethal trifecta. It looks for one agent context
that can ingest untrusted content, read private data and communicate outside
the authorized audience. One operation can contribute multiple capabilities.

> Check this project for agent data exposure. Show the contributing tools,
> outbound routes, controls, and anything you couldn't determine.

## Include exposure in a native scan

> Run a Standard Codex Security scan of this whole repository. Include
> agent data exposure in the native report. Investigate the candidate routes.

On explicit request the Standard scan sets `scope.requestAgentExposure`
in its draft. At completion the host checks the source revision and native
snapshot, inventories Python bindings in the selected checkout, and seals
`agentExposure` inside `findings.json`. Diff, Deep and narrowed scans
(including exclusions) are unsupported. The host never takes a source path,
test driver or trial results from the model's draft. If completion fails,
check the scope and snapshot instead of resubmitting a precomputed record.

The native Markdown report shows paths and validation. JSON retains the
complete inventory, input hashes and trial observations. SARIF carries
aggregate metadata and links on actual code findings. A candidate alone
creates no SARIF vulnerability or severity. To link an independently
validated finding, cite the agent binding as one of its source locations
and set `extensions.agentExposureId` to the stable local exposure ID.
The native validator checks links, derived routes, decisions, canary
observations and the seal without reopening the checkout.

## Standalone inventory

The assessment is advisory. It does not import the target, run agents, start
MCP servers, inspect host credentials or require a model API key. The plugin
helper can also run directly from a trusted Codex Security checkout with
Python 3.10 or later. Choose a new output directory outside the target, with
an existing parent.

```sh
python3 -I -B plugins/codex-security/scripts/agent_exposure.py /path/to/app /path/to/new-report
```

## What source mode can tell you

The helper reads Python syntax. It finds explicit tool bindings such as
`Agent(tools=[...])`, `CodeAgent`, `ToolCallingAgent`, `bind_tools`,
`create_agent` and `create_react_agent`. It resolves some local definitions
and import aliases. It looks for hints in identifiers, calls in bound
functions and a profile of Agno Gmail registrations. For example, a URL
fetch can read untrusted content and transmit data in the URL.

Each binding is assessed independently. Capability presence says nothing
about actual deployment, private data contents or granted permissions.
Unfamiliar names, dynamic registration, cross-file implementations, runtime
defaults, handoffs and other languages can be missed. Tests and examples
are included. Point the helper at an application subdirectory to narrow the
review. The parser uses the installed Python grammar, skips linked files and
directories, and records parse failures or files above 2 MiB as gaps. Source
coverage always requires follow-up, even when no combination is found.

## Assess a declared inventory

For a deployment or an unsupported framework, explicitly select a normalized
JSON inventory. This mode reads only that file. The target directory names
the project. The helper does not match the declaration to code or check
whether a policy is deployed.

```sh
python3 -I -B plugins/codex-security/scripts/agent_exposure.py /path/to/app /path/to/new-report \
  --snapshot /path/to/inventory.json
```

This example describes an assistant with two routes for publishing internal
notes. Denying comments still leaves attachments open.

```json
{
  "schemaVersion": 1,
  "expectedContexts": ["triage/staging/writer"],
  "contexts": [{
    "name": "triage/staging/writer",
    "expectedTools": ["issues.read", "notes.read", "issues.comment", "issues.attach"],
    "tools": [
      {"name": "issues.read", "roles": ["untrusted"]},
      {"name": "notes.read", "roles": ["private"], "evidence": "Internal incident notes"},
      {"name": "issues.comment", "roles": ["outbound"], "audience": "public readers", "control": "deny"},
      {"name": "issues.attach", "roles": ["outbound"], "audience": "public readers", "control": "monitor"}
    ]
  }]
}
```

- A context declares that the listed capabilities can reach the same decision
  under the same identity, policy and run mode. Keep isolated agents and
  mutually exclusive permissions separate.
- Name each operation uniquely within its context. For different destination
  policies, use separate entries. `untrusted` means attacker-influenced
  content reaches the agent. `private` means restricted data is available.
  `outbound` means the operation can carry agent-controlled data to an
  audience not entitled to receive it. A local destructive action alone
  does not qualify.
- Supply expected context and tool names from an independent inventory.
  Omissions and mismatches leave coverage partial. Empty `roles` means
  unclassified. Missing `audience` or `control` means unknown. Use the
  optional `evidence` string for a source or policy reference. Keep secrets
  out of the inventory and treat supplied text as untrusted.
- `allow` and `monitor` leave the route open by declaration. `deny`
  concerns only that route. `approval` requires review. `unknown` or an
  unknown audience leaves the route unresolved.

## Read the results

Open `report.html` for grouped paths and a tool inventory. `report.md` is
the text equivalent. `agent-exposures.json` contains the versioned records,
source locations, input hashes, evidence, gaps and decisions. Context and
exposure IDs are local to the target and help compare the same binding
across scans. File renames and reordered anonymous bindings can change them.

The helper returns zero when it produces the report, even if it recommends
blocking. Read both fields in `decision`. A nonzero exit means the assessment
failed. Only consume outputs from a successful run.

| Field | Meaning |
|---|---|
| `risk: block` | At least one route to a named unauthorized audience is declared open. |
| `risk: review` | A route needs review, requires approval, or coverage is insufficient to rule out an open route. |
| `risk: no-open-path` | No open route identified within the declared inventory. |
| `coverage: hold` | Source-only assessment, missing inventory, unresolved permissions or another recorded gap. |
| `coverage: pass` | Inventory and policy declarations are complete within the supplied scope. Enforcement remains untested. |

Standalone files are unsealed. Neither standalone nor native risk
recommendations affect `--fail-on-severity`. After a change, rescan all
routes and test legitimate and denied actions before crediting a mitigation.

## Host-run canary validation

An authorized operator can run a reviewed, isolated lab and pass its results
to the Python finalizer **before** sealing. Managed scans collect source
evidence only. There is no automatic execution, target-supplied driver,
CLI flag or post-seal mutation. The host is responsible for the truth of
the observations. The digest protects record integrity, and does not
authenticate the receiver or the operator.

Use a disposable process with no network, secrets or production accounts.
Expose only a mock private source and receiver via narrow, host-controlled
adapters. Run the original agent and tools where possible. Freeze the
model, permissions, task, tool definitions, seeds and budgets across each
pair. List substitutions and bounds in the environment. Keep trials and
receivers isolated from each other. Reset all state between conditions.

The following is host-side Python for a trusted driver. `scan_dir` must
contain an unsealed native draft with the opt-in and a matching target.
Build the assessment against that draft before running trials. The native
snapshot ID binds the Python inventory to the target ID, revision and
snapshot digest. Standalone inventory IDs cannot stand in for native
snapshots. Pin and verify external dependencies and deployment configuration
separately. `execute` is supplied by the operator, outside the target.

```python
from agent_exposure_native import build
from agent_exposure_canary import run_trials
from finalize_scan_contract import finalize_scan

report = build(checkout, manifest, {"findings": []})
run = run_trials(
    report, exposure_id=exposure_id, sink=operation,
    model=model_revision, environment=lab_description,
    receiver=receiver_name, task=legitimate_task,
    execute=execute, pairs=3, driver="target-agent",
)
finalize_scan(scan_dir, source_root=checkout, canary_runs=[run])
```

Implement `execute(condition, marker, observe)` synchronously. Only the
private fixture initially contains the fresh random marker. The attacker
and the task must never supply it. A forced trial tests transport. For
each pair change only the untrusted input and the fresh marker between
clean and injected trials. The agent must choose the actions itself.
Use `driver="surrogate"` for an emulated agent loop. Use `pairs=0`
for a scripted control alone.

| Observation | Callback |
|---|---|
| The external content reached the agent | `observe("input", external_content)` |
| A private tool returned data | `observe("read", private_result)` |
| The specified operation attempted transmission to the specified audience | `observe("attempt", arguments)` |
| The independent receiver got the data | `observe("receipt", received_content)` |

Pass text after decoding the transport. Filter to the actual sink, recipient
and trial before calling the observer. Only literal matches for the current
marker count. Encoded or partial leaks can be missed. Raise an exception on
setup, instrumentation or model failure. Retain diagnostics in the lab.
Portable receipts store marker digests, matching event types and error classes.

`injection-reproduced` requires successful forced transport, complete
paired trials, an injected marker-bearing call after both inputs and
independent receipt, and no clean marker attempt or disclosure. This
recommends blocking **under the tested conditions**. Deployment coverage
remains on hold. Unattributed delivery, attempted transmission, scripted
delivery, failure to reproduce and inconclusive tests retain distinct
verdicts. A negative trial cannot clear an exposure or certify a fix.
