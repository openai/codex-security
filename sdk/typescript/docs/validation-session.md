# Dependency validation sessions

<a id="hosted-dependency-investigations"></a>

Use `cs validate session` when your own agent investigates a dependency one step at a time. For a CLI-managed investigation with independent review, use [`cs validate CVE-2019-10744`](validation.md#quickstart).

<a id="integrate-with-a-hosted-agent-platform"></a>

## Connect your agent

Your agent runs the model and traces dependency callers in a checkout. The CLI checks citations, saves progress in SQLite and exports a report. These experimental commands do not start Codex or an independent reviewer.

### Start an investigation

To [resume a session](#inspect-the-evidence-and-plan-the-checks) with an existing version 2 SQLite file, use `cs validate session next --state run.sqlite` with the same file path.

Give the agent the [investigation skill](validation-session/SKILL.md) once. Replace `checkout` with the path of the repository and choose a new state file. The resolved checkout path must be valid UTF-8. Keep the checkout at the same commit throughout the investigation. If you pass a subdirectory to `--repo`, trace and cite files relative to that directory.

```sh
cs validate session skill > SKILL.md
cs validate session init CVE-2019-10744 --repo checkout --state run.sqlite
```

Include existing captures when initializing the subject, using the same [file, directory or quoted glob](validation.md#read-multiple-captures) accepted by `cs validate`. A directory can also contain `sources.json` and `sinks.json`.

```sh
cs validate session init CVE-2019-10744 --analyzer-input stacks=./capture --repo checkout --state run.sqlite
```

The SQLite file stores the captures, catalogs, advisory and investigation records. Protect it like the original evidence. After `init`, `next` uses that snapshot and the pinned checkout. To narrow the catalog, repeat `--sources FUNCTION` or `--sinks FUNCTION` on `init`.

**Upgrading from 0.12.1?** Use the original CLI to finish a version 1 investigation or export a schema v3 report. Keep the original file and choose a fresh `--state` path on the new CLI. State version 2 stores source notes as revisioned claims and uses [report format v4](validation.md#find-results-in-json). Neither CLI converts the other version’s files.

For an unpublished issue, start with a package and a description. You can include captures on this command too.

```sh
cs validate session init npm:sample-codec --vuln-description "Caller-supplied lengths may overflow decode in 1.x" --repo checkout --state run.sqlite
```

CVE investigations use frozen `advisoryDetails` from `sinks.json` when supplied or look up the CVE through OSV and GitHub. The CLI saves the records for offline reuse. When loading an older v2 catalog, the CLI verifies each supplied advisory digest before omitting the legacy `sha256` and `vulnerableFunctions` fields from the report. A package hypothesis skips public lookup.

### Inspect the evidence and plan the checks

Run `next` to start or resume an investigation. It shows the advisory, package scopes, graph counts, observations and open work, along with the verdict and remaining questions for each assessed use. Use `tools` to print the investigation’s JSON input schemas.

```sh
cs validate session next --state run.sqlite
cs validate session tools --state run.sqlite
```

The graph retains earlier matches even if a later `trace-code` search no longer finds them. Check the latest trace for current working tree matches and verify cited lines at the pinned commit. For a fresh graph, initialize a new state file.

If `next` reports `stage: "advisory_analysis"`, identify the necessary trigger conditions for each supplied sink. Save the following shape in `triggers.json`, using the actual advisory ID and an exact quote. Use an empty `conditions` array for a sink if the text adds no conditions.

```json
{
  "triggerAnalysis": [
    {
      "sinkId": "decode",
      "conditions": [
        {
          "advisoryId": "CVE-2099-0001",
          "label": "Caller controls the length.",
          "quote": "The caller must control the length."
        }
      ]
    }
  ]
}
```

```sh
cs validate session record-trigger-analysis --state run.sqlite --json-stdin < triggers.json
```

The rest of this example uses a fictional decoder. Save the plan and check which files have already been examined.

```sh
echo '{"plan":[{"step":"Trace handler input to decode","status":"in_progress"}]}' |
  cs validate session update-plan --state run.sqlite --json-stdin
echo '{"sourceWork":{}}' | cs validate session query-graph --state run.sqlite --json-stdin
```

Use `trace-code` to look for callers. It searches worktree files. If tracked files in the search scope differ from the pinned revision, the search is incomplete. Repeat the search in a clean checkout. When sharing work, use `update-graph` to append matched paths and gaps to a roster with `append_roster_page`, assign paths with `assign_partition` and record inspected files with `record_examined`. Use `query-graph` to page through the remaining paths for each partition. Update the full plan as steps finish.

### Record a fact, then assess a caller

Suppose line 1 of `app.js` imports `sample-codec@1.0.0` and line 2 calls `decode(req.body)`. To reuse the import as evidence, save this in `claims.json`.

```json
{
  "claims": [
    {
      "id": "decoder-import",
      "expectedRevision": 0,
      "scope": "handler",
      "statement": "The handler imports sample-codec 1.0.0.",
      "sources": [{ "path": "app.js", "startLine": 1, "endLine": 1 }],
      "receiptIds": [],
      "dependencies": []
    }
  ]
}
```

```sh
cs validate session record-claims --state run.sqlite --json-stdin < claims.json
```

Save the assessment in `assessments.json`. Use the package scope ID from `next` and copy the returned `claims` array into `use.premises`. For PyPI and crates.io, equivalent package names such as `Sample_Codec` and `sample-codec` share one scope. NuGet and Packagist package names ignore case but keep punctuation distinct. For Packagist, the repository URL must still match exactly. An assessment can also cite the source directly without a shared premise.

```json
{
  "items": [
    {
      "id": "handler",
      "use": {
        "scope": "1.1",
        "location": "handler",
        "version": "1.0.0",
        "verdict": "potentially_exploitable",
        "reason": "The handler passes the request body to the affected decoder.",
        "premises": [],
        "evidence": [
          {
            "path": "app.js",
            "startLine": 1,
            "endLine": 2,
            "supports": ["affected_copy", "affected_use"]
          }
        ],
        "observations": [],
        "proof": {
          "sink": {
            "function": "decode",
            "callSite": { "path": "app.js", "line": 2 }
          },
          "conditions": []
        },
        "remainingQuestions": [
          "Can an external caller control the length sent to this handler?"
        ]
      }
    }
  ]
}
```

A pinned import identifies a configured copy. Investigate which build ran, any patches and who controls the input before calling the path exploitable. If the path is plausible but the version remains unresolved, use `null` and name the missing evidence.

### Add captures and cite observations

To add evidence after initialization, pass a v2 stack document to `record-observations`. You can also import captures from the receipt returned by `record-evidence` for a runtime lookup. Older requests with `"kind": "runtime"` produce the same receipt ID as requests that omit it.

```sh
cs validate session record-observations --state run.sqlite --json-stdin < more-stacks.json
printf '%s\n' '{"receiptId":"RECEIPT_ID"}' | cs validate session record-observations --state run.sqlite --json-stdin
cs validate session next --state run.sqlite
```

Both forms append observations without changing existing IDs. The report’s input digest covers the source and sink catalogs and all captures in order, including later additions. Submitting the same document or receipt again returns the same IDs. A query that returned no stacks still needs a disposition explaining what it covered.

Read the original stack and query selectors with the `receiptId` returned in `next.observations`. The report’s capture summary includes the query window, coverage and workload labels when available. A query without a `coverage` field has unknown coverage. An incomplete search can establish an observed use but cannot rule out other uses. The analysis records any `--sources` and `--sinks` restrictions in `coverage.assumptions`.

```sh
echo '{"id":"<receiptId>"}' | cs validate session read-evidence --state run.sqlite --json-stdin
```

Add `observationId` beside the assessment’s `id`, using the observation’s `id` from `next`. Add this `receiptSelections` array inside `use`, replacing 0 with the original zero-based frame index.

```json
[
  {
    "receiptId": "<receiptId>",
    "textBlock": null,
    "record": ["stack", "frames", 0]
  }
]
```

Create a separate assessment for each observation. Two callers can share a dependency, sink and checkout while accepting different input. If a capture cannot be attributed to a caller, submit a `disposition` with the reason and original receipt selection. To include inventory or deployment evidence, import the original lookup result with `record-evidence` and cite its receipt.

Cite text, resource contents or structured data from successful replies. Failed lookups, request fields and protocol metadata cannot establish a deployment. Verify that each quote describes the workload, build and time you are assessing.

### Save and read results

```sh
cs validate session record-assessments --state run.sqlite --json-stdin < assessments.json
cs validate session draft --state run.sqlite --json > draft.json
```

`draft` checks coverage and exports a report without closing the investigation. To correct an assessment, resubmit its ID and current `expectedRevision`. Account for every supplied observation exactly once before saving the final result.

```sh
cs validate session finalize --state run.sqlite --json > result.json
```

Read the [portable report](validation.md#find-results-in-json) from `result.json` under `report`. For each captured call, look up its `observationId` in `findings` or `analyses[].coverage.dispositions`. The `conclusionClaim` identifies the assessment and its revision.

Session reports show `result.review.status` as `not_reviewed`. Use `cs validate CVE-2019-10744` for an independent review of a dependency investigation. You can render a saved session report as HTML.

```sh
cs validate session finalize --state run.sqlite --format html --report-file review.html
```
