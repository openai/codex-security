# Validate findings, CVEs and packages

Use `cs validate` to ask whether a suspected vulnerability can affect your application at the current Git commit. The input determines what the CLI investigates.

## Quickstart

[Sign in or configure a model provider](cli.md#authentication), then run one of these commands in a Git checkout with at least one commit.

| What you have                                       | Command                                                                            | What gets checked                                                 |
| --------------------------------------------------- | ---------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| A question about your code                          | `cs validate "Can a guest read another user's invoice?"`                           | One claim against the source                                      |
| [Findings from a scan](#check-first-party-findings) | `cs validate findings.json`                                                        | All supplied claims in one investigation, with a verdict for each |
| [A CVE ID](#check-a-dependency)                     | `cs validate CVE-2019-10744`                                                       | One public advisory and its callers                               |
| A package                                           | `cs validate --package npm:lodash`                                                 | Each published advisory for the package                           |
| A suspected package issue                           | `cs validate --package npm:example-parser "decode may read past the input in 1.x"` | Only the issue you describe, with no public advisory lookup       |

Start with a finding or a CVE if you know which issue to investigate. Checking a whole package can start many investigations.

The CLI prints a summary. Add `--format md` to see the evidence and open questions, or `--report-file review.json` to save the full report for [automation](#automate-checks). You can [narrow the call paths](#set-the-scope-and-evidence-sources), [add captured stacks](#captured-stacks) or [read the verdicts](#read-a-report) for both your code and dependencies.

### Other validation workflows

- To review findings as a scan finishes, use [`cs scan . --validate`](cli.md#follow-up-finding-validation). Without a configured validation provider, the scan reviews each finding separately.
- To send saved occurrences to a [validation provider](cli.md#host-side-validation-providers), use `cs validate --scan SCAN_ID` with a trusted project file. Review the exported findings first. Providers can receive sensitive data and Tenzai tests incur charges. To read assessments locally without contacting a provider, use `cs validate --scan SCAN_ID --history`.
- For a custom JSON response to a finding, [supply an output schema](#use-a-custom-output-schema).
- If your application runs the model, use [`cs validate --records`](validate-records.md) for first-party findings. For dependencies, use [`cs validate session`](validation-session.md) so your agent can save progress, resume an investigation and export a report.

## Check first-party findings

Pass a description, a file or several findings together. The repository analyzer shares source searches across the batch. It checks the current commit even if the findings came from a different scan. It leaves the input files and saved scan unchanged.

Run the command from the directory that finding paths refer to. If you run it in `services/payments`, a finding in `src/api.ts` refers to `services/payments/src/api.ts` in the Git repository. The report uses that repository-relative path.

Use a clean checkout. The CLI checks cited files against the commit and rejects decisive verdicts if tracked changes or untracked source files could affect the search. You can keep the supplied findings and context files in the working directory. Save unrelated files and redirected output outside the search directory.

A `.json` file can contain a single finding object, an array of findings or a scan export with a top-level `findings` array. Give each finding a `title`, `summary` or `description`. For example, save these two claims as `findings.json`.

```json
[
  {
    "id": "candidate-1",
    "title": "Missing tenant filter",
    "location": "src/invoices.ts:24"
  },
  {
    "id": "candidate-2",
    "title": "Anonymous access",
    "location": "src/routes.ts:18"
  }
]
```

```sh
cs validate findings.json --format md
```

Each result uses the first available ID from `occurrenceId`, `findingId` and `id`. The CLI assigns `finding-1`, `finding-2` and so on by position when no ID is present. IDs must be unique across the batch. An empty array produces an empty report without a model call.

You can also pass captured GitHub code scanning alerts and Continuum findings, including captures with patch or validation artifacts. The investigator receives the original evidence. If `cs scans show ID --json` sets `findingsTruncated` to `true`, use the scan’s full `findings.json` artifact or pass an explicit array of the findings you want to check.

### Pass text or files

Select external finding, context and output schema files directly. Even when you run `cs validate` from a subdirectory, a directory link in an enclosing checkout cannot supply a file from outside that checkout.

Use an existing local path or a file URL such as `file:///home/reviewer/finding.md` or `file:///C:/reviews/finding.md`. In Node, use `pathToFileURL(absolutePath).href` to encode spaces and special characters. For file URLs, absolute paths and paths starting with `~/`, `./` or `../`, a missing file stops the command before the model runs. When reading finding inputs, `validate`, `patch` and `verify-fix` also reject missing `.json` files, even without a path prefix. Use `text:finding.json` to pass the name as literal text.

Prefix literal text with `text:` to prevent file or CVE lookup. For example, `cs validate text:CVE-2019-10744` treats the ID as a claim. Use `text:/path is exposed` for path-shaped prose and `text:text:example` for a claim that starts with `text:`.

`cs validate session` is reserved for [dependency validation sessions](validation-session.md). Use `cs validate text:session` for the literal word or `cs validate ./session` for a file named `session`.

### Add context

Use these options together or separately for first-party findings. The investigator checks reviewer feedback against source evidence.

```sh
cs validate finding.md --context "The gateway authenticates requests to the invoice endpoint."
cs validate findings.json --context-file context.md --knowledge-base ../architecture
```

- `--context TEXT` and `--context-file PATH` add inline text and one UTF-8 file to the prompt.
- Repeat `--knowledge-base PATH` for external documents. The CLI loads UTF-8 text (including JSON and YAML), PDF and DOCX from files or directories. It searches directories recursively, skipping binary files, symlinks and Git metadata. Choose paths outside the checkout. Codex reads the documents from a temporary directory that the CLI removes after the assessment.

## Check a dependency

Pass a single exact CVE ID to look up the advisory through OSV and GitHub. To check a package, use `--package ecosystem:name`, such as `--package npm:lodash` or `--package PyPI:Pillow`. Specify one package per command. You cannot combine a CVE ID with `--package`. A bare package name is ordinary finding text.

For an unpublished issue, add one quoted description of the affected versions, operation and triggering input after the package. The report labels it **Supplied advisory**.

```sh
cs validate --package npm:example-parser "In 1.x, decode may read past the input when the declared length exceeds the buffer"
```

The investigator identifies the copy each caller uses and checks the conditions in the advisory. Independent reviewers examine the evidence and the result for each vulnerability. See [how dependency validation works](#how-dependency-validation-works).

## Read a report

The default summary gives a verdict for each issue. Use Markdown to read the full report in your terminal, HTML to filter results in a browser, or JSON for scripts.

Use `--filter-output report` to select the assessment as Markdown text. To encode the text as a single TOON string, use `--format toon --filter-output report`. Use `--json --filter-output status` to select the status as JSON.

```sh
cs validate findings.json --format md
cs validate CVE-2019-10744 --format html --report-file review.html
cs validate --package npm:lodash --report-file review.json
```

With `--report-file PATH` the default file format is JSON, regardless of the extension. Specify `--format md` or `--format html` to save a human-readable report and print a summary and path. Without a path, HTML creates `validation_report_<timestamp>.html` in the working directory. For JSON on stdout, use `--format json` or `--json`.

Use a new filename in a trusted directory outside the checkout. Keep progress logs there too. The CLI follows directory links in the paths you choose.

The CLI stages the report in the destination directory and publishes it with a hard link when possible. If it must copy the report, the file can appear before the copy finishes. Wait for the command to succeed or for a `report_ready` event with the report path before reading the file.

### Interpret a verdict

Check **Analyzed commit** and **Coverage** before acting on the result. The conclusion applies to the paths and builds covered by the evidence.

| Verdict                             | What it means                                                        | What to do                                                                                     |
| ----------------------------------- | -------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| **Potentially exploitable**         | Source evidence supports an affected path.                           | Prioritize a fix and verify any open conditions, such as who can reach the path in production. |
| **Ruled out**                       | A necessary condition fails across the paths in scope.               | Record which condition fails. Check other callers and builds separately.                       |
| **Requires more information**       | A gap prevents either conclusion. The JSON verdict is `unknown`.     | Use the open questions to collect the missing evidence.                                        |
| **Exploitable** (dependencies only) | The evidence establishes an affected use and its trigger conditions. | Fix the call or upgrade the affected copy. Verify the deployed build includes the fix.         |

For **first-party findings**, each result lists the paths investigated. A decisive verdict requires source citations, and the CLI checks the cited line ranges at the analyzed commit. An `unknown` result requires an open question and can have no citations. The repository analyzer reviews the batch in one read-only investigation without an independent reviewer. Run a separate reproduction step if you need runtime proof.

For **dependencies**, check the findings for each caller or captured call. An API can call an affected Lodash release while a worker loads a fixed one. Ruling out the worker leaves the API question open. If there are no findings, inspect the search coverage and limitations. A [blocked investigation](#handle-a-blocked-check) retains completed findings and identifies what prevented a result.

The terminal shows each reason for an incomplete repository search once per vulnerability, even if synthesis is blocked. Counts of unvisited scopes describe the sample recorded at the trace hop limit. Inspect `vulnerabilities[].analyses[].coverage.searches` in JSON for individual searches.

### Read a dependency finding

Choose a caller and build under **Results**. Here is an example from an API that uses Lodash.

```md
## `src/handler.ts:2` — Potentially exploitable

Checkout API · deployment configured · `lodash 4.17.11`

The checkout API calls defaultsDeep. The running build is unverified.

**What would decide this** — Which build runs in production?
```

The API selects an affected release and calls the affected function. Its configuration cannot tell you which build is live. **What would decide this** names the next check. Look under **Evidence** for the source lines and deployment records behind the verdict.

## Set the scope and evidence sources

To reuse settings, select a trusted YAML or JSON project file with `--config project.yaml` (or `-c project.yaml`). The CLI uses `CODEX_SECURITY_PROJECT_CONFIG` when you omit the flag. Both first-party and dependency investigations read the `validation` section.

You can keep scope and analyzer settings in the checkout. Store project files that set `auth`, select or define a model provider, or configure MCP servers in a trusted location outside Git worktrees. This also applies to provider selection through a profile.

The CLI reads the project once per investigation. An explicit `--auth` overrides the project’s `auth` setting, which defaults to `auto`.

Use `--model` and `--effort` to choose a model and reasoning effort. Individual review steps can use different effort settings.

With bundled Codex and the built-in OpenAI provider, local validation requests Daybreak Blue when the configured model's catalog offers it. It requests Standard when Blue is unavailable or cannot be verified. A Red-only model requires explicit opt-in. This default also applies to custom-schema validation. Use `--codex daybreak=false` for Standard. For an investigation, an explicit [Cyber access program](cli.md#select-a-cyber-access-program) passed with `--cyber-access-program` takes precedence. Provider submissions through `validate --scan` use the selected provider's settings.

### Trace an input to a function

A **source** is where input enters your code. A **sink** is the operation you want to check. To check an API handler and a worker against the same sink, repeat `--sources`.

```sh
cs validate findings.json --sources getInvoice --sinks findById
cs validate CVE-2019-10744 --sources handle --sources loadConfig --sinks defaultsDeep
```

Repeat either flag to select more functions. Omit one to let the investigator discover that side of the call path. The selection applies to all enabled analyzers. A **Ruled out** verdict covers only the paths in scope.

In the report, **Call path** shows how `handle` or `loadConfig` reaches `defaultsDeep`, and **Sink call** identifies the call site. Under **Evidence**, check which Lodash version the caller selects and whether untrusted input reaches the operation.

### Limit the search

Set `validation.scope.instructions` to describe the callers you want to check. This replaces the default scope of production services, jobs and workers. Use `validation.scope.exclude_paths` to skip checkout-relative paths in broad symbol searches. A targeted lookup or a nested `SECURITY.md` can still bring those paths into scope.

### Connect evidence sources

For first-party findings, add [context](#add-context) or [stack captures](#captured-stacks). For dependencies, you can also connect Model Context Protocol (MCP) servers. For example, a service catalog can identify the deployed revision, an artifact inventory can list its packages, and telemetry can help assess endpoint reachability.

Save this example outside Git worktrees, such as in `~/.config/codex-security/project.yaml`. Add each server to `codex.mcp_servers` and reference its name under `validation.evidence_sources`. Describe the questions each source should answer, and replace the example commands and tool names with your own.

```yaml
validation:
  scope:
    instructions: Assess the checkout API and checkout worker in services/checkout.
    exclude_paths:
      - services/checkout/fixtures
  evidence_sources:
    - server: service_catalog
      instructions: Identify running revisions and artifacts for the services in scope.
    - server: artifact_inventory
      instructions: Identify the packages and versions contained in each deployed artifact.
codex:
  mcp_servers:
    service_catalog:
      command: service-catalog-mcp
      enabled_tools: [get_deployment]
    artifact_inventory:
      command: artifact-inventory-mcp
      enabled_tools: [get_artifact_components]
```

Run `cs validate CVE-2019-10744 --config ~/.config/codex-security/project.yaml`. In the report, **Evidence** shows which external records support the finding. Missing evidence remains an open question.

Describe each source’s scope and how to tell whether its results are complete, so an incomplete search is not mistaken for evidence of absence. An isolated lookup failure is recorded as a limitation. The coordinator can stop an advisory if distinct checks show multiple missing required records, a provider declares the affected scope unavailable, or a required server fails to start.

## Captured stacks

Use `--analyzer-input stacks=PATH` once per run. For a dependency, pair the capture with an exact CVE ID or a package **and** a description. A package-wide advisory search cannot take captures.

```sh
cs validate findings.json --analyzer-input stacks=./capture/stacks.json
cs validate CVE-2019-10744 --analyzer-input stacks=./capture
```

### Add a backtrace

A profiler or debugger can capture a call from a worker running a different build than the checkout. Save this example as `capture/stacks.json`, with the active function first and its callers next. Here, `loadConfig` called `defaultsDeep`.

```json
{
  "format": "codex-security.stacks/v2",
  "captures": [
    {
      "stacks": [
        { "frames": [{ "name": "defaultsDeep" }, { "name": "loadConfig" }] }
      ]
    }
  ]
}
```

For first-party findings, the repository analyzer compares the captures with the source at the current commit. Look for observation IDs in **Coverage**. A stack shows a call that occurred. It cannot establish who controlled the input, and an absent frame cannot rule out other paths.

For dependencies, the **Captured stack** section shows the caller first and preserves the original frame numbers. Function names alone do not establish which package version ran or who supplied the input.

### Read multiple captures

| `--analyzer-input` value             | What the CLI reads                                                                                       |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------- |
| `stacks=./profiles/debug.json`       | One capture file.                                                                                        |
| `stacks=./capture`                   | Every `.json` file directly inside the directory. `sources.json` and `sinks.json` are optional catalogs. |
| `'stacks=./profiles/**/stacks.json'` | Matching capture files. Quote the pattern so the CLI expands it.                                         |

Only dependency checks with directory inputs load catalogs. When a catalog lists sources or sinks, use those function names with `--sources` or `--sinks`. First-party investigations skip both catalog files. Keep unrelated JSON and reports outside the directory. Use UTF-8 names for capture files and for directories searched by a glob. The CLI reads distinct paths in sorted order and keeps identical traces from different files. It rejects symlinks, empty matches, malformed captures and v1 inputs.

### Run only the stacks analyzer

By default, `cs validate` investigates the repository and any supplied capture. First-party findings always require the repository analyzer. If you specify `validation.analyzers`, include `repository: {}` and add `stacks: {}` to allow captures for those findings. To investigate a dependency using only stacks, save this as `stacks-only.yaml` beside the `capture` directory.

```yaml
validation:
  analyzers:
    stacks:
      input: ./capture
```

```sh
cs validate CVE-2019-10744 --config stacks-only.yaml --format md
```

Add `repository: {}` alongside `stacks` to run both. The configured input is relative to the project file. A project file in a Git worktree can select captures inside the checkout. For external captures, use a trusted project file outside Git worktrees or pass `--analyzer-input stacks=./other-capture` directly. The flag overrides the configured input and resolves relative to your working directory. Without a capture, the CLI skips stacks. If that leaves no analyzer, the command asks for input.

For dependency stacks, the CLI reviews and finalizes a private copy of the completed investigation. If a SQLite journal or another sidecar remains when the investigator returns, the check stops before review. Retry the check with a fresh investigation.

### Identify the loaded dependency

A frame named `defaultsDeep` does not identify its package. If the debugger resolved the loaded module path and manifest, replace the first frame (`{"name":"defaultsDeep"}`) in `capture/stacks.json` with this object. If you only have a list of installed packages, leave `package` out. An inventory alone cannot identify the loaded copy.

```json
{
  "name": "defaultsDeep",
  "package": {
    "name": "lodash",
    "version": "4.17.21",
    "provenance": "loaded module path and package manifest"
  }
}
```

If you have more details, put `"origin":"debugger backtrace"` on the capture, `"labels":{"process":"worker"}` on the stack and `"location":"config.js","line":12` on the caller frame. Set `sourceRevision` on a frame only if you know which source commit produced it.

When you specify `place.workload` or `place.environment`, match the stack’s `workload` (or `service`) and `environment` labels. If the stack lacks a requested label, contradicts `query.selectors.labels` or has an `observedAt` timestamp outside `query.window`, record the use as `unknown` and explain the gap.

To tell the analyzer which versions of `defaultsDeep` the CVE affects, save this catalog as `capture/sinks.json`. Unlike the `--sinks` flag, which selects a function by name, the catalog supplies its package and version range.

```json
{
  "format": "codex-security.sinks/v2",
  "cve": "CVE-2019-10744",
  "sinks": [
    {
      "id": "lodash-defaults",
      "function": "defaultsDeep",
      "package": "lodash",
      "versionScheme": "semver",
      "affectedVersions": ["<4.17.12"],
      "preconditions": []
    }
  ]
}
```

Pass the capture directory so the CLI reads both files. In the report, follow the captured frames and their citations to identify the loaded copy. If the evidence ties frame 0 to Lodash 4.17.21, **Ruled out** applies to that call. Your API might still load a different copy.

Use `sources.json` to define entry points and `sinks.json` to supply affected functions or version ranges missing from the advisory. Place the catalogs beside the capture and pass the directory. If you supply `sinks`, include at least one operation. Omit that field to let the advisory identify candidate operations. For a package hypothesis, replace `cve` with `hypothesis` containing the same `package` and `description` used to start the investigation.

## Automate checks

Save the report as JSON and read `vulnerabilities[]`. Use a new path for each output. The same query works for first-party findings, CVEs, packages and supplied descriptions.

```sh
cs validate CVE-2019-10744 --report-file check.json --progress-events events.jsonl &&
  jq '.vulnerabilities[] |
      {vulnerability: (.id // .description), status, verdict: .result.verdict, questions: .result.questions}' check.json
```

Each completed vulnerability has a result, even if the analyzers recorded no findings. An `unknown` verdict lists the missing evidence as questions. Both `blocked` and `pending` vulnerabilities have `result: null`.

### Find results in JSON

Version 4 reports separate each vulnerability’s result from the calls and searches behind it. Validate a report with `@openai/codex-security/schemas/validation-report.schema.json` from the installed package.

For `subject.kind: "findings"`, each entry in `vulnerabilities` corresponds to one input finding in order. It carries its own `coverage` and `evidence`. The result records `review.status: "not_reviewed"` and an empty `findingRefs` list. When available, the top-level `usage` covers the batch. Add `input_tokens` and `output_tokens` for the total. Cached inputs are already counted in input tokens.

### Follow the evidence in dependency reports

When a repository analysis includes `audit.usage` with `cache_write_input_tokens_reported: false`, treat `cache_write_input_tokens` as a lower bound. Input and output totals still include turns that omitted cache writes.

```mermaid
classDiagram
    direction LR
    class Report {
        schemaVersion
        subject
        target
        status
    }
    class Vulnerability {
        kind
        id or description
        status
    }
    class Result {
        verdict
        reason
        questions
        findingRefs
        review
    }
    class Finding {
        analyzer
        verdict
    }
    class Analysis {
        analyzer
        status
        coverage
    }
    Report *-- Vulnerability : vulnerabilities[]
    Vulnerability *-- Result : result or null
    Vulnerability *-- Finding : findings[]
    Vulnerability *-- Analysis : analyses[]
    Result ..> Finding : findingRefs
```

- `subject` identifies the CVE or package you asked to investigate. Each entry in `vulnerabilities` has either `kind: "advisory"` and an `id`, or `kind: "hypothesis"` and your `description`.
- `result` explains the decision and records its review. `findingRefs` contains zero-based indexes into the same vulnerability’s `findings`. A result can cite evidence from both analyzers.
- `findings` describes individual uses. Both analyzers report the caller (`location`), build (`place`), conditions (`proof`) and citations (`decidingEvidence`).
- `analyses` tells you which analyzers ran and what they covered. An enabled stacks analyzer without input is `skipped`. For captured calls, `coverage.observations` lists the observation IDs in `ids` and the counts in `observed`, `noMatch` and `noCoverage`. Match each ID to `observationId` on a finding or coverage disposition.

Use `findingRefs` to list the calls behind a result.

```sh
jq '.vulnerabilities[] as $v | $v.result.findingRefs[]? as $i |
    $v.findings[$i] |
    {vulnerability: ($v.id // $v.description), analyzer, verdict, call: .location}' check.json
```

If a complete result returns no rows, it cites no findings. Inspect `analyses[].coverage` before drawing a conclusion from an empty search. JSON verdicts are `exploitable`, `potentially_exploitable`, `ruled_out` and `unknown`. Markdown displays `unknown` as **Requires more information**.

<details>
<summary>Trace a finding to its evidence</summary>

- Inspect a finding’s `proof` for advisory conditions and `trace` for the call path. A `gap` marks a missing link. Check `place.unresolvedQuestions` for remaining work.
- Use `place` to identify the build or workload. `version` is the selected package release. A Git revision identifies the source commit. A claim revision identifies the draft a reviewer checked. Adding a citation can change that revision without changing the package or commit.
- Follow `decidingEvidence` to the reviewer’s citations. A `receiptId` identifies a saved response. A `selection` identifies a record inside it.
- An observation ID such as `captures/0/stacks/0` identifies the first captured call. A cited frame’s `selection.record` gives its original zero-based index in the captured stack. A query without results, such as `captures/1`, has status `no_match` for a complete search or `no_coverage` otherwise.

</details>

### Handle a blocked check

A **blocked** dependency check exits with code 2 and does not create a `--report-file`. Capture JSON stdout and preserve the original exit status to retain partial results. With `--json --full-output`, the envelope contains `ok: false` and the partial report in `data`.

```sh
(
  check_exit=0
  cs validate --package npm:lodash --format json > partial.json || check_exit=$?
  jq 'select(.status == "blocked") | {reason, vulnerabilities: [.vulnerabilities[] | {id, status}]}' partial.json
  exit "$check_exit"
)
```

The report retains completed findings and explains the blocker in `reason`. A `pending` entry has work that has not started, such as final review. Other errors can also exit with code 2, so check stderr if stdout has no blocked report.

Use `--progress-events events.jsonl` to stream progress to a new JSON Lines file. If the log already exists, the CLI warns and continues without writing to it. Dependency investigations can emit `stage`, `reviewed`, `report_ready` and `finished` events. Choose a different path from `--report-file`. Make decisions from the final report because findings can change during review.

## Use a custom output schema

Use `--format json` for the [built-in report](#find-results-in-json). If a consumer needs its own fields, pass `--output-schema PATH` with first-party finding text or files. This selects a separate source assessment. The CLI supplies your schema to the model before generation and writes the validated JSON to stdout.

Omit `--json`, `--format json`, `--format jsonl`, `--format html`, `--config` and investigation options such as `--sources`, `--sinks`, `--analyzer-input`, `--cyber-access-program`, `--report-file` and `--progress-events`. You can still [add context](#add-context).

Save a self-contained JSON Schema as UTF-8 without a byte-order mark. The CLI checks the schema locally with JSON Schema 2020-12. The selected model and provider can support a smaller subset. Invalid UTF-8 in the schema or context file stops the command before the model starts. The CLI also checks the returned JSON against your schema before printing it. Invalid JSON or a schema mismatch exits with code 2 and no assessment on stdout. A valid response can still reach an incorrect security conclusion.

### Structured validation example

Reuse the [two candidates in `findings.json`](#check-first-party-findings). Save the following as `result.schema.json`. Each assessment includes a disposition and a free-text report for the evidence, counterevidence, confidence and remaining gaps.

```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["assessments"],
  "properties": {
    "assessments": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["id", "disposition", "report"],
        "properties": {
          "id": { "type": "string" },
          "disposition": {
            "type": "string",
            "enum": ["reportable", "suppressed", "not_applicable", "deferred"]
          },
          "report": { "type": "string" }
        }
      }
    }
  }
}
```

```sh
cs validate findings.json --output-schema result.schema.json > assessment.json
```

This example assumes the tenant filter exists and the gateway configuration is missing. Before updating finding records, [check that each input ID appears exactly once](validate-records.md#check-the-returned-ids), including unresolved candidates.

```json
{
  "assessments": [
    {
      "id": "candidate-1",
      "disposition": "suppressed",
      "report": "The lookup at src/invoices.ts:24 filters by the authenticated tenant. The source contradicts the claimed cross-tenant read."
    },
    {
      "id": "candidate-2",
      "disposition": "deferred",
      "report": "The route at src/routes.ts:18 has no local authentication guard. Check whether the gateway admits anonymous requests."
    }
  ]
}
```

### Standalone assessments

Outside Git or before the first commit, ordinary finding text and files use the standalone source assessment. The built-in investigation report requires a Git commit. The standalone assessment sends the claim to the configured model provider. Its tools can read source with network access and web search disabled. It skips builds, tests, proofs of concept and application execution.

For standalone assessments, `--token-count`, `--token-limit`, `--token-offset`, `--full-output` and `--filter-output` apply to a result with the model text in `report`. If the assessment stops after producing a partial report, full output retains that text and reports `ok: false`. Token counts and excerpts use the escaped text in the requested format.

## How dependency validation works

For dependency investigations, each analyzer submits findings for the calls it investigated. The CLI combines approved findings and search limitations into a proposed result. A separate reviewer decides whether the evidence supports that result.

```mermaid
flowchart TD
    Input["CVE or package"] --> Lookup["Look up OSV records and GitHub advisories"]
    Lookup --> Advisory["Parse affected packages, version ranges, functions and trigger conditions"]
    Description["--package with a suspected issue"] --> Advisory
    Advisory --> Repo["Investigate callers and selected copies at a pinned revision"]
    Repo --> Investigate["Trace input from sources to affected sinks"]
    Advisory -->|With a capture| Stack["Match stack frames to loaded copies and advisory conditions"]
    Stack --> Draft["Export a draft without closing the investigation"]
    Draft --> StackReview["Independently review each assessment"]
    StackReview -->|Request corrections| Stack
    Investigate -->|When needed| External["Query configured MCP evidence sources"]
    External --> Evidence["Save original responses and scope coverage"]
    Investigate --> Claims["Submit findings, claim revisions and citations"]
    Evidence --> Claims
    Claims --> Host["Host validates claim hashes, revisions and citations"]
    Host --> Review["Independently review repository findings"]
    Evidence --> Review
    Review -->|Request corrections| Investigate
    Review -->|Approve| Approved["Approved findings and analyzer coverage"]
    StackReview -->|Approve| Approved
    Approved --> Synthesis["Synthesize one result per vulnerability in one call"]
    Synthesis --> FinalReview["Independently review the proposed result"]
    Approved -. Original findings and coverage .-> FinalReview
    FinalReview -->|Approve| Report["Publish reviewed result, citations and open questions"]
    FinalReview -->|Reject| Blocked["Mark the investigation blocked"]
```

### Resolve the advisory

For a CVE, the CLI looks up OSV records and associated GitHub advisories. For a package, it investigates each published advisory in turn. Supplying a description with `--package` skips public lookup. The CLI retains affected package coordinates, explicit versions, and ordered range events such as `introduced` and `fixed`. The investigator uses structured function names to identify candidate operations and reads the advisory text for trigger conditions.

A matching name or version identifies a candidate. The investigator still needs to connect the called function to the dependency copy your application loads.

### Discover copies and callers

The CLI pins a Git commit and creates one investigation scope per package in the advisory. Within each scope, the investigator follows imports, build targets, and artifact records to identify the copy each caller uses. A wrapper and its bundled native library, for example, can have different versions. The investigator cites the selected copy and call site and explains any package left unassessed.

For an npm v2 or v3 lockfile, cite the complete installed entry under `node_modules`. The investigator checks the lockfile at the cited commit before interpreting a bare dependency name as a v1 entry. Workspace directories and links cannot establish a registry release. For pnpm, cite the importer’s version or the package entry. When citing an alias without the dependency section header, include its `npm:` specifier and resolved version. If a package ID starts with a registry host, include the section header or the entry’s resolution to distinguish it from a workspace path. A registry-relative tarball must name the locked release. A directory, Git checkout or arbitrary tarball cannot establish a registry release or rule out a separate copy from another registry. For Python, the investigator can cite a literal, unconditional version pin in a requirements file. These are build inputs. A deployment needs a separate observation that connects the running package to its source revision. Imports and OpenGrep call locations identify candidates for review.

A pnpm snapshot needs a matching package entry for the same name, version and registry at the cited commit. In a sharded lockfile, the verifier checks the file with the same name under `pnpm-lock/shards/packages/`. If the shards use different filenames, cite the package entry directly.

The investigator and reviewer can use `compare-versions` to order two versions, `version-in-range` to test a range, and `is-version-affected` to check a version against the frozen advisory. For OSV ecosystem ranges and GitHub advisory ranges, `is-version-affected` uses SemVer for npm, Go, crates.io, Hex, Swift (`SwiftURL`) and GitHub Actions. It also understands PyPI, Maven, NuGet, RubyGems, Packagist and Pub release ordering. A `null` result is inconclusive. For GitHub Actions, use a full release tag such as `v3.28.3`. A moving tag such as `v1` matches an explicit `1` or `v1`. Other moving tags, commit hashes and unlisted tags between the last known affected release and the fix can be inconclusive. For GitHub ranges outside npm and PyPI, this includes conflicting bounds and releases in the gap between the affected range and the reported fix. These tools compare supplied versions. The investigation must establish which version ran.

With `--analyzer-input stacks=PATH`, the stack analyzer also assesses captured calls against the advisory. A matching frame name identifies a lead. Ruling out an affected version requires evidence identifying the copy that supplied the frame. The host exports a draft for independent review. The investigator can correct an assessment in the same state before the host finalizes it. Queries with no matching frames contribute to search coverage.

#### Check a locked npm prerelease

For a finding on `nav-parser@4.0.0-rc.6`, inspect the caller’s dependency chain at the analyzed commit. Run this from the directory containing its lockfile.

```sh
npm ls --all --package-lock-only --include=dev nav-parser
```

npm 11 accepts that locked prerelease for a literal `"*"` or `""` request in `package.json`. It flags `"x"` and `"4.x"` as `invalid`. Cite the caller’s request and lock entry. For an invalid entry, check the build’s install log or artifact inventory for the installed version.

#### Scope a Python investigation to the consuming job

Two catalog jobs share the requirement `map-kit[render]==4.7.0 ; python_version < "3.13"` and the constraint `map-kit==4.7.0+site.7`. Investigate the `map-kit` distribution. Its `render` extra selects optional dependencies. In `project.yaml`, scope the check to each interpreter.

```yaml
validation:
  scope:
    instructions: Trace the requirements and constraints of each catalog job on Python 3.12 and 3.13.
```

```sh
cs validate --package PyPI:map-kit "The renderer in 4.7.0+site.7 may read beyond the input" --config project.yaml
```

On Python 3.12 the marker applies, and the constraint selects the local build. Cite the install command and both input files. On Python 3.13 pip skips this requirement. Check whether another dependency selects `map-kit` before ruling it out. A constraint only limits the version.

#### Identify an archive in a hashed pip requirement

A pin such as `gridreader==1.6.1` can permit a patched wheel and an affected source archive. Cite the pin with its backslash-continued `--hash` lines to identify both permitted files.

Add `--report install.json` to the build’s `pip install` command. In `install`, find the entry whose `metadata.name` is `gridreader`. Compare `download_info.archive_info.hashes.sha256` with the affected archive’s digest and cite the build report. If pip reused an installed package or the digest is missing, the archive choice remains open. [pip installation report](https://pip.pypa.io/en/stable/reference/installation-report/)

### Collect evidence for the deployed system

Source code can establish that a caller selects a dependency and passes input to an affected operation. It cannot, by itself, establish that the selected build is running or that a particular caller can reach it.

The repository investigator queries [configured evidence sources](#set-the-scope-and-evidence-sources) when it needs those facts. For example, it can ask a service inventory for the deployed revision, an artifact inventory for the dependency copy in that build, or a telemetry service for observed access. The CLI records the original tool responses, follows linked records from the same server, and associates claims with precise citations. The terminal distinguishes skipped sources from servers that failed to start. A later response with a matching server and tool receipt clears the notice. JSON preserves the full search history.

A partial response can support an observed match. Before using an empty result to establish absence, the investigator must establish that the source covered the requested search. For a service catalog, `resolve-services` requires `coverage.complete=true` and keeps the lookup open if the response indicates truncation or another page.

If the evidence is missing, the finding retains the open question. A required source that cannot provide the requested scope can block the investigation. The report distinguishes an incomplete investigation from an individual use whose verdict requires more information.

### Submit claims and review findings

A claim states a fact and cites source lines, recorded tool responses or previously approved claims. An approved claim can be reused across findings, with its fixed revision and content hash checked by the host each time it is cited. Editing the claim creates a new revision that must pass review before a finding can rely on it.

The host checks a submitted finding and its citations before sending it to an independent reviewer. The reviewer compares the selected version, call path, advisory conditions, deployment facts, and open questions with the original evidence, then selects the citations that decided the finding. If the reviewer requests corrections, the investigator can revise and resubmit.

When a finding cites a shell comparison, the report includes the command, working directory, exit code and captured output. Uncited commands stay in the temporary investigation.

A repository finding’s **Deciding evidence** can include source citations, original responses and evidence from approved supporting claims. Stack findings cite the captured calls and the claims their assessments rely on.

### Review the result for each vulnerability

After the analyzers finish, the CLI makes one model call per vulnerability to synthesize a result from approved findings and search coverage, including unresolved candidates and gaps. The proposed result contains a verdict, finding citations, and open questions. It can connect findings only when the evidence shows they concern the same dependency copy and scope.

A second, independent model call checks that proposal against the original findings and coverage. Approval publishes the reviewed result. A rejected or invalid proposal blocks the investigation without a correction round. The report retains completed work and explains [what blocked the result](#handle-a-blocked-check).

## Security and limitations

Validation can share supplied findings, context, stack captures, source excerpts, tool replies and linked records with the configured model provider. Grant tools only the read permissions they need. A stack check also writes to a temporary directory.

For public advisory lookups, the CLI sends advisory identifiers to OSV and GitHub. **A package check without a description sends the ecosystem and full package name, including any scope, to OSV.** To skip the public lookup, supply a vulnerability description with `--package`. The CLI does not send stack frames to these services. Requests for GitHub source include a repository, commit and path. They omit credentials and reject redirects.
