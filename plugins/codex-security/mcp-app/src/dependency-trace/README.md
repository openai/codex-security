# Dependency evidence graph

## Source collection

Directory discovery uses ripgrep from the host’s trusted `PATH`. If it is unavailable, the SDK investigation host checks its bundled Codex tools. If neither provides ripgrep, discovery reports incomplete coverage. Explicit file lookups such as a single `package.json` can still run. Local search tools receive the same filtered environment as other offline tools.

In a Git checkout, discovery checks each batch of ripgrep candidates against Git's ignore rules, including the checkout's case settings. A separate Git index lookup restores tracked files that match ignore rules. If Git warns that it cannot read an ignore file, discovery reports incomplete coverage and withholds the unchecked batch.

Initialized submodules and embedded repositories listed by Git use their own index and ignore rules. A separate Git directory must identify its checkout through `core.worktree` or a linked worktree's reverse pointer. Discovery reads local edits and never initializes a submodule. It keeps verified parent matches even when a nested checkout cannot be verified or the time budget expires. In either case, coverage is incomplete.

Searching a subdirectory also requires Git to check whether its parent excludes it. If that check is unavailable or fails, discovery returns no hits for that subdirectory and reports incomplete coverage. Without Git, a checkout-wide search can still use ripgrep with incomplete coverage.

Directory discovery collects every matching filename, including tracked files that match ignore rules, and analyzes files in batches of 16. Exact file lists use the same batch size; dependency manifests are inspected separately. Complete source batches stay cached until a file in the batch changes. Each source file has a 1 MiB limit.

For npm dependencies, the graph records direct declarations and workspace ranges. It checks pnpm catalog references against the nearest `pnpm-workspace.yaml` within the checkout before recording a dependency. Unresolved catalogs, aliases and paths cannot establish the package identity. A declaration does not establish the installed version.

Pass project, file and graph node names exactly as they appear in the checkout. Leading and trailing spaces are significant. Directory discovery treats dollar signs in operation names such as `api.$read` literally.

In Python manifests, directory discovery also finds equivalent PyPI spellings. For example, a search for `flask-cors` finds `Flask_Cors` and returns the query `flask-cors` in `textMatches[].text`.

File and directory lists have no count cutoff. Collection does not cap the total number of files, calls, scopes, evidence items, or expansions. Native scan output, cancellation, requested time or hop budgets, and graph retention limits can leave coverage incomplete; a large file count alone cannot.

A session binds its reads to the original checkout. If the checkout or search directory is replaced during discovery, start a new session. An incomplete filename list leaves coverage incomplete even when some files matched.

Manifest searches return text matches in package declarations and lockfiles, including .NET, PHP, Elixir, Dart, Swift and Gradle version catalogs. Only `package.json`, `Dockerfile` and `Containerfile` have analyzers that can turn a match into a cited dependency.

Package and manifest searches include Python requirements files named `*requirements*.txt` and any `.txt` file beneath a `requirements` directory in the checkout. For example, a search scoped to `requirements/extras` still finds `requirements/extras/redis.txt`. These are text matches and can include comments or optional extras. The scheduler prioritizes structural declarations. Free workers can check additional text files while other scans run. Tracked manifests named `*requirements*.txt` are checked before the extra directory walk. If the time budget expires during this step, the trace keeps verified matches and reports incomplete coverage. If a manifest is unreadable, discovery reports incomplete coverage and retains matches from readable files.

The host graph and candidate registry receive the full collected results before the model's view is limited to pages of 128 items and 32 KiB.
Paging does not discard candidates or mark completed collection incomplete.

## OpenGrep rules and citations

Every OpenGrep call or flow scan requires model-authored `rules: [...]` containing standard native OpenGrep rule objects.
Without rules, the lookup is incomplete and does not invoke OpenGrep.
Package, manifest, catalog, and service-only lookups can omit rules if they do not scan calls or flows.
The native parser validates patterns, language names, and rule fields, and retains supplied IDs without rewriting or filtering them to built-in names.
Use native `focus-metavariable` when a surrounding pattern needs a precise call range.
Captures such as `$CALLER`, `$ALIAS` and `$RECEIVER` can provide caller and alias context.
Set `metadata.evidence_kind: "unresolved_lead"` to record a native match as text to investigate instead of an execution edge.
Other metadata is opaque; the tool does not interpret `metadata.focus_metavariable`.

Exact custom-rule files are passed to the native engine even when their extensions are outside the default Go/Python/JavaScript/TypeScript discovery map.
Skipped native targets and parse errors leave coverage incomplete.
Graph/host provenance stores configurations, native IDs, and engine identity once; the model sees references and summaries.
Direct and batch cache identities include the serialized rule configuration and material native scan options.
A matched call is a syntactic candidate, not proof of execution or access.

Trace citations retain `source` and `lines` and add `matches` with the native `start`/`end` line, column (`col`), byte offset, and native rule and rule-execution references.
Grouped citations retain each distinct match. The grouped call includes `nativeRuleId` or `ruleExecutionId` only when all contributing steps agree on that field.
Static graph facts expose the same range as `match`.
These ranges are exact: a receiver-only focus is not widened to a whole call.

Caller followups identify the next operation but do not generate rules; supply new rules for each followup.
An automatic hop without rules is marked incomplete and does not silently scan for leaf patterns.

## Sampled observations

Ingest a saved observation receipt through the host method `session.recordObservations(observations, receiptId, recordPrefix)`.
`recordPrefix` defaults to `["observations"]`.
The method is not an MCP tool; the model queries observations through `query-graph`.

Each `TraceObservation` contains a native `id`, `kind: "sampled_stack"`, a JSON-compatible `scope` object, and root-first `TraceEntity` frames (caller before callee).
The normalized receipt container declares `frame_order: "root_first"`.
Producers supply frame scopes that identify the image, build, or other runtime context.
Sampled identities are separate from static source identities, and an unscoped sampled name is local to one witness.

Each receipt record becomes a separate witness.
Its graph query `id` is derived from the receipt and record position; `native_id` preserves the source observation's `id` and need not match it.
Use the graph `id` in the query's `witness` argument.
Its internal receipt selector is exactly `{receiptId, textBlock: 0, record: [...recordPrefix, index]}`.
Model-visible citations select only the observation's `id`, `kind`, and `scope` fields, specific `frames` entries, and the normalized container's `frame_order`.
The order selector is `["frame_order"]` by default, or `[...recordPrefix.slice(0, -1), "frame_order"]` for a nested observation array.
Citations never select the whole observation.
Native ordering metadata inside `scope` describes the original profile and does not override the normalized container's order.
Every witness summary explicitly reports `frame_order: "root_first"`.
Ordered frame IDs include repeated frames, preserving recursion.
Shared call edges retain separate witness membership and occurrence positions, so calls from different stacks never become one observed path.
Static candidate calls retain their existing meaning.

Query examples:

```json
{}
{"search": "decode"}
{"witness": "witness_<id>"}
{"node": "node_7", "witness": "witness_<id>"}
```

After ingestion, the summary lists bounded witness metadata and counts.
A witness query returns root-first frame IDs, scoped nodes, and position-indexed frame citations.
A node query lists its witnesses; selecting one also returns only that witness's adjacent observed calls with exact citations for both adjacent frames.
Sampling shows observed execution; an absent frame does not establish that code cannot run.

The ingestion summary reports `received`, `retained`, `already_recorded`, `omitted`, `witnesses_found`, and `observed_calls_found`.
The host retains whole witnesses within a 64 MiB graph budget, independently of the model-visible response limit, so successive collections do not increase model context.
Re-ingesting the same receipt record is idempotent.
Query replies retain at most 128 items per list and fit within 32 KiB.
`truncated`, omission counts, and `omitted_fields` identify omitted details; returned receipt selectors remain exact.
The original receipt remains the source for full evidence.
