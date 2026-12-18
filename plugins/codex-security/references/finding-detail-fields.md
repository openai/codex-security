# Rich Finding Detail Fields

For every reportable finding in `findings.json`, preserve the validated reasoning and the exact source snippets that prove it. The Codex Security workspace renders these fields directly; it does not recover missing analysis from `report.md` or read source files after the scan.

## Writing Rules

New drafts and imports use `codeEvidence`, `rootCause`, `attackPath.dataflow`, and `evidenceRefs`. Legacy aliases (`code_evidence`, `root_cause`, `dataFlow`, `data_flow`, and `evidence_refs`) are rejected on writes. Optional fields must match the current schema; invalid values are not silently repaired or removed. Historical sealed reports remain readable without changing their saved bytes.

- Lead the title and `summary` with the user action and product impact.
- Use `attackPath.summary` to briefly explain how to reproduce the issue.
- Explain how the code causes that product behavior in `rootCause.summary`. Use plain language and avoid repetition.
- Wrap RPC names, functions, types, fields, parameters, configuration keys, literal identifiers, and short expressions in single backticks. For example: `item/rename`, `itemId`, `title`, and `ItemStore.rename()`.
- In finding prose, write numeric ranges with an en dash (`3–5`) or the word “to” (`3 to 5`).
- Keep code out of prose. Put source snippets in `codeEvidence[].code`, then reference them from the section that explains why the snippet matters. The workspace consolidates those referenced snippets under **Root cause** so the violated invariant and its source proof stay together.
- Root cause must be a source-backed walkthrough, not a verdict paragraph. Start with the code where user-controlled data is declared, decoded, or read; follow each meaningful call, transformation, or state transition; then show the missing control, dangerous operation, and later consumer when it affects impact.
- Give each code-evidence item a stable `id`, a concise `label`, an exact source location, the smallest useful snippet, a `role`, and an `explanation`. Supported roles include `user_input`, `entrypoint`, `propagation`, `root_control`, `sink`, `outcome`, and `expected_control`.
- Write each `explanation` as connective reasoning: identify the attacker-controlled value at this step, say which callee or state receives it next, and explain why the shown lines preserve or violate the expected invariant.
- Order `rootCause.evidenceRefs` from user input to outcome. Put an `expected_control` comparison after the vulnerable call-stack refs; it is supporting context, not a step in the vulnerable stack. Omit incidental helpers that do not carry the value or enforce the relevant boundary.
- Do not use location-only filler such as "the root cause is tied to the broken control at path:line." The source table already records locations. Explain the violated invariant and show the code that violates it.
- Validation must connect attacker-controlled input, the missing or bypassed control, and the security-relevant state change or sink. Do not replace that proof with a list of file names and line numbers.
- Attack-path analysis must be concise. Record the realistic attacker boundary, the minimum trigger sequence, and the concrete outcome. Use code evidence for the important transitions instead of repeating the full validation narrative.
- Populate only evidence-backed fields. Omit unknown values instead of adding placeholders.

### Credential exposure

Identify the credential type, where it could be obtained, and who could obtain it. Use `credential-exposure` as the taxonomy category for a finding that includes credential material in its evidence. Keep the value out of titles and prose. Linear tickets include the finding text and its cited source evidence. State in `validation.limitations` when live validity is unchecked. Base severity on the access and impact supported by the evidence.

In `remediation`, tell the code owner how to close the disclosure. Replace a committed literal with the project's secret-store lookup, or stop a runtime leak, for example by removing a token from a public status response. A committed credential is exposed to source readers. If past runtime disclosure is unknown, ask the owner to check affected deployments and rotate any credentials they exposed. For a committed or otherwise disclosed credential, name the issuer when known and explain how to replace or revoke the credential, update consumers, confirm the old value is disabled, and review prior use.

## Concise Workspace Projection

The finding detail view is a decision-focused projection of the canonical finding, not a copy of the full `vulnerability-writeup` report. Preserve the parts of that report that a reviewer needs to understand and act on the issue:

- the validation method, direct observations, confidence rationale, and remaining uncertainty;
- dataflow source, meaningful transformations, dangerous sink, and concrete outcome;
- realistic attacker, entry point, access requirements, preconditions, and attacker outcome;
- severity rationale plus the specific evidence that would raise or lower the rating;
- the minimal remediation invariant (`remediation`, a single string), plus `remediationTests` and `preventiveControls`, each an array of short strings with one regression test or preventive control per entry.

Keep background exposition, alternate exploit research, full PoC instructions, representative command output, and long source walkthroughs in the detailed write-up. Do not copy them into canonical fields merely to make the workspace report longer. The workspace should stay self-contained enough to support triage while avoiding duplicated or speculative prose.

The workspace **Evidence** section is an artifact navigator, not another source-proof section. When `writeup.reportPath` is present, the workbench lists that verified scan-local report plus regular files below its sibling `poc/` directory. The bounded list visits shallower files first so nested fixtures leave space for sibling reproduction scripts. Each row opens the exact file in the editor through a host-mediated Codex navigation request. Do not place artifact paths in root-cause prose or add an unvalidated artifact list to the canonical finding merely for display.

## Structured Example

This fictional item service illustrates how several sections reference the same code evidence. Use source evidence from your scan when filling these fields.

```json
{
  "summary": "An authenticated caller can change another tenant's item title by supplying its item identifier. The write route never checks tenant ownership.",
  "codeEvidence": [
    {
      "id": "request-fields",
      "label": "Caller-controlled item fields",
      "path": "example_service/items.ts",
      "startLine": 1,
      "endLine": 2,
      "language": "typescript",
      "role": "user_input",
      "code": "const renameFields = (body: RenameRequest) =>\n  [body.itemId, body.title] as const;",
      "explanation": "The request body selects both the item and its replacement title."
    },
    {
      "id": "route-forward",
      "label": "Write route omits tenant ownership",
      "path": "example_service/items.ts",
      "startLine": 7,
      "endLine": 10,
      "language": "typescript",
      "role": "entrypoint",
      "code": "function renameItem(request: Request, store: ItemStore) {\n  const [id, title] = renameFields(request.body);\n  store.rename(id, title);\n}",
      "explanation": "The route passes the item identifier and title to the store without binding the authenticated tenant to that item."
    },
    {
      "id": "store-write",
      "label": "Store writes the selected item",
      "path": "example_service/items.ts",
      "startLine": 13,
      "endLine": 15,
      "language": "typescript",
      "role": "root_control",
      "code": "rename(id: string, title: string) {\n  this.items[id].title = title;\n}",
      "explanation": "The store updates the selected object without an ownership check. A caller can select another tenant's item."
    },
    {
      "id": "item-title",
      "label": "Later reads observe the replacement",
      "path": "example_service/items.ts",
      "startLine": 17,
      "endLine": 19,
      "language": "typescript",
      "role": "outcome",
      "code": "itemTitle(id: string) {\n  return this.items[id].title;\n}",
      "explanation": "Later reads return the title written through the unchecked update."
    },
    {
      "id": "read-owner-check",
      "label": "Read route checks tenant ownership",
      "path": "example_service/items.ts",
      "startLine": 21,
      "endLine": 25,
      "language": "typescript",
      "role": "expected_control",
      "code": "function readItem(request: Request, store: ItemStore, id: string) {\n  const item = store.items[id];\n  if (item.tenantId !== request.tenantId) throw new Error(\"Item belongs to another tenant\");\n  return item;\n}",
      "explanation": "The read route compares the stored owner with the authenticated tenant. The write route needs the same invariant."
    }
  ],
  "rootCause": {
    "summary": "The read route enforces tenant ownership, but the rename route forwards caller-selected fields to a store operation that writes the item without that check.",
    "evidenceRefs": [
      "request-fields",
      "route-forward",
      "store-write",
      "item-title",
      "read-owner-check"
    ]
  },
  "validation": {
    "method": "static source trace",
    "summary": "The request supplies the item identifier. Neither the route nor the store checks its owner before replacing the title.",
    "evidenceRefs": [
      "request-fields",
      "route-forward",
      "store-write"
    ],
    "assertions": [
      "The write route does not compare the authenticated tenant with the item owner.",
      "The store updates the caller-selected item."
    ],
    "limitations": [
      "The trace covers the route and store. Runtime middleware was outside the review."
    ]
  },
  "attackPath": {
    "summary": "An authenticated caller submits `item/rename` with another tenant's item identifier and a replacement title.",
    "dataflow": {
      "summary": "request body -> renameFields() -> renameItem() -> ItemStore.rename() -> itemTitle()",
      "source": "caller-selected item identifier and title",
      "sink": "the selected item's title",
      "outcome": "the other tenant's item title changes",
      "evidenceRefs": [
        "request-fields",
        "route-forward",
        "store-write",
        "item-title"
      ]
    },
    "reachability": {
      "summary": "The caller needs access to the authenticated rename route and an item identifier belonging to another tenant.",
      "attacker": "authenticated caller",
      "entrypoint": "item/rename",
      "outcome": "another tenant's item title changes"
    },
    "evidenceRefs": [
      "route-forward",
      "store-write",
      "item-title"
    ],
    "impact": {
      "level": "medium",
      "why": "The caller can alter another tenant's title. The store operation changes only that field."
    },
    "likelihood": {
      "level": "medium",
      "why": "The route accepts an item identifier from the caller."
    },
    "limitations": [
      "The trace does not establish how easily callers can learn another tenant's item identifier."
    ]
  },
  "remediation": "Check the selected item's tenant against the authenticated tenant before writing it. Reuse the same ownership check on read and write routes.",
  "remediationTests": [
    "Reject a rename when the selected item belongs to another tenant.",
    "Allow an owner to rename its own item."
  ],
  "preventiveControls": [
    "Keep the tenant ownership invariant in a shared item-access operation."
  ]
}
```

Historical sealed reports may contain `rootCause.code` and `rootCause.language`; readers preserve those snippets. New writes reject these duplicate snippet fields. Use the shared `codeEvidence` catalog and order `rootCause.evidenceRefs` from input to outcome so the same source supports Root Cause, Validation, and Attack-path analysis.
