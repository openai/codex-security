import assert from "node:assert/strict";
import { test } from "node:test";
import { importSource } from "./import-module.ts";

const {
  findingSection,
  deepFindingRows,
  writeupReportPath,
  usesDeepPresentation,
} = await importSource("src/report-findings.ts");
const { leadEvidence } = await importSource("src/report-leads.ts");

const base = {
  occurrenceId: "occurrence",
  title: "Broken control | [R; first]",
  summary: "---",
  severity: { level: "high" },
  confidence: { level: "medium", rationale: "Direct evidence" },
  taxonomy: { category: "Injection", cwe: ["CWE-20"] },
  locations: [
    { path: "src/path|x.py", startLine: 42, endLine: 43, role: "root_control" },
  ],
  remediation: "Use the trusted source.",
  remediationTests: ["A", "A"],
  extensions: { reportId: "R", candidateId: "candidate" },
};

test("shared chains keep each finding's CVE labels without rendering the details again", () => {
  const first = { report: "report.sarif", run: 0, result: 1, ruleId: "entry" };
  const second = { ...first, result: 2, ruleId: "cve-2099-1234" };
  let fixReads = 0;
  const findings = [undefined, [], ["a|b", "c<d"]].map((cveIds, i) => ({
    ...base,
    ruleId: String(i),
    provenance: {
      lead: {
        ...first,
        chain: [second],
        affectedControl: "shared",
        cveIds,
        get remediation() {
          fixReads++;
          return "Repair the shared control.";
        },
      },
    },
  }));
  const overview = leadEvidence(findings);
  assert.ok(overview.includes("**Fix**  Repair the shared control."));
  assert.ok(
    overview.includes(
      "Linked CVEs  **CVE-2099-1234** ([#1](#finding-1), [#2](#finding-2), [#3](#finding-3))",
    ),
  );

  fixReads = 0;
  const labels = findings.map((finding, i) =>
    findingSection(i + 1, finding).filter((line: string) =>
      line.startsWith("| Linked CVEs |"),
    ),
  );
  assert.deepEqual(labels, [
    ["| Linked CVEs | CVE-2099-1234 · [How they link](#attack-chains) |"],
    ["| Linked CVEs | None · [How they link](#attack-chains) |"],
    ["| Linked CVEs | a\\|b → c\\<d · [How they link](#attack-chains) |"],
  ]);
  assert.equal(fixReads, 0);
});

test("a finding shows its reproduction and reachability summaries once each", () => {
  const reproduction = "Rename an item of another tenant.";
  const report = (summary?: string): string =>
    findingSection(1, {
      ...base,
      attackPath: { summary: reproduction, reachability: { summary } },
    }).join("\n");
  const both = report("Any signed-in caller.");
  assert.ok(
    both.includes(
      `#### Reproduction summary\n\n${reproduction}\n\n#### Dataflow`,
    ),
  );
  assert.ok(both.includes("#### Reachability\n\nAny signed-in caller."));
  for (const same of [undefined, reproduction])
    assert.equal(report(same).split(reproduction).length, 2);
});

test("inline, linked and grouped report findings match the report fixtures", () => {
  const provenance = {
    sourceFindings: [
      {
        id: "worker:0",
        finding: { remediation: "Alternative", remediationTests: ["A", "B"] },
      },
    ],
    previousFindings: [
      { remediation: "Historical", preventiveControls: ["Check the source."] },
    ],
  };
  const findings = [
    {
      ...base,
      provenance,
      code_evidence: [
        {
          id: "ref",
          code: "a````b",
          language: "unsafe`",
          location: { path: "a,b", startLine: 4 },
          startLine: 2,
        },
        { id: "ref", code: "ignored duplicate" },
      ],
      rootCause: { summary: " ", code: "broken", evidenceRefs: ["ref"] },
      root_cause: {
        summary: "Root cause",
        code: "other",
        language: "wrong",
        evidence_refs: ["ref"],
      },
      validation: {
        status: "confirmed",
        result: "demonstrated",
        method: "runtime",
        assertions: ["##"],
        evidenceRefs: ["ref"],
      },
      attackPath: {
        steps: ["read source"],
        preconditions: ["same"],
        dataflow: {
          source: "untrusted",
          transformations: ["a"],
          evidence_refs: ["ref"],
        },
        data_flow: {
          transformations: ["a", "b"],
          summary: "data flow",
          sink: "output",
        },
        reachability: {
          entrypoint: "route",
          preconditions: ["same", "other"],
          codeEvidence: [
            { code: "inline", location: "`loc`", language: "c++" },
          ],
        },
        impact: { level: "high", why: "data exposed" },
        likelihood: "ordinary call",
      },
    },
    {
      ...base,
      provenance,
      title: "Broken control | [R; second]",
      writeup: { reportPath: "findings/report/report.md" },
    },
    { ...base, rootCause: "direct", provenance: { workerId: "different" } },
    {
      ...base,
      identity: { instance: "older" },
      extensions: undefined,
      provenance: { source: "review" },
    },
  ];
  const rows = deepFindingRows(findings);
  const modes = ["deep_repository", "scoped_path", "repository"];
  const sections = findings.map((f, i) =>
    findingSection(i + 1, f, writeupReportPath(f)),
  );
  assert.equal(rows.length, 3);
  assert.deepEqual(
    [
      rows,
      sections,
      modes.map((mode) => [mode, usesDeepPresentation(mode, findings)]),
    ],
    expectedReport(),
  );
});

function expectedReport() {
  const rows = [
    "| Broken control \\| | [R; first](#finding-1)<br>[R; second](#finding-2) | high | medium | R; first: inline below<br>[Open R; second](findings/report/report.md) |",
    "| Broken control \\| | [R](#finding-3) | high | medium | R: inline below |",
    "| Broken control \\| \\[R; first\\] | [older](#finding-4) | high | medium | older: inline below |",
  ];
  const fields = [
    "| Field | Value |",
    "| --- | --- |",
    "| Severity | high |",
    "| Confidence | medium |",
    "| Confidence rationale | Direct evidence |",
    "| Category | Injection |",
    "| CWE | CWE-20 |",
    "| Affected lines | src/path\\|x.py:42-43 |",
  ].join("\n");
  const evidence = ['**Code evidence 1** — `"a,b":4`', "`````\na````b\n`````"];
  const reachability = [
    "#### Reachability",
    "Reachability was not recorded beyond the canonical finding summary and affected locations.",
  ];
  const severity = [
    "#### Severity",
    "**High** — The scan assigned high severity; no separate canonical severity rationale was recorded.",
    "Additional runtime or deployment evidence could raise or lower this severity.",
  ];
  const remediation = ["#### Remediation", "Use the trusted source."];
  const combinedRemediation = [
    ...remediation,
    "Source worker:0: Alternative",
    "Source finding: Historical",
    "Tests:\n- A\n- B",
    "Preventive controls:\n- Check the source.",
  ];
  const writeup =
    "See the [detailed technical write-up](findings/report/report.md).";
  const fallback = [
    "#### Validation",
    "Direct evidence Validation details were not recorded separately.",
    "#### Dataflow",
    "The canonical finding records the affected path at src/path|x.py:42-43, but no expanded source-to-sink narrative was recorded.",
    ...reachability,
    ...severity,
    ...remediation,
    "Tests:\n- A",
  ];

  // Preserve every line, including the blank line between Markdown blocks.
  const lines = (...blocks: string[]) => blocks.join("\n\n").split("\n");
  const sections = [
    lines(
      '<a id="finding-1"></a>',
      "### [1] Broken control | \\[R; first\\]",
      fields,
      "#### Summary",
      "\\---",
      "#### Root Cause",
      "Root cause",
      ...evidence,
      "**Broken control** — `src/path|x.py:42-43`",
      "```\nbroken\n```",
      "#### Validation",
      "Validation outcomes are recorded below.",
      "Validation method: runtime",
      "- **Status:** confirmed\n- **Result:** demonstrated",
      ...evidence,
      "Assertions:\n- \\##",
      "#### Dataflow",
      "data flow",
      "Attack steps:\n- read source",
      "- **Source:** untrusted",
      "- **Sink:** output",
      "Transformations:\n- a\n- b",
      ...evidence,
      ...reachability,
      "- **Entry point:** route",
      "Preconditions:\n- same\n- other",
      "**Code evidence 1** — `` `loc` ``",
      "```c++\ninline\n```",
      ...severity,
      "Impact assessment:\n- **Level:** high\n- **Why:** data exposed",
      "**Likelihood assessment:** ordinary call",
      ...combinedRemediation,
    ),
    lines(
      '<a id="finding-2"></a>',
      "### [2] Broken control | \\[R; second\\]",
      fields,
      "#### Summary",
      writeup,
      "#### Validation",
      writeup,
      "#### Dataflow",
      writeup,
      "#### Reachability",
      writeup,
      "#### Severity",
      writeup,
      ...combinedRemediation,
    ),
    lines(
      '<a id="finding-3"></a>',
      "### [3] Broken control | \\[R; first\\]",
      fields,
      "#### Summary",
      "\\---",
      "#### Root Cause",
      "direct",
      ...fallback,
    ),
    lines(
      '<a id="finding-4"></a>',
      "### [4] Broken control | \\[R; first\\]",
      fields,
      "#### Summary",
      "\\---",
      ...fallback,
    ),
  ];
  const modes = [
    ["deep_repository", true],
    ["scoped_path", true],
    ["repository", false],
  ];
  return [rows, sections, modes];
}

test("report links must name the finding's own Markdown write-up", () => {
  for (const reportPath of [
    "../escape",
    "findings/a/b.md",
    "findings/a/a.md#extra",
    "findings/a/a.md\n",
  ])
    assert.throws(
      () => writeupReportPath({ writeup: { reportPath } }),
      /invalid reportPath/,
    );
});

test("a scoped Standard finding with only a provenance candidate keeps the standard table", () => {
  const standard = {
    ...base,
    extensions: undefined,
    provenance: { source: "local_plugin", candidateId: "candidate" },
  };
  assert.equal(usesDeepPresentation("scoped_path", [standard]), false);
  assert.equal(usesDeepPresentation("deep_repository", [standard]), true);
});
