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
  const reachability = "Any signed-in caller.";
  const summaries = (summary?: string) =>
    findingSection(1, {
      ...base,
      attackPath: { summary: reproduction, reachability: { summary } },
    }).filter((line: string) => line === reproduction || line === reachability);
  assert.deepEqual(summaries(reachability), [reproduction, reachability]);
  assert.deepEqual(summaries(), [reproduction]);
  assert.deepEqual(summaries(` ${reproduction} `), [reproduction]);
});

test("grouped findings link each instance and preserve evidence and source remedies", () => {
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
      },
    },
    {
      ...base,
      provenance,
      title: "Broken control | [R; second]",
      summary: "Linked detail only",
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
  assert.equal(usesDeepPresentation("scoped_path", findings), true);
  assert.equal(usesDeepPresentation("repository", findings), false);
  assert.deepEqual(deepFindingRows(findings), [
    "| Broken control \\| | [R; first](#finding-1)<br>[R; second](#finding-2) | high | medium | R; first: inline below<br>[Open R; second](findings/report/report.md) |",
    "| Broken control \\| | [R](#finding-3) | high | medium | R: inline below |",
    "| Broken control \\| \\[R; first\\] | [older](#finding-4) | high | medium | older: inline below |",
  ]);
  const [inline, linked, direct, fallback] = findings.map((f, i) =>
    findingSection(i + 1, f, writeupReportPath(f)).join("\n"),
  );
  for (const [i, text] of [inline, linked, direct, fallback].entries())
    assert.ok(text.includes(`id="finding-${i + 1}"`));
  assert.ok(linked.includes("### [2] Broken control | \\[R; second\\]"));
  assert.ok(!linked.includes("Linked detail only"));
  for (const row of [
    "| Severity | high |",
    "| Confidence | medium |",
    "| Category | Injection |",
    "| CWE | CWE-20 |",
  ])
    assert.ok(inline.includes(row), row);
  assert.ok(inline.includes("src/path\\|x.py:42-43"));
  assert.ok(inline.includes("\n\\---\n"));
  function section(text: string, label: string) {
    const body = text.split("#### " + label + "\n")[1]?.split("\n#### ")[0];
    assert.ok(body, label);
    return body;
  }
  assert.ok(section(inline, "Severity").includes("**High**"));
  const cause = section(inline, "Root Cause");
  assert.ok(cause.includes("Root cause"));
  assert.ok(
    cause.includes(
      "**Broken control** — `src/path|x.py:42-43`\n\n```\nbroken\n```",
    ),
  );
  const validation = section(inline, "Validation");
  assert.ok(validation.includes("runtime"));
  assert.ok(validation.includes("**Status:** confirmed"));
  assert.ok(validation.includes("- \\##"));
  const flow = section(inline, "Dataflow");
  for (const detail of ["data flow", "read source", "untrusted", "output"])
    assert.ok(flow.includes(detail), detail);
  assert.match(flow, /Transformations:\n- a\n- b(?:\n\n|$)/);
  for (const body of [cause, validation, flow])
    assert.ok(
      body.includes('**Code evidence 1** — `"a,b":4`\n\n`````\na````b\n`````'),
    );
  assert.doesNotMatch(inline, /ignored duplicate|unsafe`|wrong/);
  const reach = section(inline, "Reachability");
  assert.ok(reach.includes("**Entry point:** route"));
  assert.match(reach, /Preconditions:\n- same\n- other(?:\n\n|$)/);
  assert.ok(
    reach.includes("**Code evidence 1** — `` `loc` ``\n\n```c++\ninline\n```"),
  );

  for (const label of [
    "Summary",
    "Validation",
    "Dataflow",
    "Reachability",
    "Severity",
  ])
    assert.ok(
      section(linked, label).includes("](findings/report/report.md)"),
      label,
    );
  for (const text of [inline, linked]) {
    const fix = section(text, "Remediation");
    assert.ok(fix.includes(base.remediation));
    assert.deepEqual(
      fix.split("\n").filter((line) => line.startsWith("Source ")),
      ["Source worker:0: Alternative", "Source finding: Historical"],
    );
    assert.match(fix, /Tests:\n- A\n- B(?:\n\n|$)/);
    assert.ok(fix.includes("Preventive controls:\n- Check the source."));
  }
  assert.equal(section(direct, "Root Cause").trim(), "direct");
  assert.doesNotMatch(fallback, /#### Root Cause/);
  assert.ok(section(fallback, "Validation").includes("Direct evidence"));
  assert.ok(section(fallback, "Dataflow").includes("src/path|x.py:42-43"));
});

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
