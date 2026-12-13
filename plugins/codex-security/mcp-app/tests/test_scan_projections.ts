import assert from "node:assert/strict";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { finding, scanId } from "./scan-draft-fixture.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

const { scanReport } = await importSource("src/scan-report.ts");
const { findingsSarif } = await importSource("src/findings-sarif.ts");
const { sarifSourceHashes } = await importSource("src/sarif-source.ts");

const scope = {
  includePaths: ["src/"],
  excludePaths: [],
  summary: "## Injected scope\n- nested item",
};
const target = {
  kind: "git_revision",
  displayName: "example/repo",
  revision: "a".repeat(40),
  remote: "https://example.test/repo",
};
const threatModel = { summary: "# Queue boundaries\n\nThreat details" };
const scan = {
  id: scanId,
  target,
  scope,
  status: "completed",
  producer: { version: "1.0" },
  threatModel,
};
const coverage = {
  mode: "repository",
  inventoryStrategy: "repository",
  ...scope,
  surfaces: [],
  explicitExclusions: [],
  deferred: [],
};
const issue = {
  ...finding("example", "src/request.ts"),
  occurrenceId: "occ_1",
  findingId: "csf_1",
  fingerprints: { primary: "source" },
};
type Fields = Record<string, unknown>;
function report(
  fields: Fields,
  context: Fields = {},
  review: Fields = {},
): string {
  return scanReport(
    { scan: { ...scan, ...context } },
    { findings: [{ ...issue, ...fields }] },
    { ...coverage, ...review },
  ).toString("utf8");
}

test("reports keep structured content inside its section and preserve authored Markdown", () => {
  const text = report({
    title: "Parser | boundary\n## Injected finding heading",
    summary: "```\ncode fence\n```",
    confidence: { level: "high", rationale: "Direct | trace." },
    remediation: "## Injected remediation\n- unsafe instruction",
    validation: {
      status: "validated",
      disposition: "reported",
      result: "Write confirmed",
    },
    attackPath: {
      impact: { level: "low", rationale: "File write", why: "Uncontained" },
      likelihood: "Reachable by uploaders",
      dataflow: {
        source: "Entry name",
        sink: "Destination",
        outcome: "Overwrite",
      },
      reachability: { source: "Upload", sink: "Write" },
    },
  });
  assert.doesNotMatch(text, /\n(?:## Injected|# Queue boundaries|```)/);
  for (const expected of [
    "Text: ## Injected scope - nested item",
    "Text: # Queue boundaries Threat details",
    "Parser \\| boundary ## Injected finding heading",
    "| Confidence rationale | Direct \\| trace. |",
    "Text: ## Injected remediation - unsafe instruction",
  ])
    assert.ok(text.includes(expected), expected);
  for (const [name, details] of Object.entries({
    Validation: [
      "**Status:** validated",
      "**Disposition:** reported",
      "**Result:** Write confirmed",
    ],
    Dataflow: [
      "**Source:** Entry name",
      "**Sink:** Destination",
      "**Outcome:** Overwrite",
    ],
    Reachability: ["**Source:** Upload", "**Sink:** Write"],
    Severity: [
      "Impact assessment:",
      "**Level:** low",
      "**Why:** Uncontained",
      "Reachable by uploaders",
    ],
  })) {
    const section = text.split("#### " + name + "\n")[1]?.split("\n#### ")[0];
    for (const expected of details)
      assert.ok(section?.includes(expected), expected);
  }
  for (const escaped of [
    "\\#",
    "\\######",
    "\\+",
    "\\-",
    "1\\.",
    "999999999\\)",
    "\\--",
    "\\-- -",
  ]) {
    const marker = escaped.replaceAll("\\", "");
    const result = report({
      summary: marker,
      remediation: marker,
      remediationTests: [marker, "--flag"],
    });
    assert.ok(result.includes("\n- " + escaped + "\n- --flag\n"), escaped);
  }
});

test("reports preserve whitespace in evidence and large finding sections", () => {
  const code = " ".repeat(40_000) + "write(value)";
  const text = report({
    rootCause: { summary: "Unchecked write", evidenceRefs: ["write"] },
    codeEvidence: [
      {
        id: "write",
        label: "Write",
        path: "src/request.ts",
        startLine: 1,
        code,
        explanation: "Writes the value.",
      },
    ],
    preventiveControls: Array.from({ length: 130_000 }, (_, i) => String(i)),
  });
  assert.ok(text.includes("\n" + code + "\n"));
  assert.ok(text.endsWith("\n- 129998\n- 129999\n"));
});

test("only distinct worker threat models link to their saved review record", () => {
  for (const external of [true, false])
    for (const distinct of [false, true]) {
      const reviews = [
        { workerId: "same", threatModel: structuredClone(threatModel) },
        { workerId: "absent" },
        ...(distinct
          ? [{ workerId: "other", threatModel: { summary: "Job state" } }]
          : []),
      ];
      const text = external
        ? report({}, { coverageRef: "coverage.json" }, { reviews })
        : report({}, { reviewState: { reviews } });
      const where = external
        ? "[coverage record](coverage.json)"
        : "[scan manifest](scan-manifest.json)";
      assert.equal(text.includes(where), distinct);
    }
});

test("informational and interrupted reports distinguish omitted findings from incomplete work", () => {
  const info = report({ severity: { level: "informational" } });
  assert.match(info, /omits details for 1 informational finding/);
  assert.doesNotMatch(info, new RegExp(issue.title));
  const interrupted = report({}, { status: "interrupted" });
  assert.match(interrupted, /The scan stopped early/);
  assert.match(interrupted, new RegExp(issue.title));
});

async function run(
  fields: Fields = {},
  context: Fields = {},
  mode = "repository",
  deferredReasons: string[] = [],
) {
  const output = await findingsSarif({
    contract: {
      manifest: { scan: { ...scan, ...context } },
      findings: { findings: [{ ...issue, ...fields }] },
      mode,
    },
    deferredReasons,
  });
  return JSON.parse(output).runs[0];
}

test("SARIF normalizes CWE tags without coercing digits or changing the recorded spelling", async () => {
  const digits = "9".repeat(5000);
  const cwe = [
    "CWE-1",
    "cWe-022",
    "CWE-00022",
    "CWE-0",
    "CWE--50",
    " CWE-52",
    "CWE-５４",
    "CWE-" + "0".repeat(5000) + "22",
    "CWE-" + digits,
  ];
  const result = await run({ taxonomy: { category: "path-traversal", cwe } });
  const rule = result.tool.driver.rules[0];
  assert.deepEqual(rule.properties.tags, [
    "external/cwe/cwe-001",
    "external/cwe/cwe-022",
    "external/cwe/cwe-" + digits,
    "path-traversal",
    "security",
  ]);
  assert.ok(result.results[0].message.text.includes(cwe.join(", ")));
  assert.ok(rule.fullDescription.text.includes([...cwe].sort().join(", ")));
  for (const [level, expected] of Object.entries({
    informational: undefined,
    low: "2",
    medium: "5",
    high: "8",
    critical: "9.5",
  }))
    assert.equal(
      (await run({ severity: { level } })).tool.driver.rules[0].properties[
        "security-severity"
      ],
      expected,
    );
});

test("SARIF tracks stable fingerprints and only publishes immutable revisions", async () => {
  const initial = await run();
  assert.equal(initial.invocations, undefined);
  assert.equal(initial.versionControlProvenance[0].revisionId, target.revision);
  for (const mode of ["branch_diff", "commit", "working_tree"]) {
    const result = await run(
      { summary: "Updated details" },
      { target: { ...target, kind: "git_diff", headRevision: "b".repeat(40) } },
      mode,
    );
    assert.deepEqual(
      result.results[0].partialFingerprints,
      initial.results[0].partialFingerprints,
    );
    assert.equal(
      result.versionControlProvenance?.[0].revisionId,
      mode === "working_tree" ? undefined : "b".repeat(40),
    );
  }
  const [invocation] = (
    await run(
      {},
      { status: "interrupted", warnings: ["Late", "Review", "Late"] },
      "repository",
      ["Review", "Review"],
    )
  ).invocations;
  assert.equal(invocation.executionSuccessful, false);
  assert.deepEqual(
    invocation.toolExecutionNotifications.map(
      (n: { message: { text: string } }) => n.message.text,
    ),
    ["Review", "Review", "Late"],
  );
});

test("SARIF line hashes tolerate invalid UTF-8 and skip missing files, directories and links", async (t) => {
  const temporary = createTemporaryDirectories(true);
  t.after(() => temporary.cleanup());
  const root = await temporary.create("sarif-source-");
  const source = join(root, "src");
  await mkdir(source);
  await writeFile(join(source, "control.ts"), "root control\n");
  await writeFile(join(source, "legacy.ts"), Buffer.from([0xff, 0x0a]));
  const paths = ["src/control.ts", "src/legacy.ts", "missing.ts", "src"];
  if (process.platform !== "win32") {
    await symlink(join(source, "control.ts"), join(root, "alias.ts"));
    paths.push("alias.ts");
  }
  const locations = paths.map((path) => ({ path, startLine: 1 }));
  const hashes = await sarifSourceHashes(Buffer.from(root), locations);
  assert.equal(hashes.get(locations[0]), "41499a4b14756ba2:1");
  assert.ok(hashes.has(locations[1]));
  assert.equal(hashes.size, 2);
});
