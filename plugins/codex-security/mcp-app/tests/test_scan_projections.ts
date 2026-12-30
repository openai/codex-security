import assert from "node:assert/strict";
import { hash } from "node:crypto";
import fs from "node:fs";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import {
  importPluginSource,
  importSource,
  syncBuiltinMocks,
} from "./import-module.ts";
import { finding, scanId } from "./scan-draft-fixture.ts";
import { readJson } from "./support/json.ts";
import { testDirectories } from "./support/temporary-directories.ts";

const { scanReport } = await importSource("src/scan-report.ts");
const { renderFindingsHtml } = await importSource("src/findings-html.ts");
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

test("scoped Deep reports group worker instances without child extensions", () => {
  const findings = [0, 1].map((index) => ({
    ...issue,
    occurrenceId: `occ_${index}`,
    identity: { ...issue.identity, instance: String(index) },
    provenance: {
      ...issue.provenance,
      candidateId: "shared",
      sourceFindingIds: [`worker:${index}`],
    },
  }));
  const text = scanReport(
    { scan },
    { findings },
    { ...coverage, mode: "scoped_path" },
  ).toString();
  assert.ok(text.includes("| Reportable DSS findings | 1 |"));
  assert.ok(text.includes("| Report instances | 2 |"));
});

test("retained worker findings without candidate IDs stay distinct", () => {
  const findings = ["first", "second"].map((anchor) => ({
    ...issue,
    occurrenceId: `occ_${anchor}`,
    findingId: `csf_${anchor}`,
    identity: { anchor, instance: "primary" },
    provenance: { ...issue.provenance, workerId: "worker" },
  }));
  const text = scanReport(
    { scan: { ...scan, status: "interrupted" } },
    { findings },
    { ...coverage, mode: "scoped_path" },
  ).toString();
  assert.ok(text.includes("| Reportable DSS findings | 2 |"));
  assert.ok(text.includes("| Report instances | 2 |"));
});

test("reports prefer nonblank authored Markdown to legacy structured fields", () => {
  const authored = "# Authored\r\n\r\n    exact  spacing";
  const render = (content: string) =>
    report(
      {},
      { threatModel: { ...threatModel, format: "markdown", content } },
    );
  assert.ok(render(authored).includes(authored));
  assert.ok(render("\u0085").includes("\n\u0085\n"));
  assert.ok(
    render("\ufeff").includes("Text: # Queue boundaries Threat details"),
  );
});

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

test("reports trim whitespace only at the end of the last section", () => {
  const findings = [
    { ...issue, remediation: "First ☃\uFEFF" },
    { ...issue, occurrenceId: "occ_2", remediation: "Second 😀\uFEFF" },
  ];
  const text = scanReport({ scan }, { findings }, coverage).toString("utf8");
  assert.ok(text.includes('First ☃\uFEFF\n\n<a id="finding-2"></a>'));
  assert.ok(text.endsWith("Second 😀\n"));

  const withCoverage = scanReport(
    { scan },
    { findings },
    { ...coverage, openQuestions: [{ question: "Who owns this?\uFEFF" }] },
  ).toString("utf8");
  assert.ok(withCoverage.includes("Second 😀\uFEFF\n\n## Open Questions"));
  assert.ok(withCoverage.endsWith("- Who owns this?\n"));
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

test("offline HTML preserves each finding and renders untrusted content as text", () => {
  const injection = '</title><script>alert("x")</script>';
  const first = {
    ...issue,
    title: "Check a & b",
    remediation: injection,
    locations: [
      { path: "other.ts", startLine: 2 },
      { path: "src/<root>.ts", startLine: 1, endLine: 3, role: "root_control" },
    ],
  };
  const info = {
    ...issue,
    severity: { level: "informational" },
    title: "Trace",
    occurrenceId: "occ_2",
  };
  const html = renderFindingsHtml(
    {
      ...scan,
      completedAt: "2026-01-01T00:00:00Z",
      target: { ...target, displayName: injection },
    },
    [info, first],
    coverage,
    0,
  ).toString();
  assert.match(html, /^<!DOCTYPE html>/);
  assert.doesNotMatch(html, /<script|<root>|<link|<img/iu);
  assert.ok(html.includes("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"));
  assert.match(
    html,
    /Check a &amp; b.*src\/&lt;root&gt;\.ts:1-3.*other\.ts:2.*csf_1.*occ_1.*informational.*Trace.*occ_2/s,
  );
});

test("an interrupted HTML report preserves deferred IDs and deduplicates general warnings", () => {
  const warning = "Unable to review source.";
  const deferred = ["parser<1>", "parser&2"].map((id) => ({
    id,
    paths: ["src/a&b.ts"],
    reason: "Review pending.",
  }));
  const html = renderFindingsHtml(
    {
      ...scan,
      completedAt: "2026-01-01T00:00:00Z",
      status: "interrupted",
      scope: { ...scope, limitations: [warning] },
      warnings: [warning],
      coverageRef: "coverage.json",
    },
    [],
    { ...coverage, deferred },
    deferred.length,
  ).toString();
  assert.match(html, /No vulnerability conclusion can be drawn/);
  assert.equal(html.split(warning).length - 1, 1);
  assert.match(html, /parser&lt;1&gt;.*parser&amp;2/s);
  assert.equal(html.match(/src\/a&amp;b\.ts: Review pending\./g)?.length, 2);
});

async function run(
  fields: Fields | Fields[] = {},
  context: Fields = {},
  mode = "repository",
  deferredReasons: string[] = [],
) {
  const rows = Array.isArray(fields) ? fields : [fields];
  const output = await findingsSarif({
    contract: {
      manifest: { scan: { ...scan, ...context } },
      findings: { findings: rows.map((row) => ({ ...issue, ...row })) },
      mode,
    },
    coverage: { deferred: deferredReasons.map((reason) => ({ reason })) },
  });
  return JSON.parse(output).runs[0];
}

test("SARIF omits the generated CSV rule from source metadata", async () => {
  const csv = await run({
    ruleId: "import.csv",
    provenance: { source: "csv_import" },
    extensions: { import: { sourceRuleId: "import.csv" } },
  });
  assert.equal(csv.results[0].properties.sourceRuleId, undefined);
});

test("SARIF keeps each source rule with its occurrence when JSON imports share a stored rule", async () => {
  const sourceRules: Record<string, string> = {
    occ_1: "vendor/path",
    occ_2: "vendor/query",
    occ_3: "vendor/path",
    occ_4: "vendor/redirect",
  };
  const rows = Object.keys(sourceRules).map((occurrenceId) => ({
    occurrenceId,
    findingId: `finding_${occurrenceId}`,
    fingerprints: { primary: `fingerprint_${occurrenceId}` },
    ruleId: "import.json",
    provenance: { source: "json_import" },
  }));
  for (const input of [rows.slice(0, 1), rows, rows.toReversed()]) {
    const control = await run(rows.slice(0, input.length));
    const output = await run(
      input.map((row) => ({
        ...row,
        extensions: { import: { sourceRuleId: sourceRules[row.occurrenceId] } },
      })),
    );
    assert.equal(output.tool.driver.rules[0].id, "import.json");
    assert.equal(output.results.length, input.length);
    for (const [index, { properties }] of output.results.entries()) {
      const { occurrenceId } = rows[index];
      assert.equal(properties.occurrenceId, occurrenceId);
      assert.equal(properties.sourceRuleId, sourceRules[occurrenceId]);
      delete properties.sourceRuleId;
    }
    assert.deepEqual(output, control);
  }
});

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

test("SARIF keeps original evidence while only JSON export retains the sealed bytes", async (t) => {
  const { loadSealedContract } = await importPluginSource(
    "src/sealed-contract.ts",
  );
  const temporary = testDirectories(t);
  const root = await temporary.create("sealed-legacy-");
  const fixture = join(import.meta.dirname, "../../examples/completed-scan");
  const manifest = await readJson(fixture, "scan-manifest.json");
  const findings = await readJson(fixture, "findings.json");
  const [row] = findings.findings;
  row.code_evidence = [
    { id: "legacy", path: "earlier.ts", startLine: 9 },
    { id: "decimal", path: "decimal.ts", startLine: 10 },
  ];
  row.validation = { limitations: "One", method: 7 };
  row.root_cause = { summary: "", evidence_refs: "unknown" };
  row.attackPath = { dataflow: { summary: "", transformations: "First" } };
  // Historical evidence needs an integer token, even if a float has the same value.
  const bytes = Buffer.from(
    JSON.stringify(findings).replace('"startLine":10', '"startLine":1e1') +
      "\n",
  );
  const digest = hash("sha256", bytes);
  manifest.scan.artifacts.find(
    (item: { path: string }) => item.path === "findings.json",
  ).sha256 = digest;
  await writeFile(join(root, "scan-manifest.json"), JSON.stringify(manifest));
  await writeFile(join(root, "findings.json"), bytes);
  const read = (findingsFormat: string) =>
    loadSealedContract(root, { profile: "findings-export", findingsFormat });
  const sarif = await read("sarif");
  assert.deepEqual(sarif.contract.findings, findings);
  assert.equal(sarif.fileDigests.get("findings.json"), digest);
  assert.equal(sarif.findingsBytes, undefined);
  const { exportScanArtifact } = await importPluginSource(
    "src/artifact-export.ts",
  );
  const { contents } = await exportScanArtifact({
    scanDir: root,
    format: "sarif",
    output: "-",
  });
  const [result] = JSON.parse(contents.toString()).runs[0].results;
  assert.equal(result.locations.length, 2);
  assert.equal(
    result.locations[1].physicalLocation.artifactLocation.uri,
    "earlier.ts",
  );
  const json = await read("json");
  assert.deepEqual(json.findingsBytes, bytes);
  const [normalized] = json.contract.findings.findings;
  assert.deepEqual(normalized.code_evidence, []);
  assert.deepEqual(normalized.root_cause, { evidence_refs: [] });
  assert.deepEqual(normalized.validation, { limitations: ["One"] });
  assert.deepEqual(normalized.attackPath.dataflow, {
    transformations: ["First"],
  });
});

test("SARIF line hashes tolerate invalid UTF-8 and skip missing files, directories and links", async (t) => {
  const root = await testDirectories(t).create("sarif-source-");
  const source = join(root, "src");
  await mkdir(source);
  await writeFile(join(source, "control.ts"), "root control\n");
  await writeFile(join(source, "legacy.ts"), Buffer.from([0xff, 0x0a]));
  await writeFile(join(source, ".git"), "gitdir: ../private\n");
  await symlink(join(source, "control.ts"), join(root, "alias.ts"), "file");
  const paths = [
    "src/control.ts",
    "src/legacy.ts",
    "none",
    "src",
    "src/.git",
    "alias.ts",
  ];
  const locations = paths.map((path) => ({ path, startLine: 1 }));
  const hashes = await sarifSourceHashes(Buffer.from(root), locations);
  assert.equal(hashes.get(locations[0]), "41499a4b14756ba2:1");
  assert.ok(hashes.has(locations[1]));
  assert.equal(hashes.size, 2);
});

test("Windows SARIF export keeps stream and device locations without reading them for line hashes", async (t) => {
  let windowsSarif = findingsSarif;
  const root = await testDirectories(t).create("sarif-stream-");
  const source = Buffer.from(root);
  const streamPath = "source.ts:notes";
  await writeFile(join(root, "source.ts"), "root control\n");
  if (process.platform !== "win32") {
    ({ findingsSarif: windowsSarif } = await importSource(
      "src/findings-sarif.ts",
      { define: { "process.platform": '"win32"' } },
    ));
    const location = { path: streamPath, startLine: 1 };
    await writeFile(join(root, location.path), "fixture notes\n");
    assert.ok((await sarifSourceHashes(source, [location])).has(location));
  }
  const lookup = t.mock.method(fs, "lstatSync");
  syncBuiltinMocks(t);
  const paths = ["source.ts", streamPath, "NUL/source.ts"];
  const findings = paths.map((path, i) => ({
    ...issue,
    occurrenceId: `occ_${i}`,
    locations: [{ path, startLine: 1 }],
  }));
  const output = await windowsSarif(
    { contract: { manifest: { scan }, findings: { findings } }, coverage },
    undefined,
    source,
  );
  const results = JSON.parse(output).runs[0].results;
  for (const call of lookup.mock.calls) {
    const parts = String(call.arguments[0]).split(/[\\/]/u);
    assert.ok(!parts.includes(streamPath) && !parts.includes("NUL"));
  }
  assert.equal(
    results[0].partialFingerprints.primaryLocationLineHash,
    "41499a4b14756ba2:1",
  );
  for (const index of [1, 2]) {
    const { locations, partialFingerprints } = results[index];
    const { uri } = locations[0].physicalLocation.artifactLocation;
    assert.equal(decodeURIComponent(uri), paths[index]);
    assert.deepEqual(partialFingerprints, { "codexSecurity/v1": "source" });
  }
});

test("lead review distinguishes missing inventory, lockfile metadata and readable dependency sources", () => {
  function inventory(status: string, dependencies: Fields) {
    const extensions = { leadReview: { status, dependencies } };
    return scanReport(
      { scan: { ...scan, extensions } },
      { findings: [] },
      coverage,
    ).toString();
  }
  const empty = inventory("skipped", { installed: 0, matched: 0, resolved: 0 });
  assert.match(empty, /Lead review \| skipped/);
  assert.match(empty, /0 installed/);
  assert.match(empty, /No dependency versions identified.*lockfiles/);
  const locked = inventory("completed", {
    installed: 0,
    locked: 8,
    external: 3,
    matched: 4,
    resolved: 2,
    inconclusive: 1,
    inconclusiveExample: "fixture",
  });
  assert.match(
    locked,
    /8 from lockfiles only \(3 with matching external metadata\), 4 matched, 2 with local source/,
  );
  assert.match(locked, /Inconclusive version comparisons \| 1 \(fixture\)/);
  assert.doesNotMatch(locked, /No dependency versions/);
});

for (const kind of ["primary", "corroborating"]) {
  test(`${kind} lead chains retain citation order and reviewer severity`, async () => {
    const first = {
      report: "report.sarif",
      run: 0,
      result: 4,
      ruleId: "CVE-2099-1234",
    };
    const second = { ...first, result: 2, ruleId: "CVE-2099-5678" };
    const chainDescription =
      "A leaked token lets the caller read another account's files.";
    const details = { cveIds: [first.ruleId, second.ruleId], chainDescription };
    const lead = { ...first, ...details, chain: [second] };
    const provenance =
      kind === "primary"
        ? { lead }
        : {
            originalSeverity: { level: "medium" },
            corroboratingLeads: [
              {
                ...lead,
                severity: issue.severity,
                summary: "One leak enables a read.",
              },
            ],
          };
    const [result] = (await run({ provenance })).results;
    assert.deepEqual(result.properties.leads, [
      { ...first, ...details },
      second,
    ]);
    assert.match(result.message.text, /CVE-2099-1234 → CVE-2099-5678/);
    assert.ok(result.message.text.includes(chainDescription));
    const findings = [{ ...issue, provenance }];
    const text = scanReport({ scan }, { findings }, coverage).toString();
    assert.match(text, /CVE-2099-1234 \| high.*CVE-2099-5678 \| high/s);
    assert.match(text, /\| Linked CVEs \| CVE-2099-1234 → CVE-2099-5678/);
    assert.equal(text.split(chainDescription).length, 2);
    if (kind === "corroborating") {
      assert.match(text, /CVE-2099-5678 \| high \(initial review: medium\)/);
    }
  });
}

test("one shared assessment links findings regardless of review order", () => {
  const upload = { report: "scan.sarif", run: 0, result: 0, ruleId: "upload" };
  const render = { ...upload, result: 1, ruleId: "render" };
  const exact = { ...upload, chain: [render], remediation: "Render as text." };
  const shared = {
    ...exact,
    affectedControl: { ruleId: "render", identity: { anchor: "site-banner" } },
  };
  const finding = (anchor: string, reviews: object[]) => ({
    ...issue,
    identity: { anchor },
    provenance: { corroboratingLeads: reviews },
  });

  for (const reviews of [
    [exact, shared],
    [shared, exact],
  ]) {
    const findings = [
      finding("banner-upload", reviews),
      finding("banner-render", [shared]),
      finding("email-render", [exact]),
    ];
    const chains = scanReport({ scan }, { findings }, coverage)
      .toString()
      .split("### Attack chains")[1]
      .split("### Lead evidence")[0];
    assert.ok(chains.includes("([#1](#finding-1), [#2](#finding-2))"));
    assert.ok(chains.includes("([#3](#finding-3))"));
    assert.equal(chains.match(/Render as text/g)?.length, 2);
  }
});

test("legacy chains distinguish the full lead order from linked CVEs", () => {
  const first = {
    report: "input.sarif",
    run: 0,
    result: 0,
    ruleId: "public-upload",
  };
  const second = { ...first, result: 1, ruleId: "cve-2099-5678" };
  const summary = "The parser opens a file from the public upload.";
  const text = report({
    provenance: { lead: { ...first, chain: [second] } },
    summary,
  });
  const chains = text
    .split("### Attack chains")[1]
    .split("### Lead evidence")[0];
  assert.ok(chains.includes("**CVE-2099-5678**"));
  assert.ok(chains.includes("public-upload → cve-2099-5678"));
  assert.ok(chains.includes(summary));
});
