import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { normalizeContinuumFindings } from "../src/continuum-findings.js";
import type { ExternalFinding } from "../src/external-findings.js";
import { projectStoredFinding } from "../src/stored-finding-projection.js";
import {
  createAndReplayFinding,
  localReportFixture,
  updateStoredFinding,
} from "./external-findings-local-helpers.js";
import {
  continuumDetail,
  continuumEvidenceArtifact,
  continuumIssueExport,
  continuumRepository,
  continuumSummary,
  continuumValidationArtifact,
  patchArtifact,
} from "./support/continuum-import-fixtures.js";

const normalize = (input: unknown) =>
  normalizeContinuumFindings(input, continuumRepository);

const reportTemplate = continuumIssueExport();
const issueRow = reportTemplate.issues[0]!;
const linked = { ...continuumDetail(), createdIssueId: issueRow.issue.issueId };
const validationIssue = {
  issueId: issueRow.issue.issueId,
  issueArn: issueRow.issue.issueArn,
  findingIds: [linked.findingId],
};
const selected = { finding: linked, validationIssue };
const { body: _, ...proofDescriptor } = continuumValidationArtifact();
const contentOmitted = "cloud_evidence_limit";
const tooLarge = "Evidence exceeds the Cloud limit of 256 KiB.";
const proof = (raw: string, artifactId = proofDescriptor.artifactId) => ({
  ...proofDescriptor,
  artifactId,
  body: { raw },
});
const local = (input: unknown) =>
  normalizeContinuumFindings(input, continuumRepository, "local");
function withIssue(changes: Record<string, unknown>) {
  return { ...reportTemplate, issues: [{ ...issueRow, ...changes }] };
}

test("a Continuum issue uses linked mitigation and code from its primary location and retains separate validation", () => {
  const row = issueRow;
  const first = continuumDetail();
  const second = {
    ...row.findings[0]!,
    vulnerableCode: "readOtherExample(input)",
    mitigation: "Check the other example.",
    validation: {
      verdict: "FALSE_POSITIVE",
      rationale: "Other example evidence.",
    },
  };
  const issue = { ...row.issue, summary: undefined };
  const linked = {
    ...first,
    lineNumber: undefined,
    vulnerabilities: [
      {
        code: "readNestedExample(input)",
        locations: [{ filePath: "src/nested.ts", startLine: 7, endLine: 9 }],
      },
    ],
  };
  const input = withIssue({ issue, findings: [second, linked] });
  const finding = normalize(input).findings[0]!;
  expect(finding.evidence.locations?.[0]).toEqual({
    path: "src/nested.ts",
    line: 7,
  });
  expect(finding.evidence).toMatchObject({
    description: "Example synopsis\n\nExample severity reasoning",
    source_updated_at: Date.parse(issue.updatedAt) / 1000,
    details: {
      remediation_instructions: first.mitigation,
      code: { end_line: 9, snippet: "readNestedExample(input)" },
    },
    source_data: {
      findings: [
        { findingId: first.findingId, validation: first.validation },
        { findingId: second.findingId, validation: second.validation },
      ],
    },
  });
  expect(finding.evidence.details?.scanner_verdict ?? null).toBeNull();
});

test("oversized Continuum validation preserves the Cloud issue and its structured code evidence", () => {
  const row = issueRow,
    first = continuumDetail();
  const large = {
    ...first,
    validation: {
      verdict: first.validation.verdict,
      evidence: Array.from({ length: 40 }, () => ({
        file: first.filePath,
        line: first.lineNumber,
        snippet: "x".repeat(8192),
      })),
    },
  };
  const issue = { ...row.issue, summary: undefined };
  const artifact = continuumEvidenceArtifact(issue.issueArn);
  const artifacts = [
    artifact,
    continuumEvidenceArtifact("one", "NOT_EXPLOITABLE", "evidence2"),
  ];
  const input = withIssue({
    issue,
    findings: [row.findings[0], large],
    evidenceArtifacts: artifacts,
  });
  const cloud = normalize(input).findings[0]!.evidence;
  expect(cloud.details).toMatchObject({
    remediation_instructions: first.mitigation,
    scanner_verdict: "EXPLOITABLE",
    code: { snippet: first.vulnerableCode },
  });
  expect(cloud.source_data?.["evidence_artifacts"]).toEqual(artifacts);
  expect(cloud.source_data?.["findings"]).toMatchObject([
    { findingId: "one", validation: { verdict: first.validation.verdict } },
    { findingId: "two" },
  ]);
  expect(
    local(input).findings[0]!.evidence.source_data?.["findings"],
  ).toMatchObject([{ validation: large.validation }, { findingId: "two" }]);
});

test("Continuum evidence that exceeds the Cloud limit is excluded without dropping signals", () => {
  const row = issueRow;
  const artifact = continuumEvidenceArtifact(row.issue.issueId);
  artifact.body.prevalidationSignals.signals = Array.from(
    { length: 40 },
    () => ({
      subjectRef: row.issue.issueId,
      dimension: "IMPACT_ASSESSMENT",
      conclusion: "x".repeat(8192),
      computed: { impactBand: "LOW" },
    }),
  );
  const input = withIssue({ evidenceArtifacts: [artifact] });
  expect(normalize(input).excluded).toMatchObject([
    { source_finding_id: row.issue.issueArn, reason: tooLarge },
  ]);
  expect(
    local(input).findings[0]!.evidence.source_data?.["evidence_artifacts"],
  ).toEqual([artifact]);
});

test("excludes a Continuum issue with missing, duplicate, or foreign linked findings", () => {
  const row = issueRow;
  const [second, first] = row.findings;
  for (const findings of [
    [first],
    [first, first],
    [first, continuumSummary("two", "foreign")],
    [first, second, continuumSummary("three")],
  ]) {
    const result = normalize(withIssue({ findings }));
    expect(result.excluded).toMatchObject([
      { source_finding_id: row.issue.issueArn },
    ]);
    expect(result.findings).toEqual([]);
  }
});

test("an issue with linked dependency evidence retains its package and line range", () => {
  const row = issueRow;
  const dependency = {
    ...row.findings[0]!,
    cveId: "CVE-2099-0001",
    affectedPackages: [
      { name: "example", packageManager: "npm", version: "1.0.0" },
    ],
  };
  const report = withIssue({
    issue: { ...row.issue, findingIds: [dependency.findingId] },
    findings: [dependency],
  });
  expect(normalize(report).findings[0]!.evidence).toMatchObject({
    advisory_ids: ["CVE-2099-0001"],
    packages: [{ name: "example", installed_version: "1.0.0" }],
    locations: [{ path: "src/second.ts", line: 20 }],
    details: { kind: "advisory", code: { end_line: 24 } },
  });
});

test("local Continuum issue import keeps evidence and reprojects ranges for Cloud publication", async () => {
  const small = patchArtifact("smallpatch", "+// café\n");
  const big = patchArtifact("bigpatch", "x".repeat(270_000));
  const artifacts = [
    continuumEvidenceArtifact(issueRow.issue.issueId),
    continuumValidationArtifact(),
    ...[big, small].map((patch) => ({
      artifactId: patch.artifactId,
      artifactType: "PATCH",
      body: { patch },
    })),
  ];
  const detailed = {
    ...continuumDetail(),
    vulnerabilities: [
      {
        locations: Array.from({ length: 102 }, (_, index) => ({
          filePath: `src/example${index}.ts`,
          startLine: index + 10,
          endLine: index + 11,
        })),
      },
    ],
  };
  const report = withIssue({
    issue: { ...issueRow.issue, artifacts },
    findings: [issueRow.findings[0], detailed],
  });
  await using fixture = await localReportFixture(
    "issues.json",
    {
      provider: "continuum",
      sourceKey: "continuum/example/project",
    },
    { remote: continuumRepository },
  );
  await fixture.writeJson({
    ...report,
    sourceRepositoryUrl: continuumRepository,
  });
  await expect(
    fixture.prepare({
      sourceRepositoryUrl: "https://github.com/example/other",
    }),
  ).rejects.toThrow("Continuum export repository does not match");
  const stored = await createAndReplayFinding(fixture);
  expect(stored.evidence.source_data?.["sourceRepositoryUrl"]).toBe(
    continuumRepository,
  );
  expect(stored.evidence.locations).toHaveLength(104);
  const cloud = projectStoredFinding(stored, []);
  expect(cloud.findings[0]?.evidence.locations).toHaveLength(100);
  expect(stored.evidence.source_data?.["patches"]).toEqual([big, small]);
  const { patch: _, ...descriptor } = big;
  expect(cloud.findings[0]!.evidence.source_data).toMatchObject({
    patches: [{ ...descriptor, contentOmitted }, small],
    evidence_artifacts: artifacts.slice(0, 2),
  });

  const normalized = normalize(report);
  normalized.findings[0]!.evidence.source_data!["sourceRepositoryUrl"] =
    "https://github.com/example/other";
  await expect(fixture.prepareNormalized(normalized)).rejects.toThrow(
    /repository/i,
  );

  const legacy = continuumDetail();
  await fixture.writeJson(legacy);
  const legacyImport = await fixture.prepare({
    sourceRepositoryUrl: continuumRepository,
  });
  expect((await legacyImport.import()).counts.created).toBe(1);
  expect(
    new Set((await fixture.read()).map((finding) => finding.sourceFindingId)),
  ).toEqual(new Set([stored.sourceFindingId, legacy.findingArn]));
});

test("selected details preserve code and patch bytes alongside a plain finding", () => {
  const first = linked;
  const patch = patchArtifact("firstpatch", "+// café\n");
  const second = {
    ...first,
    ...continuumSummary("two"),
    statusUpdatedAt: 1_767_312_123.5,
  };
  const result = normalize([{ finding: first, patches: [patch] }, second]);
  expect(result.findings).toMatchObject([
    {
      source_finding_id: first.findingArn,
      evidence: {
        severity: "critical",
        description: first.detailedDescription,
        locations: [
          { path: first.filePath, line: 3 },
          { path: "src/other.ts", line: 12 },
        ],
        details: {
          repository: { url: continuumRepository },
          source_status: "CONFIRMED",
          scanner_verdict: "TRUE_POSITIVE",
          weakness_ids: ["CWE-20"],
          remediation_instructions: first.mitigation,
          code: { end_line: 5, snippet: first.vulnerableCode },
        },
        source_data: { finding: first, patches: [patch] },
      },
    },
    {
      source_finding_id: second.findingArn,
      evidence: {
        source_updated_at: 1_767_312_123,
        source_data: { finding: second },
      },
    },
  ]);
  expect(normalize([first, first]).excluded).toHaveLength(2);
});
test("a broken patch capture excludes only its own finding", () => {
  const detail = continuumDetail();
  const linked = { ...detail, duplicateOfIssueId: "otherissue" };
  const patch = patchArtifact("firstpatch", "+ok\n");
  const plain = continuumSummary("two");
  for (const broken of [
    { finding: detail, patches: [patch] },
    {
      finding: linked,
      patches: [{ ...patch, sizeBytes: patch.sizeBytes + 1 }],
    },
    { finding: linked, patches: [{ ...patch, patch: "+no\n" }] },
  ]) {
    const result = normalize([broken, plain]);
    expect(result.excluded).toMatchObject([{ position: 1 }]);
    expect(result.findings).toMatchObject([
      { source_finding_id: plain.findingArn },
    ]);
  }
});

test("publishing a stored merged finding requires patches bound to the destination", () => {
  const { issue } = continuumIssueExport().issues[0]!;
  const finding = {
    ...continuumDetail(),
    createdIssueId: "original",
    mergedIntoIssueId: issue.issueId,
  };
  const patch = patchArtifact("firstpatch", "+ok\n");
  const input = { finding, patches: [{ ...patch, issueArn: issue.issueArn }] };
  const stored = local(input).findings[0]!;
  expect(
    publishStoredCapture(stored).findings[0]?.evidence.source_data?.["patches"],
  ).toEqual(input.patches);

  // Locally retained patches can predate the merge or belong to another environment.
  for (const issueArn of [
    undefined,
    issue.issueArn.replace(/issue1$/u, "original"),
    issue.issueArn.replace("/example/", "/elsewhere/"),
  ]) {
    const patches = [{ ...patch, issueArn }];
    stored.evidence.source_data!["patches"] = patches;
    for (const cloud of [
      normalize({ finding, patches }),
      publishStoredCapture(stored),
    ]) {
      expect(cloud.findings).toHaveLength(0);
      expect(cloud.excluded[0]?.reason).toMatch(/recollect/i);
    }
  }

  const repeated = normalize({
    finding: { ...finding, createdIssueId: issue.issueId },
    patches: [patch],
  });
  expect(repeated.findings[0]?.evidence.source_data?.["patches"]).toEqual([
    patch,
  ]);
});

// Local storage round-trips through JSON before a later Cloud publication.
function publishStoredCapture(
  stored: ReturnType<typeof normalize>["findings"][number],
) {
  return projectStoredFinding(
    {
      provider: "continuum",
      sourceFindingId: stored.source_finding_id,
      evidence: JSON.parse(JSON.stringify(stored.evidence)),
    },
    [],
  );
}

test("stored captures keep validation before fitting patches into the remaining Cloud budget", () => {
  // The largest body exceeds the byte limit. The next one fits alone but not alongside the issue metadata.
  const oversized = proof("界".repeat(90000), "oversized");
  const borderline = proof("界".repeat(87300), "borderline");
  const matching = proof("v".repeat(120000), "matching");
  const evidenceArtifacts = [oversized, borderline, matching];
  const patch = patchArtifact("matchingpatch", "p".repeat(180000));
  const small = patchArtifact("smallpatch", "+checked\n");
  const patches = [patch, small];
  const stored = local({ ...selected, evidenceArtifacts, patches })
    .findings[0]!;
  expect(stored.evidence.source_data?.["evidence_artifacts"]).toEqual(
    evidenceArtifacts,
  );
  expect(stored.evidence.source_data?.["patches"]).toEqual(patches);
  const { patch: _, ...descriptor } = patch;
  const data = publishStoredCapture(stored).findings[0]!.evidence.source_data!;
  expect(data["evidence_artifacts"]).toEqual([
    { ...proofDescriptor, artifactId: "oversized", contentOmitted },
    { ...proofDescriptor, artifactId: "borderline", contentOmitted },
    matching,
  ]);
  expect(data["patches"]).toEqual([{ ...descriptor, contentOmitted }, small]);
});
test("validation descriptors cannot exclude a selected finding and patches that already fit Cloud", () => {
  const finding = {
    ...linked,
    stepsToReproduce: Array<string>(31).fill("x".repeat(8192)).concat(""),
  };
  const evidenceArtifacts = [proof("Validation trace")];
  const large = patchArtifact("largepatch", `+${"p".repeat(270_000)}\n`);
  const { patch: _, ...descriptor } = large;
  const small = patchArtifact("smallpatch", "+checked\n");
  const patches = [large, small];
  const initial = normalize({ finding, patches }).findings[0]!.evidence;
  const remaining = 256 * 1024 - Buffer.byteLength(JSON.stringify(initial));
  finding.stepsToReproduce[31] = "x".repeat(remaining);
  const input = { finding, patches, validationIssue, evidenceArtifacts };
  const stored = local(input).findings[0]!;
  const cloud = publishStoredCapture(stored).findings[0]!.evidence;
  expect(Buffer.byteLength(JSON.stringify(cloud))).toBe(256 * 1024);
  expect(cloud.source_data?.["patches"]).toEqual([
    { ...descriptor, contentOmitted },
    small,
  ]);
  expect(cloud.source_data).not.toHaveProperty("evidence_artifacts");
  finding.stepsToReproduce.push("x".repeat(8192));
  expect(normalize(input).excluded).toMatchObject([{ reason: tooLarge }]);
});

test("preserves dependency and posture evidence without classifying it as a code flaw", () => {
  const summary = continuumDetail();
  const pkg = {
    name: "example",
    version: "1.0.0",
    packageManager: "npm",
    fixedInVersion: "1.0.1",
  };
  const dependency = {
    ...summary,
    ocsfClass: "VULNERABILITY_FINDING",
    cveId: "CVE-2099-0001",
    affectedPackages: [pkg],
    vulnerabilities: [
      {
        affectedPackages: [
          pkg,
          { name: "other", packageManager: "npm", version: "^2.0.0" },
          { name: "example-java", packageManager: "Gradle", version: "1.+" },
          { name: "example-js", packageManager: "pnpm", version: "1" },
        ],
      },
    ],
  };
  const posture = {
    ...summary,
    ocsfClass: "APPLICATION_SECURITY_POSTURE_FINDING",
    posture: { status: "Failed", control: "Example control" },
  };
  for (const finding of [dependency, posture]) {
    const result = normalize(finding);
    expect(result.excluded).toEqual([]);
    const evidence = result.findings[0]!.evidence;
    expect(evidence.details).toBeUndefined();
    expect(evidence.source_data?.["finding"]).toEqual(finding);
  }
  expect(normalize(dependency).findings[0]!.evidence).toMatchObject({
    advisory_ids: [dependency.cveId],
    packages: [
      {
        name: "example",
        ecosystem: "npm",
        installed_version: "1.0.0",
        fixed_versions: ["1.0.1"],
      },
      {
        name: "other",
        ecosystem: "npm",
        installed_version: null,
        fixed_versions: [],
      },
      { name: "example-java", installed_version: null },
      { name: "example-js", installed_version: null },
    ],
  });
});

test("reads the weakness Continuum names in subCategory for its own findings", () => {
  const { cweIds: _, vulnerabilities: __, ...detail } = continuumDetail();
  const native = {
    ...detail,
    type: "CONTINUUM_CODE_VULN",
    category: "CWE-137: Data Neutralization Issues",
    subCategory: "CWE-89: Improper Neutralization of Special Elements",
    vulnerabilities: [],
  };
  const weaknesses = (finding: unknown) =>
    normalize(finding).findings[0]!.evidence.details?.weakness_ids;

  expect(weaknesses(native)).toEqual(["CWE-89"]);
  // Explicit IDs win, and other category text is not a weakness.
  expect(weaknesses({ ...native, cweIds: ["CWE-20"] })).toEqual(["CWE-20"]);
  expect(weaknesses({ ...native, subCategory: "Injection" })).toEqual([]);
});

test("a Continuum issue lists the weaknesses of its linked findings", async () => {
  const [second, first] = issueRow.findings;
  const report = withIssue({
    findings: [{ ...second, subCategory: "CWE-89: SQL Injection" }, first],
  });
  const weaknesses = (finding?: Pick<ExternalFinding, "evidence">) =>
    finding?.evidence.details?.weakness_ids;
  const expected = ["CWE-20", "CWE-89"];
  expect(weaknesses(normalize(report).findings[0])).toEqual(expected);

  // A stored issue keeps them when it is published later.
  await using fixture = await localReportFixture(
    "issues.json",
    { provider: "continuum", sourceKey: "continuum/example/project" },
    { remote: continuumRepository },
  );
  await fixture.writeJson({
    ...report,
    sourceRepositoryUrl: continuumRepository,
  });
  const stored = await createAndReplayFinding(fixture);
  expect(weaknesses(stored)).toEqual(expected);
  const [published] = projectStoredFinding(stored, []).findings;
  expect(weaknesses(published)).toEqual(expected);
});

test("Cloud limits the issue's unique CWEs but retains each finding's IDs", () => {
  const ids = Array.from({ length: 101 }, (_, i) => `CWE-${i + 1}`);
  const [second, first] = issueRow.findings;
  const report = withIssue({
    findings: [
      { ...second, cweIds: ids.slice(50) },
      { ...first, cweIds: ids.slice(0, 51) },
    ],
  });
  const stored = local(report).findings[0]!;
  expect(stored.evidence.details?.weakness_ids).toEqual(ids);
  const cloud = normalize(report).findings[0]!.evidence;
  expect(cloud.details?.weakness_ids).toEqual(ids.slice(0, 100));
  expect(cloud.source_data?.["findings"]).toMatchObject([
    { cweIds: ids.slice(0, 51) },
    { cweIds: ids.slice(50) },
  ]);
  expect(publishStoredCapture(stored).findings[0]!.evidence).toEqual(cloud);
});

test("linked CWEs cannot displace validation at the Cloud issue limit", () => {
  const finding = continuumDetail();
  const ids = finding.cweIds;
  finding.cweIds = [];
  const snippets = Array.from({ length: 32 }, (_, index) => ({
    file: finding.filePath,
    line: finding.lineNumber,
    snippet: index < 31 ? "x".repeat(8192) : "",
  }));
  finding.validation.evidence = snippets;
  const report = withIssue({ findings: [issueRow.findings[0], finding] });
  const bytes = Buffer.byteLength(
    JSON.stringify(normalize(report).findings[0]!.evidence),
  );
  snippets[31]!.snippet = "x".repeat(256 * 1024 - bytes);
  const original = normalize(report).findings[0]!.evidence;
  expect(Buffer.byteLength(JSON.stringify(original))).toBe(256 * 1024);

  finding.cweIds = ids;
  const cloud = normalize(report).findings[0]!.evidence;
  expect(cloud.details?.weakness_ids).toEqual([]);
  expect(cloud).toEqual(original);
  const stored = local(report).findings[0]!;
  expect(stored.evidence.details?.weakness_ids).toEqual(ids);
  expect(publishStoredCapture(stored).findings[0]!.evidence).toEqual(original);
});

test("an inferred weakness cannot exclude a Cloud finding at its evidence limit", () => {
  const { cweIds: _, ...detail } = continuumDetail();
  const finding = {
    ...detail,
    type: "CONTINUUM_CODE_VULN",
    subCategory: "CWE-89: SQL Injection",
    vulnerabilities: [],
    stepsToReproduce: Array<string>(31).fill("x".repeat(8192)).concat(""),
  };
  const original = normalize(finding).findings[0]!.evidence;
  original.source_updated_at = null;
  original.details!.weakness_ids = [];
  const bytes = Buffer.byteLength(JSON.stringify(original));
  finding.stepsToReproduce[31] = "x".repeat(256 * 1024 - bytes);
  const result = normalize(finding);
  expect(result.excluded).toEqual([]);
  expect(result.findings[0]!.evidence).toMatchObject({
    details: { weakness_ids: [] },
    source_data: { finding },
  });
  // Leave room for the status timestamp, but not both it and the inferred CWE.
  finding.stepsToReproduce[31] = finding.stepsToReproduce[31]!.slice(10);
  expect(normalize(finding).findings[0]!.evidence).toMatchObject({
    source_updated_at: Date.parse(finding.statusUpdatedAt) / 1000,
    details: { weakness_ids: [] },
  });
});

test("retains status timestamps without inventing an update time from other AWS fields", () => {
  const summary = continuumSummary();
  for (const statusUpdatedAt of [
    undefined,
    "unknown",
    "2026-01-02T00:01:00",
    "2026-02-29T00:01:00Z",
  ]) {
    const { findings, excluded } = normalize({ ...summary, statusUpdatedAt });
    expect(excluded).toEqual([]);
    expect(findings[0]!.evidence.source_updated_at).toBeNull();
  }
  const offset = normalize({
    ...summary,
    statusUpdatedAt: "2026-01-02T01:01:00.999+01:00",
  });
  expect(offset.findings[0]!.evidence.source_updated_at).toBe(
    Date.parse(summary.statusUpdatedAt) / 1000,
  );
});

test("Cloud reprojects packages and retains selected validation without a patch", () => {
  const valid = Array.from({ length: 101 }, (_, i) => ({
    name: `package-${i}`,
  }));
  const finding = {
    ...continuumSummary(),
    createdIssueId: "issue1",
    affectedPackages: [{ name: "界".repeat(200) }, ...valid],
  };
  const artifact = {
    ...proofDescriptor,
    body: {
      validationEvidence: {
        perFindingResults: [{ findingId: finding.findingId }],
      },
    },
  };
  const proofBody = {
    validationEvidence: {
      exploitable: "EXPLOITABLE",
      sourceAnalysis: { summary: "Example proof" },
    },
  };
  const evidenceArtifacts = [
    { ...proofDescriptor, artifactId: "selected", body: proofBody },
    proof("Example proof", "validation2"),
  ];
  const stored = local({
    finding,
    validationIssue,
    evidenceArtifacts: [artifact, ...evidenceArtifacts],
  }).findings[0]!;
  expect(stored.evidence.packages).toHaveLength(102);
  const cloud = publishStoredCapture(stored).findings[0]!.evidence;
  expect(cloud.packages?.map((p) => p.name)).toEqual(
    valid.slice(0, 100).map((p) => p.name),
  );
  expect(cloud.source_data).toMatchObject({
    finding,
    validation_issue: validationIssue,
  });
  expect(cloud.source_data?.["evidence_artifacts"]).toEqual(evidenceArtifacts);
});

test("a selected capture keeps its patches and omits issue-wide proof without a matching single-finding issue", () => {
  const { issueId, issueArn } = continuumIssueExport().issues[0]!.issue;
  const finding = { ...continuumDetail(), duplicateOfIssueId: issueId };
  const report = { finding, patches: [patchArtifact("firstpatch", "+ok\n")] };
  const evidenceArtifacts = [proof("Example proof")];
  const single = { issueArn, issueId, findingIds: [finding.findingId] };
  for (const validationIssue of [
    undefined,
    {
      ...single,
      issueId: "other",
      issueArn: issueArn.replace(issueId, "other"),
    },
    { ...single, issueArn: issueArn.replace("us-east-1", "us-west-2") },
    { ...single, findingIds: ["two"] },
    { ...single, findingIds: [finding.findingId, "two"] },
  ]) {
    const capture = { ...report, evidenceArtifacts, validationIssue };
    const data = local(capture).findings[0]!.evidence.source_data;
    expect(data?.["patches"]).toEqual(report.patches);
    expect(data).not.toHaveProperty("evidence_artifacts");
  }
});

test("a derived package list cannot exclude a patch capture that already fits Cloud", () => {
  const finding = {
    ...continuumSummary(),
    createdIssueId: "oneissue",
    affectedPackages: [
      { name: "example", version: "1.0.0", packageManager: "npm" },
    ],
    padding: "",
  };
  const patches = [patchArtifact("firstpatch", "+checkedExample(input)\n")];
  const report = { finding, patches };
  const base = normalize(report).findings[0]!.evidence;
  base.packages = [];
  base.source_updated_at = null;
  const bytes = Buffer.byteLength(JSON.stringify(base));
  finding.padding = "x".repeat(256 * 1024 - bytes);
  const result = normalize(report);
  expect(result.excluded).toEqual([]);
  expect(result.findings[0]!.evidence.packages).toEqual([]);
  expect(result.findings[0]!.evidence.source_data?.["finding"]).toEqual(
    finding,
  );
  expect(result.findings[0]!.evidence.source_data?.["patches"]).toEqual(
    patches,
  );
  finding.padding = finding.padding.slice(10);
  const withTimestamp = normalize(report);
  expect(withTimestamp.findings[0]!.evidence).toMatchObject({
    packages: [],
    source_updated_at: Date.parse(finding.statusUpdatedAt) / 1000,
    source_data: { finding },
  });
});

test("unsafe paths stay in native evidence without becoming checkout locations", () => {
  const detail = {
    ...continuumDetail(),
    filePath: "../other/src/example.ts",
    vulnerabilities: [
      { locations: [{ filePath: "C:\\other\\example.ts", startLine: 2 }] },
    ],
  };
  expect(normalize(detail)).toMatchObject({
    excluded: [],
    findings: [
      { evidence: { locations: [], source_data: { finding: detail } } },
    ],
  });
});

test("distinguishes an empty export from incomplete, mixed-environment and malformed reports", () => {
  expect(normalize({ items: [] })).toMatchObject({
    read: 0,
    findings: [],
    excluded: [],
  });
  for (const key of ["nextToken", "NextToken"])
    expect(() =>
      normalize({ items: [continuumSummary()], [key]: "next" }),
    ).toThrow("continuation token");
  expect(() =>
    normalize([continuumSummary(), continuumSummary("two", "other")]),
  ).toThrow("same environment");
  expect(() => normalize({ findings: [] })).toThrow(
    "Expected a Continuum ListCodeFindings",
  );

  const malformed = { ...continuumSummary("two"), environmentId: "wrong" };
  const result = normalize({ items: [continuumSummary(), malformed] });
  expect(result.findings).toHaveLength(1);
  expect(result.excluded).toMatchObject([{ position: 2 }]);
});

test("local replay enriches one unassessed occurrence when the detailed record arrives", async () => {
  const options = {
    provider: "continuum" as const,
    sourceKey: "continuum/example/project",
    sourceRepositoryUrl: continuumRepository,
  };
  await using fixture = await localReportFixture("findings.json", options, {
    remote: continuumRepository,
  });
  const first = { ...continuumSummary(), lineNumber: 3, padding: "" };
  const list = { items: [first] };
  const size = Buffer.byteLength(
    JSON.stringify(local(list).findings[0]!.evidence),
  );
  first.padding = "x".repeat(256 * 1024 + 1 - size);
  await fixture.writeJson(list);
  const previous = await createAndReplayFinding(fixture);
  expect(previous.sourceFindingId).toBe(first.findingArn);
  expect(previous.evidence.details).toBeUndefined();
  expect(previous.evidence.source_updated_at).toBe(
    Date.parse(first.statusUpdatedAt) / 1000,
  );
  const cloud = projectStoredFinding(previous, []);
  expect(cloud.findings[0]?.evidence.source_updated_at).toBeNull();
  expect(cloud.findings[0]?.evidence.details).toBeUndefined();
  expect(cloud.findings[0]?.evidence.source_data?.["finding"]).toEqual(first);
  const finding = { ...continuumDetail(), createdIssueId: "oneissue" };
  const patches = [patchArtifact("firstpatch", "+checkedExample(input)\n")];
  const artifact = continuumValidationArtifact();
  await writeFile(
    fixture.file,
    gzipSync(
      JSON.stringify({ finding, patches, evidenceArtifacts: [artifact] }),
    ),
  );
  const updated = await updateStoredFinding(fixture, previous);
  const normalized = normalize(continuumDetail());
  normalized.findings[0]!.evidence.source_data!["sourceRepositoryUrl"] =
    "https://github.com/example/other";
  await expect(fixture.prepareNormalized(normalized)).rejects.toThrow(
    /repository/i,
  );
  expect(updated.provider).toBe("continuum");
  expect(updated.evidence.details?.scanner_verdict).toBe("TRUE_POSITIVE");
  expect(updated.evidence.source_data?.["patches"]).toEqual(patches);
  expect(updated.evidence.source_data?.["evidence_artifacts"]).toEqual([
    {
      ...artifact,
      body: {
        validationEvidence: {
          exploitable: "EXPLOITABLE",
          terminalStatus: "COMPLETED",
          perFindingResults: [
            { findingId: finding.findingId, exploitable: "EXPLOITABLE" },
          ],
        },
      },
    },
  ]);
  await expect(
    fixture.prepare({
      sourceRepositoryUrl: "https://github.com/example/other",
    }),
  ).rejects.toThrow(/repository|remote/i);
});
