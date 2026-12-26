import { expect, mock, test } from "bun:test";
import { existsSync } from "node:fs";
import examplePages from "../../../examples/apiiro/findings.json";
import {
  apiiroReportNotes,
  readApiiroFindings,
} from "../src/apiiro-findings.js";
import { main } from "../src/cli.js";
import { prepareNormalizedLocalImport } from "../src/external-findings-local.js";
import {
  prepareExternalPublication,
  prepareNormalizedExternalPublication,
  type NormalizedExternalPublicationOptions,
} from "../src/external-findings-publish.js";
import { dependencies as cliDependencies } from "./cli-fixtures.js";
import {
  createAndReplayFinding,
  localReportFixture,
  updateStoredFinding,
} from "./external-findings-local-helpers.js";
import { createCliTest } from "./support/cli-run.js";

const repositoryUrl = "https://github.com/example/project";
const source = {
  provider: "apiiro",
  sourceKey: "example-project-main",
  sourceRepositoryUrl: repositoryUrl,
} as const;
type Risk = Record<string, unknown>;
const risks = examplePages.flatMap((page) => page.items as Risk[]);
const [sast, falsePositive, thirdParty, oss, license, secret] = risks as [
  Risk,
  Risk,
  Risk,
  Risk,
  Risk,
  Risk,
];

function checkout() {
  return localReportFixture("apiiro.json", source, { remote: repositoryUrl });
}

async function read(report: unknown) {
  await using fixture = await checkout();
  await fixture.writeJson(report);
  return await readApiiroFindings(fixture.file, repositoryUrl);
}

test("Apiiro reads every page and leaves out license risks", async () => {
  const result = await read(examplePages);
  expect(result.read).toBe(5);
  expect(result.findings.map((row) => row.source_finding_id)).toEqual(
    [sast, falsePositive, thirdParty, oss, secret].map(
      (risk) => risk["id"] as string,
    ),
  );
  expect(result.excluded).toEqual([]);
  expect(falsePositive["triageResult"]).toBe("FalsePositive");
  expect(license["riskCategory"]).toBe("OSS licenses");
  expect(result.report).toEqual({
    format: "apiiro-risks/v1",
    repositoryUrl,
    repositoryKey: "example-project-main",
    skipped: {
      license_risks: 1,
      malicious_packages: 0,
      without_vulnerabilities: 0,
    },
    lastPageHasNext: false,
  });
});

test("Apiiro accepts one page, an array of pages and an array of risks", async () => {
  const ids = [sast["id"], oss["id"]];
  for (const report of [
    { items: [sast, oss], next: null },
    [{ items: [sast], next: "token" }, { items: [oss] }],
    [sast, oss],
  ]) {
    const { findings } = await read(report);
    expect(findings.map((row) => row.source_finding_id)).toEqual(
      ids as string[],
    );
  }
  for (const report of [{ error: "HTTP 401" }, { items: "none" }, [1]])
    await expect(read(report)).rejects.toThrow(/Apiiro/u);
});

test("Apiiro reports a last page that names a next page", async () => {
  for (const [report, lastPageHasNext] of [
    // One page of a longer export.
    [{ items: [sast], next: "token" }, true],
    [
      [
        { items: [sast], next: "token" },
        { items: [oss], next: "token-2" },
      ],
      true,
    ],
    // Every page of an export.
    [
      [
        { items: [sast], next: "token" },
        { items: [oss], next: null },
      ],
      false,
    ],
    [{ items: [sast, oss] }, false],
    // Risks picked by hand carry no page.
    [[sast], false],
  ] as const) {
    const result = await read(report);
    expect(result.report).toMatchObject({ lastPageHasNext });
    // A part of an export is still imported.
    expect(result.findings[0]!.source_finding_id).toBe(sast["id"] as string);
    expect(apiiroReportNotes(result.report).join("\n")).toInclude(
      lastPageHasNext ? "not the whole export" : "",
    );
    expect(apiiroReportNotes(result.report)).toHaveLength(
      lastPageHasNext ? 1 : 0,
    );
  }
});

test("Apiiro counts OSS risks without a vulnerability and excludes malformed ones", async () => {
  const result = await read([
    { ...oss, id: "malware", vulnerabilities: [], malware: [{ name: "x" }] },
    { ...oss, id: "malware-only", vulnerabilities: null, malware: [{}] },
    { ...oss, id: "empty", vulnerabilities: [] },
    { ...oss, id: "absent", vulnerabilities: undefined },
    { ...oss, id: "malformed", vulnerabilities: "none", malware: [{}] },
    { ...oss, id: "malformed-entry", vulnerabilities: [1] },
  ]);
  expect(result.report).toMatchObject({
    skipped: { malicious_packages: 2, without_vulnerabilities: 2 },
  });
  expect(result.read).toBe(2);
  expect(result.findings).toEqual([]);
  expect(result.excluded.map((row) => row.source_finding_id)).toEqual([
    "malformed",
    "malformed-entry",
  ]);
  for (const { reason } of result.excluded)
    expect(reason).toMatch(/Apiiro OSS vulnerabilit/u);
  expect(apiiroReportNotes(result.report)).toEqual([
    "Left out: 2 malicious packages with no vulnerability, 2 OSS risks with no vulnerability",
  ]);
});

test("Apiiro keeps a missing risk link optional and excludes a malformed one", async () => {
  const result = await read([
    { ...sast, id: "no-link", apiiroRiskUrl: undefined },
    { ...sast, id: "empty-link", apiiroRiskUrl: "" },
    { ...sast, id: "bad-link", apiiroRiskUrl: "not a link" },
  ]);
  expect(
    result.findings.map((row) => [row.source_finding_id, row.evidence.url]),
  ).toEqual([
    ["no-link", null],
    ["empty-link", null],
  ]);
  expect(result.excluded).toEqual([
    {
      position: 3,
      source_finding_id: "bad-link",
      reason: "Invalid Apiiro finding URL.",
    },
  ]);
});

test("Apiiro maps SAST risks and labels third-party scanners", async () => {
  const { findings } = await read([sast, thirdParty]);
  expect(findings[0]!.evidence).toMatchObject({
    title: "SQL query built from request input",
    severity: "high",
    description: sast["description"],
    url: sast["apiiroRiskUrl"],
    branch: "main",
    locations: [{ path: "src/db/query.ts", line: 42 }],
    source_data: { risk: sast },
    details: {
      kind: "sast",
      repository: {
        url: repositoryUrl,
        id: "example-project-main",
        name: "project",
      },
      source_status: "Open",
      scanner_origin: "Apiiro AI SAST",
      scanner_verdict: "TruePositive",
      rule: { name: "SAST findings in code" },
      weakness_ids: ["CWE-89"],
      remediation_instructions: "Use a parameterized query.",
    },
  });
  expect(findings[1]!.evidence).toMatchObject({
    locations: [{ path: "src/web/render.ts", line: 7 }],
    details: {
      scanner_origin: "Semgrep Code",
      scanner_verdict: "Skipped",
      weakness_ids: ["CWE-79"],
    },
  });
});

test("Apiiro reads every AI triage result", async () => {
  const { triageResult: _, ...untriaged } = sast;
  const result = await read([
    { ...untriaged, id: "untriaged" },
    ...["TruePositive", "Skipped", "NeedsManualReview", "FalsePositive"].map(
      (triageResult) => ({ ...sast, id: triageResult, triageResult }),
    ),
  ]);
  expect(
    result.findings.map((row) => [
      row.source_finding_id,
      row.evidence.details?.scanner_verdict ?? null,
    ]),
  ).toEqual([
    ["untriaged", null],
    ["TruePositive", "TruePositive"],
    ["Skipped", "Skipped"],
    ["NeedsManualReview", "NeedsManualReview"],
    ["FalsePositive", "FalsePositive"],
  ]);
  expect(result.read).toBe(5);
  expect(result.excluded).toEqual([]);
});

test("Apiiro splits OSS identifiers and the dependency name and version", async () => {
  const vulnerability = (oss["vulnerabilities"] as Risk[])[0]!;
  const result = await read([
    oss,
    { ...oss, id: "single", vulnerabilities: [vulnerability] },
    { ...oss, id: "maven", dependencyName: "org.example:library: 2.0.0" },
    { ...oss, id: "unversioned", dependencyName: "example-parser" },
    { ...oss, id: "empty", vulnerabilities: [] },
    {
      ...oss,
      id: "malicious",
      vulnerabilities: [],
      malware: [{ id: "MAL-2026-0001" }],
    },
    { ...oss, id: "licensed", riskCategory: "OSS licenses" },
  ]);
  const [many, single, maven, unversioned] = result.findings.map(
    (row) => row.evidence,
  );
  expect(many).toMatchObject({
    title: "example-parser 1.2.0: 2 vulnerabilities",
    severity: "high",
    advisory_ids: ["CVE-2026-10001", "GHSA-aaaa-bbbb-cccc", "CVE-2026-10002"],
    packages: [
      {
        name: "example-parser",
        installed_version: "1.2.0",
        manifest_path: "package.json",
        fixed_versions: ["1.2.4", "1.3.0"],
      },
    ],
    locations: [{ path: "package.json" }],
    details: {
      kind: "advisory",
      advisory: { source: "repository" },
      repository: { url: repositoryUrl },
      scanner_origin: "Apiiro, Dependabot",
      weakness_ids: ["CWE-1321", "CWE-400"],
    },
  });
  expect(many!.locations).toEqual([{ path: "package.json", line: null }]);
  expect(many!.description).toContain(
    "Denial of service in example-parser (CVE-2026-10002)",
  );
  expect(single!.title).toBe(
    "example-parser 1.2.0: Prototype pollution in example-parser",
  );
  expect(maven!.packages![0]).toMatchObject({
    name: "org.example:library",
    installed_version: "2.0.0",
  });
  expect(unversioned!.packages![0]!.name).toBe("example-parser");
  expect(unversioned!.packages![0]!.installed_version ?? null).toBeNull();
  expect(result.read).toBe(4);
  expect(result.excluded).toEqual([]);
  expect(result.report!["skipped"]).toEqual({
    license_risks: 1,
    malicious_packages: 1,
    without_vulnerabilities: 1,
  });
});

test("Apiiro imports secrets without their previews", async () => {
  const { findings } = await read([secret]);
  const evidence = findings[0]!.evidence;
  expect(evidence).toMatchObject({
    title: "Generic secret",
    severity: "critical",
    code_revision: secret["commitSha"],
    locations: [{ path: "config/settings.yaml" }],
    details: {
      kind: "secret",
      scanner_origin: "Apiiro",
      secret: { type: "GenericSecret", validation_status: "Valid" },
    },
    source_data: {
      risk: { id: secret["id"], appearances: [{ branchName: "main" }] },
    },
  });
  const stored = JSON.stringify(findings);
  expect(secret["secretDigest"]).toBeString();
  for (const preview of [
    "previewLines",
    "censoredLines",
    "****",
    "secretDigest",
    secret["secretDigest"] as string,
  ])
    expect(stored).not.toContain(preview);
});

test("Apiiro keeps only listed fields of a secrets risk", async () => {
  const extended = {
    ...secret,
    futureField: "synthetic-unlisted-top",
    constructor: "synthetic-unlisted-prototype",
    statusOverride: {
      status: "Ignored",
      changedOn: "2026-01-16T00:00:00Z",
      message: "synthetic-unlisted-message",
    },
    appearances: [
      {
        ...(secret["appearances"] as Risk[])[0],
        futureField: { nested: "synthetic-unlisted-nested" },
      },
      "synthetic-unlisted-entry",
    ],
    entity: {
      ...(secret["entity"] as Risk),
      details: {
        ...(secret["entity"] as { details: Risk }).details,
        futureField: "synthetic-unlisted-deep",
      },
    },
    // A listed plain field never keeps an object.
    validity: { futureField: "synthetic-unlisted-object" },
  };
  const { findings } = await read([extended]);
  const stored = JSON.stringify(findings);
  for (const dropped of [
    "synthetic-unlisted",
    "futureField",
    "previewLines",
    "censoredLines",
    "secretDigest",
    secret["secretDigest"] as string,
    "****",
  ])
    expect(stored).not.toContain(dropped);
  expect(findings[0]!.evidence.source_data!["risk"]).toEqual({
    id: secret["id"],
    apiiroRiskUrl: secret["apiiroRiskUrl"],
    riskLevel: "Critical",
    riskStatus: "Open",
    riskCategory: "Secrets",
    ruleName: "Secrets in code",
    findingName: "Generic secret",
    findingCategory: null,
    secretType: "GenericSecret",
    secretTypeDescription: "Generic secret",
    detectionMethod: "PatternedKey",
    exposure: "Exposed",
    fileType: "Configuration",
    discoveredOn: secret["discoveredOn"],
    commitSha: secret["commitSha"],
    appearancesTotal: 1,
    changeLogTotal: 1,
    appearances: [
      {
        branchName: "main",
        commitSha: secret["commitSha"],
        commitTime: "2026-01-14T08:00:00Z",
        inDefaultBranch: true,
        inLatestCommit: true,
      },
    ],
    changeLog: [
      {
        branchName: "main",
        commitSha: secret["commitSha"],
        commitTime: "2026-01-14T08:00:00Z",
        occurrenceType: "Added",
      },
    ],
    entity: secret["entity"],
    source: secret["source"],
    sourceCode: secret["sourceCode"],
    statusOverride: { status: "Ignored", changedOn: "2026-01-16T00:00:00Z" },
  });
  // The category still governs the preview, save and replay of a partial
  // export. SAST and OSS fields must neither be retained nor skip the risk.
  await using fixture = await checkout();
  const partial = {
    ...extended,
    secretType: undefined,
    secretTypeDescription: undefined,
    issueTitle: "synthetic-unlisted-title",
    description: "synthetic-unlisted-description",
    dependencyName: "synthetic-unlisted-dependency",
    triageResult: "FalsePositive",
  };
  await fixture.writeJson([partial]);
  const cli = createCliTest(main);
  expect(
    await cli.runCli(
      [
        "publish",
        "findings",
        fixture.file,
        "--provider=apiiro",
        "--to=local",
        `--repository=${fixture.repository}`,
        `--source-repository-url=${repositoryUrl}`,
        `--source-key=${source.sourceKey}`,
        "--dry-run",
        "--format=json",
      ],
      cliDependencies({ environment: fixture.environment }),
    ),
    cli.stderr.text(),
  ).toBe(0);
  expect(JSON.parse(cli.stdout.text()).findings).toHaveLength(1);
  for (const dropped of ["synthetic-unlisted", "futureField", "secretDigest"])
    expect(cli.stdout.text()).not.toContain(dropped);
  const saved = await createAndReplayFinding(
    fixture,
    (await fixture.prepare()).preview,
  );
  expect(saved.evidence.details?.kind).toBe("secret");
  expect(JSON.stringify(saved)).not.toContain("synthetic-unlisted");
  const ambiguous = await read([{ ...partial, riskCategory: undefined }]);
  expect(ambiguous.findings).toHaveLength(0);
  expect(ambiguous.excluded[0]!.reason).toMatch(/secret previews/u);
  // SAST and OSS risks keep their other fields.
  const others = await read([
    { ...sast, futureField: "synthetic-kept" },
    { ...oss, futureField: "synthetic-kept" },
  ]);
  for (const { evidence } of others.findings)
    expect(evidence.source_data!["risk"]).toMatchObject({
      futureField: "synthetic-kept",
    });
  expect(others.findings[0]!.evidence.source_data!["risk"]).toEqual({
    ...sast,
    futureField: "synthetic-kept",
  });
});

test("Apiiro excludes risks without a repository and rejects another repository", async () => {
  const result = await read([
    { ...secret, entity: null },
    {
      ...sast,
      id: "keyless",
      entity: { details: { url: repositoryUrl, branchName: "main" } },
    },
    {
      ...sast,
      id: "unsupported",
      issueTitle: undefined,
      riskCategory: "Infrastructure",
    },
    { ...sast, id: "severity", riskLevel: "AutoIgnored" },
    { ...sast, id: "informational", riskLevel: "Informational" },
    {
      ...sast,
      id: "line",
      sourceCode: { filePath: "src/a.ts", lineNumber: 0 },
    },
  ]);
  expect(result.excluded.map((row) => row.reason)).toEqual([
    expect.stringMatching(/no repository URL/u),
    expect.stringMatching(/no repository key/u),
    expect.stringMatching(/Unsupported/u),
  ]);
  expect(
    result.findings.map((row) => [
      row.evidence.severity,
      row.evidence.locations,
    ]),
  ).toEqual([
    ["unknown", [{ path: "src/db/query.ts", line: 42 }]],
    ["informational", [{ path: "src/db/query.ts", line: 42 }]],
    ["high", [{ path: "src/a.ts", line: null }]],
  ]);
  const other = structuredClone(sast) as { entity: { details: Risk } };
  other.entity.details["url"] = "https://github.com/example/other";
  await expect(read([sast, other])).rejects.toThrow(/one repository/u);
  for (const skipped of [
    { ...other, triageResult: "FalsePositive" },
    { ...license, entity: other.entity },
  ])
    await expect(read([sast, skipped])).rejects.toThrow(/one repository/u);
  const branch = structuredClone(sast) as { entity: { details: Risk } };
  branch.entity.details["key"] = "example-project-release";
  branch.entity.details["branchName"] = "release";
  for (const risk of [branch, { ...branch, triageResult: "FalsePositive" }])
    await expect(read([sast, { ...risk, id: "branch" }])).rejects.toThrow(
      /one monitored repository/u,
    );
});

test("Apiiro imports SAST risks without an issue title", async () => {
  const { findingName: _, ...unnamed } = sast;
  const result = await read([
    { ...sast, id: "missing", issueTitle: undefined },
    { ...sast, id: "null", issueTitle: null },
    { ...unnamed, id: "policy", issueTitle: " " },
    {
      ...sast,
      id: "category-only",
      issueTitle: undefined,
      triageResult: undefined,
    },
  ]);
  expect(result.excluded).toEqual([
    expect.objectContaining({
      source_finding_id: "category-only",
      reason: expect.stringMatching(/Unsupported/u),
    }),
  ]);
  expect(result.findings.map((row) => row.evidence.title)).toEqual([
    sast["findingName"] as string,
    sast["findingName"] as string,
    "SAST findings in code",
  ]);
  expect(result.findings[0]!.evidence.details?.kind).toBe("sast");
});

test("the CLI imports Apiiro pages without exclusions and updates on replay", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(examplePages);
  const cli = createCliTest(main);
  const args = [
    "publish",
    "findings",
    fixture.file,
    "--provider=apiiro",
    "--to=local",
    `--repository=${fixture.repository}`,
    `--source-repository-url=${repositoryUrl}`,
    `--source-key=${source.sourceKey}`,
    "--dry-run",
  ];
  const dependencies = cliDependencies({ environment: fixture.environment });
  expect(await cli.runCli(args, dependencies), cli.stderr.text()).toBe(0);
  expect(cli.stderr.text()).toContain("Read: 5  Ready: 5  Excluded: 0");
  expect(cli.stderr.text()).toContain("Left out: 1 OSS license risk\n");
  // A preview, also of a false positive, does not create the local store.
  expect(existsSync(fixture.stateDirectory)).toBe(false);
  expect(cli.stderr.text()).not.toContain("Warning:");

  // An export of malicious packages alone is not an error: it exits 0 and the
  // summary says what was left out.
  const malware = { ...oss, vulnerabilities: [], malware: [{ name: "x" }] };
  await fixture.writeJson({ items: [malware, malware], next: "token" });
  for (const dryRun of [true, false]) {
    const empty = createCliTest(main);
    expect(
      await empty.runCli(
        dryRun ? args : [...args.slice(0, -1), "--yes"],
        dependencies,
      ),
      empty.stderr.text(),
    ).toBe(0);
    expect(empty.stderr.text()).toContain("Read: 0  Ready: 0  Excluded: 0");
    expect(empty.stderr.text()).toContain(
      "Left out: 2 malicious packages with no vulnerability\n",
    );
    expect(empty.stderr.text()).toContain("Warning: the last Apiiro page");
  }
  const emptyJson = createCliTest(main);
  expect(
    await emptyJson.runCli([...args, "--format=json"], dependencies),
    emptyJson.stderr.text(),
  ).toBe(0);
  expect(JSON.parse(emptyJson.stdout.text())).toMatchObject({
    read: 0,
    findings: [],
    report: { skipped: { malicious_packages: 2 }, lastPageHasNext: true },
  });

  // A false positive is imported with the verdict Apiiro gave it.
  await fixture.writeJson([falsePositive, license]);
  const json = createCliTest(main);
  expect(
    await json.runCli([...args, "--format=json"], dependencies),
    json.stderr.text(),
  ).toBe(0);
  const preview = JSON.parse(json.stdout.text());
  expect(preview.report.skipped).toEqual({
    license_risks: 1,
    malicious_packages: 0,
    without_vulnerabilities: 0,
  });
  expect(preview.source).toEqual({
    provider: "apiiro",
    source_key: source.sourceKey,
  });
  const saved = await createAndReplayFinding(fixture, preview);
  expect(saved.provider).toBe("apiiro");
  expect(saved.evidence.details?.scanner_verdict).toBe("FalsePositive");
  // A repeat import updates the saved risk by ID, with its new verdict.
  await fixture.writeJson([{ ...falsePositive, triageResult: "TruePositive" }]);
  expect(
    (await updateStoredFinding(fixture, saved)).evidence.details
      ?.scanner_verdict,
  ).toBe("TruePositive");
});

test("Apiiro previews and replays a file with a false positive and an exclusion", async () => {
  await using fixture = await checkout();
  await fixture.writeJson([
    license,
    falsePositive,
    { ...sast, id: "no-repository", entity: null },
    sast,
  ]);
  const { preview } = await fixture.prepare();
  const selection = {
    read: 3,
    findings: [falsePositive["id"] as string, sast["id"] as string],
    excluded: [{ position: 2, source_finding_id: "no-repository" }],
  };
  const selected = (input: typeof preview) => ({
    read: input.read,
    findings: input.findings.map((row) => row.source_finding_id),
    excluded: input.excluded.map(({ position, source_finding_id }) => ({
      position,
      source_finding_id,
    })),
  });
  expect(selected(preview)).toEqual(selection);
  expect(
    preview.findings.map((row) => row.evidence.details?.scanner_verdict),
  ).toEqual(["FalsePositive", "TruePositive"]);
  const replay = await fixture.prepareNormalized(
    JSON.parse(JSON.stringify(preview)),
  );
  expect(selected(replay.preview)).toEqual(selection);
  expect((await replay.import()).counts).toEqual({
    created: 2,
    updated: 0,
    unchanged: 0,
  });
  expect(
    (await fixture.read())
      .map((row) => [
        row.sourceFindingId,
        row.evidence.details?.scanner_verdict,
      ])
      .sort(),
  ).toEqual([
    [sast["id"] as string, "TruePositive"],
    [falsePositive["id"] as string, "FalsePositive"],
  ]);
});

test("Apiiro verifies the declared checkout for reports and normalized replay", async () => {
  await using fixture = await checkout();
  await fixture.writeJson([sast]);
  await expect(
    fixture.prepare({ sourceRepositoryUrl: undefined }),
  ).rejects.toThrow(/source-repository-url/u);
  // Saved findings are keyed by source key: it names the monitored repository.
  for (const [sourceKey, accepted] of [
    ["apiiro/example-project-develop", false],
    [`apiiro/${source.sourceKey}`, true],
  ] as const) {
    await using other = await localReportFixture(
      "apiiro.json",
      { ...source, sourceKey },
      { remote: repositoryUrl },
    );
    await other.writeJson([sast]);
    const prepared = other.prepare();
    if (accepted) await prepared;
    else
      await expect(prepared).rejects.toThrow(
        /source key must end with the exported repository key/u,
      );
  }
  const { preview } = await fixture.prepare();
  const wrongId = structuredClone(preview);
  wrongId.findings[0]!.source_finding_id = "different-id";
  await expect(fixture.prepareNormalized(wrongId)).rejects.toThrow(/identity/u);
  const wrongRepository = structuredClone(preview);
  wrongRepository.report!["repositoryUrl"] = "https://github.com/example/other";
  await expect(fixture.prepareNormalized(wrongRepository)).rejects.toThrow(
    /repository/u,
  );
  const nativeRepository = structuredClone(preview);
  (
    nativeRepository.findings[0]!.evidence.source_data!["risk"] as {
      entity: { details: Risk };
    }
  ).entity.details["url"] = "https://github.com/example/other";
  await expect(fixture.prepareNormalized(nativeRepository)).rejects.toThrow(
    /repository/u,
  );
  for (const key of ["example-project-release", undefined]) {
    const nativeKey = structuredClone(preview);
    (
      nativeKey.findings[0]!.evidence.source_data!["risk"] as {
        entity: { details: Risk };
      }
    ).entity.details["key"] = key;
    await expect(fixture.prepareNormalized(nativeKey)).rejects.toThrow(
      /identity and repository/u,
    );
  }
  // The stored verdict follows the retained risk, in both directions.
  expect(sast["triageResult"]).toBe("TruePositive");
  const relabeledRisk = structuredClone(preview);
  (relabeledRisk.findings[0]!.evidence.source_data!["risk"] as Risk)[
    "triageResult"
  ] = "FalsePositive";
  const relabeledEvidence = structuredClone(preview);
  relabeledEvidence.findings[0]!.evidence.details!.scanner_verdict =
    "FalsePositive";
  const withoutVerdict = structuredClone(preview);
  withoutVerdict.findings[0]!.evidence.details!.scanner_verdict = null;
  for (const mismatch of [relabeledRisk, relabeledEvidence, withoutVerdict])
    await expect(fixture.prepareNormalized(mismatch)).rejects.toThrow(
      /triage result of their retained risk/u,
    );
  // A source without a monitored repository key is not bound to a branch.
  const keyless = structuredClone(preview);
  keyless.report!["repositoryKey"] = null;
  (
    keyless.findings[0]!.evidence.source_data!["risk"] as {
      entity: { details: Risk };
    }
  ).entity.details["key"] = undefined;
  await expect(fixture.prepareNormalized(keyless)).rejects.toThrow(
    /identity and repository/u,
  );
  await fixture.writeJson([secret]);
  const secrets = (await fixture.prepare()).preview;
  await fixture.prepareNormalized(secrets);
  const extraText = structuredClone(secrets);
  extraText.findings[0]!.evidence.description = "synthetic-unlisted-text";
  const extraData = structuredClone(secrets);
  extraData.findings[0]!.evidence.source_data!["secretDigest"] =
    "synthetic-digest";
  const relabeled = structuredClone(secrets);
  const { evidence } = relabeled.findings[0]!;
  evidence.details!.kind = "sast";
  delete evidence.details!.secret;
  const risk = evidence.source_data!["risk"] as Risk;
  delete risk["secretType"];
  delete risk["secretTypeDescription"];
  risk["issueTitle"] = "synthetic-unlisted-title";
  for (const altered of [extraText, extraData, relabeled])
    await expect(fixture.prepareNormalized(altered)).rejects.toThrow(
      /only the fields that the apiiro reader keeps/u,
    );
  for (const previews of [
    { previewLines: ["synthetic preview"] },
    { secretDigest: "synthetic-secret-digest" },
    { appearances: [{ censoredLines: ["synthetic preview"] }] },
    { changeLog: [{ censoredLines: ["synthetic preview"] }] },
  ]) {
    const withPreviews = structuredClone(secrets);
    Object.assign(
      withPreviews.findings[0]!.evidence.source_data!["risk"] as Risk,
      previews,
    );
    await expect(fixture.prepareNormalized(withPreviews)).rejects.toThrow(
      /secret previews/u,
    );
  }
  // A replayed secrets finding holds only the fields that the reader keeps.
  for (const extra of [
    (risk: Risk) => (risk["futureField"] = "synthetic-unlisted"),
    (risk: Risk) => (risk["constructor"] = "synthetic-unlisted"),
    (risk: Risk) =>
      ((risk["appearances"] as Risk[])[0]!["futureField"] = "synthetic"),
    (risk: Risk) =>
      ((risk["entity"] as { details: Risk }).details["futureField"] = null),
    (risk: Risk) => (risk["validity"] = { nested: "synthetic-unlisted" }),
    (risk: Risk) => (risk["source"] = ["synthetic-unlisted"]),
    // A secrets finding stays one without its secret type.
    (risk: Risk) => {
      delete risk["secretType"];
      risk["futureField"] = "synthetic-unlisted";
    },
  ]) {
    const withExtra = structuredClone(secrets);
    extra(withExtra.findings[0]!.evidence.source_data!["risk"] as Risk);
    await expect(fixture.prepareNormalized(withExtra)).rejects.toThrow(
      /only the fields that the apiiro reader keeps/u,
    );
  }
  await fixture.writeJson([sast]);
  fixture.git(
    "remote",
    "set-url",
    "origin",
    "https://github.com/example/other",
  );
  await expect(fixture.prepare()).rejects.toThrow(/fetch remote/u);
  fixture.git("remote", "set-url", "origin", repositoryUrl);
  await expect(
    prepareNormalizedLocalImport(
      preview,
      { ...source, provider: "wiz", repository: fixture.repository },
      { environment: fixture.environment },
    ),
  ).rejects.toThrow(/apiiro provider/u);
});

test("Cloud rejects native and relabeled Apiiro evidence before credentials or network access", async () => {
  await using fixture = await checkout();
  await fixture.writeJson([sast]);
  const unexpected = mock(async () => {
    throw new Error("Unexpected Cloud call");
  });
  const deps = {
    environment: fixture.environment,
    fetch: unexpected,
    credentials: unexpected,
  };
  const options = { ...source, repository: fixture.repository };
  const cloudOptions =
    options as unknown as NormalizedExternalPublicationOptions;
  await expect(
    prepareExternalPublication(fixture.file, cloudOptions, deps),
  ).rejects.toThrow(/local/u);
  const { preview } = await fixture.prepare();
  await expect(
    prepareNormalizedExternalPublication(preview, cloudOptions, deps),
  ).rejects.toThrow(/local/u);
  await expect(
    prepareNormalizedExternalPublication(
      preview,
      { ...options, provider: "wiz" },
      deps,
    ),
  ).rejects.toThrow(/local/u);
  expect(unexpected).not.toHaveBeenCalled();
});
