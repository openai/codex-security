import { execFile, execFileSync } from "node:child_process";
import { promisify } from "node:util";
import { buildNodeModule } from "./support/test-subprocess.js";
import { readFile, rm, writeFile } from "node:fs/promises";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { gzipSync } from "node:zlib";
import {
  createPublicationFixture,
  options,
} from "./support/publication-fixture.js";
import { csvReport, csvRow } from "./support/wiz-csv-fixture.js";
import { expect, test } from "bun:test";
import { main } from "../src/cli.js";
import type { ExternalFindingEvidence } from "../src/external-import-models.js";
import { readExternalFindings } from "../src/external-findings-read.js";
import { readWizSelection, normalizeWizJson } from "../src/wiz-findings.js";
import { capture } from "./cli-fixtures.js";
import { expectCliExit } from "./support/cli-expect.js";
import { failingOutput } from "./support/cli-run.js";
import roundtripFixtures from "./fixtures/wiz-details-roundtrip.json" with { type: "json" };

const wizPackage = {
  id: "package",
  name: "CVE-2099-0001",
  detailedName: "example-package",
  severity: "HIGH",
  vulnerableAsset: { id: "synthetic-asset" },
};
const repository = { id: "wiz-repository", name: "example/project" };
const repositoryUrl = "https://github.com/example/project";
const inventory = {
  nodes: [
    {
      id: "wiz-branch-inventory",
      platform: "GITHUB",
      providerID: "github.com##example/project##feature/parser",
      type: "REPOSITORY_BRANCH",
      repository: { ...repository, url: repositoryUrl },
    },
  ],
  pageInfo: { hasNextPage: false },
};
const sast = {
  id: "occurrence-1",
  name: "Untrusted query construction",
  description: "Synthetic source finding",
  severity: "HIGH",
  status: "OPEN",
  createdAt: "2026-10-01T10:00:00.123Z",
  filePath: "src/query.ts",
  startLine: 10,
  endLine: 12,
  snippet: "query(input)",
  repository,
  repositoryBranch: {
    id: "wiz-branch",
    name: "example/project/feature/parser",
  },
  weaknesses: [{ id: "CWE-89", name: "SQL injection" }],
  origin: "THIRD_PARTY_SCANNER",
  remediationInstructions: "Use a parameterized query.",
  aiAnalysis: { verdict: "FALSE_POSITIVE" },
};
const secret = {
  id: "occurrence-1",
  name: "Example credential metadata",
  severity: "MEDIUM",
  type: "API_KEY",
  confidence: "HIGH",
  validationStatus: "NOT_VALIDATED",
  isEncrypted: false,
  isManaged: true,
  status: "RESOLVED",
  lastUpdatedAt: "2026-10-01T10:00:00.987Z",
  resolvedAt: "2026-10-02T10:00:00.987Z",
  rule: { id: "example-secret-rule", name: "Example API key", type: "API_KEY" },
  resource: {
    id: "wiz-branch",
    type: "REPOSITORY_BRANCH",
    name: "example/project/feature/parser",
    typedProperties: { repository },
  },
  secretDataEntities: [
    { id: "metadata-only", name: "Example detector metadata", type: "API_KEY" },
  ],
};
const iac = {
  id: "occurrence-1",
  name: "Example infrastructure setting",
  severity: "LOW",
  status: "OPEN",
  expectedContent: "",
  foundContent: "  ",
  matchContent: "enabled = true",
  filePath: "infra/main.tf",
  startLine: 20,
  endLine: 22,
  repository,
  branch: { id: "wiz-branch", name: "feature/parser" },
  platform: "TERRAFORM",
  cloudPlatform: "AWS",
  fileURL: "https://github.com/example/project/blob/main/infra/main.tf",
  wizUrl: "https://vendor.example.test/findings/occurrence-1",
  firstSeenAt: "2026-10-01T10:00:00Z",
  lastSeenAt: "2026-10-02T10:00:00Z",
  rule: { id: "example-rule", shortId: "EXAMPLE-1", name: "Example setting" },
  resourceGraphEntity: {
    id: "logical-resource",
    type: "BUCKET",
    properties: { deployed: false },
  },
  fileRemediation: { filePath: "infra/main.tf" },
};

function sastInventory(record: unknown, nodes: unknown[]) {
  return {
    data: {
      sastFindings: { nodes: [record] },
      versionControlResources: { nodes },
    },
  };
}

function envelope(root: string, nodes: unknown[], withInventory = true) {
  return {
    data: {
      [root]: { nodes, pageInfo: { hasNextPage: false } },
      ...(withInventory ? { versionControlResources: inventory } : {}),
    },
  };
}

async function read(contents: string | Buffer) {
  await using dir = await scopedTemporaryDirectory("wiz-findings-");
  const file = join(dir.path, "selected.json");
  await writeFile(file, contents);
  return (await readWizSelection(file, "cloud")).findings;
}

const parse = (payload: unknown) => normalizeWizJson(payload, "cloud");

test.each(["local", "cloud"] as const)(
  "Wiz excludes impossible update days before applying offsets (%s)",
  (target) => {
    const invalid = "2026-02-29T23:30:00-02:00";
    const leap = "2024-02-29T23:30:00.999-02:00";
    const result = normalizeWizJson(
      [
        { ...wizPackage, updatedAt: invalid },
        { ...wizPackage, id: "leap", updatedAt: leap },
        { ...wizPackage, id: "undated" },
      ],
      target,
    );
    expect(result.excluded).toMatchObject([
      {
        position: 1,
        source_finding_id: "package",
        reason: expect.stringContaining("updatedAt"),
      },
    ]);
    expect(
      result.findings.map(({ evidence }) => evidence.source_updated_at),
    ).toEqual([Date.UTC(2024, 2, 1, 1, 30) / 1000, null]);
    for (const [root, field, record] of [
      ["secretInstances", "lastUpdatedAt", secret],
      ["iacFindings", "updatedAt", iac],
    ] as const) {
      const source = envelope(root, [{ ...record, [field]: invalid }]);
      expect(normalizeWizJson(source, target).excluded).toMatchObject([
        { reason: expect.stringContaining(field) },
      ]);
    }
  },
);

test("SAST maps source range, CWE, scanner verdict, and repository inventory", () => {
  const parsed = parse(envelope("sastFindings", [sast]));
  expect(parsed.findings[0]).toMatchObject({
    source_finding_id: "sast:occurrence-1",
    evidence: {
      severity: "high",
      locations: [{ path: "src/query.ts", line: 10 }],
      branch: "example/project/feature/parser",
      code_revision: null,
      source_scan_id: null,
      source_updated_at: null,
      advisory_ids: [],
      packages: [],
      source_data: sast,
      details: {
        kind: "sast",
        repository: { ...repository, url: repositoryUrl },
        source_status: "OPEN",
        scanner_origin: "THIRD_PARTY_SCANNER",
        scanner_verdict: "FALSE_POSITIVE",
        weakness_ids: ["CWE-89"],
        remediation_instructions: sast.remediationInstructions,
        code: { end_line: 12, snippet: "query(input)" },
      },
    },
  });
  expect(parsed.findings[0]!.evidence).not.toHaveProperty("assessment");
});

test("repository secrets preserve detector and vendor validation metadata without inventing a source location or scanned revision", () => {
  const detailed = {
    ...secret,
    id: "detailed",
    path: "config/example.env",
    lineNumber: 3,
    vcsDetails: { initialCommitHash: "a".repeat(40) },
  };
  const parsed = parse(envelope("secretInstances", [secret, detailed]));
  expect(parsed.excluded).toEqual([]);
  expect(parsed.findings[0]!.evidence).toMatchObject({
    severity: "medium",
    branch: secret.resource.name,
    locations: [],
    source_updated_at: 1790848800,
    code_revision: null,
    source_data: secret,
    details: {
      kind: "secret",
      source_status: "RESOLVED",
      rule: { id: "example-secret-rule", name: "Example API key" },
      secret: {
        type: "API_KEY",
        confidence: "HIGH",
        validation_status: "NOT_VALIDATED",
        is_encrypted: false,
        is_managed: true,
        introduced_commit: null,
      },
    },
  });
  expect(parsed.findings[1]!.evidence).toMatchObject({
    locations: [{ path: detailed.path, line: 3 }],
    code_revision: null,
    details: { secret: { introduced_commit: "a".repeat(40) } },
    source_data: detailed,
  });
});

test("IaC keeps exact empty comparison text, the rule, file link, and logical resource separately", () => {
  const parsed = parse(envelope("iacFindings", [iac]));
  expect(parsed.excluded).toEqual([]);
  expect(parsed.findings[0]!.evidence).toMatchObject({
    url: iac.wizUrl,
    branch: iac.branch.name,
    source_updated_at: null,
    code_revision: null,
    source_data: iac,
    details: {
      kind: "iac",
      rule: {
        id: "example-rule",
        short_id: "EXAMPLE-1",
        name: "Example setting",
      },
      code: { end_line: 22, snippet: "enabled = true" },
      configuration: {
        platform: "TERRAFORM",
        cloud_platform: "AWS",
        expected: "",
        actual: "  ",
      },
      file_url: iac.fileURL,
    },
  });
});

test("bare package fields cannot disambiguate repository findings", () => {
  const ambiguous = ["repository", "repositoryBranch", "resource"].map(
    (field) => ({
      ...wizPackage,
      id: field,
      [field]: repository,
    }),
  );
  const result = parse([...ambiguous, wizPackage]);
  expect(result.findings.map((row) => row.source_finding_id)).toEqual([
    "package",
  ]);
  expect(result.excluded).toHaveLength(3);
  for (const row of result.excluded) expect(row.reason).toContain("named");
  const bound = { ...wizPackage, ...sast };
  expect(
    parse(envelope("sastFindings", [bound])).findings[0]?.evidence.details
      ?.kind,
  ).toBe("sast");
});

test("repository inventory joins on the nested repository ID and verifies a supplied URL", () => {
  const wrong = {
    id: repository.id,
    repository: { ...repository, id: "different", url: repositoryUrl },
  };
  const missing = parse(sastInventory(sast, [wrong]));
  expect(missing.excluded[0]?.reason).toContain(
    "verified source repository URL",
  );
  const conflict = {
    ...sast,
    repository: { ...repository, url: "https://github.com/example/other" },
  };
  expect(
    parse(envelope("sastFindings", [conflict])).excluded[0]!.reason,
  ).toContain("conflicting");
});

test("workload secrets and cloud configuration remain visible exclusions in a mixed explicit export", () => {
  const workload = {
    ...secret,
    id: "workload",
    resource: { ...secret.resource, type: "VIRTUAL_MACHINE" },
  };
  const parsed = parse({
    data: {
      versionControlResources: inventory,
      secretInstances: { nodes: [secret, workload] },
      configurationFindings: {
        nodes: [{ id: "configuration", name: "Example check" }],
      },
    },
  });
  expect(parsed.findings.map((row) => row.source_finding_id)).toEqual([
    "secret:occurrence-1",
  ]);
  expect(parsed.excluded).toMatchObject([
    {
      source_finding_id: "workload",
      reason: expect.stringContaining("Workload secrets"),
    },
    {
      source_finding_id: "configuration",
      reason: expect.stringContaining("Cloud configuration"),
    },
  ]);
});

test("an empty Wiz export cannot report a positive finding count", () => {
  const page = { nodes: [], totalCount: 20, pageInfo: { hasNextPage: false } };
  expect(() => parse({ data: { sastFindings: page } })).toThrow(
    "sastFindings.totalCount",
  );
  expect(
    parse({ data: { sastFindings: { ...page, totalCount: 0 } } }).read,
  ).toBe(0);
  expect(
    parse({
      data: { sastFindings: page, iacFindings: { nodes: [iac] } },
    }).read,
  ).toBe(1);
});

test("GraphQL errors and unfinished finding or inventory pages stop the import", () => {
  const complete = {
    data: {
      sastFindings: { nodes: [sast] },
      versionControlResources: inventory,
    },
  };
  expect(() =>
    parse({ ...complete, errors: [{ message: "partial" }] }),
  ).toThrow("GraphQL errors");
  const pageInfo = { hasNextPage: true };
  for (const [key, error] of [
    ["sastFindings", "response has another page"],
    ["versionControlResources", "inventory has another page"],
  ] as const) {
    const data = {
      ...complete.data,
      [key]: { ...complete.data[key], pageInfo },
    };
    expect(() => parse({ data })).toThrow(error);
  }
});

test("SAST cannot fabricate occurrence IDs, severity or line ranges", () => {
  const invalid = [
    { id: null },
    { severity: null },
    { startLine: null },
    { endLine: 9 },
  ];
  const rows = invalid.map((fields, i) => ({
    ...sast,
    id: String(i),
    ...fields,
  }));
  const result = parse(envelope("sastFindings", rows));
  expect(result.findings).toEqual([]);
  expect(result.excluded).toHaveLength(invalid.length);
});

test("source paths allow a literal colon and reject drives, absolute paths and parent components", () => {
  const allowed = "config:prod/schema.json";
  const paths = [
    allowed,
    "C:query.ts",
    "c:/query.ts",
    "D:\\query.ts",
    "/query.ts",
    "\\\\server\\query.ts",
    "../query.ts",
    "src/../query.ts",
  ];
  const rows = paths.map((filePath, i) => ({
    ...sast,
    filePath,
    id: String(i),
  }));
  const result = parse(envelope("sastFindings", rows));
  expect(result.findings.map((row) => row.evidence.locations)).toEqual([
    [{ path: allowed, line: 10 }],
  ]);
  expect(result.excluded).toHaveLength(paths.length - 1);
  for (const row of result.excluded)
    expect(row.reason).toContain("repository-relative paths");
});

test("new detail links and long source text follow the same Cloud constraints", () => {
  const good = { ...sast, snippet: "é".repeat(32768) };
  const tooLong = { ...good, id: "long", snippet: good.snippet + "!" };
  const unsafeUrl = {
    ...sast,
    id: "unsafe",
    repository: { ...repository, url: "https://user@example.test/project" },
  };
  const parsed = parse(envelope("sastFindings", [good, tooLong]));
  expect(parsed.findings[0]?.evidence.details?.code?.snippet).toBe(
    good.snippet,
  );
  expect(parsed.excluded[0]!.reason).toContain("65536 UTF-8 bytes");
  expect(
    parse(envelope("sastFindings", [unsafeUrl], false)).excluded[0]!.reason,
  ).toContain("without credentials");
});

const cloudFixture = createPublicationFixture();

type CloudFixture = Awaited<ReturnType<typeof cloudFixture>>;
async function interrupt(f: CloudFixture) {
  const original = await f.prepareFile();
  await f.failReadback(original);
  return original.preview;
}

async function resume(
  f: CloudFixture,
  original: Awaited<ReturnType<typeof interrupt>>,
  count = 1,
) {
  const retry = await f.prepareFile();
  expect(retry.preview.requests).toEqual(original.requests);
  await f.verifyAcknowledged(retry, count);
  return retry.preview;
}

test("the CLI publishes all three Wiz families with separate IDs for one vendor occurrence", async () => {
  const data = {
    versionControlResources: inventory,
    sastFindings: { nodes: [sast] },
    secretInstances: { nodes: [secret] },
    iacFindings: { nodes: [iac] },
  };
  const f = await cloudFixture({ data });
  const ids = ["sast:occurrence-1", "secret:occurrence-1", "iac:occurrence-1"];
  const preview = await expectCliExit(
    0,
    [...f.command, "--dry-run"],
    f.cliDeps,
  );
  expect(
    JSON.parse(preview.stdout).findings.map(
      (row: { source_finding_id: string }) => row.source_finding_id,
    ),
  ).toEqual(ids);
  expect(f.posts).toBeEmpty();
  await expectCliExit(0, [...f.command, "--yes"], f.cliDeps);
  const request = JSON.parse(f.posts[0]!);
  expect(request.items).toMatchObject([
    { source_finding_id: ids[0], evidence: { source_data: sast } },
    { source_finding_id: ids[1], evidence: { source_data: secret } },
    { source_finding_id: ids[2], evidence: { source_data: iac } },
  ]);
  data.sastFindings.nodes[0] = { ...sast, status: "RESOLVED" };
  await writeFile(f.file, JSON.stringify({ data }));
  expect((await (await f.prepareFile()).publish()).counts).toMatchObject({
    updated: 1,
    unchanged: 2,
  });
  expect(f.reports.get(ids[0]!)!.evidence.source_data?.["status"]).toBe(
    "RESOLVED",
  );
});

test.each(["sync", "async"] as const)(
  "approved finding publication survives %s diagnostic stream failures",
  async (kind) => {
    const f = await cloudFixture(envelope("sastFindings", [sast]));
    const stdout = capture();
    const stderr = failingOutput(kind);
    const code = await main(
      [...f.command.slice(0, -2), "--yes"],
      stdout.stream,
      stderr.stream,
      f.cliDeps,
    );
    await stderr.check();
    expect(code).toBe(0);
    expect(f.posts).toHaveLength(1);
    expect(stdout.text()).toContain("Verified: 1");
  },
);

test("normalized JSONL with leading blanks and CSV column names retains explicit identities and sparse details", async () => {
  const source_data = {
    columns: ["extra", ...Object.keys(csvRow), "other"],
    details: null,
  };
  const details = {
    kind: "sast",
    repository: { url: repositoryUrl },
    code: { snippet: "  " },
  };
  const encode = (id: string, details: unknown) =>
    JSON.stringify({
      source_finding_id: id,
      evidence: { title: "Normalized", severity: "high", source_data, details },
    });
  const rows = ["", encode("first", null), "", encode("second", details)];
  const jsonl = rows.join("\r\n");
  await expect(read(jsonl + "\r\n{\r\n")).rejects.toThrow("JSONL line 5:");
  const { findings } = await read(jsonl);
  expect(findings).toMatchObject([
    { source_finding_id: "first", evidence: { source_data } },
    { source_finding_id: "second", evidence: { source_data, details } },
  ]);
  expect(findings[0]!.evidence).not.toHaveProperty("details");
});

test("gzipped CSV with a BOM preserves the package and opaque cells", async () => {
  const row = {
    ...csvRow,
    ["__proto__"]: '{"admin":true}',
    constructor: "opaque",
    source_finding_id: "unused",
    evidence: "opaque",
    Extra: "'=SUM(1,2)",
  };
  const parsed = await read(gzipSync("\ufeff" + csvReport([row])));
  expect(parsed.read).toBe(1);
  expect(parsed.excluded).toEqual([]);
  expect(parsed.findings[0]).toMatchObject({
    source_finding_id: "csv-occurrence-1",
    evidence: {
      title: "example-package 1.0.0 CVE-2026-0001",
      description: csvRow["Description"],
      severity: "high",
      advisory_ids: ["CVE-2026-0001"],
      packages: [
        {
          name: "example-package",
          ecosystem: null,
          installed_version: "1.0.0",
          manifest_path: "package-lock.json",
          fixed_versions: ["2.0.0"],
        },
      ],
      locations: [{ path: "package-lock.json", line: null }],
      branch: null,
      code_revision: null,
      source_scan_id: null,
      source_updated_at: null,
      source_data: { format: "wiz-code-vulnerability-csv", row },
    },
  });
  expect(parsed.findings[0]!.evidence.details).toBeUndefined();
  const stored = parsed.findings[0]!.evidence.source_data!["row"];
  expect(Object.hasOwn(stored as object, "__proto__")).toBe(true);
});

test("CSV requires a severity and uses the first nonempty severity column", async () => {
  const changes: Record<string, string>[] = [
    { Severity: "", VendorSeverity: "MEDIUM" },
    { Severity: "", VendorSeverity: "" },
    { Severity: "", VendorSeverity: "NONE" },
    { Severity: "", VendorSeverity: "", CVSSSeverity: "" },
  ];
  const rows = changes.map((fields, i) => ({
    ...csvRow,
    ...fields,
    ID: String(i),
  }));
  const { findings, excluded } = await read(csvReport(rows));
  expect(excluded).toMatchObject([{ position: 4 }]);
  expect(findings.map(({ evidence }) => evidence.severity)).toEqual([
    "medium",
    "critical",
    "unknown",
  ]);
});

test("Wiz checks only the selected primary URL for each JSON finding", () => {
  const bad = "https://bad host/1";
  const packages = parse([{ ...wizPackage, portalUrl: bad }]);
  expect(packages.excluded).toMatchObject([{ position: 1 }]);
  const result = parse(
    envelope("iacFindings", [
      { ...iac, portalUrl: bad },
      { ...iac, id: "invalid", wizUrl: bad, portalUrl: iac.wizUrl },
      { ...iac, id: "fallback", wizUrl: "", portalUrl: bad },
    ]),
  );
  expect(result).toMatchObject({
    findings: [{ evidence: { url: iac.wizUrl } }],
    excluded: [{ position: 2 }, { position: 3 }],
  });
});

test("an unrated Wiz vendor score takes precedence over severity in JSON", () => {
  const rows = [
    { ...wizPackage, vendorSeverity: "NONE" },
    { ...wizPackage, id: "second", severity: "NONE" },
  ];
  const batch = parse(envelope("vulnerabilityFindings", rows, false));
  expect(batch.findings.map(({ evidence }) => evidence.severity)).toEqual([
    "unknown",
    "unknown",
  ]);
});

test("CSV reports malformed row positions and retains an independent occurrence", async () => {
  const changes: Record<string, string>[] = [
    { ID: "" },
    { AssetID: "" },
    { DetailedName: "" },
    { Severity: "bad" },
    { CloudPlatform: "AWS" },
    { CloudProviderURL: repositoryUrl },
    { LocationPath: "/../outside/package.json" },
    { LocationPath: "C:\\outside\\package.json" },
  ];
  const rows = changes.map((change, i) => ({
    ...csvRow,
    ID: String(i),
    ...change,
  }));
  rows.splice(2, 0, { ...csvRow, ID: "valid" });
  const { findings, excluded } = await read(csvReport(rows));
  expect(findings).toMatchObject([{ source_finding_id: "valid" }]);
  expect(excluded.map((row) => row.position)).toEqual([1, 2, 4, 5, 6, 7, 8, 9]);
});

test("Wiz rejects ambiguous GitHub repository claims before URL normalization", async () => {
  const urls = [
    "not-a-url",
    "https://@github.com/example/project/tree/main",
    "https://github.com\\example/project/tree/main",
    "https://github.com/ex\tample/project/tree/main",
    "https://github.com/example/%2e%2e/tree/main",
    "https://github.com/example/project%2Fother/tree/main",
    repositoryUrl + "/../other/tree/main",
    repositoryUrl + "/%2e%2e/other/tree/main",
    repositoryUrl + "/tree/../tree/main",
    repositoryUrl + "/tree/feature%2F..%2Fother",
    repositoryUrl + "/tree/main//src",
    repositoryUrl + "/tree/%5C",
    repositoryUrl + "/tree/%zz",
  ];
  const csv = await read(
    csvReport(
      urls.map((CloudProviderURL, i) => ({
        ...csvRow,
        ID: String(i),
        CloudProviderURL,
      })),
    ),
  );
  const json = parse(
    urls.map((cloudProviderURL, i) => ({
      ...wizPackage,
      id: String(i),
      vulnerableAsset: {
        id: "branch",
        nativeType: "github#repositoryBranch",
        cloudProviderURL,
      },
    })),
  );
  for (const batch of [csv, json]) {
    expect(batch.findings).toBeEmpty();
    expect(batch.excluded.map((row) => row.position)).toEqual(
      urls.map((_, i) => i + 1),
    );
    for (const row of batch.excluded)
      expect(row.reason).toContain("GitHub repository");
  }
});

test("Wiz preserves native repository claims and rejects conflicting sources", async () => {
  const branch = (id: string, cloudProviderURL: string) => ({
    ...wizPackage,
    id,
    vulnerableAsset: { id, type: "REPOSITORY_BRANCH", cloudProviderURL },
  });
  const group = "https://git.example.test/org/group/repo";
  const rows = [
    branch("github", repositoryUrl + "/tree/feature/parser"),
    branch("group", group),
    branch("port", "https://github.com:99999/example/project/tree/main"),
    {
      ...branch("conflict", repositoryUrl + "/tree/main"),
      format: "wiz-code-vulnerability-csv",
      row: {
        ...csvRow,
        CloudProviderURL: "https://github.com/example/other/tree/main",
      },
    },
  ];
  await using dir = await scopedTemporaryDirectory("wiz-branches-");
  const file = join(dir.path, "report.json");
  await writeFile(file, JSON.stringify(rows));
  const { findings, sourceRepositories } = await readExternalFindings(file, {
    provider: "wiz",
  });
  expect(sourceRepositories).toEqual([
    { url: repositoryUrl, platform: "github" },
    { url: group },
  ]);
  expect(findings.excluded.map((row) => row.source_finding_id)).toEqual([
    "port",
    "conflict",
  ]);
});

test.each(["local", "cloud"] as const)(
  "Wiz keeps encoded refs and excludes only malformed replay rows (%s)",
  async (target) => {
    await using dir = await scopedTemporaryDirectory("wiz-replay-");
    const file = join(dir.path, "report");
    const url = "HTTPS://Git.Example.test:443/Org/Repo";
    const row = {
      ...csvRow,
      CloudProviderURL: url + "/tree/release%2Fv1.2/?ref=1#top",
    };
    const invalid = { ...row, CloudProviderURL: url + "/TREE/main" };
    const select = () =>
      readExternalFindings(file, { provider: "wiz" }, target);
    await writeFile(file, csvReport([invalid, row]));
    const csv = await select();
    expect(csv.sourceRepositories).toEqual([{ url, platform: "github" }]);
    expect(csv.findings.excluded).toMatchObject([{ position: 1 }]);
    const [valid] = csv.findings.findings;
    expect(valid?.evidence.source_data).toMatchObject({ row });

    const bad = structuredClone(valid!);
    bad.evidence.source_data!["row"] = invalid;
    await writeFile(
      file,
      [bad, valid].map((item) => JSON.stringify(item)).join("\n"),
    );
    expect(await select()).toEqual(csv);
  },
);

test("Wiz CSV accepts an empty report and rejects duplicate occurrence IDs", async () => {
  expect(await read(csvReport([]))).toEqual({
    read: 0,
    findings: [],
    excluded: [],
  });
  await expect(read(csvReport([csvRow, csvRow]))).rejects.toThrow(
    "Duplicate source finding id",
  );
});

test("damaged CSV framing rejects the whole file", async () => {
  const valid = csvReport([csvRow]);
  for (const [data, error] of [
    [csvReport([csvRow], [...Object.keys(csvRow), "ID"]), "duplicate column"],
    [valid + '\r\n"short"', "wrong column count"],
    [valid + ',"extra"', "wrong column count"],
    [valid.slice(0, -1), "Invalid Wiz CSV"],
    [Buffer.concat([Buffer.from(valid), Buffer.from([0xff])]), "UTF-8"],
  ] as const) {
    await expect(read(data)).rejects.toThrow(error);
  }
});

test("CSV and its normalized rows bind to the same explicit Cloud port", async () => {
  const url = "https://github.example.test:443/example/project";
  const f = await cloudFixture({}, url.replace(":443", ""));
  const row = { ...csvRow, CloudProviderURL: url + "/tree/main" };
  await writeFile(f.file, csvReport([row]));
  const { findings: normalized, sourceRepositories } = await readWizSelection(
    f.file,
    "cloud",
  );
  expect(sourceRepositories).toEqual([{ url, platform: "github" }]);
  await expect(f.prepareFile()).rejects.toThrow("does not match");
  await expect(f.prepareNormalized(normalized)).rejects.toThrow(
    "does not match",
  );
  expect(f.state.sourceLookups).toBeEmpty();
  f.state.repositoryUrl = url;
  expect((await (await f.prepareFile()).publish()).verified).toBe(1);
  expect(
    (await (await f.prepareNormalized(normalized)).publish()).counts.unchanged,
  ).toBe(1);
});

test("Node resumes the same CSV request across locales and reordered Unicode columns", async () => {
  const f = await cloudFixture({});
  const row = {
    ...csvRow,
    z: "last",
    ä: "umlaut",
    é: "precomposed",
    "e\u0301": "combining",
  };
  const rows = [row, { ...row, ID: "csv-occurrence-2" }];
  const modulePath = await buildNodeModule("src/external-findings-publish.ts");
  const publish = async (locale: string) => {
    const { stdout } = await promisify(execFile)(
      Bun.which("node")!,
      [
        "--input-type=module",
        "-e",
        `
          const [module, file] = process.argv.slice(1);
          // Windows ICU reads the user locale independently of LC_ALL.
          if (process.platform === "win32") {
            const compare = String.prototype.localeCompare;
            String.prototype.localeCompare = function (other, locales = process.env.LANG, options) {
              return compare.call(this, other, locales, options);
            };
          }
          const { prepareExternalPublication } = await import(module);
          const prepared = await prepareExternalPublication(file, ${JSON.stringify(options)});
          const result = await prepared.publish().catch(error => {
            if (error.result?.savedSubmission) return error.result;
            throw error;
          });
          console.log(JSON.stringify({
            order: Math.sign("z".localeCompare("ä")), resumed: prepared.preview.resumed, ...result,
          }));
        `,
        pathToFileURL(modulePath).href,
        f.file,
      ],
      {
        env: {
          ...f.environment,
          LANG: locale,
          LC_ALL: locale,
          CODEX_SECURITY_CLOUD_BASE_URL: `http://127.0.0.1:${f.port}`,
        },
      },
    );
    return JSON.parse(stdout);
  };
  await writeFile(f.file, csvReport(rows));
  f.state.loseResponse = true;
  const first = await publish("en-US");
  const savedSubmission = await f.pendingPath();
  expect(first).toMatchObject({ order: 1, resumed: false, savedSubmission });
  expect(f.posts).toHaveLength(1);
  await writeFile(f.file, csvReport(rows, Object.keys(row).reverse()));
  const retry = await publish("sv-SE");
  expect(retry).toMatchObject({
    order: -1,
    resumed: true,
    status: "complete",
    verified: 2,
  });
  expect(f.posts).toEqual([f.posts[0]!, f.posts[0]!]);
  expect(await Bun.file(savedSubmission).exists()).toBe(false);
  expect([...f.reports.keys()]).toEqual([
    "csv-occurrence-1",
    "csv-occurrence-2",
  ]);
  expect(
    f.reports.get("csv-occurrence-1")!.evidence.source_data!["row"],
  ).toEqual(row);
});

// Expected details were serialized by the canonical Cloud validation model.
// Keep that readback independent of the CLI validator so nullable defaults cannot
// be hidden by a transport that merely echoes the submitted evidence.
test("sparse details match independently serialized Cloud readback", async () => {
  const records = roundtripFixtures.map(({ name, input }) => ({
    source_finding_id: name,
    evidence: {
      title: name,
      severity: "high",
      details: input,
      source_data: { details: null },
    },
  }));
  const f = await cloudFixture(records);
  const original = await interrupt(f);
  for (const { name, expected } of roundtripFixtures) {
    const report = f.reports.get(name)!;
    expect(report.evidence.details).toEqual(
      expected as ExternalFindingEvidence["details"],
    );
    report.evidence.details = expected as ExternalFindingEvidence["details"];
  }
  await resume(f, original, roundtripFixtures.length);
});

test("Wiz Cloud binding accepts GitHub case aliases while preserving exact evidence", async () => {
  const url = "https://github.example.test/Team/Project.git/";
  const branch = "TEAM/PROJECT.git/Feature/Parser";
  const record = {
    ...sast,
    repository: { url },
    repositoryBranch: { name: branch },
  };
  const f = await cloudFixture(
    envelope("sastFindings", [record], false),
    "https://github.example.test/team/project",
    "custom-github",
  );
  const prepared = await f.prepareFile({ ...options, repository: url });
  expect((await prepared.publish()).verified).toBe(1);
  expect(f.reports.get("sast:occurrence-1")!.evidence).toMatchObject({
    branch,
    details: { repository: { id: null, name: null, url } },
    source_data: record,
  });
});

test("Wiz JSONL file publication checks a retained branch host before source lookup", async () => {
  const source = "https://other.example.test/example/project";
  const row = {
    source_finding_id: "retained-branch",
    evidence: {
      title: "Vulnerable package",
      severity: "high",
      source_data: {
        vulnerableAsset: {
          nativeType: "github#repositoryBranch",
          cloudProviderURL: source + "/tree/main",
        },
      },
    },
  };
  const f = await cloudFixture(row, "https://git.example.test/example/project");
  await expect(f.prepareFile()).rejects.toThrow("does not match");
  expect(f.state.sourceLookups).toBeEmpty();
  expect(f.posts).toBeEmpty();
  f.state.repositoryUrl = source;
  expect((await (await f.prepareFile()).publish()).verified).toBe(1);
});

test("a raw or normalized Wiz selection must bind the same GitHub repository before source lookup", async () => {
  const url = "https://example.ghe.com/team/project";
  const f = await cloudFixture({}, url);
  const prepare = async (source: string) => {
    const record = { ...sast, repository: { url: source } };
    await writeFile(
      f.file,
      JSON.stringify(envelope("sastFindings", [record], false)),
    );
    return f.prepareFile();
  };
  for (const source of [
    url.replace("example", "other"),
    url.replace("https:", "http:"),
    url.replace(".com/", ".com:443/"),
    url + ".GIT/",
    url.replace("team/project", "team/other"),
  ])
    await expect(prepare(source)).rejects.toThrow("does not match");
  const { findings: foreign } = await readWizSelection(f.file, "cloud");
  await expect(f.prepareNormalized(foreign)).rejects.toThrow("does not match");
  expect(f.state.sourceLookups).toBeEmpty();
  expect(f.posts).toBeEmpty();
  expect(
    (await prepare(url.toUpperCase() + ".git/")).preview.findings,
  ).toHaveLength(1);
});

test.each(["named collection", "normalized JSONL"])(
  "Node reads 150,000 Wiz records from %s",
  async (format) => {
    const normalized = format === "normalized JSONL";
    const records = Array.from({ length: 150_000 }, (_, i) => ({
      ...wizPackage,
      id: `vendor-${i}`,
      description: "Synthetic package vulnerability evidence.",
      vendorSeverity: "HIGH",
    }));
    const encode = (source_data: (typeof records)[number]) =>
      JSON.stringify({
        source_finding_id: source_data.id,
        evidence: {
          title: "Synthetic package vulnerability",
          severity: "high",
          source_data,
        },
      });
    const modulePath = await buildNodeModule("src/wiz-findings.ts");
    const input = join(dirname(modulePath), "export.json");
    await writeFile(
      input,
      normalized
        ? records.map(encode).join("\n")
        : JSON.stringify(envelope("vulnerabilityFindings", records, false)),
    );
    // Large collections hit Node's argument limit if spread into a call.
    // Probing large JSONL as CSV can exhaust the heap before normalization.
    execFileSync(Bun.which("node")!, [
      ...(normalized ? ["--max-old-space-size=256"] : []),
      "--input-type=module",
      "-e",
      `
          import assert from "node:assert/strict";
          const { readWizSelection } = await import(process.argv[1]);
          const { findings, excluded } = (await readWizSelection(process.argv[2], "cloud")).findings;
          assert.equal(findings.length, 150000);
          assert.equal(excluded.length, 0);
          assert.equal(findings[0].source_finding_id, "vendor-0");
          assert.equal(findings.at(-1).source_finding_id, "vendor-149999");
          `,
      pathToFileURL(modulePath).href,
      input,
    ]);
  },
);

test("failed CLI preparations keep diagnostics with output filters and full output", async () => {
  const f = await cloudFixture();
  await rm(f.file);
  const fail = async (...flags: string[]) =>
    (
      await expectCliExit(
        2,
        [...f.command.slice(0, -2), ...flags, "--yes"],
        f.cliDeps,
      )
    ).stdout;
  expect(
    JSON.parse(await fail("--format", "json", "--filter-output", "counts")),
  ).toMatchObject({
    status: "failed",
    error: expect.stringContaining("ENOENT"),
  });
  await writeFile(f.file, "{");
  expect(
    JSON.parse(await fail("--format", "jsonl", "--full-output")),
  ).toMatchObject({
    ok: false,
    error: { code: "IMPORT_FAILED" },
    data: { status: "failed" },
    meta: { command: "publish findings" },
  });
  for (const flags of [[], ["--format", "yaml"]])
    expect(
      (await fail("--full-output", ...flags)).replace(/\s+/g, " "),
    ).toContain("--format json or --format jsonl");
  expect(f.state.catalogReads).toBe(0);
});

test("interrupted full output preserves acknowledged receipts and resumes after a repository rename", async () => {
  const f = await cloudFixture(envelope("sastFindings", [sast]));
  f.state.brokenReadback = true;
  const command = [...f.command, "--full-output", "--yes"];
  const run = async (exit: number) =>
    JSON.parse((await expectCliExit(exit, command, f.cliDeps)).stdout);
  const first = await run(2);
  expect(first).toMatchObject({
    ok: false,
    error: { code: "IMPORT_FAILED" },
    data: {
      status: "interrupted",
      counts: { created: 1 },
      verified: 0,
      savedSubmission: expect.any(String),
    },
  });
  expect(first.data.receipts).toHaveLength(1);
  expect(first.data.error).toContain("Readback unavailable");
  f.state.repositoryUrl = "https://github.com/example/renamed";
  const { preview } = await f.prepareFile();
  expect(preview.resumed).toBe(true);
  expect(preview.destination.url).toBe(f.state.repositoryUrl);
  expect(preview.requests).toEqual([JSON.parse(f.posts[0]!)]);
  f.state.brokenReadback = false;
  expect(await run(0)).toMatchObject({
    ok: true,
    data: { status: "complete", verified: 1 },
  });
  expect(f.posts).toHaveLength(1);
  expect(
    f.reports.get("sast:occurrence-1")!.evidence.details!.repository!.url,
  ).toBe(repositoryUrl);
});

// Synthetic nodes follow Wiz's documented VersionControlResources platform field.
const enterpriseUrl = "https://github.example.test/example/project";
function inventoryNode(
  platform: string | undefined,
  url = enterpriseUrl,
  name?: string,
) {
  return {
    id: "wiz-inventory-node",
    type: "REPOSITORY_BRANCH",
    platform,
    repository: { id: repository.id, url, name },
  };
}

test.each([false, true])(
  "publication checkpoints survive optional inventory platform changes (%j)",
  async (withHint) => {
    const inventory = inventoryNode(
      withHint ? "GITHUB" : undefined,
      "https://github.example.test/Example/Project",
    );
    const payload = sastInventory(
      { ...sast, repository: { id: repository.id } },
      [inventory],
    );
    const f = await cloudFixture(payload, enterpriseUrl);
    const original = await interrupt(f);
    inventory.platform = withHint ? undefined : "GITHUB";
    await writeFile(f.file, JSON.stringify(payload));
    const newer = f.reports.get("sast:occurrence-1")!;
    newer.version += 1;
    newer.evidence.description = "Newer Cloud evidence";
    expect((await resume(f, original)).findings).toEqual(original.findings);
    expect(f.reports.get("sast:occurrence-1")!.evidence.description).toBe(
      "Newer Cloud evidence",
    );
  },
);

test("a GitHub inventory hint accepts an equivalent supplied URL and preserves its spelling", () => {
  const url = "https://GITHUB.EXAMPLE.TEST/Example/PROJECT.git/";
  const record = { ...sast, repository: { ...repository, url } };
  const input = sastInventory(record, [inventoryNode("GITHUB")]);
  expect(parse(input).findings[0]?.evidence).toMatchObject({
    details: { repository: { url } },
    source_data: record,
  });
});

test("Wiz GitHub inventory only folds ASCII letters in repository paths", () => {
  const urls = [
    "https://github.example.test/org/kit",
    "https://github.example.test/org/Kit",
  ];
  const nodes = urls.map((url) => inventoryNode("GITHUB", url));
  expect(() => parse(sastInventory(sast, nodes))).toThrow("conflicting URLs");
});

test.each([undefined, "GITLAB", "github"])(
  "inventory platform %s does not imply GitHub custom-host matching",
  (platform) => {
    const record = {
      ...sast,
      repository: {
        ...repository,
        url: "https://github.example.test/Example/Project",
      },
    };
    const parsed = parse(sastInventory(record, [inventoryNode(platform)]));
    expect(parsed.findings).toEqual([]);
    expect(parsed.excluded[0]!.reason).toContain("conflicting repository URLs");
  },
);

test("equivalent inventory rows preserve publication identity when reordered", async () => {
  const branch = "PROJECT/COMPONENT/Feature";
  const record = {
    ...sast,
    repository: { id: repository.id },
    repositoryBranch: { name: branch },
  };
  const nodes = [
    inventoryNode(undefined),
    inventoryNode(
      undefined,
      "https://github.example.test/Example/Project.git",
      "project/component",
    ),
    inventoryNode(
      "GITHUB",
      "https://github.example.test/EXAMPLE/PROJECT",
      "project",
    ),
  ];
  const payload = sastInventory(record, nodes);
  const f = await cloudFixture(payload, enterpriseUrl);
  const original = await interrupt(f);
  expect(original.findings[0]?.evidence).toMatchObject({
    branch,
    source_data: record,
  });
  nodes.reverse();
  await writeFile(f.file, JSON.stringify(payload));
  expect((await resume(f, original)).findings).toEqual(original.findings);
});

test("a changed source branch or projected inventory name requires fresh approval", async () => {
  const input = (name: string, branch: string) =>
    sastInventory(
      {
        ...sast,
        repository: { id: repository.id },
        repositoryBranch: { name: branch },
      },
      [inventoryNode("GITHUB", repositoryUrl, name)],
    );
  const f = await cloudFixture(input("original", "main"));
  const original = await interrupt(f);
  const expectFresh = (preview: typeof original) => {
    expect(preview.resumed).toBe(false);
    expect(preview.requests[0]!.request_id).not.toBe(
      original.requests[0]!.request_id,
    );
  };
  const { findings: normalized } = await readWizSelection(f.file, "cloud");
  expect((await f.prepareNormalized(normalized)).preview.resumed).toBe(true);
  normalized.findings[0]!.evidence.branch = "changed";
  const typed = await f.prepareNormalized(normalized);
  expectFresh(typed.preview);
  expect(typed.preview.findings[0]!.evidence.branch).toBe("changed");

  for (const [name, branch] of [
    ["original", "changed"],
    ["updated", "main"],
  ] as const) {
    await writeFile(f.file, JSON.stringify(input(name, branch)));
    const { preview } = await f.prepareFile();
    expectFresh(preview);
    expect(preview.findings[0]!.evidence).toMatchObject({
      branch,
      details: { repository: { name } },
    });
  }
  await writeFile(f.file, JSON.stringify(input("original", "main")));
  await resume(f, original);
});

test("an altered display name in a pending request must fail before that request can be replayed", async () => {
  const f = await cloudFixture(envelope("sastFindings", [sast]));
  const path = await f.loseResponse(await f.prepareFile());
  const bytes = await readFile(path, "utf8");
  const altered = JSON.parse(bytes);
  altered.requests[0].items[0].evidence.details.repository.name = "other";
  await writeFile(path, JSON.stringify(altered));
  await expect(f.prepareFile()).rejects.toThrow(
    "Saved import evidence does not match the selected input",
  );
  await writeFile(path, bytes);
  await f.verifyReplay(await f.prepareFile());
});

test.each([
  ["GITHUB", "GITLAB"],
  ["GITLAB", "GITHUB"],
])("inventory platform conflicts reject %s before %s", (first, last) => {
  expect(() =>
    parse(
      sastInventory(
        sast,
        [first, undefined, last].map((platform) => inventoryNode(platform)),
      ),
    ),
  ).toThrow("conflicting platforms");
});

test.each([
  [undefined, "https://github.example.test/Example/Project"],
  ["GITLAB", "https://github.example.test/Example/Project"],
  ["GITHUB", "https://github.example.test/example/other"],
] as const)("rejects conflicting URLs in %s inventory: %s", (platform, url) => {
  const nodes = [inventoryNode(platform, url), inventoryNode(platform)];
  expect(() => parse(sastInventory(sast, nodes))).toThrow("conflicting URLs");
});
