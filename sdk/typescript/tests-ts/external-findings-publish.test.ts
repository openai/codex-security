import { wireJson } from "../src/record.js";
import {
  row as tenableFinding,
  selection as tenableSelection,
} from "./support/tenable.js";
import { readCrowdStrikeFindings } from "../src/crowdstrike-findings.js";
import * as timers from "node:timers/promises";
import { sonarCapture } from "./support/sonar-import-fixtures.js";
import {
  createPublicationFixture,
  normalized,
  options,
  publicationFailure,
} from "./support/publication-fixture.js";
import { readSubprocess } from "./support/shell.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import {
  snykJson,
  snykPluginExport,
  snykSarif,
} from "./support/snyk-import-fixtures.js";
import {
  opengrepJson,
  opengrepTraceJson,
} from "./support/opengrep-import-fixtures.js";
import {
  normalizeSnykFindingsExport,
  normalizeSnykJson,
  normalizeSnykSarif,
} from "../src/snyk-findings.js";
import {
  semgrepJson,
  semgrepPercentPathReports,
  semgrepSarif,
} from "./support/semgrep-import-fixtures.js";
import { endorFinding, endorSarif } from "./support/endor-import-fixtures.js";
import { normalizeEndorFindings } from "../src/endor-findings.js";
import { aclDescriptor, icacls } from "./support/windows-acl.js";
import { hash } from "node:crypto";
import { runInNewContext } from "node:vm";
import * as fs from "node:fs/promises";
import { writeCompactJson } from "./support/json.js";
import { mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { gzipSync } from "node:zlib";
import { DatabaseSync as Database } from "node:sqlite";
import { sqliteBusy } from "../src/sqlite.js";
import { NoPublishableFindingsError } from "../src/index.js";
import { expect, expectTypeOf, spyOn, test, mock } from "bun:test";
import {
  cloudReviewDigest,
  prepareExternalPublication,
  prepareNormalizedExternalPublication,
  type ExternalPublicationOptions,
  type ExternalPublicationProgress,
  type NormalizedExternalPublicationOptions,
  type PreparedExternalPublication,
} from "../src/external-findings-publish.js";
import {
  normalizeSemgrepPlatformFindings,
  selectSemgrepPlatformFindings,
  semgrepPlatformFormat,
} from "../src/semgrep-platform-findings.js";
import { normalizeSemgrepFindings } from "../src/semgrep-findings.js";
import { collectSemgrepPlatformFindings } from "../src/semgrep-platform-collector.js";
import { normalizeSnykIssues } from "../src/snyk-rest-findings.js";
import { snykRestFixture } from "./support/snyk-rest-fixtures.js";

import {
  snapshotNormalizedFindings,
  type ExternalFindings,
  type ExternalSourceRepository,
} from "../src/external-findings.js";
import {
  normalizeGitHubAdvisories,
  normalizeGitHubCodeScanningAlerts,
  readGitHubFindings,
} from "../src/github-findings.js";
import { privateReport } from "../src/private-finding-import.js";
import { normalizeWizJson, readWizSelection } from "../src/wiz-findings.js";
import { normalizeOpenGrepFindings } from "../src/opengrep-findings.js";
import {
  validateExternalEvidence,
  validateImportRequest,
  validateRepositories,
} from "../src/external-import-contract.js";
import type {
  FindingImportReceipt,
  FindingImportRequest,
} from "../src/external-import-models.js";
import { main } from "../src/cli.js";
import { githubDependabotAlert } from "./support/github-dependabot-fixtures.js";
import {
  importedAlert,
  importedAdvisory,
} from "./support/github-import-fixtures.js";
import { expectCliExit } from "./support/cli-expect.js";
import { createCliTest } from "./support/cli-run.js";
import { normalizeTrivyFindings } from "../src/trivy-findings.js";
import { normalizeInspectorFindings } from "../src/inspector-findings.js";
import {
  trivyReport,
  trivyReportWithManyLocations,
  trivyRepositoryHeader,
} from "./support/trivy-import-fixtures.js";
import {
  prepareNormalizedLocalImport,
  type LocalExternalFindingSelection,
  type StoredExternalFinding,
} from "../src/external-findings-local.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";
import {
  collectSelectedSemgrepGuardianFindings,
  listLocalExternalFindings,
  listLocalFindingPublications,
  prepareLocalExternalImport,
  prepareStoredFindingsPublication,
} from "../src/index.js";
import {
  inspectorCodeFinding,
  inspectorReport,
  inspectorPackageFinding,
  inspectorRepositoryUrl,
} from "./support/inspector-import-fixtures.js";
import {
  continuumDetail,
  continuumEvidenceArtifact,
  continuumIssueExport,
  continuumRepository,
  continuumValidationArtifact,
  patchArtifact,
} from "./support/continuum-import-fixtures.js";
import * as continuum from "../src/continuum-findings.js";
import { normalizeBlackDuckFindings } from "../src/blackduck-findings.js";
import { normalizeVeracodeFindings } from "../src/veracode-findings.js";
import {
  veracodeMixedPolicyPage,
  veracodePolicyPage,
  veracodePolicyRow,
} from "./support/veracode-import-fixtures.js";
import {
  blackDuckBomReport,
  blackDuckBomRow,
} from "./support/blackduck-import-fixtures.js";

const exampleRepository = "https://github.com/example/project";
const otherRepository = "https://github.com/example/other";
const cloudMismatch = /does not match .*Cloud repository/iu;
const fixture = createPublicationFixture();

function rejectCloudAccess(environment: NodeJS.ProcessEnv = {}) {
  const unexpected = mock(async () => {
    throw new Error("Unexpected Cloud access");
  });
  return { environment, credentials: unexpected, fetch: unexpected };
}

async function runJson(
  args: string[],
  deps: Parameters<typeof main>[3],
  exit = 0,
) {
  const cli = await expectCliExit(exit, args, deps);
  return JSON.parse(cli.stdout);
}

function selectedRows(
  ...findings: ExternalFindings["findings"]
): ExternalFindings {
  return { read: findings.length, findings, excluded: [] };
}

test("snapshot metadata describes serialized values", () => {
  const date = new Date(0);
  const { report } = snapshotNormalizedFindings({ report: { date } });
  expectTypeOf(report?.["date"]).toEqualTypeOf<unknown>();
  expect(report?.["date"]).toBe(date.toISOString());
});

test.each(["local", "cloud"] as const)(
  "checks raw numbers before capturing normalized evidence and reports on %s",
  (target) => {
    const raw = wireJson.rawJSON;
    const capture = (metric: unknown, inReport = false) => {
      const data = selectedRows(localFinding());
      if (inReport) data.report = { metric };
      else data.findings[0]!.evidence.source_data = { metric };
      return snapshotNormalizedFindings(data, undefined, target);
    };
    for (const inReport of [true, false]) {
      for (const token of ["1.0000000000000001", "-1e-400"])
        expect(() => capture(raw(token), inReport)).toThrow("loses precision");
      expect(() => capture(raw("1e400"), inReport)).toThrow("finite JSON");
      expect(() => capture(raw("9007199254740993"), inReport)).toThrow(
        "safe integer",
      );
    }
    expect(capture(raw("12.50E-1")).findings[0]?.evidence.source_data).toEqual({
      metric: 1.25,
    });
    const ordinary = { rawJSON: "1e400" };
    expect(capture(ordinary, true).report).toEqual({ metric: ordinary });
    expect(capture(1e-7, true).report).toEqual({ metric: 1e-7 });
    expect(capture(raw('"1.0000000000000001"'), true).report).toEqual({
      metric: "1.0000000000000001",
    });
  },
);

test("Cloud stops before expanding a shared subtree beyond its JSON depth limit", async () => {
  const deps = rejectCloudAccess();
  let reads = 0;
  let subtree: Record<string, unknown> = {
    get score() {
      reads++;
      return 7;
    },
  };
  for (let i = 0; i < 7; i++) subtree = { left: subtree, right: subtree };
  for (let i = 0; i < 20; i++) subtree = { child: subtree };
  const finding = localFinding();
  finding.evidence.source_data = subtree;
  const input = selectedRows(finding);

  await expect(
    prepareNormalizedExternalPublication(input, options, deps),
  ).rejects.toThrow("Cloud JSON depth limit of 20");
  expect(reads).toBe(0);
  expect(deps.credentials).not.toHaveBeenCalled();
  expect(snapshotNormalizedFindings(input).findings).toHaveLength(1);
  expect(reads).toBe(128);
});

test("incompatible map options fail before reading the file or authenticating", async () => {
  const deps = rejectCloudAccess();
  const settings = { ...options, inspectorProjectMap: new Map() };
  const message = "map requires the inspector provider";
  await expect(
    prepareNormalizedExternalPublication(
      selectedRows(localFinding()),
      settings,
      deps,
    ),
  ).rejects.toThrow(message);
  await expect(
    prepareExternalPublication("missing.json", settings, deps),
  ).rejects.toThrow(message);
});

test("Wiz's gzip JSON report retains finding identity, evidence and repository locations", async () => {
  const url = "https://github.com:443/example/project";
  const report = {
    id: "vendor-report-1",
    row: veracodePolicyRow(),
    name: "CVE-2026-0001",
    detailedName: "example-package",
    version: "1.2.3",
    fixedVersion: "1.2.4",
    vendorSeverity: "HIGH",
    detectionMethod: "LIBRARY",
    description: "Reported vulnerable package in the repository lockfile.",
    locationPath: "/pnpm-lock.yaml",
    lastDetectedAt: "2026-01-01T00:00:00Z",
    vulnerableAsset: {
      id: "vendor-repository-branch-1",
      nativeType: "github#repositoryBranch",
      name: "example/project/main",
      cloudProviderURL: url + "/tree/main",
    },
  };
  const f = await fixture();
  const rows = [
    report,
    {
      ...wizPackage,
      row: report.row,
      id: "veracode-static-policy:" + "a".repeat(64),
    },
    { ...wizPackage, id: "network", detectionMethod: "EXTERNAL_NETWORK_SCAN" },
  ];
  // Wiz can keep the .json filename while compression is enabled.
  await writeFile(
    f.file,
    gzipSync(rows.map((r) => JSON.stringify(r)).join("\n")),
  );
  const selection = await readWizSelection(f.file, "cloud");
  expect(selection.sourceRepositories).toEqual([{ url, platform: "github" }]);
  const parsed = selection.findings;
  expect(parsed.read).toBe(3);
  expect(parsed.excluded).toHaveLength(1);
  expect(parsed.excluded[0]?.source_finding_id).toBe("network");
  expect(parsed.excluded[0]?.reason).toContain("external network");
  expect(parsed.findings[0]).toMatchObject({
    source_finding_id: report.id,
    evidence: {
      severity: "high",
      packages: [{ name: "example-package", manifest_path: "pnpm-lock.yaml" }],
      locations: [{ path: "pnpm-lock.yaml" }],
      source_updated_at: null,
      code_revision: null,
      source_data: report,
    },
  });
  f.state.repositoryUrl = otherRepository;
  await expect(f.prepareFile()).rejects.toThrow(cloudMismatch);
  await expect(f.prepareNormalized(parsed)).rejects.toThrow(cloudMismatch);
  expect(f.posts).toHaveLength(0);
  f.state.repositoryUrl = url;
  const result = await (await f.prepareFile()).publish();
  expect(result.counts.created).toBe(2);
  expect(result.verified).toBe(2);

  expect([...f.reports.keys()]).toEqual([report.id, rows[1]!.id]);
});

test("Wiz raw events explain the expected report before Cloud authentication", async () => {
  const f = await fixture({
    codeAnalyzerDetails: { commit: { ref: "main" } },
    scannersRunStatuses: {
      vulnerabilities: { enabled: true, status: "SUCCESS" },
    },
    analytics: { numVulnerabilityFindings: 3 },
  });
  await expect(
    prepareExternalPublication(f.file, options, rejectCloudAccess()),
  ).rejects.toThrow("scan metadata rather than vulnerability records");
});

const dependabot = { ...githubDependabotAlert(), source: "extra" };
const composerRow = {
  ...blackDuckBomRow(),
  packageUrl: "pkg:composer/example/library@2.0",
};
const composer = blackDuckBomReport([composerRow]);
const policy = veracodePolicyPage([veracodePolicyRow(1)]);

for (const [provider, report, expected] of [
  ["github", [dependabot], { url: dependabot.html_url }],
  [
    "blackduck",
    composer,
    {
      source_data: { sourceRepositoryUrl: exampleRepository },
      packages: [
        {
          name: "example/library",
          ecosystem: "composer",
          installed_version: "2.0",
        },
      ],
    },
  ],
  [
    "veracode",
    [policy],
    {
      source_data: {
        sourceRepositoryUrl: exampleRepository,
        row: veracodePolicyRow(1),
      },
    },
  ],
] as const) {
  test(`${provider} replays the original native finding after a lost response and a preview edit`, async () => {
    const f = await fixture(report, otherRepository);
    const settings = {
      ...options,
      provider,
      ...(provider !== "github" && { sourceRepositoryUrl: exampleRepository }),
    };
    const prepare = () => f.prepareFile(settings);
    await expect(prepare()).rejects.toThrow(/does not match/i);
    f.state.repositoryUrl = exampleRepository;
    const first = await prepare();
    // The caller owns the preview and may edit typed and native fields.
    const { evidence } = first.preview.requests[0]!.items[0]!;
    evidence.url = otherRepository;
    evidence.source_data!["sourceRepositoryUrl"] = otherRepository;
    await f.loseResponse(first);
    expect(JSON.parse(f.posts[0]!)).toMatchObject({
      source: { provider },
      items: [{ evidence: expected }],
    });
    expect((await f.verifyReplay(await prepare())).counts.created).toBe(1);
    expect((await (await prepare()).publish()).counts.unchanged).toBe(1);
  });
}

test("Dependabot checks projected repository paths before case folding", async () => {
  const f = await hostedFixture(
    "github",
    [githubDependabotAlert(17, "example/kit")],
    "https://github.com/example/kit",
  );
  const rows = await readGitHubFindings(f.file);
  const repository = { url: "https://github.com/example/Kit" };
  rows.findings[0]!.evidence.details = { kind: "sast", repository };
  await expect(f.prepareNormalized(rows)).rejects.toThrow(cloudMismatch);
  repository.url = "https://github.com/Example/Kit";
  expect((await f.prepareNormalized(rows)).preview.requests).toHaveLength(1);
});

test("Dependabot authenticates the alert ID and URL when projecting evidence", async () => {
  const f = await hostedFixture("github", [dependabot], otherRepository);
  const alert = (await readGitHubFindings(f.file)).findings[0]!;
  const select = () => f.prepareNormalized(selectedRows(alert));
  await expect(select()).rejects.toThrow(/does not match/i);
  const { source_finding_id: id } = alert;
  alert.source_finding_id = "github.com/example/other/dependabot/2";
  await expect(select()).rejects.toThrow(/source finding ID/i);
  alert.source_finding_id = id;
  alert.evidence.url = githubDependabotAlert(2).html_url;
  await expect(select()).rejects.toThrow(/alert URL/i);
  delete alert.evidence.source_data;
  alert.evidence.url = dependabot.url.replace("project", "%70roject");
  await expect(select()).rejects.toThrow(/does not match/i);
  f.state.repositoryUrl = exampleRepository;
  expect((await select()).preview.requests).toHaveLength(1);

  alert.source_finding_id = "alert-1";
  f.state.repositoryUrl = otherRepository;
  alert.evidence.url = dependabot.url + "/?page=1";
  await expect(select()).rejects.toThrow(/does not match/i);
  alert.evidence.url = dependabot.url.replace("https:", "http:");
  await expect(select()).rejects.toThrow("HTTPS");
  alert.evidence.url = dependabot.url;
  alert.evidence.source_data = {
    security_vulnerability: dependabot.security_vulnerability,
  };
  await expect(select()).rejects.toThrow(/does not match/i);
  expect(f.posts).toHaveLength(0);
  f.state.repositoryUrl = exampleRepository;
  expect((await (await select()).publish()).counts.created).toBe(1);
  expect((await (await select()).publish()).counts.unchanged).toBe(1);
});

async function guardianCapture() {
  const examples = new URL(
    "../../../examples/normalized-import/",
    import.meta.url,
  );
  const readExample = async (name: string) =>
    JSON.parse(await readFile(new URL(name, examples), "utf8"));
  return collectSelectedSemgrepGuardianFindings(
    await readExample("guardian-selection.json"),
    { callTool: () => readExample("guardian-response.json") },
  );
}

test("stored Trivy and Guardian findings survive source deletion and independent lost responses", async () => {
  const cloud = await fixture();
  await using local = await storedPublicationFixture(cloud);
  const { repository, deps } = local;
  const report = trivyReportWithManyLocations();
  const repeated = report.Results[1]!;
  const trivyFile = cloud.file;
  await writeCompactJson(trivyFile, report);
  const prepareTrivy = () =>
    prepareLocalExternalImport(
      trivyFile,
      {
        repository,
        provider: "trivy",
        sourceKey: "npm/main",
        trivyScanRoot: ".",
      },
      deps,
    );
  expect((await (await prepareTrivy()).import()).counts.created).toBe(2);
  repeated.Vulnerabilities[0]!.Title = "Updated local evidence";
  await writeCompactJson(trivyFile, report);
  expect((await (await prepareTrivy()).import()).counts).toEqual({
    created: 0,
    updated: 1,
    unchanged: 1,
  });
  await rm(trivyFile);

  const guardian = await guardianCapture();
  const guardianImport = await local.store(
    "semgrep",
    normalizeSemgrepFindings(guardian, {}, "local"),
  );
  expect(guardianImport.counts.created).toBe(1);

  const rows = await listLocalExternalFindings({ repository }, deps);
  const current = rows.find(
    (row) => row.provider === "trivy" && row.version === 2,
  )!;
  expect(current.evidence.locations).toHaveLength(101);
  const selected = [current, rows.find((row) => row.provider === "semgrep")!];
  const selection = {
    repository,
    findings: selected.map(({ id, version }) => ({ id, version })),
  };
  const { groups } = await local.prepare(selection);
  expect(groups).toHaveLength(2);
  const reviewedEnvironment = cloud.state.environmentId;
  cloud.state.environmentId = "different-environment";
  const changed = await local.prepare(selection);
  await expect(changed.groups[0]!.publish(groups[0]!.reviewId)).rejects.toThrow(
    /review/i,
  );
  cloud.state.environmentId = reviewedEnvironment;
  expect(cloud.posts).toHaveLength(0);

  for (const group of groups) {
    cloud.state.loseResponse = true;
    await expect(group.publish(group.reviewId)).rejects.toMatchObject({
      result: { status: "interrupted" },
    });
  }
  const lostBodies = cloud.posts.slice();
  expect(lostBodies).toHaveLength(2);
  for (const group of groups) {
    const resumed = await local.group(group.selection);
    resumed.preview.findings[0]!.source_finding_id = "different-id";
    resumed.preview.destination.id = "different-destination";
    expect((await resumed.publish(group.reviewId)).status).toBe("complete");
    const completed = await local.group(group.selection);
    await expect(completed.publish(group.reviewId)).rejects.toThrow(/review/i);
  }
  expect(cloud.posts).toEqual(lostBodies.concat(lostBodies));
  expect(cloud.reports.size).toBe(2);
  const projected = cloud.reports.get(current.sourceFindingId)!.evidence;
  expect(projected.locations).toHaveLength(100);
  expect(projected.locations!.at(-1)).toEqual({
    path: "workspace/package-lock.json",
    line: 496,
  });
  expect(projected.source_data?.["package"]).toMatchObject({
    Locations: repeated.Packages[0]!.Locations,
  });
  const history = await listLocalFindingPublications({ repository }, deps);
  expect(history).toHaveLength(2);
  for (const row of selected) {
    const remoteRow = cloud.reports.get(row.sourceFindingId)!;
    expect(remoteRow).toMatchObject({
      source: { provider: row.provider, source_key: row.sourceKey },
      source_finding_id: row.sourceFindingId,
      version: 1,
      evidence: { title: row.evidence.title },
    });
    const link = history.find((item) => item.id === row.id)!;
    expect(link).toMatchObject({
      version: row.version,
      outcome: "created",
      cloudFindingId: remoteRow.canonical_finding_id,
      destinationId: options.repository,
    });
    expect(cloud.receipts.has(link.receiptId)).toBe(true);
  }
  expect(await listLocalExternalFindings({ repository }, deps)).toEqual(rows);
});

function blockReceiptWrites(directory: string) {
  const database = new Database(join(directory, "workbench.sqlite3"));
  database.exec(`CREATE TRIGGER reject_receipts BEFORE INSERT ON external_finding_publications
    BEGIN SELECT RAISE(ABORT, 'receipt write interrupted'); END`);
  return database;
}

test.each(["complete", "conflict"])(
  "stored publication recovers SQLite receipts before retiring a %s submission",
  async (finish) => {
    const cloud = await fixture();
    const rows = Array.from(
      { length: finish === "conflict" ? 101 : 1 },
      (_, i) => localFinding("row-" + i),
    );
    if (finish === "conflict") cloud.state.conflictingFindingId = "row-100";
    await using local = await storedPublicationFixture(cloud);
    const imported = await local.store("wiz", selectedRows(...rows));
    const group = await local.group(imported.importId!);
    using database = blockReceiptWrites(local.stateDirectory);
    await expect(group.publish(group.reviewId)).rejects.toThrow(
      /receipt write interrupted/,
    );
    expect(cloud.receipts.size).toBe(1);
    const [originalReceiptId] = cloud.receipts.keys();
    expect(await local.history()).toEqual([]);
    database.exec("DROP TRIGGER reject_receipts");
    cloud.state.conflictingFindingId = undefined;

    const retry = await local.group(group.selection);
    const result = await retry.publish(group.reviewId);
    expect(result.status).toBe("complete");
    const firstBatch = cloud.posts[0]!;
    expect(cloud.posts.filter((body) => body === firstBatch)).toHaveLength(1);
    const links = await local.history();
    expect(links).toHaveLength(rows.length);
    expect(links).toContainEqual(
      expect.objectContaining({
        id: imported.findings[0]!.id,
        receiptId: originalReceiptId,
        outcome: "created",
      }),
    );
  },
);

test("a checkout change between batches stops new writes but preserves the first receipt", async () => {
  const cloud = await fixture();
  await using local = await storedPublicationFixture(cloud);
  const original = join(local.root, "original");
  const rows = Array.from({ length: 101 }, (_, i) => localFinding("row-" + i));
  const imported = await local.store("wiz", selectedRows(...rows));
  local.deps.fetch = async (url, init) => {
    const response = await cloud.deps.fetch(url, init);
    if (init.method === "POST" && cloud.posts.length === 1)
      await fs.rename(local.repository, original);
    return response;
  };
  const group = await local.group(imported.importId!);
  await expect(group.publish(group.reviewId)).rejects.toThrow(
    "Repository path changed",
  );
  expect(cloud.posts).toHaveLength(1);
  await fs.rename(original, local.repository);
  const retry = await local.group(group.selection);
  expect((await retry.publish(group.reviewId)).verified).toBe(101);
  expect(cloud.posts.map((body) => JSON.parse(body).items.length)).toEqual([
    100, 1,
  ]);
  expect(await local.history()).toHaveLength(101);
});

test("a reset retains the saved request until SQLite records its accepted receipt", async () => {
  const cloud = await fixture();
  await using local = await storedPublicationFixture(cloud);
  const imported = await local.store(
    "wiz",
    selectedRows(localFinding("scope")),
  );
  const group = await local.group(imported.importId!);
  using database = blockReceiptWrites(local.stateDirectory);
  await expect(group.publish(group.reviewId)).rejects.toThrow(
    "receipt write interrupted",
  );
  expect(cloud.posts).toHaveLength(1);
  const [receiptId] = cloud.receipts.keys();
  cloud.state.marker = "generation-2";
  cloud.reports.clear();
  await expect(local.prepare(group.selection)).rejects.toThrow(
    "receipt write interrupted",
  );
  database.exec("DROP TRIGGER reject_receipts");
  await expect(local.prepare(group.selection)).rejects.toThrow("reset");
  expect(await local.history()).toMatchObject([{ receiptId }]);
  const fresh = await local.group(group.selection);
  await expect(fresh.publish(group.reviewId)).rejects.toThrow("changed");
  expect(cloud.posts).toHaveLength(1);
});

test("identical evidence at a later local version cannot inherit an earlier receipt", async () => {
  const cloud = await fixture();
  await using local = await storedPublicationFixture(cloud);
  const row = localFinding("pinned");
  const store = (finding: typeof row) =>
    local.store("wiz", selectedRows(finding));
  const first = await store(row);
  const original = await local.group(first.importId!);
  using database = blockReceiptWrites(local.stateDirectory);
  await expect(original.publish(original.reviewId)).rejects.toThrow(
    "receipt write interrupted",
  );
  database.exec("DROP TRIGGER reject_receipts");

  const direct = await prepareNormalizedExternalPublication(
    { read: 1, findings: [row], excluded: [] },
    { repository: options.repository, provider: "wiz", sourceKey: "selected" },
    local.deps,
  );
  expect(direct.preview.resumed).toBe(false);

  await store({
    ...row,
    evidence: { ...row.evidence, title: "Changed title" },
  });
  const restored = await store(row);
  expect(restored.findings[0]!.version).toBe(3);
  cloud.state.marker = "generation-2";
  cloud.reports.clear();
  const current = await local.group(restored.importId!);
  expect(current.preview.resumed).toBe(false);
  await expect(current.publish(original.reviewId)).rejects.toThrow("changed");
  expect(await local.history()).toEqual([]);
  expect(cloud.posts).toHaveLength(1);
});

test("--yes cannot start a second private job for a reimport in a replacement checkout", async () => {
  const { f, inbox, deps, uploads, jobs } = await privateUploadFixture(
    [],
    "wiz",
  );
  await using local = await storedPublicationFixture(f, deps.fetch);
  await using other = await localFindingsFixture({
    remote: f.state.repositoryUrl,
  });
  const { repository } = local;
  const save = () => local.store("wiz", selectedRows(localFinding()));
  const prepare = (importId: string) =>
    prepareStoredFindingsPublication({ repository, importId }, options, {
      ...local.deps,
      unattended: true,
    });
  const a = await save();
  const first = (await prepare(a.importId!)).groups[0]!;
  const failure = await publicationFailure({
    preview: first.preview,
    publish: () => first.publish(first.reviewId),
  });
  const path = failure.result.savedSubmission!;
  const bytes = await readFile(path, "utf8");
  const original = join(local.root, "original");
  await fs.rename(repository, original);
  await fs.rename(other.repository, repository);
  const b = await save();
  expect(b.findings[0]!.id).not.toBe(a.findings[0]!.id);
  await expect(prepare(b.importId!)).rejects.toThrow("checkout");
  expect(await readFile(path, "utf8")).toBe(bytes);
  expect(await local.history()).toEqual([]);
  expect(uploads).toHaveLength(1);
  expect(jobs).toHaveLength(0);
  await fs.rename(repository, other.repository);
  await fs.rename(original, repository);
  inbox.recoverUpload = true;
  const retry = (await prepare((await save()).importId!)).groups[0]!;
  expect(retry.preview.resumed).toBe(true);
  expect((await retry.publish(first.reviewId)).status).toBe("complete");
  expect(uploads).toHaveLength(1);
  expect(jobs).toHaveLength(1);
  expect(await local.history()).toMatchObject([{ id: a.findings[0]!.id }]);
  // Completed jobs no longer veto a separate selection.
  await fs.rename(repository, original);
  await fs.rename(other.repository, repository);
  expect((await prepare(b.importId!)).groups[0]!.preview.resumed).toBe(false);
});

test("--yes checks private inbox overlap after reordering or splitting a report in a replacement checkout", async () => {
  const { f, inbox, deps, uploads, jobs } = await privateUploadFixture(
    [],
    "wiz",
  );
  await using local = await storedPublicationFixture(f, deps.fetch);
  await using other = await localFindingsFixture({
    remote: f.state.repositoryUrl,
  });
  const { repository } = local;
  const cli = {
    ...f.cliDeps,
    cloudFetch: deps.fetch,
    environment: local.deps.environment,
    currentDirectory: () => repository,
  };
  async function publish(ids: string[], exit = 2) {
    const saved = await local.store(
      "wiz",
      selectedRows(...ids.map((id) => localFinding(id))),
    );
    return runJson(
      [
        "publish",
        "findings",
        "--to",
        "cloud",
        "--repository",
        options.repository,
        "--import-id",
        saved.importId!,
        "--yes",
        "--format",
        "json",
      ],
      cli,
      exit,
    );
  }

  const { accountId, accessToken } = f.state;
  const interrupted = await publish(["one", "two"]);
  expect(interrupted.status).toBe("interrupted");
  const path = interrupted.savedSubmission;
  const bytes = await readFile(path, "utf8");
  await fs.rename(repository, join(local.root, "original"));
  await fs.rename(other.repository, repository);
  for (const ids of [["two", "one"], ["two"]]) {
    expect((await publish(ids)).error).toContain("checkout");
  }
  await f.signIn("second-account", "second-token");
  expect((await publish(["new", "one"])).error).toContain(
    "another Cloud account",
  );
  expect(await readFile(path, "utf8")).toBe(bytes);

  // A legacy whole-file hash cannot rule out overlap, even for a new finding.
  const legacy = JSON.parse(bytes);
  expect(legacy.findingDigests).toEqual([
    expect.stringMatching(/^[a-f0-9]{64}$/u),
    expect.stringMatching(/^[a-f0-9]{64}$/u),
  ]);
  expect(bytes).not.toContain("Example vulnerable package");
  expect(bytes).not.toContain(accessToken);
  delete legacy.findingDigests;
  await writeFile(path, JSON.stringify(legacy));
  for (const id of ["one", "new"]) {
    expect((await publish([id])).error).toContain("another Cloud account");
  }
  expect(await readFile(path, "utf8")).toBe(JSON.stringify(legacy));
  expect(await local.history()).toEqual([]);
  expect(uploads).toHaveLength(1);
  expect(jobs).toHaveLength(0);

  await writeFile(path, bytes);
  inbox.interruptUpload = false;
  expect((await publish(["new"], 0)).status).toBe("complete");
  expect(await local.history()).toMatchObject([
    { accountId: "second-account" },
  ]);
  // A terminal receipt for the separate upload must not veto another selection.
  await f.signIn(accountId, accessToken);
  expect((await publish(["new"], 0)).status).toBe("complete");
  expect(uploads).toHaveLength(3);
  for (const upload of uploads.slice(1)) {
    expect(JSON.parse(upload.bytes).findings).toMatchObject([
      { source_finding_id: "new" },
    ]);
  }
  expect(jobs).toHaveLength(2);
  expect(await readFile(path, "utf8")).toBe(bytes);
});

test("--yes checks pending repository evidence across reader modes even for an older checkpoint", async () => {
  const f = await fixture();
  await using local = await storedPublicationFixture(f);
  const row = localFinding();
  const a = await local.store("wiz", selectedRows(row));
  const group = await local.group(a.importId!);
  const path = await f.loseResponse({
    preview: group.preview,
    publish: () => group.publish(group.reviewId),
  });
  const prepare = (
    finding = row,
    environment: NodeJS.ProcessEnv = local.deps.environment,
  ) =>
    prepareNormalizedExternalPublication(
      selectedRows(finding),
      {
        repository: options.repository,
        provider: "wiz",
        sourceKey: "selected",
      },
      { ...local.deps, environment, unattended: true },
    );
  await expect(prepare()).rejects.toThrow("checkout");
  expect(
    (
      await prepare(row, {
        ...local.deps.environment,
        CODEX_SECURITY_CLOUD_BASE_URL:
          "https://other.example.test/backend-api/aardvark",
      })
    ).preview.resumed,
  ).toBe(false);
  const { accountId, requests } = JSON.parse(await readFile(path, "utf8"));
  const legacy = JSON.stringify({ accountId, requests });
  await writeFile(path, legacy);
  await expect(prepare()).rejects.toThrow("checkout");
  expect((await prepare(localFinding("another"))).preview.resumed).toBe(false);
  expect(await readFile(path, "utf8")).toBe(legacy);
  expect(f.posts).toHaveLength(1);
});

test.each(["selection", "pending-account"])(
  "stored publication rejects a checkout replaced while waiting for the %s lock",
  async (lock) => {
    const cloud = await fixture();
    await using local = await storedPublicationFixture(cloud);
    const stored = await local.store("wiz", selectedRows(localFinding()));
    const first = await local.group(stored.importId!);
    const path = await cloud.loseResponse({
      preview: first.preview,
      publish: () => first.publish(first.reviewId),
    });
    const original = await readFile(path, "utf8");
    // Retries need the selection lock. New selections for this source also
    // wait for the shared lock protecting pending submissions across accounts.
    const selection = basename(path, ".pending.json") + ".lock.sqlite";
    const directory = dirname(path);
    const account = (await readdir(directory)).find(
      (name) => name.endsWith(".lock.sqlite") && name !== selection,
    );
    const next =
      lock === "selection"
        ? stored
        : await local.store("wiz", selectedRows(localFinding("other")));
    const prepared = await local.group(next.importId!);
    using guard = new Database(
      join(directory, lock === "selection" ? selection : account!),
    );
    guard.exec("BEGIN EXCLUSIVE");
    const { result } = await startWaiting(() =>
      prepared.publish(prepared.reviewId),
    );
    await fs.rename(local.repository, join(local.root, "original"));
    await mkdir(local.repository);
    guard.exec("ROLLBACK");
    await expect(result).rejects.toThrow("Repository path changed");
    expect(cloud.posts).toHaveLength(1);
    expect(await readFile(path, "utf8")).toBe(original);
    expect(
      (await readdir(directory)).filter((name) =>
        name.endsWith(".pending.json"),
      ),
    ).toEqual([basename(path)]);
  },
);

test("--yes rechecks pending evidence under the lock when another publisher uses different pins", async () => {
  const f = await fixture();
  await using local = await storedPublicationFixture(f);
  const row = localFinding();
  const stored = await local.store("wiz", selectedRows(row));
  const prepared = (
    await prepareStoredFindingsPublication(
      { repository: local.repository, importId: stored.importId! },
      options,
      { ...local.deps, unattended: true },
    )
  ).groups[0]!;
  const direct = await prepareNormalizedExternalPublication(
    selectedRows(row),
    { repository: options.repository, provider: "wiz", sourceKey: "selected" },
    local.deps,
  );
  const pending = await f.loseResponse(direct);
  const bytes = await readFile(pending, "utf8");
  await expect(prepared.publish(prepared.reviewId)).rejects.toThrow("checkout");
  expect(f.posts).toHaveLength(1);
  expect(await readFile(pending, "utf8")).toBe(bytes);
  expect(await local.history()).toEqual([]);
});

test("stored findings recover a private inbox upload and retain its job receipt", async () => {
  const { f, inbox, deps, uploads, jobs } = await privateUploadFixture(
    [],
    "wiz",
  );
  await using local = await storedPublicationFixture(f, deps.fetch);
  const { repository } = local;
  const row = localFinding();
  const imported = await local.store("wiz", selectedRows(row));
  const first = await local.group(imported.importId!);
  expect(first.selection).toEqual({ repository, importId: imported.importId! });
  await expect(first.publish(first.reviewId)).rejects.toMatchObject({
    result: { status: "interrupted" },
  });
  expect(await local.history()).toEqual([]);
  inbox.recoverUpload = true;
  const retry = await local.group(first.selection);
  const result = await retry.publish(first.reviewId);
  expect(result.status).toBe("complete");
  expect(uploads).toHaveLength(1);
  expect(JSON.parse(uploads[0]!.bytes).findings[0].source_finding_id).toBe(
    row.source_finding_id,
  );
  expect(jobs).toHaveLength(1);
  expect(await local.history()).toMatchObject([
    {
      id: imported.findings[0]!.id,
      version: 1,
      outcome: "private_job",
      destinationId: options.repository,
      receiptId: result.privateJob!.id,
    },
  ]);
});

test.each([true, false])(
  "repository severity exclusions keep the approved requests on retry (initial advertisement %s)",
  async (advertised) => {
    const f = await fixture([
      normalized("unreported", "unknown"),
      normalized("invalid", "unsupported"),
      normalized("reported", "high"),
    ]);
    const header = "Codex-Security-Repository-Import-Severities";
    const severities = "critical,high,medium,low,informational";
    if (advertised) f.state.catalogHeaders[header] = severities;
    const first = await f.prepareFile();
    const selected = advertised ? ["reported"] : ["unreported", "reported"];
    expect(first.preview.findings.map((f) => f.source_finding_id)).toEqual(
      selected,
    );
    expect(f.state.sourceLookups.sort()).toEqual([...selected].sort());
    expect(first.preview.excluded.map(({ position }) => position)).toEqual(
      advertised ? [1, 2] : [2],
    );
    if (advertised)
      expect(first.preview.excluded[0]?.reason).toContain('severity "unknown"');
    await f.loseResponse(first);
    f.state.catalogHeaders = advertised ? {} : { [header]: severities };
    const retry = await f.prepareFile();
    expect(retry.preview.resumed).toBe(true);
    expect(retry.preview.requests).toEqual(first.preview.requests);
    expect(retry.preview.excluded).toEqual(first.preview.excluded);
    const result = await retry.publish();
    expect(result).toMatchObject({
      status: "partial",
      read: 3,
      ready: selected.length,
      verified: selected.length,
      unacknowledged: 0,
    });
    expect(f.posts).toEqual([f.posts[0]!, f.posts[0]!]);
  },
);

test("readback must preserve report identity and evidence, allowing ./ on literal colon paths", async () => {
  const path = "schema:prod.json";
  const other = "https://example.test/file.json";
  const evidence = {
    ...normalized().evidence,
    locations: [
      { path, line: 5 },
      { path: other, line: 8 },
    ],
    packages: [{ name: "example", manifest_path: path }],
    source_data: { original_path: path },
  };
  const f = await fixture([{ ...normalized(), evidence }]);
  await f.loseResponse(await f.prepareFile());
  const reload = (changed?: string) =>
    prepareExternalPublication(f.file, options, {
      ...f.deps,
      fetch: async (url, init) => {
        const response = await f.deps.fetch(url, init);
        if (!new URL(url).pathname.includes("/source_reports/"))
          return response;
        const report = await response.json();
        if (changed === "id")
          return Response.json({ ...report, id: `aif_${"0".repeat(64)}` });
        if (changed === "environment")
          return Response.json({
            ...report,
            environment_id: "unexpected-environment",
          });
        const { locations, packages, source_data } = report.evidence;
        locations[0].path =
          changed === "path" ? "./different:file.json" : "./" + path;
        packages[0].manifest_path =
          changed === "manifest" ? "./other.json" : "./" + path;
        if (changed === "raw") source_data.original_path = "./" + path;
        if (changed === "URL") locations[1].path = "./" + other;
        return Response.json(report);
      },
    });
  for (const field of ["id", "environment", "path", "manifest", "raw", "URL"])
    await expect((await reload(field)).publish(), field).rejects.toThrow(
      "Cloud readback did not match",
    );
  expect(await (await reload()).publish()).toMatchObject({
    verified: 1,
    counts: { created: 1 },
  });
  expect(f.posts).toEqual([f.posts[0]!, f.posts[0]!]);
  expect(JSON.parse(f.posts[0]!).items[0].evidence).toMatchObject(evidence);
});

test("repository severity restrictions exclude unsupported rows before lookups; private imports retain them", async () => {
  const report = await guardianCapture();
  report.structuredContent.findings[0]!["severity"] = "UNSPECIFIED";
  const { f, prepareFile } = await privateUploadFixture(report, "semgrep");
  f.state.catalogHeaders = {
    "Codex-Security-Repository-Import-Severities": "high",
  };
  await expect(prepareFile()).rejects.toMatchObject({
    selection: {
      read: 1,
      findings: [],
      excluded: [
        {
          position: 1,
          source_finding_id: expect.stringMatching(/semgrep-guardian/),
        },
      ],
    },
  });
  expect(f.state.catalogReads).toBe(1);
  expect(f.state.sourceLookups).toEqual([]);
  f.state.catalogHeaders[privateProvidersHeader] = "semgrep";
  const { preview } = await prepareFile();
  expect(preview.privateImport?.format).toBe("security.findings.v1");
  expect(preview.findings.map(({ evidence }) => evidence.severity)).toEqual([
    "unknown",
  ]);
  expect(preview.excluded).toEqual([]);
  expect(f.posts).toHaveLength(0);
});

test("a zero-record report needs no Cloud account, destination lookup, confirmation, or submission", async () => {
  const f = await fixture([]);
  await rm(f.environment.CODEX_HOME, { recursive: true });
  const fetch = spyOn(f.cliDeps, "cloudFetch");
  const { ok, data } = await runJson(
    [...f.command, "--full-output", "--dry-run"],
    f.cliDeps,
  );
  expect(fetch).not.toHaveBeenCalled();
  expect(ok).toBe(true);
  expect(data).toMatchObject({
    status: "empty",
    published: false,
    dryRun: true,
    read: 0,
    ready: 0,
    findings: [],
    excluded: [],
  });
  expect(data).not.toHaveProperty("destination");
  expect(data).not.toHaveProperty("accountId");
  await expect(readdir(f.environment.CODEX_SECURITY_STATE_DIR)).rejects.toThrow(
    "ENOENT",
  );
});

test("an empty monitored Snyk capture finishes without an upload after catalog lookup", async () => {
  const report = snykRestFixture("open-source");
  report.pages = [{ startingAfter: null, responseJson: '{"data":[]}' }];
  const f = await fixture(report, report.sourceRepositoryUrl);
  const explicit = f.commandFor("snyk");
  const detected = [...explicit];
  detected.splice(detected.indexOf("--provider"), 2);
  for (const command of [explicit, detected]) {
    expect(await runJson(command, f.cliDeps)).toMatchObject({
      status: "empty",
      published: false,
      source: { provider: "snyk", source_key: options.sourceKey },
    });
  }
  expect(f.posts).toHaveLength(0);
});

test("an entirely excluded report fails with all positions intact and a short diagnostic", async () => {
  const f = await fixture(
    Array.from({ length: 500 }, (_, index) =>
      normalized(`id-\x1b[2J${index}`, "unsupported"),
    ),
  );
  await rm(f.environment.CODEX_HOME, { recursive: true });
  const cli = await expectCliExit(
    2,
    [...f.command, "--dry-run", "--full-output"],
    f.cliDeps,
  );
  const output = JSON.parse(cli.stdout);
  expect(output).toMatchObject({
    ok: false,
    error: { code: "IMPORT_FAILED" },
    data: { status: "failed", read: 500, ready: 0 },
  });
  expect(
    output.data.excluded.map((row: { position: number }) => row.position),
  ).toEqual(Array.from({ length: 500 }, (_, index) => index + 1));
  expect(output.data.excluded.at(-1)).toMatchObject({
    source_finding_id: "id-\x1b[2J499",
    reason: expect.any(String),
  });
  expect(cli.stderr).not.toContain("Item 500");
  expect(output.error.message).not.toContain("Item 500");
  const terminal = await expectCliExit(
    2,
    [...f.command.slice(0, -2), "--yes"],
    f.cliDeps,
  );
  expect(terminal.stderr).toContain("Excluded item 1:");
  expect(terminal.stderr).toContain("Showing 5 of 500 exclusions");
  expect(terminal.stderr).not.toContain("Excluded item 6:");
  expect(terminal.stderr).not.toContain("\x1b");
  for (const full of [false, true]) {
    const filtered = await runJson(
      [
        ...f.command,
        "--dry-run",
        "--filter-output=read",
        ...(full ? ["--full-output"] : []),
      ],
      f.cliDeps,
      2,
    );
    if (full)
      expect(filtered).toMatchObject({ ok: false, error: output.error });
    expect(full ? filtered.data : filtered).toEqual({
      status: "failed",
      error: output.error.message,
      read: 500,
      ready: 0,
    });
  }
  const flags = [
    ...f.command.slice(0, -1),
    "jsonl",
    "--full-output",
    "--filter-output=excluded",
  ];
  const failure = await runJson(flags, f.cliDeps, 2);
  expect(failure.data.excluded).toEqual(output.data.excluded);
  expect(failure.meta.command).toBe("publish findings");
  expect(
    await runJson([...flags, "--token-limit=5"], f.cliDeps, 2),
  ).toMatchObject({
    ok: false,
    data: expect.any(String),
    meta: { nextOffset: 5 },
  });
  const count = await runJson([...flags, "--token-count"], f.cliDeps, 2);
  expect(count.error).toEqual(failure.error);
  expect(count.meta.tokenCount).toBeGreaterThan(5);
  expect(count).not.toHaveProperty("data");
  expect(f.posts).toHaveLength(0);
});

test("normalized imports reject inconsistent counts and exclusion positions before destination access", async () => {
  const deps = rejectCloudAccess();
  const exclusion = {
    position: 1,
    source_finding_id: null,
    reason: "Excluded row",
  };
  const valid = selectedRows(localFinding());
  for (const [selection, error] of [
    [{ ...valid, read: 0 }, "Every source record"],
    [
      { ...valid, read: 3, excluded: [exclusion, exclusion] },
      "excluded position",
    ],
    [
      { ...valid, read: 2, excluded: [{ ...exclusion, position: 3 }] },
      "excluded position",
    ],
  ] satisfies [ExternalFindings, string][]) {
    await expect(
      prepareNormalizedLocalImport(selection, options, deps),
    ).rejects.toThrow(error);
    await expect(
      prepareNormalizedExternalPublication(selection, options, deps),
    ).rejects.toThrow(error);
  }
  expect(deps.credentials).not.toHaveBeenCalled();
});

test("normalized imports check the serialized report and exclusions before destination access", async () => {
  const deps = rejectCloudAccess();
  const valid = selectedRows(localFinding());
  const exclusion = {
    position: 2,
    source_finding_id: null,
    reason: "Excluded",
  };
  for (const [fields, message] of [
    [{ report: 42 }, "Report metadata"],
    [{ excluded: [{ ...exclusion, reason: 42 }] }, "reason"],
    [
      { excluded: [{ ...exclusion, source_finding_id: false }] },
      "source_finding_id",
    ],
    [{ excluded: "" }, "excluded"],
  ] as const) {
    const selection = {
      ...valid,
      toJSON: () => ({ ...valid, read: 2, ...fields }),
    };
    await expect(
      prepareNormalizedExternalPublication(selection, options, deps),
    ).rejects.toThrow(message);
    await expect(
      prepareNormalizedLocalImport(selection, options, deps),
    ).rejects.toThrow(message);
  }
  expect(deps.credentials).not.toHaveBeenCalled();
});

test("normalized Cloud publication requires a Cloud provider before authentication", async () => {
  const deps = rejectCloudAccess();
  await expect(
    prepareNormalizedExternalPublication(
      selectedRows(localFinding()),
      {
        ...options,
        // @ts-expect-error A JavaScript caller can supply an unsupported provider.
        provider: "invalid",
      },
      deps,
    ),
  ).rejects.toThrow("Unsupported Cloud import provider");
  expect(deps.credentials).not.toHaveBeenCalled();
});

test("normalized SDK callers can distinguish an empty report from exclusions without authenticating", async () => {
  for (const selection of [
    { read: 0, findings: [], excluded: [] },
    {
      read: 1,
      findings: [],
      excluded: [
        { position: 1, source_finding_id: null, reason: "Not an occurrence" },
      ],
    },
  ]) {
    const prepared = prepareNormalizedExternalPublication(
      selection,
      options,
      rejectCloudAccess(),
    );
    await expect(prepared).rejects.toBeInstanceOf(NoPublishableFindingsError);
    await expect(prepared).rejects.toMatchObject({ selection });
  }
});

test("a failed scanner run is not an empty successful import", async () => {
  const f = await fixture({
    version: "1.100.0",
    results: [],
    errors: [{ message: "example scan error" }],
  });
  expect(
    await runJson(
      [
        ...f.commandFor("semgrep"),
        "--source-repository-url",
        exampleRepository,
        "--yes",
      ],
      f.cliDeps,
      2,
    ),
  ).toMatchObject({
    status: "failed",
    error: expect.stringContaining("scan errors"),
  });
  expect(f.posts).toHaveLength(0);
});

async function hostedFixture(
  provider: NormalizedExternalPublicationOptions["provider"],
  records?: unknown,
  url = exampleRepository,
) {
  const cloud = await fixture(records, url);
  const settings = { ...options, provider };
  function withSources(
    sourceRepositories?: readonly ExternalSourceRepository[],
  ) {
    const deps = { ...cloud.deps, sourceRepositories };
    return {
      prepareFile: (sourceRepositoryUrl?: string) =>
        prepareExternalPublication(
          cloud.file,
          { ...settings, sourceRepositoryUrl },
          deps,
        ),
      prepareNormalized: <Input extends ExternalFindings>(
        input: Input,
        selectedProvider: FindingImportRequest["source"]["provider"] = provider,
      ) =>
        prepareNormalizedExternalPublication(
          input,
          { ...settings, provider: selectedProvider },
          deps,
        ),
    };
  }
  return { ...cloud, ...withSources(), withSources };
}

test("one Snyk Cloud selection cannot mix monitors of the same repository", async () => {
  const capture = snykRestFixture("open-source");
  const report = normalizeSnykIssues(capture);
  const second = normalizeSnykIssues({
    ...capture,
    apiOrigin: "https://api.au.snyk.io",
    pages: [
      {
        startingAfter: null,
        responseJson: capture.pages[0]!.responseJson.replace(
          "44444444-4444-4444-8444-444444444444",
          "55555555-5555-4555-8555-555555555555",
        ),
      },
    ],
  });
  const cloud = await hostedFixture(
    "snyk",
    capture,
    capture.sourceRepositoryUrl,
  );
  await expect(
    cloud.prepareNormalized(
      selectedRows(...report.findings, ...second.findings),
    ),
  ).rejects.toThrow("Snyk project scope");
  expect(cloud.posts).toBeEmpty();
});

test("private GitLab SSH findings respect case in reader, typed, and catalog URLs", async () => {
  const url = "https://scm.example.test/Team/Project";
  const report = snykRestFixture("code", { sourceRepositoryUrl: url });
  const project = JSON.parse(report.projectJson);
  project.attributes.origin = "gitlab";
  project.relationships.target.data.attributes.url =
    "git@scm.example.test:Team/Project.git";
  report.projectJson = JSON.stringify(project);
  const references: ExternalSourceRepository[] = [{ url, platform: "gitlab" }];
  const input = normalizeSnykIssues(report, "cloud", references);
  const f = await fixture(report, url);
  const settings = { ...options, provider: "snyk" as const };
  const deps = { ...f.deps, sourceRepositories: references };
  const file = () => prepareExternalPublication(f.file, settings, deps);
  const sdk = () => prepareNormalizedExternalPublication(input, settings, deps);

  f.state.repositoryUrl = url.toLowerCase();
  await expect(file()).rejects.toThrow(/repository|project/iu);
  await expect(sdk()).rejects.toThrow(/repository|project/iu);
  f.state.repositoryUrl = url;
  const differentReader = {
    ...deps,
    sourceRepositories: [
      ...references,
      { url: url.toLowerCase(), platform: "gitlab" as const },
    ],
  };
  await expect(
    prepareExternalPublication(f.file, settings, differentReader),
  ).rejects.toThrow(/repository|project/iu);
  await expect(
    prepareNormalizedExternalPublication(input, settings, differentReader),
  ).rejects.toThrow(/repository|project/iu);
  const mislabeled = structuredClone(input);
  mislabeled.findings[0]!.evidence.details!.repository!.url = url.toLowerCase();
  await expect(
    prepareNormalizedExternalPublication(mislabeled, settings, deps),
  ).rejects.toThrow(/repository|project/iu);
  expect(f.posts).toHaveLength(0);
  expect((await (await file()).publish()).counts.created).toBe(1);
  expect((await (await sdk()).publish()).counts.unchanged).toBe(1);
});

function selectedSemgrepReport(
  project: { name: string; url: string },
  fields: Record<string, unknown> = { rule_name: "example.rule" },
  sourceRepositories: readonly ExternalSourceRepository[] = [],
) {
  const ref = "refs/heads/release";
  const finding = {
    id: 23,
    ref,
    repository: { url: project.url },
    severity: "high",
    status: "open",
    ...fields,
  };
  return selectSemgrepPlatformFindings({
    deployment: "example",
    ref,
    projectResponse: JSON.stringify({ project: { id: 14, ...project } }),
    findingsResponses: [JSON.stringify({ findings: [finding] })],
    findingIds: ["23"],
    sourceRepositories,
  });
}

const privateProjectUrl = "https://git.example.test/Team/OldProject";
function privateSnykProject(product: "code" | "open-source" = "open-source") {
  const url = privateProjectUrl;
  const capture = snykRestFixture(product, { sourceRepositoryUrl: url });
  const project = JSON.parse(capture.projectJson);
  project.attributes.origin = "cli";
  project.relationships.target.data.attributes.url =
    "git@git.example.test:team/oldproject.git";
  capture.projectJson = JSON.stringify(project);
  const report = normalizeSnykIssues(capture, "cloud", [
    { url, platform: "github" },
  ]);
  return { url, capture, report };
}

test("a projected Snyk issue can replay across a repository rename while retaining its API region", async () => {
  const { url, capture, report } = privateSnykProject();
  const row = report.findings[0]!;
  row.evidence.source_data = {
    issueJson: row.evidence.source_data!["issueJson"],
  };
  const f = await hostedFixture("snyk", capture, url);
  const first = await f.prepareNormalized(report);
  expect(first.preview.findings).toEqual(
    (await f.prepareFile()).preview.findings,
  );
  const pending = await f.loseResponse(first);
  const bytes = await readFile(pending);
  await expect(
    f.prepareNormalized({
      ...report,
      snykRestContext: {
        ...report.snykRestContext,
        apiOrigin: "https://api.snyk.io",
      },
    }),
  ).rejects.toThrow("normalized finding ID");
  expect(await readFile(pending)).toEqual(bytes);
  f.state.repositoryUrl = "https://git.example.test/Team/NewProject";
  expect((await f.prepareFile()).preview.resumed).toBe(true);
  await f.verifyReplay(await f.prepareNormalized(report));
  await expect(f.prepareNormalized(report)).rejects.toThrow("Snyk target URL");
});

const privateProvidersHeader = "Codex-Security-Private-Import-Providers";
const jobVersionHeader = "Codex-Security-Private-Import-Job-Version";

async function privateUploadFixture<
  Provider extends ExternalPublicationOptions["provider"],
>(
  raw: unknown,
  provider: Provider,
  repositoryUrl?: string,
  jobVersion: 2 | 3 | undefined = provider === "continuum" ? 2 : undefined,
) {
  const f = await fixture(raw, repositoryUrl);
  const settings = { ...options, provider };
  f.state.catalogHeaders[privateProvidersHeader] = provider;
  f.state.catalogHeaders[jobVersionHeader] = String(jobVersion ?? 2);
  const prefix = jobVersion ? `/v${jobVersion}` : "";
  const jobsPath = `${prefix}/finding-imports/jobs`;
  const inbox = {
    version: "original-inbox",
    formats: ["security.findings.v1"],
    canCreate: true,
    interruptUpload: true,
    recoverUpload: false,
    status: "completed",
    retryAfter: "0",
    sourceCheckpoint: undefined as string | undefined,
  };
  const uploads: { id: string; bytes: string }[] = [];
  const jobs: { request_id: string; [field: string]: unknown }[] = [];
  const polls: string[] = [];
  const jobId = () =>
    "import_" + hash("sha256", jobs.at(-1)!.request_id).slice(0, 32);
  const receipt = (status: string) =>
    Response.json(privateJobReceipt(jobs.at(-1)!, jobId(), status), {
      headers: {
        Date: "Sat, 01 Jan 2000 00:00:00 GMT",
        "Retry-After": inbox.retryAfter,
        "Content-Type": f.state.mediaType,
      },
    });
  const fileId = "aifile_" + "a".repeat(32);
  const deps = {
    ...f.deps,
    fetch: async (url: string, init: RequestInit) => {
      const { pathname, searchParams } = new URL(url);
      const path = pathname.replace("/backend-api/aardvark", "");
      const headers = new Headers(init.headers);
      if (
        headers.get("Authorization") !== `Bearer ${f.state.accessToken}` ||
        headers.get("ChatGPT-Account-ID") !== f.state.accountId
      )
        return new Response(null, { status: 401 });
      expect(init.redirect).toBe("error");
      if (path === "/external/repositories")
        expect(headers.get(jobVersionHeader)).toBe(String(jobVersion ?? 2));
      if (pathname.endsWith("/finding-imports/context")) {
        const exactSource =
          searchParams.get("provider") === provider &&
          searchParams.get("source_key") === settings.sourceKey;
        return privateInboxContext(
          inbox.version,
          inbox.formats,
          inbox.canCreate,
          exactSource ? inbox.sourceCheckpoint : undefined,
        );
      }
      if (pathname.includes("/finding-imports/file-requests/")) {
        const prior = uploads.find((upload) =>
          pathname.endsWith("/" + upload.id),
        );
        return inbox.recoverUpload && prior
          ? Response.json(privateFileMetadata(fileId, prior.bytes))
          : new Response(null, { status: 404 });
      }
      if (path.startsWith(jobsPath))
        expect(headers.get("Accept")).toBe(f.state.mediaType);
      if (path === jobsPath) {
        expect(headers.get("Content-Type")).toBe(f.state.mediaType);
        expect(init.method).toBe("POST");
        jobs.push(JSON.parse(String(init.body)));
        if (inbox.status === "interrupted")
          throw new Error("Lost job response");
        return receipt(inbox.status);
      }
      if (jobs.length && path === `${jobsPath}/${jobId()}`) {
        expect(init.method).toBe("GET");
        polls.push(jobId());
        if (inbox.status === "unavailable")
          return new Response(null, { status: 503 });
        return receipt(inbox.status === "queued" ? "completed" : inbox.status);
      }
      if (pathname.endsWith("/finding-imports/files")) {
        const form = init.body as FormData;
        expect(form.get("context_version")).toBe(inbox.version);
        expect(form.get("purpose")).toBe("report");
        const bytes = await (form.get("file") as Blob).text();
        uploads.push({ id: String(form.get("request_id")), bytes });
        if (inbox.interruptUpload)
          throw new Error("Interrupted private upload");
        return Response.json(privateFileMetadata(fileId, bytes));
      }
      return f.deps.fetch(url, init);
    },
  };
  const prepareFile = (overrides: Partial<ExternalPublicationOptions> = {}) =>
    prepareExternalPublication(f.file, { ...settings, ...overrides }, deps);
  return {
    f,
    settings,
    deps,
    inbox,
    uploads,
    jobs,
    polls,
    fileId,
    prepareFile,
  };
}

test("a Snyk private upload resumes after a rename and still checks supplemental SDK repository claims", async () => {
  const { url, capture, report } = privateSnykProject();
  const { f, settings, deps, inbox, uploads, prepareFile } =
    await privateUploadFixture(capture, "snyk", url);
  const original = await prepareFile();
  await expect(original.publish()).rejects.toThrow(
    "Interrupted private upload",
  );
  f.state.repositoryUrl = "https://git.example.test/Team/NewProject";
  const conflicting = { ...report, sourceRepositoryUrl: f.state.repositoryUrl };
  await expect(
    prepareNormalizedExternalPublication(conflicting, settings, deps),
  ).rejects.toThrow(/repository|project/iu);
  expect((await prepareFile()).preview.resumed).toBe(true);
  const retry = await prepareNormalizedExternalPublication(
    report,
    settings,
    deps,
  );
  expect(retry.preview.resumed).toBe(true);
  expect(retry.preview.privateImport).toEqual(original.preview.privateImport);
  await expect(retry.publish()).rejects.toThrow("Interrupted private upload");
  expect(uploads).toHaveLength(2);
  expect(uploads[1]).toEqual(uploads[0]);

  inbox.version = "new-inbox";
  await expect(prepareFile()).rejects.toThrow(/repository|project/iu);
});

test("a self-contained Snyk issue keeps its Cloud identity with or without a report header", async () => {
  const capture = snykRestFixture("open-source");
  const report = normalizeSnykIssues(capture);
  const { read, findings, excluded } = report;
  const data = findings[0]!.evidence.source_data!;
  data["issueJson"] = JSON.stringify(
    JSON.parse(String(data["issueJson"])),
    null,
    2,
  );
  const f = await hostedFixture("snyk", capture, capture.sourceRepositoryUrl);
  await f.loseResponse(await f.prepareNormalized(report));
  await f.verifyReplay(await f.prepareNormalized({ read, findings, excluded }));
  expect(
    (await (await f.prepareNormalized(report)).publish()).counts.unchanged,
  ).toBe(1);
});

test("a resumed Snyk issue checks its retained target against a new SCM mapping", async () => {
  const { url, capture, report } = privateSnykProject();
  const { read, findings, excluded } = report;
  const f = await hostedFixture("snyk", capture, url);
  const prepare = (platform: "github" | "gitlab") =>
    f
      .withSources([{ url, platform }])
      .prepareNormalized({ read, findings, excluded });

  await expect(prepare("gitlab")).rejects.toThrow("Snyk target URL");
  const pending = await f.loseResponse(await prepare("github"));
  const before = await readFile(pending);
  await expect(prepare("gitlab")).rejects.toThrow("Snyk target URL");
  expect(await readFile(pending)).toEqual(before);
  await f.verifyReplay(await prepare("github"));
});

const scmProject = {
  id: 14,
  name: "Team/Project",
  url: "https://scm.example.test/Team/Project",
};
function collectPrivateSemgrep(
  finding: Record<string, unknown>,
  product: "sca" | "sast" = "sast",
) {
  const ref = "refs/heads/topic";
  return collectSemgrepPlatformFindings(
    {
      project: scmProject.name,
      deployment: "example",
      ref,
      product,
      token: "synthetic",
    },
    {
      environment: {},
      fetch: async (url) =>
        Response.json(
          url.pathname.endsWith("/findings")
            ? { findings: [{ id: 23, ...finding }] }
            : { project: scmProject },
        ),
    },
  );
}

test("a GitLab mapping preserves Semgrep project case in the catalog and on retry", async () => {
  const { url } = scmProject;
  const sources = [{ url, platform: "gitlab" as const }];
  const selection = selectedSemgrepReport(
    scmProject,
    { rule_name: "example.rule" },
    sources,
  );
  const f = await hostedFixture("semgrep", selection, url);
  const strict = f.withSources(sources);
  const { findings } = (await strict.prepareFile()).preview;
  const alias = url.toLowerCase();
  f.state.repositoryUrl = alias;
  await expect(strict.prepareFile()).rejects.toThrow(/repository|project/i);
  await expect(
    strict.prepareNormalized(selectedRows(...findings)),
  ).rejects.toThrow(/repository|project/i);
  expect(f.posts).toHaveLength(0);

  f.state.repositoryUrl = url;
  const report = await collectPrivateSemgrep({
    ref: "refs/heads/topic",
    rule_name: "example.rule",
    repository: { url },
    severity: "high",
  });
  const write = (input = report) => writeCompactJson(f.file, input);
  await write();
  await f.loseResponse(await strict.prepareFile());
  await write({ ...report, sourceRepositoryUrl: alias });
  await expect(strict.prepareFile()).rejects.toThrow(/repository/i);
  // This untitled row drops out of the findings digest. The saved GitLab policy
  // still applies to its raw URL when the caller retries without a mapping.
  const untitled = JSON.stringify({ id: 24, repository: { url: alias } });
  await write({
    ...report,
    findingCount: 2,
    findings: [...report.findings, untitled],
  });
  await expect(f.prepareFile()).rejects.toThrow(/repository/i);
  await write();
  await f.verifyReplay(await f.prepareFile());
});

test("a Semgrep SDK caller can resume an offline file after GitHub catalog binding", async () => {
  const { url, id } = scmProject;
  const report = await collectPrivateSemgrep({
    ref: "refs/heads/topic",
    repository: { id, name: "team/project" },
    rule: { name: "example.rule", message: "Example issue" },
    location: { file_path: "src/example.ts", line: 2 },
    severity: "informational",
  });
  const offline = normalizeSemgrepPlatformFindings(report);
  const row = offline.findings[0]!;
  expect(row.evidence.source_data?.["format"]).toBe(semgrepPlatformFormat);
  const f = await hostedFixture("semgrep", report, url);
  const sdk = () => f.prepareNormalized(offline);
  const file = await f.prepareFile();
  expect(file.preview.findings[0]?.evidence.source_data?.["format"]).toBe(
    "semgrep-platform-selection/v1",
  );
  const normalized = await sdk();
  expect(normalized.preview.findings).toEqual(file.preview.findings);
  await f.loseResponse(file);
  await f.verifyReplay(await sdk());
  expect((await (await sdk()).publish()).counts.unchanged).toBe(1);

  row.source_finding_id = "custom-occurrence";
  row.evidence.severity = "high";
  row.evidence.source_data!["reviewNote"] = "Keep This Case";
  expect((await sdk()).preview.findings[0]).toMatchObject({
    source_finding_id: "custom-occurrence",
    evidence: {
      severity: "high",
      source_data: {
        reviewNote: "Keep This Case",
        semgrepPlatformFindingJson:
          row.evidence.source_data!["semgrepPlatformFindingJson"],
      },
    },
  });
});

test.each(["semgrep", "snyk"] as const)(
  "%s checks typed-only repository evidence and reader ports against Cloud",
  async (provider) => {
    const { url } = scmProject;
    const f = await hostedFixture(provider, [], url);
    const prepare = (
      typed: string,
      reference: string,
      platform: "github" | "gitlab",
    ) => {
      const finding = localFinding();
      finding.evidence.details = { kind: "sast", repository: { url: typed } };
      return f
        .withSources([{ url: reference, platform }])
        .prepareNormalized(selectedRows(finding));
    };
    await expect(prepare(url.toLowerCase(), url, "gitlab")).rejects.toThrow(
      /repository|project/iu,
    );
    const withPort = url.replace(".test/", ".test:443/");
    for (const scm of ["github", "gitlab"] as const) {
      await expect(prepare(url, withPort, scm)).rejects.toThrow(
        /repository|project/iu,
      );
    }
    expect((await prepare(url, url, "gitlab")).preview.findings).toHaveLength(
      1,
    );
    expect(
      (await prepare(url.toLowerCase(), url, "github")).preview.findings,
    ).toHaveLength(1);
    f.state.repositoryUrl = withPort;
    await expect(prepare(withPort, url, "gitlab")).rejects.toThrow(
      /repository|project/iu,
    );
    expect(
      (await prepare(withPort, withPort, "gitlab")).preview.findings,
    ).toHaveLength(1);
    if (provider !== "semgrep") return;
    const ipv4 = "https://127.0.0.1/org/project";
    const octal = "https://0177.1./org/project";
    f.state.repositoryUrl = ipv4;
    await expect(prepare(ipv4, octal, "github")).rejects.toThrow(
      /does not match/,
    );
    for (const host of [ipv4, octal, "https://[::1]/org/project"]) {
      f.state.repositoryUrl = host;
      expect(
        (await prepare(host, host, "github")).preview.findings,
      ).toHaveLength(1);
    }
  },
);

test("Semgrep checks the explicit port on a native finding and the operator's mapping", async () => {
  const { url } = scmProject;
  const different = "https://scm.example.test:443/Team/Project";
  const report = selectedSemgrepReport(scmProject, {
    repository: { url: different },
    rule_name: "example.rule",
  });
  const f = await hostedFixture("semgrep", report, url);
  await expect(f.prepareFile()).rejects.toThrow(/repository/i);
  await expect(
    f.prepareNormalized(normalizeSemgrepFindings(report, {}, "local")),
  ).rejects.toThrow(/repository/i);
  await writeCompactJson(f.file, selectedSemgrepReport(scmProject));
  await expect(f.prepareFile(different)).rejects.toThrow(/does not match/i);
  expect(f.posts).toHaveLength(0);
  await f.loseResponse(await f.prepareFile(url));
  await expect(f.prepareFile(different)).rejects.toThrow(/does not match/i);
  await f.verifyReplay(await f.prepareFile(url));
});

test("Semgrep reader aliases also match the normalized source's SCM policy", async () => {
  const { url } = scmProject;
  const report = selectedSemgrepReport(scmProject);
  const f = await hostedFixture("semgrep", report, url);
  const native = normalizeSemgrepFindings(report, {}, "cloud");
  const strict = { ...native, sourceRepositoryPlatform: "other" as const };
  const prepare = (source: typeof native, url: string) =>
    f.withSources([{ platform: "github", url }]).prepareNormalized(source);
  expect(
    (await prepare(native, url.toLowerCase())).preview.findings,
  ).toHaveLength(1);
  expect(
    (await prepare(native, "git@scm.example.test:Team/Project.git")).preview
      .findings,
  ).toHaveLength(1);
  expect(
    (await prepare(strict, "git@scm.example.test:Team/Project")).preview
      .findings,
  ).toHaveLength(1);
  await expect(prepare(strict, url.toLowerCase())).rejects.toThrow(
    /repository/iu,
  );
  expect(f.posts).toHaveLength(0);
});

test("a Guardian supply-chain file stays bound to the approved repository and ref across a rename", async () => {
  const capture = await guardianCapture();
  const id = "09007199254740993";
  const report = {
    ...capture,
    request: { ...capture.request, name: "get_semgrep_supply_chain_findings" },
    findingIds: [id],
    structuredContent: {
      findings: [
        { ...capture.structuredContent.findings[0]!, id, issueType: "sca" },
      ],
    },
  };
  const f = await hostedFixture("semgrep", report, capture.sourceRepositoryUrl);
  const initial = await f.prepareFile();
  const row = initial.preview.findings[0]!;
  expect(row.evidence.source_data?.["finding"]).toMatchObject({
    id,
    issueType: "sca",
  });
  const missing = structuredClone(row);
  delete missing.evidence.source_data!["sourceRepositoryUrl"];
  await expect(f.prepareNormalized(selectedRows(missing))).rejects.toThrow(
    /Guardian --source-repository-url/u,
  );
  const wrongRef = {
    ...row,
    evidence: { ...row.evidence, branch: "refs/heads/other" },
  };
  await expect(f.prepareNormalized(selectedRows(wrongRef))).rejects.toThrow(
    /selected ref/u,
  );
  await expect(
    f.prepareNormalized(
      selectedRows({ ...row, source_finding_id: "another-id" }),
    ),
  ).rejects.toThrow(/original Guardian finding/);
  expect(f.posts).toHaveLength(0);
  await f.loseResponse(initial);
  f.state.repositoryUrl = "https://github.com/example/renamed";
  await expect(f.prepareNormalized(selectedRows(row))).rejects.toThrow(
    /repository/iu,
  );
  await f.verifyReplay(await f.prepareFile());
  await expect(f.prepareFile()).rejects.toThrow(/repository/iu);
});

test("Guardian rows without a report header can replay their own approved request after a rename", async () => {
  const report = await guardianCapture();
  const f = await hostedFixture("semgrep", report, report.sourceRepositoryUrl);
  const rows = selectedRows(
    ...normalizeSemgrepFindings(report, {}, "cloud").findings,
  );
  const prepare = () => f.prepareNormalized(rows);
  await f.loseResponse(await prepare());
  f.state.repositoryUrl = "https://github.com/example/renamed";
  await f.verifyReplay(await prepare());
  await expect(prepare()).rejects.toThrow(/repository/iu);
});

test("a saved selection with Guardian evidence cannot resume under another provider", async () => {
  const f = await fixture([normalized()]);
  const path = await f.loseResponse(await f.prepareFile());
  const saved = JSON.parse(await readFile(path, "utf8"));
  const { evidence } = saved.requests[0].items[0];
  evidence.source_data = { format: "semgrep-guardian-selection/v1" };
  const bytes = JSON.stringify(saved);
  await writeFile(path, bytes);
  await expect(f.prepareFile()).rejects.toThrow(/semgrep provider/);
  expect(f.posts).toHaveLength(1);
  expect(await readFile(path, "utf8")).toBe(bytes);
});

test("Trivy Cloud preparation reads the serialized batch and rows", async () => {
  const report = normalizeTrivyFindings(trivyReport(), "cloud", ".");
  const row = report.findings[0]!;
  for (const input of [
    {
      ...report,
      get findings(): never {
        throw new Error("Unused batch getter");
      },
      toJSON: () => report,
    },
    {
      ...report,
      findings: [
        {
          ...row,
          get evidence(): never {
            throw new Error("Unused row getter");
          },
          toJSON: () => row,
        },
      ],
    },
  ]) {
    await expect(
      prepareNormalizedExternalPublication(input, trivyOptions, {
        environment: {},
        credentials: async () => {
          throw new Error("Reached credential lookup");
        },
      }),
    ).rejects.toThrow("Reached credential lookup");
  }
});

test("a normalized Semgrep report checks the provider before Cloud credentials", async () => {
  const url = "https://github.com/example/project";
  const report = normalizeSemgrepFindings(
    selectedSemgrepReport({ name: "example/project", url }, {}),
    {},
    "cloud",
  );
  await expect(
    prepareNormalizedExternalPublication(
      report,
      { ...options, provider: "wiz" },
      rejectCloudAccess(),
    ),
  ).rejects.toThrow("requires the semgrep provider");
});

test.each([
  ["unrelated ticket", { id: "T-1", title: "Ticket" }],
  ["retained ref", { id: 23, ref: "refs/heads/other" }],
] as const)(
  "a mixed Semgrep retry authenticates the native row alongside %s",
  async (kind, finding) => {
    const url = "https://github.com/example/project";
    const capture = selectedSemgrepReport(
      { name: "example/project", url },
      { rule_name: "example.rule" },
    );
    const report = normalizeSemgrepFindings(capture, {}, "cloud");
    const unmarked = selectedRows(
      ...report.findings,
      sdkRow("ticket-1", { finding }),
    );
    const f = await hostedFixture("semgrep", capture, url);
    const pending = await f.loseResponse(await f.prepareNormalized(unmarked));
    const marked = { ...report, ...unmarked };
    if (kind === "retained ref") {
      const bytes = await readFile(pending);
      await expect(f.prepareNormalized(marked)).rejects.toThrow(/scope/iu);
      expect(await readFile(pending)).toEqual(bytes);
      await f.verifyReplay(await f.prepareNormalized(unmarked), 2);
    } else await f.verifyReplay(await f.prepareNormalized(marked), 2);
  },
);

test("Cloud binds newly approved marked ticket context to its deployment", async () => {
  const url = "https://github.com/example/project";
  const f = await hostedFixture("semgrep", semgrepJson(), url);
  const report = normalizeSemgrepFindings(
    semgrepJson(),
    { sourceRepositoryUrl: url },
    "cloud",
  );
  report.findings[0]!.evidence.source_data = {
    ticket: { id: "TRACK-23", ref: "HEAD" },
  };
  const scope = {
    deployment: "example",
    projectId: "14",
    ref: "refs/heads/release",
    product: "sast",
  };
  const input = {
    ...report,
    sourceRepositoryUrl: url,
    sourceFormat: semgrepPlatformFormat,
    semgrepPlatformScope: scope,
  };
  const path = await f.loseResponse(await f.prepareNormalized(input));
  const bytes = await readFile(path, "utf8");
  await expect(
    f.prepareNormalized({
      ...input,
      semgrepPlatformScope: { ...scope, deployment: "another" },
    }),
  ).rejects.toThrow(/scope|deployment/iu);
  expect(await readFile(path, "utf8")).toBe(bytes);
  expect(f.posts).toHaveLength(1);
  await f.verifyReplay(await f.prepareNormalized(input));
});

test("marked Semgrep rows require their provider while unmarked Wiz records can publish", async () => {
  const url = "https://github.com/example/project";
  const f = await fixture([], url);
  const prepare = (
    id: string | number | null,
    projectUrl: string | null,
    provider: "wiz" | "semgrep" = "wiz",
    format?: string,
  ) =>
    f.prepareNormalized(
      {
        read: 1,
        excluded: [],
        findings: [
          {
            source_finding_id: "opaque",
            evidence: {
              title: "Example",
              severity: "low",
              source_data: {
                ...(format && { format }),
                deployment: "demo",
                project: { id: "10", name: "example/project", url: projectUrl },
                ref: "refs/heads/topic",
                product: "sast",
                finding: { id },
              },
            },
          },
        ],
      },
      { ...options, provider },
    );
  await expect(
    prepare("1.2e1", null, "wiz", semgrepPlatformFormat),
  ).rejects.toThrow(/semgrep provider/i);
  expect((await prepare("1.2e1", null)).preview.findings).toHaveLength(1);
  await expect(prepare(null, null, "semgrep")).rejects.toThrow(/Semgrep/i);
  expect(
    (await prepare(12, url, "wiz", "wiz-findings/v1")).preview.findings,
  ).toHaveLength(1);
  expect(f.posts).toHaveLength(0);
  expect((await (await prepare("WIZ-1", url)).publish()).counts.created).toBe(
    1,
  );
});

test.each(["semgrep", "snyk"] as const)(
  "%s authenticates the private GitHub alias before the first request and replays the approved repository after a rename",
  async (provider) => {
    const url = privateProjectUrl;
    const report =
      provider === "semgrep"
        ? selectedSemgrepReport(
            { name: "Team/OldProject", url },
            {
              repository: { url: url.toLowerCase() },
              rule_name: "sample.rule",
            },
            [{ url, platform: "github" }],
          )
        : privateSnykProject("code").capture;
    const f = await hostedFixture(provider, report, url);
    const first = await f.prepareFile();
    expect(f.state.catalogReads).toBe(1);
    const row = first.preview.findings[0]!;
    const selected = selectedRows(row);
    await expect(f.prepareNormalized(selected, "wiz")).rejects.toThrow(
      /provider/i,
    );
    const copy = structuredClone(row);
    const data = copy.evidence.source_data!;
    const format = data["format"];
    delete data["format"];
    await expect(
      f.prepareNormalized(selectedRows(copy), "wiz"),
    ).rejects.toThrow(/provider/i);
    data["format"] = format!;
    delete data[
      provider === "semgrep" ? "semgrepPlatformFindingJson" : "issueJson"
    ];
    await expect(f.prepareNormalized(selectedRows(copy))).rejects.toThrow(
      provider === "semgrep" ? /finding JSON/iu : /original issue/iu,
    );

    const renamed = "https://git.example.test/Other/Project";
    f.state.repositoryUrl = renamed;
    await expect(f.prepareFile()).rejects.toThrow(/repository|project/i);
    await expect(f.prepareNormalized(selected)).rejects.toThrow(
      /repository|project/i,
    );
    expect(f.posts).toHaveLength(0);
    f.state.repositoryUrl = url;
    await f.loseResponse(first);
    f.state.repositoryUrl = renamed;
    const projection = await f.prepareNormalized(selected);
    expect(projection.preview.resumed).toBe(true);
    expect(projection.preview.requests).toEqual(first.preview.requests);
    await f.verifyReplay(await f.prepareFile());
    await expect(f.prepareFile()).rejects.toThrow(/repository|project/i);
    f.state.repositoryUrl = url;
    expect((await (await f.prepareFile()).publish()).counts.unchanged).toBe(1);
  },
);

test("Semgrep preserves the full finding and authenticates the typed and native project URLs", async () => {
  const url = privateProjectUrl;
  const message = "é".repeat(257);
  const report = selectedSemgrepReport(
    { name: "team/oldproject", url },
    { rule_message: message },
  );
  const f = await hostedFixture("semgrep", report, url);
  f.state.repositoryUrl = url.replace("Project", "%50roject");
  const row = (await f.prepareFile()).preview.findings[0]!;
  expect(row.evidence).toMatchObject({
    title: "Semgrep finding 23",
    description: message,
  });
  const selected = selectedRows(row);
  const strict = {
    ...selected,
    sourceRepositoryUrl: url,
    sourceRepositoryPlatform: "other" as const,
  };
  const typed = row.evidence.details!.repository!;
  typed.url = url.toLowerCase() + ".git";
  expect((await f.prepareNormalized(selected)).preview.findings).toHaveLength(
    1,
  );
  await expect(f.prepareNormalized(strict)).rejects.toThrow(/repository/i);
  f.state.repositoryUrl = url;
  typed.url = url;
  const data = row.evidence.source_data!;
  const raw = JSON.parse(String(data["semgrepPlatformFindingJson"]));
  raw.repository.url = url.toLowerCase();
  data["semgrepPlatformFindingJson"] = JSON.stringify(raw);
  await expect(f.prepareNormalized(strict)).rejects.toThrow(/repository/i);
  await f.loseResponse(await f.prepareNormalized(selected));
  await expect(
    f.prepareNormalized({
      ...selected,
      snykRestContext: { note: "projection metadata" },
    }),
  ).rejects.toThrow(/snyk provider/i);
  await f.verifyReplay(await f.prepareNormalized(selected));
});

test("Semgrep Cloud validates a normalized report's monitored scope on import and retry", async () => {
  const url = "https://github.com/example/project";
  const report = selectedSemgrepReport(
    { name: "example/project", url },
    { rule_name: "example.rule" },
  );
  const f = await hostedFixture("semgrep", report, url);
  const file = await f.prepareFile();
  const { semgrepPlatformScope, ...normalized } =
    normalizeSemgrepPlatformFindings(report, {}, "cloud");
  const sarif = semgrepSarif();
  Object.assign(sarif.runs[0], {
    versionControlProvenance: [{ repositoryUri: url, branch: "other" }],
  });
  const findings = normalized.findings.concat(
    normalizeSemgrepFindings(sarif, { sourceRepositoryUrl: url }).findings,
  );
  const mixed = {
    ...normalized,
    semgrepPlatformScope,
    read: findings.length,
    findings,
  };
  expect((await f.prepareNormalized(mixed)).preview.findings).toHaveLength(2);
  await expect(
    f.prepareNormalized({ ...mixed, sourceFormat: semgrepPlatformFormat }),
  ).rejects.toThrow(/branch.*ref/i);
  const other = (change: Partial<typeof semgrepPlatformScope>) =>
    f.prepareNormalized({
      ...normalized,
      semgrepPlatformScope: { ...semgrepPlatformScope, ...change },
    });
  const { sourceFormat: _format, ...withoutFormat } = normalized;
  Object.defineProperty(withoutFormat, "semgrepPlatformScope", {
    get: () => semgrepPlatformScope,
  });
  for (const provider of ["semgrep", "wiz"] as const)
    await expect(f.prepareNormalized(withoutFormat, provider)).rejects.toThrow(
      /requires its source format/,
    );
  await expect(other({ projectId: "15" })).rejects.toThrow(
    /scope does not match/,
  );
  expect(f.posts).toHaveLength(0);

  await f.loseResponse(file);
  await expect(
    f.prepareNormalized({ ...withoutFormat, semgrepPlatformScope }),
  ).rejects.toThrow(/requires its source format/);
  await expect(other({ ref: "refs/heads/other" })).rejects.toThrow(
    /scope does not match/,
  );
  Object.defineProperty(normalized, "semgrepPlatformScope", {
    get: () => semgrepPlatformScope,
  });
  await f.verifyReplay(await f.prepareNormalized(normalized));

  const projectTicket = (title: string) =>
    f.prepareNormalized({
      ...normalized,
      semgrepPlatformScope,
      findings: [
        { source_finding_id: "ticket", evidence: { title, severity: "high" } },
      ],
    });
  const original = await projectTicket("Initial title");
  await f.loseResponse(original);
  expect((await projectTicket("New title")).preview.resumed).toBe(false);
  const again = await projectTicket("Initial title");
  expect(again.preview.requests).toEqual(original.preview.requests);
});

test("Semgrep Supply Chain binds package evidence to its case-sensitive source project", async () => {
  const { url } = scmProject;
  const report = await collectPrivateSemgrep(
    {
      vulnerability_identifier: "CVE-2025-0001",
      found_dependency: {
        package: "example-package",
        ecosystem: "npm",
        version: "1.0.0",
      },
    },
    "sca",
  );
  const f = await hostedFixture("semgrep", report, url);
  const first = await f.prepareFile();
  expect(
    first.preview.findings[0]?.evidence.details?.repository,
  ).toBeUndefined();
  const other = "https://scm.example.test/Other/Project";
  const sarif = semgrepSarif();
  const run = sarif.runs[0];
  Object.assign(run, { versionControlProvenance: [{ repositoryUri: other }] });
  const mixed = normalizeSemgrepFindings(sarif, { sourceRepositoryUrl: other });
  delete mixed.findings[0]!.evidence.details;
  mixed.findings.push(...first.preview.findings);
  mixed.read += first.preview.findings.length;
  await expect(f.prepareNormalized(mixed)).rejects.toThrow(/does not match/);
  const prepareSarif = (repositoryUri: string) => {
    mixed.findings[0]!.evidence.source_data!["runContext"] = {
      versionControlProvenance: [{ repositoryUri }],
    };
    const input = { ...mixed, sourceRepositoryUrl: url };
    return f.prepareNormalized(input);
  };
  delete mixed.findings[0]!.evidence.source_data!["documentContext"];
  await expect(prepareSarif(other)).rejects.toThrow(/does not match/);
  expect((await prepareSarif(url)).preview.findings).toHaveLength(2);
  for (const unsafe of [
    "https://synthetic@scm.example.test/Team/Project",
    String.raw`https://scm.example.test\Other\Project?dest=/Team/Project`,
  ])
    await expect(prepareSarif(unsafe)).rejects.toThrow(/without credentials/);
  const projected = {
    ...selectedRows(...first.preview.findings),
    sourceRepositoryUrl: "",
  };
  f.state.repositoryUrl = other;
  await expect(f.prepareNormalized(projected)).rejects.toThrow(/repository/i);
  // A normalized SDK caller can keep the project binding while projecting only titles.
  const opaque = {
    ...first.preview,
    findings: [
      {
        source_finding_id: "projected",
        evidence: { title: "Dependency", severity: "low" as const },
      },
    ],
  };
  await expect(f.prepareNormalized(opaque)).rejects.toThrow(/does not match/);
  await expect(f.prepareNormalized(opaque, "wiz")).rejects.toThrow(
    /semgrep provider/,
  );
  const missingSource = { ...opaque, sourceRepositoryUrl: undefined };
  await expect(f.prepareNormalized(missingSource)).rejects.toThrow(
    /source-repository-url/,
  );
  f.state.repositoryUrl = url.toLowerCase();
  const alias = await f.prepareFile();
  expect(alias.preview.findings).toHaveLength(1);
  const strict = {
    ...projected,
    sourceRepositoryUrl: url,
    sourceRepositoryPlatform: "other" as const,
  };
  await expect(f.prepareNormalized(strict)).rejects.toThrow(/does not match/);
  f.state.repositoryUrl = url;
  strict.findings.push({
    source_finding_id: "blackduck-bom:" + "a".repeat(64),
    evidence: {
      title: "Projected package",
      severity: "high",
      source_data: { sourceRepositoryUrl: url.toLowerCase() },
    },
  });
  strict.read++;
  await expect(f.prepareNormalized(strict)).rejects.toThrow(/does not match/);
  f.state.repositoryUrl = url.replace(
    "scm.example.test/",
    "scm.example.test:443/",
  );
  await expect(f.prepareFile()).rejects.toThrow(/does not match/);
  expect(f.posts).toHaveLength(0);
});

test("a Snyk retry adopts case sensitivity when the operator publishes", async () => {
  const url = "https://scm.example.test/Team/Repo";
  const f = await hostedFixture("snyk", [], url);
  const bare = selectedRows(localFinding("projected"));
  const strict = () =>
    f.prepareNormalized({
      ...bare,
      sourceRepositoryUrl: url,
      sourceRepositoryPlatform: "other",
    });
  const alias = () =>
    f.prepareNormalized({ ...bare, sourceRepositoryUrl: url.toLowerCase() });
  const initial = await strict();
  await f.loseResponse(initial);
  await expect(alias()).rejects.toThrow(/does not match/);

  f.state.repositoryUrl = "https://scm.example.test/Team/Renamed";
  await expect(
    f.prepareNormalized({
      ...bare,
      sourceRepositoryUrl: f.state.repositoryUrl,
    }),
  ).rejects.toThrow(/does not match/);
  const retry = await strict();
  expect((await f.prepareNormalized(bare)).preview.requests).toEqual(
    initial.preview.requests,
  );
  await f.verifyReplay(retry);
});

test("escaped Snyk Code assertions bind the selected repository for files, projected rows and retries", async () => {
  const url = "https://github.com/example/project";
  const escaped = url.replace("/project", "/%70roject");
  const report = snykRestFixture("code", { sourceRepositoryUrl: escaped });
  const f = await hostedFixture("snyk", report, url);
  const input = normalizeSnykIssues(report);
  const typed = input.findings[0]!.evidence.details!.repository!;
  for (const foreign of [
    "https://github.com/other/project",
    "https://github.com:8443/example/project",
  ]) {
    typed.url = foreign;
    await expect(f.prepareNormalized(input)).rejects.toThrow(/repository/i);
  }
  typed.url = escaped;
  const projected = selectedRows(...input.findings);
  f.state.repositoryUrl = "https://github.com/example/different";
  for (const rows of [input, projected])
    await expect(f.prepareNormalized(rows)).rejects.toThrow(cloudMismatch);

  f.state.repositoryUrl = url;
  expect((await f.prepareFile()).preview.findings).toHaveLength(1);
  await f.loseResponse(await f.prepareNormalized(input));
  f.state.repositoryUrl = url.replace("/project", "/Project");
  expect((await f.prepareNormalized(input)).preview.resumed).toBe(true);
  await f.verifyReplay(await f.prepareNormalized(projected));
});

test.each(["semgrep", "snyk"] as const)(
  "a strict %s source and opaque Black Duck projection survive a catalog casing change",
  async (provider) => {
    const url = "https://scm.example.test/Team/Project";
    const f = await hostedFixture(provider, [], url);
    const projected = normalizeBlackDuckFindings([blackDuckBomRow()], url)
      .findings[0]!;
    projected.evidence.source_data = { sourceRepositoryUrl: url };
    const report = {
      ...selectedRows(projected),
      sourceRepositoryUrl: url,
      sourceRepositoryPlatform: "other" as const,
    };
    await f.loseResponse(await f.prepareNormalized(report));
    f.state.repositoryUrl = "https://scm.example.test/Other/Project";
    await expect(f.prepareNormalized(report)).rejects.toThrow(/does not match/);
    f.state.repositoryUrl = url.toLowerCase();
    await f.verifyReplay(await f.prepareNormalized(report));
  },
);

test.each(["semgrep", "snyk"] as const)(
  "a projected Black Duck finding cannot resume under a different %s catalog authority",
  async (provider) => {
    const url = "https://127.0.0.1:443/Org/Project";
    const f = await hostedFixture(provider, [], url);
    const bare = normalizeBlackDuckFindings([blackDuckBomRow()], url);
    bare.findings[0]!.evidence.source_data = { sourceRepositoryUrl: url };
    const declared = { ...bare, sourceRepositoryUrl: url };
    const pending = await f.loseResponse(await f.prepareNormalized(bare));
    expect((await f.prepareNormalized(declared)).preview.resumed).toBe(true);
    const saved = await readFile(pending);

    f.state.repositoryUrl = "https://0177.1.:443/Org/Project";
    await expect(f.prepareNormalized(bare)).rejects.toThrow(/does not match/);
    await expect(f.prepareNormalized(declared)).rejects.toThrow(
      /does not match/,
    );
    expect(await readFile(pending)).toEqual(saved);
    expect(f.posts).toHaveLength(1);

    f.state.repositoryUrl = url;
    await f.verifyReplay(await f.prepareNormalized(declared));
  },
);

test("a private Snyk GitHub project uses its authenticated catalog alias", async () => {
  const url = "https://scm.example.test/Team/Project";
  const report = snykRestFixture("code", { sourceRepositoryUrl: url });
  const project = JSON.parse(report.projectJson);
  project.attributes.origin = "github-enterprise";
  report.projectJson = JSON.stringify(project);
  const f = await hostedFixture("snyk", report, url.toLowerCase());
  const first = await f.prepareFile();
  expect(first.preview.findings).toHaveLength(1);

  project.attributes.origin = "gitlab";
  report.projectJson = JSON.stringify(project);
  await writeCompactJson(f.file, report);
  await expect(f.prepareFile()).rejects.toThrow(/repository/i);
  expect(f.posts).toHaveLength(0);
});

test("Sonar replays the selected evidence locally and to Cloud without signing in to Sonar again", async () => {
  const repo = "https://github.com/example/project";
  const source = { ...sonarCapture(repo), projectBase: "" };
  const page = source.pages[0]!;
  const issue = page.issues[0]!;
  const path = "src/example.ts";
  const flows = [
    {
      locations: [
        { component: issue.component, textRange: { startLine: 2, endLine: 3 } },
      ],
    },
  ];
  Object.assign(issue, { flows });
  Object.assign(page, { components: [{ key: issue.component, path }] });
  const f = await fixture(source, repo);
  await using local = await storedPublicationFixture(f);
  const environment = {
    ...local.deps.environment,
    CODEX_SECURITY_CLOUD_BASE_URL: "https://cloud.example.test",
  };
  const paths = new Set<string>();
  const deps = {
    ...f.cliDeps,
    environment,
    currentDirectory: () => local.repository,
    cloudFetch: (url: string, init: RequestInit) => {
      paths.add(new URL(url).pathname);
      return f.cliDeps.cloudFetch(url, init);
    },
  };
  const command = (...flags: string[]) => [
    "import",
    "sonar",
    ...flags,
    "--format",
    "json",
  ];
  const { capture } = await runJson(
    command(
      "--sonar-project",
      source.project,
      "--sonar-branch",
      source.branch,
      "--sonar-issue",
      "issue-1",
      "--dry-run",
    ),
    {
      ...deps,
      collectSonarIssues: async (selection) => {
        expect(selection).toMatchObject({
          project: source.project,
          branch: source.branch,
          issueKeys: ["issue-1"],
        });
        return source;
      },
    },
  );
  expect(JSON.parse(await readFile(capture, "utf8"))).toEqual(source);

  const preview = command(capture, "--to", "cloud", "--dry-run");
  const noRemotes = await expectCliExit(2, preview, {
    ...deps,
    currentDirectory: () => f.root,
  });
  expect(noRemotes.stderr).toContain("--source-repository-url");

  const reviewed = await runJson(preview, deps);
  expect(reviewed.cloud.destination.url).toBe(repo);
  expect(reviewed.capture).not.toBe(capture);
  expect(f.posts).toHaveLength(0);

  const approve = command(reviewed.capture, "--to", "cloud", "--yes");
  const unavailable = await runJson(
    approve,
    {
      ...deps,
      cloudFetch: async () => new Response("Unknown account", { status: 403 }),
    },
    2,
  );
  expect(unavailable.local.counts.created).toBe(1);

  f.state.loseResponse = true;
  expect((await runJson(approve, deps, 2)).cloud.status).toBe("interrupted");
  expect((await runJson(preview, deps)).capture).toBe(reviewed.capture);
  expect(f.posts).toHaveLength(1);

  const result = await runJson(approve, deps);
  expect(result.local.counts.unchanged).toBe(1);
  expect(result.cloud.verified).toBe(1);
  expect(f.posts).toEqual([f.posts[0]!, f.posts[0]!]);
  expect(await local.history()).toMatchObject([
    {
      version: 1,
      cloudFindingId: f.reports.get("issue-1")!.canonical_finding_id,
    },
  ]);
  const posted = JSON.parse(f.posts[0]!);
  expect(posted.source).toEqual({
    provider: "sonar",
    source_key: result.sourceKey,
  });
  expect(posted.items[0].source_finding_id).toBe("issue-1");
  const repository = f.destination();
  const reportsPath = `/external/v2/repository_connectors/${repository.repo_connector_id}/repositories/${repository.id}/source_reports`;
  expect(paths).toEqual(
    new Set([
      "/external/repositories",
      reportsPath,
      "/external/v2/finding_imports",
      `${reportsPath}/${f.reports.get("issue-1")!.id}`,
    ]),
  );
  expect(posted.items[0].evidence).toMatchObject({
    locations: [{ path }],
    source_data: { issue: { flows } },
  });

  // An intervening local edit supersedes the saved pins. A fresh review of
  // the original evidence must still allow it to be imported as a new version.
  const changed = structuredClone(source);
  changed.pages[0]!.issues[0]!.message += " (changed)";
  const changedPath = join(f.root, "changed.json");
  await writeCompactJson(changedPath, changed);
  const changedPreview = await runJson(command(changedPath, "--dry-run"), deps);
  await runJson(command(changedPreview.capture, "--yes"), deps);
  const fresh = await runJson(preview, deps);
  expect(fresh.capture).not.toBe(reviewed.capture);
  await runJson(command(fresh.capture, "--to", "cloud", "--yes"), deps);
  const history = await local.history();
  expect(history.map((row) => row.version).sort()).toEqual([1, 3]);
});

test("normalized Sonar publication checks retained bindings on preview and retry", async () => {
  const f = await hostedFixture("sonar");
  const repository = f.state.repositoryUrl;
  const foreign = repository + "-other";
  const context = { format: "sonar-issues/v1", repositoryUrl: repository };
  const finding = {
    source_finding_id: "issue-1",
    evidence: {
      title: "Review input handling",
      severity: "high" as const,
      source_data: { ...context, issue: { key: "issue-1" } },
    },
  };
  const named = {
    source_finding_id: "issue-2",
    evidence: {
      ...finding.evidence,
      branch: "main",
      source_data: { ...context, branch: "main", issue: { key: "issue-2" } },
    },
  };
  const report = { ...context, branch: "main" };
  const prepare = () =>
    f.prepareNormalized(sdkSelection([finding, named], report));
  await expect(
    f.prepareNormalized(selectedRows(finding, named)),
  ).rejects.toThrow("without a ref");
  const unrelated = {
    ...finding,
    evidence: { ...finding.evidence, branch: "unrelated" },
  };
  await expect(
    f.prepareNormalized(sdkSelection([unrelated], report)),
  ).rejects.toThrow("retained Sonar branch");
  await expect(
    f.prepareNormalized(
      sdkSelection([finding], { ...context, repositoryUrl: foreign }),
    ),
  ).rejects.toThrow(cloudMismatch);
  await f.loseResponse(await prepare());
  await expect(
    f.prepareNormalized(
      sdkSelection([finding, named], { ...report, branch: "other" }),
    ),
  ).rejects.toThrow("conflicting branch");
  f.state.repositoryUrl = foreign;
  await expect(prepare()).rejects.toThrow(cloudMismatch);
  expect(f.posts).toHaveLength(1);
  f.state.repositoryUrl = repository;
  await f.verifyReplay(await prepare(), 2);
});

const wizPackage = {
  id: "package-occurrence",
  name: "CVE-2099-0001",
  detailedName: "example-package",
  vendorSeverity: "HIGH",
  vulnerableAsset: { id: "synthetic-asset" },
};

test("Wiz package rows keep the original workload path, digest, advisory and version", () => {
  const record = {
    ...wizPackage,
    name: "Vendor advisory",
    vulnerabilityExternalId: wizPackage.name,
    locationPath: "/usr/lib/example",
    version: "1.2.0",
    vulnerableAsset: {
      id: "workload",
      type: "CONTAINER_IMAGE",
      imageDigest: "sha256:example",
    },
  };
  const findings = normalizeWizJson(
    { data: { vulnerabilityFindings: { nodes: [record] } } },
    "cloud",
  );
  expect(findings.findings[0]?.evidence).toMatchObject({
    title: expect.stringContaining(record.name),
    locations: [],
    code_revision: null,
    branch: null,
    source_updated_at: null,
    packages: [{ manifest_path: null, installed_version: "1.2.0" }],
    image_digests: ["sha256:example"],
    advisory_ids: [wizPackage.name],
    source_data: record,
  });
});

test("Wiz chooses the package ecosystem by specificity and the digest by asset type", () => {
  const record = (asset: object, fields: object = {}) =>
    normalizeWizJson(
      [
        {
          ...wizPackage,
          ...fields,
          vulnerableAsset: { id: "asset", ...asset },
        },
      ],
      "cloud",
    ).findings[0]!.evidence;
  const ecosystem = (artifactType: object, packageManager?: string) =>
    record({}, { artifactType, packageManager, codeLibraryLanguage: "JAVA" })
      .packages?.[0]?.ecosystem;
  const os = { osPackageManager: "DPKG", codeLibraryLanguage: "PYTHON" };
  expect(ecosystem(os, "reported-manager")).toBe("reported-manager");
  expect(ecosystem(os)).toBe("DPKG");
  expect(ecosystem({ codeLibraryLanguage: "PYTHON" })).toBe("PYTHON");
  expect(ecosystem({})).toBe("JAVA");
  const container = { type: "CONTAINER_IMAGE", imageId: "sha256:image" };
  const digests = (asset: object, imageDigest?: string) =>
    record(asset, { imageDigest }).image_digests;
  expect(digests(container, "sha256:explicit")).toEqual(["sha256:explicit"]);
  expect(digests(container)).toEqual(["sha256:image"]);
  expect(digests({ imageId: "sha256:legacy" })).toEqual(["sha256:legacy"]);
  expect(
    digests({ type: "CONTAINER_IMAGE", containerImageId: "sha256:alias" }),
  ).toEqual(["sha256:alias"]);
  expect(
    digests({ type: "CONTAINER", ImageExternalId: "sha256:external" }),
  ).toEqual(["sha256:external"]);
  expect(
    digests({
      type: "VIRTUAL_MACHINE",
      imageId: "ami-original",
      containerImageId: "ami-alias",
    }),
  ).toEqual([]);
});

test("Cloud evidence constraints exclude invalid native and normalized records before approval", async () => {
  let nested: unknown = "leaf";
  for (let index = 0; index < 20; index++) nested = { child: nested };
  const invalid = [
    { title: "é".repeat(300) },
    { description: "" },
    { packages: [{ name: "example", installed_version: "1.0\0" }] },
    { advisory_ids: ["é".repeat(300)] },
    { locations: [{ path: "../outside.ts" }] },
    { url: "https://user@example.test/finding" },
    { source_data: { content: "x".repeat(256 * 1024) } },
    { source_data: { nested } },
    { url: "https://[127.0.0.1]/finding" },
  ].map((evidence, index) => ({
    source_finding_id: `invalid-${index}`,
    evidence: { ...normalized().evidence, ...evidence },
  }));
  const f = await fixture([
    normalized(),
    ...invalid,
    wizPackage,
    { ...wizPackage, id: "wiz-title", title: "é".repeat(300) },
    { ...wizPackage, id: "é".repeat(300) },
    { ...wizPackage, id: "wiz\0id" },
    { ...wizPackage, id: "wiz-url", portalUrl: "https://@example.test" },
  ]);
  const preview = await runJson([...f.command, "--dry-run"], f.cliDeps);
  expect(preview.findings).toMatchObject([
    { source_finding_id: "vendor-1" },
    { source_finding_id: wizPackage.id },
  ]);
  expect(preview.excluded).toHaveLength(invalid.length + 4);
  expect(preview.excluded[6].reason).toContain("256 KiB");
  expect(f.posts).toHaveLength(0);
});

test("Cloud validation preserves allowed evidence boundaries and raw vendor strings", () => {
  let nested: unknown = "leaf";
  for (let index = 0; index < 18; index++) nested = { child: nested };
  const evidence = {
    title: "é".repeat(256),
    severity: "high" as const,
    description: "é".repeat(32768),
    url: "https://example.test:non-numeric/finding",
    advisory_ids: [" ", "\0", "é".repeat(256)],
    packages: [{ name: "example", manifest_path: "../vendor-manifest" }],
    locations: [{ path: "src\\example.ts" }],
    source_data: { nested, title: "", path: "\0", content: "x".repeat(4096) },
  };
  expect(validateExternalEvidence(evidence)).toEqual(evidence);
  for (const url of [
    "ftp://example.test",
    "https:///finding",
    "https:\\example.test",
    "http://@example.test",
    "https://[127.0.0.1]/finding",
    "https://[example.test]/finding",
    "https://prefix[::1]/finding",
    "https://[::1]suffix/finding",
    "https://[::1%]/finding",
    "https://[::1%a%b]/finding",
    "https://example.com／path",
    "https://example.test\uFF1A443/finding",
    "https://exam\u2100ple.test/finding",
  ]) {
    expect(() => validateExternalEvidence({ ...evidence, url })).toThrow(
      "HTTP(S)",
    );
  }
  for (const url of [
    "https://[::1]/finding",
    "https://[fe80::1%25eth0]/finding",
    "https://[fe80::1%zone!]/finding",
    "https://[v1.example]/finding",
    "https://[vF.example]:service",
    "https://[fe80::1%eth0]/finding",
    "https://[::1]:non-numeric/finding",
    "https://bücher.example/finding",
  ]) {
    expect(validateExternalEvidence({ ...evidence, url }).url).toBe(url);
  }
  for (const path of ["/absolute.ts", "C:\\source.ts", "src\\..\\outside.ts"]) {
    expect(() =>
      validateExternalEvidence({ ...evidence, locations: [{ path }] }),
    ).toThrow("repository-relative");
  }
  expect(() =>
    validateExternalEvidence({ ...evidence, source_data: { value: Infinity } }),
  ).toThrow("finite JSON");
});

test("request and pagination metadata retain Cloud byte limits and distinct identities", async () => {
  const f = await fixture();
  const prepared = await f.prepareFile();
  const request = prepared.preview.requests[0]!;
  expect(() =>
    validateImportRequest({
      ...request,
      source: { ...request.source, source_key: "tenant\0" },
    }),
  ).toThrow("NUL");
  expect(() =>
    validateImportRequest({
      ...request,
      repository: { ...request.repository, id: "é".repeat(300) },
    }),
  ).toThrow("UTF-8");
  const item = request.items[0]!;
  expect(() =>
    validateImportRequest({
      ...request,
      items: [{ ...item, client_id: "é".repeat(100) }],
    }),
  ).toThrow("128 UTF-8");
  expect(() =>
    validateImportRequest({
      ...request,
      items: [item, { ...item, source_finding_id: "another" }],
    }),
  ).toThrow("duplicate client");
  expect(() =>
    validateImportRequest({
      ...request,
      items: [item, { ...item, client_id: "another" }],
    }),
  ).toThrow("duplicate source");
  const page = {
    data: [f.destination()],
    has_more: true,
    next: "é".repeat(2048),
  };
  expect(validateRepositories(page).next).toBe(page.next);
  expect(() =>
    validateRepositories({ ...page, next: `${page.next}é` }),
  ).toThrow("4096 UTF-8");
});

test("Cloud previews the findings file selected through a directory link and parent", async () => {
  const f = await fixture();
  const directory = join(f.root, "physical", "child");
  await mkdir(directory, { recursive: true });
  await fs.symlink(
    directory,
    join(f.root, "link"),
    process.platform === "win32" ? "junction" : "dir",
  );
  const name = basename(f.file);
  await writeCompactJson(join(f.root, "physical", name), [normalized("other")]);
  const input = `link/../${name}`;
  const [expected] = JSON.parse(await readFile(`${f.root}/${input}`, "utf8"));
  const args = [...f.command];
  args[2] = input;
  const cli = await expectCliExit(0, [...args, "--dry-run"], {
    ...f.cliDeps,
    currentDirectory: () => f.root,
  });
  expect(JSON.parse(cli.stdout).findings).toMatchObject([
    { source_finding_id: expected.source_finding_id },
  ]);
});

const inspectorOptions = {
  ...options,
  provider: "inspector" as const,
  sourceRepositoryUrl: inspectorRepositoryUrl,
};

async function inspectorPublicationFixture(name = inspectorRepositoryUrl) {
  const input = inspectorPackageFinding();
  const project = input.resources[0]!;
  project.details.codeRepository.projectName = name;
  const f = await fixture({ findings: [input] });
  const map = new Map([[project.id, inspectorRepositoryUrl]]);
  const prepare = (settings: ExternalPublicationOptions = inspectorOptions) =>
    f.prepareFile(settings);
  async function loseResponse(prepared: PreparedExternalPublication) {
    await f.loseResponse(prepared);
    return f.posts.at(-1)!;
  }
  return { f, input, project, map, prepare, loseResponse };
}

function checkmarxSastRow() {
  return {
    type: "sast",
    similarityId: "17",
    severity: "MEDIUM",
    data: { resultHash: "c97c", queryName: "Example_Query" },
  };
}

test("Checkmarx publishes a native SAST finding only to its declared Cloud repository", async () => {
  const row = checkmarxSastRow();
  const f = await fixture({ scanID: "scan-a", totalCount: 1, results: [row] });
  const selected = {
    ...options,
    provider: "checkmarx" as const,
    sourceRepositoryUrl: f.state.repositoryUrl,
  };
  const prepare = () => f.prepareFile(selected);
  const first = await prepare();
  expect(first.preview.requests[0]).toMatchObject({
    source: { provider: "checkmarx", source_key: selected.sourceKey },
    items: [{ evidence: { source_scan_id: "scan-a", source_data: { row } } }],
  });
  const sibling = sdkRow("sdk-id");
  sibling.evidence.source_scan_id = "scan-b";
  await expect(
    f.prepareNormalized(
      sdkSelection([...first.preview.findings, sibling]),
      selected,
    ),
  ).rejects.toThrow(/same product, project and scan/i);
  const replayWithReport = (change: Record<string, unknown>) =>
    f.prepareNormalized(
      { ...first.preview, report: { ...first.preview.report, ...change } },
      selected,
    );
  await expect(
    replayWithReport({
      sourceRepositoryUrl: "https://github.com/example/other",
    }),
  ).rejects.toThrow(cloudMismatch);
  f.state.repositoryUrl = "https://github.com/example/other";
  await expect(prepare()).rejects.toThrow(/does not match/i);
  expect(f.posts).toHaveLength(0);
  f.state.repositoryUrl = selected.sourceRepositoryUrl;
  await f.loseResponse(first);
  await expect(replayWithReport({ scanId: "different-scan" })).rejects.toThrow(
    /does not match the retained report/i,
  );
  f.state.repositoryUrl = "https://github.com/example/other";
  await expect(prepare()).rejects.toThrow(/does not match/i);
  expect(f.posts).toHaveLength(1);
  f.state.repositoryUrl = selected.sourceRepositoryUrl;
  await f.verifyReplay(await prepare());
});

test("explains a Cloud account or deployment without the import catalog", async () => {
  const prepare = (response: Response) =>
    prepareNormalizedExternalPublication(
      selectedRows(localFinding()),
      options,
      {
        environment: {},
        credentials: async () => ({
          access_token: "synthetic-token",
          account_id: "synthetic-account",
        }),
        fetch: async () => response,
      },
    );
  const missing = (status: number) =>
    Response.json({ error: { message: "Not found" } }, { status });
  await expect(prepare(missing(404))).rejects.toThrow(
    "Cloud import failed (HTTP 404). Not found. Cloud import is not available for this account or deployment.",
  );
  await expect(prepare(new Response(null, { status: 404 }))).rejects.toThrow(
    "Cloud import failed (HTTP 404). Cloud import is not available for this account or deployment.",
  );
  await expect(prepare(missing(500))).rejects.toThrow(
    /^Cloud import failed \(HTTP 500\)\. Not found$/u,
  );
});

test("Continuum Cloud publication checks repository and provider and replays an interrupted request", async () => {
  const detail = continuumDetail();
  const f = await fixture(detail, continuumRepository);
  const selected = {
    ...options,
    provider: "continuum" as const,
    sourceKey: "continuum/example/project",
    sourceRepositoryUrl: continuumRepository,
  };
  const prepare = () => f.prepareFile(selected);
  const first = await prepare();
  expect(first.preview.requests[0]).toMatchObject({
    source: { provider: "continuum", source_key: selected.sourceKey },
    items: [
      {
        source_finding_id: detail.findingArn,
        evidence: { source_data: { finding: detail } },
      },
    ],
  });
  await expect(
    f.prepareNormalized(first.preview, { ...selected, provider: "wiz" }),
  ).rejects.toThrow(/continuum provider/i);
  const relabeled = structuredClone(first.preview);
  relabeled.findings[0]!.source_finding_id = "another-id";
  await expect(f.prepareNormalized(relabeled, selected)).rejects.toThrow(
    /source finding ID|occurrence|ARN/i,
  );

  f.state.repositoryUrl = "https://github.com/example/other";
  await expect(prepare()).rejects.toThrow(/does not match/i);
  expect(f.posts).toHaveLength(0);
  f.state.repositoryUrl = continuumRepository;

  await f.loseResponse(first);
  await f.verifyReplay(await prepare());
});

test.each(["repository", "private"])(
  "normalized Continuum %s publication checks merged patches on new approvals and preserves legacy retries",
  async (route) => {
    const { issue } = continuumIssueExport().issues[0]!;
    const finding = {
      ...continuumDetail(),
      createdIssueId: "original",
      mergedIntoIssueId: issue.issueId,
    };
    const patch = patchArtifact("firstpatch", "+ok\n");
    const capture = {
      finding,
      patches: [{ ...patch, issueArn: issue.issueArn }],
    };
    const input = continuum.normalizeContinuumFindings(
      capture,
      continuumRepository,
    );
    const { f, deps, settings, inbox, uploads } = await privateUploadFixture(
      capture,
      "continuum",
      continuumRepository,
    );
    if (route === "repository") f.state.catalogHeaders = {};
    const prepare = () =>
      prepareNormalizedExternalPublication(input, settings, deps);
    expect((await prepare()).preview.resumed).toBe(false);

    input.findings[0]!.evidence.source_data!["patches"] = [patch];
    await expect(prepare()).rejects.toThrow(/recollect/i);
    expect(uploads).toHaveLength(0);
    expect(f.posts).toHaveLength(0);

    // Reproduce an interrupted pre-upgrade publication of these exact bytes.
    const legacy = spyOn(
      continuum,
      "checkRetainedContinuumPatches",
    ).mockImplementation(() => {});
    try {
      const prepared = await prepare();
      if (route === "private")
        await expect(prepared.publish()).rejects.toThrow(
          "Interrupted private upload",
        );
      else await f.loseResponse(prepared);
    } finally {
      legacy.mockRestore();
    }
    inbox.recoverUpload = true;
    const retry = await prepare();
    expect(retry.preview.resumed).toBe(true);
    expect((await retry.publish()).status).toBe("complete");
    if (route === "repository") expect(f.posts[1]).toBe(f.posts[0]);
    else expect(uploads).toHaveLength(1);
  },
);

test("Continuum Cloud publication preserves issue identity and linked source ranges", async () => {
  const report = {
    ...continuumIssueExport(),
    sourceRepositoryUrl: continuumRepository,
  };
  const { issue } = report.issues[0]!;
  const f = await fixture(report, otherRepository);
  const selected = {
    ...options,
    provider: "continuum" as const,
    sourceKey: "continuum/example/project",
  };
  await expect(f.prepareFile(selected)).rejects.toThrow(cloudMismatch);
  expect(f.posts).toHaveLength(0);
  f.state.repositoryUrl = continuumRepository;
  const prepared = await f.prepareFile(selected);
  expect(prepared.preview.requests[0]?.items).toMatchObject([
    {
      source_finding_id: issue.issueArn,
      evidence: {
        locations: [
          { path: "src/example.ts", line: 3 },
          { path: "src/other.ts", line: 12 },
          { path: "src/second.ts", line: 20 },
        ],
        details: {
          remediation_instructions: issue.summary,
          code: { end_line: 5, snippet: "readExample(input)" },
        },
        source_data: {
          issue,
          findings: [
            { findingId: "one", validation: { verdict: "TRUE_POSITIVE" } },
            { findingId: "two", lineNumber: 20, endLine: 24 },
          ],
        },
      },
    },
  ]);
  expect((await prepared.publish()).verified).toBe(1);
  expect(f.reports.has(issue.issueArn)).toBe(true);
});

test("a Continuum private upload keeps every structured signal and reports conflicting issue verdicts", async () => {
  const input = continuumIssueExport();
  const { issue } = input.issues[0]!;
  const evidence = [
    continuumEvidenceArtifact(issue.issueId),
    continuumValidationArtifact(),
    {
      artifactId: "rawvalidation",
      artifactType: "VALIDATION_EVIDENCE",
      body: { raw: "Example validation text" },
    },
    continuumEvidenceArtifact(issue.issueArn, "NOT_EXPLOITABLE", "evidence2"),
  ];
  const report = {
    ...input,
    sourceRepositoryUrl: continuumRepository,
    issues: [
      {
        ...input.issues[0]!,
        issue: {
          ...issue,
          artifacts: [
            ...evidence,
            {
              artifactType: "EVIDENCE",
              artifactId: "narrative",
              body: { raw: "Example narrative" },
            },
          ],
        },
      },
    ],
  };
  const linked = continuumDetail();
  const { f, deps, inbox, uploads, jobs, prepareFile } =
    await privateUploadFixture(report, "continuum", continuumRepository);
  // First-time publication has no prior source checkpoint to review.
  const result = await runJson(
    [...f.commandFor("continuum"), "--yes"],
    { ...f.cliDeps, cloudFetch: deps.fetch },
    2,
  );
  expect(result.status).toBe("interrupted");
  expect(uploads).toHaveLength(1);
  const payload = JSON.parse(uploads[0]!.bytes);
  expect(payload).toMatchObject({
    format: "security.findings.v1",
    findings: [
      {
        source_finding_id: issue.issueArn,
        evidence: {
          title: issue.name,
          severity: "high",
          locations: [
            {
              path: linked.filePath,
              start_line: linked.lineNumber,
              end_line: linked.endLine,
            },
            { path: "src/other.ts", start_line: 12 },
            { path: "src/second.ts", start_line: 20 },
          ],
          details: {
            source_status: issue.status,
            scanner_verdict: "MIXED",
            remediation_instructions: issue.summary,
            code: { snippet: linked.vulnerableCode },
          },
          source_data: {
            issue,
            findings: [
              { findingId: linked.findingId, validation: linked.validation },
              { findingId: "two" },
            ],
          },
        },
      },
    ],
  });
  expect(payload.findings).toHaveLength(1);
  expect(payload.findings[0].evidence.source_data.evidence_artifacts).toEqual(
    evidence,
  );
  inbox.recoverUpload = true;
  expect((await (await prepareFile()).publish()).counts.created).toBe(1);
  inbox.sourceCheckpoint = "newer";
  const retry = await prepareFile();
  expect(retry.preview.resumed).toBe(true);
  expect((await retry.publish()).status).toBe("complete");
  expect(uploads).toHaveLength(1);
  expect(jobs).toHaveLength(1);
});

test("Continuum reimports use the reviewed source revision, including after a lost response", async () => {
  const report = {
    ...continuumIssueExport(),
    sourceRepositoryUrl: continuumRepository,
  };
  const { f, inbox, jobs, uploads, prepareFile } = await privateUploadFixture(
    report,
    "continuum",
    continuumRepository,
  );
  inbox.sourceCheckpoint = "prior";
  const prior = await prepareFile();
  inbox.sourceCheckpoint = "first";
  const original = await prepareFile();
  await expect(prior.publish()).rejects.toThrow("source checkpoint changed");
  expect(uploads).toHaveLength(0);
  await expect(original.publish()).rejects.toThrow(
    "Interrupted private upload",
  );
  inbox.sourceCheckpoint = "concurrent";
  await expect(prior.publish()).rejects.toThrow(
    "saved source checkpoint changed",
  );

  inbox.recoverUpload = true;
  const resumed = await prepareFile();
  expect(resumed.preview.privateImport?.sourceCheckpoint).toBe("first");
  await resumed.publish();
  expect(jobs).toMatchObject([{ source_checkpoint: "first" }]);

  report.issues[0]!.issue.summary = "Updated issue evidence";
  await writeCompactJson(f.file, report);
  const updated = await prepareFile();
  expect(updated.preview.resumed).toBe(false);
  expect(updated.preview.privateImport?.sourceCheckpoint).toBe("concurrent");
  await expect(updated.publish()).rejects.toThrow("Interrupted private upload");
  await (await prepareFile()).publish();
  expect(jobs[1]).toMatchObject({ source_checkpoint: "concurrent" });
});

test("noninteractive Continuum approval requires the previewed revision and evidence", async () => {
  const report = {
    ...continuumIssueExport(),
    sourceRepositoryUrl: continuumRepository,
  };
  const { f, deps, inbox, jobs, uploads } = await privateUploadFixture(
    report,
    "continuum",
    continuumRepository,
  );
  const invoke = (option: string) =>
    createCliTest(main).runCli([...f.commandFor("continuum"), option], {
      ...f.cliDeps,
      cloudFetch: deps.fetch,
    });
  inbox.sourceCheckpoint = "first";
  expect(await invoke("--yes")).toBe(2);
  expect(await invoke("--dry-run")).toBe(0);
  inbox.sourceCheckpoint = "newer";
  expect(await invoke("--yes")).toBe(2);
  expect(await invoke("--dry-run")).toBe(0);
  const original = JSON.stringify(report);
  report.issues[0]!.issue.summary = "Updated evidence";
  const updated = JSON.stringify(report);
  await writeFile(f.file, updated);
  expect(await invoke("--yes")).toBe(2);
  expect(uploads).toHaveLength(0);

  expect(await invoke("--dry-run")).toBe(0);
  expect(await invoke("--yes")).toBe(2); // Lost upload response.
  expect(uploads).toHaveLength(1);
  inbox.sourceCheckpoint = "later";

  // Previewing the saved submission supersedes another dry run at this path.
  await writeFile(f.file, original);
  expect(await invoke("--dry-run")).toBe(0);
  await writeFile(f.file, updated);
  expect(await invoke("--dry-run")).toBe(0);
  await writeFile(f.file, original);
  expect(await invoke("--yes")).toBe(2);
  expect(uploads).toHaveLength(1);

  await writeFile(f.file, updated);
  inbox.recoverUpload = true;
  expect(await invoke("--yes")).toBe(0);
  expect(jobs).toMatchObject([{ source_checkpoint: "newer" }]);
});

test.each(["rejected", "partial", "ambiguous", "wrong checkpoint"])(
  "recovers a Continuum upload after the %s job response",
  async (outcome) => {
    const { f, deps, settings, inbox, jobs } = await privateUploadFixture(
      { ...continuumIssueExport(), sourceRepositoryUrl: continuumRepository },
      "continuum",
      continuumRepository,
    );
    const firstJob = "import_" + "c".repeat(32);
    const prepare = () =>
      prepareExternalPublication(f.file, settings, {
        ...deps,
        fetch: async (url, init) => {
          if (url.endsWith("/finding-imports/jobs")) {
            const job = JSON.parse(String(init.body));
            if (inbox.sourceCheckpoint === "original") {
              inbox.sourceCheckpoint = "changed";
              if (outcome === "ambiguous")
                return new Response(null, { status: 409 });
              if (outcome === "wrong checkpoint")
                return Response.json({
                  ...privateJobReceipt(job, firstJob),
                  source_checkpoint: "changed",
                });
              return outcome === "partial"
                ? Response.json(
                    privateJobReceipt(job, firstJob, "completed", 1, 1),
                  )
                : Response.json(
                    { error: { code: "version_conflict" } },
                    { status: 409 },
                  );
            }
            if (outcome === "partial" && job.source_checkpoint === "changed") {
              inbox.sourceCheckpoint = "newest";
              return Response.json(
                { error: { code: "stale_source_snapshot" } },
                { status: 409 },
              );
            }
          }
          return deps.fetch(url, init);
        },
      });
    inbox.sourceCheckpoint = "original";
    await expect((await prepare()).publish()).rejects.toThrow(
      "Interrupted private upload",
    );
    inbox.recoverUpload = true;
    const original = (await prepare()).publish();
    if (outcome === "ambiguous" || outcome === "wrong checkpoint") {
      await expect(original).rejects.toThrow(
        outcome === "ambiguous" ? "409" : "different private import",
      );
      const resumed = await prepare();
      expect(resumed.preview.resumed).toBe(true);
      await resumed.publish();
      expect(jobs).toMatchObject([{ source_checkpoint: "original" }]);
      return;
    }
    if (outcome === "partial") expect((await original).status).toBe("partial");
    else await expect(original).rejects.toThrow("version_conflict");
    const retry = await prepare();
    expect(retry.preview.resumed).toBe(false);
    expect(retry.preview.privateImport?.retryOfJobId).toBe(
      outcome === "partial" ? firstJob : undefined,
    );
    expect(retry.preview.privateImport?.sourceCheckpoint).toBe("changed");
    await expect(retry.publish()).rejects.toThrow("Interrupted private upload");
    const resumed = await prepare();
    expect(resumed.preview.resumed).toBe(true);
    expect(cloudReviewDigest(resumed.preview, f.root)).toBe(
      cloudReviewDigest(retry.preview, f.root),
    );
    if (outcome === "partial") {
      await expect(resumed.publish()).rejects.toThrow("stale_source_snapshot");
      const fresh = await prepare();
      expect(fresh.preview).toMatchObject({
        resumed: false,
        privateImport: { retryOfJobId: firstJob, sourceCheckpoint: "newest" },
      });
      await expect(fresh.publish()).rejects.toThrow(
        "Interrupted private upload",
      );
      expect((await (await prepare()).publish()).status).toBe("complete");
      expect(jobs).toMatchObject([{ source_checkpoint: "newest" }]);
      return;
    }
    expect((await resumed.publish()).status).toBe("complete");
    expect(jobs).toMatchObject([{ source_checkpoint: "changed" }]);
  },
);

test("Inspector publication checks its source and reuses the finding ARN", async () => {
  const { f, input, prepare } = await inspectorPublicationFixture();
  const prepared = await prepare();
  expect(prepared.preview.source.provider).toBe("inspector");
  expect((await prepared.publish()).counts.created).toBe(1);
  expect((await (await prepare()).publish()).counts.unchanged).toBe(1);
  expect(f.reports.has(input.findingArn)).toBe(true);

  const row = prepared.preview.findings[0]!;
  const opaque = structuredClone(row);
  opaque.source_finding_id = "typed-only";
  delete opaque.evidence.source_data;
  const other = "https://github.com/example/other";
  opaque.evidence.details = { kind: "sast", repository: { url: other } };
  await expect(
    f.prepareNormalized(
      {
        ...prepared.preview,
        read: prepared.preview.read + 1,
        findings: [row, opaque],
      },
      inspectorOptions,
    ),
  ).rejects.toThrow(/typed-only.*does not match/i);

  f.state.repositoryUrl = other;
  await expect(prepare()).rejects.toThrow(/does not match/i);
  for (const source_data of [row.evidence.source_data, { finding: input }]) {
    row.evidence.source_data = source_data;
    await expect(f.prepareNormalized(prepared.preview)).rejects.toThrow(
      "requires the inspector provider",
    );
  }
  expect(f.posts).toHaveLength(2);
});

test("Wiz can import, resume and update its own occurrences with Inspector and Trivy evidence", async () => {
  const trivy = selectedTrivyRows().findings[0]!;
  const wiz = { ...wizPackage, name: "CVE-2099-1234" };
  const records = [
    { ...wiz, finding: inspectorPackageFinding() },
    {
      ...wiz,
      id: trivy.source_finding_id,
      ...trivy.evidence.source_data,
    },
  ];
  const f = await fixture(records);
  await using local = await localFindingsFixture({
    remote: foreignArtifactUrl,
  });
  const prepared = await prepareNormalizedLocalImport(
    (await readWizSelection(f.file, "cloud")).findings,
    { ...options, repository: local.repository },
    { environment: local.environment },
  );
  expect((await prepared.import()).counts.created).toBe(2);

  const received = () =>
    records.map(({ id }) => f.reports.get(id)?.evidence.source_data);
  await f.loseResponse(await f.prepareFile());
  expect(received()).toEqual(records);
  await f.verifyReplay(await f.prepareFile(), 2);

  records[0]!.vendorSeverity = "LOW";
  records[1]!.vendorSeverity = "MEDIUM";
  await writeCompactJson(f.file, records);
  const { findings: changed } = await readWizSelection(f.file, "cloud");
  const updated = await f.prepareNormalized(changed);
  expect((await updated.publish()).counts.updated).toBe(2);
  expect(received()).toEqual(records);
});

test.each(["example/project", inspectorRepositoryUrl])(
  "pending Inspector requests for %s recheck their project mapping and destination host",
  async (name) => {
    const { f, project, map, prepare, loseResponse } =
      await inspectorPublicationFixture(name);
    const otherUrl = "https://git.example.test/example/project";
    const supplied = new Map(map);
    const settings: ExternalPublicationOptions = {
      ...inspectorOptions,
      inspectorProjectMap: supplied,
    };
    const preparing = prepare(settings);
    if (name === inspectorRepositoryUrl) delete settings.inspectorProjectMap;
    else supplied.clear();
    const prepared = await preparing;
    const firstBody = await loseResponse(prepared);
    const resume = (inspectorProjectMap?: ReadonlyMap<string, string>) =>
      f.prepareNormalized(prepared.preview, {
        ...inspectorOptions,
        inspectorProjectMap,
      });

    await expect(resume()).rejects.toThrow(/project|repository/i);
    await expect(resume(new Map([[project.id, otherUrl]]))).rejects.toThrow(
      /project|repository/i,
    );
    // Connector and repository IDs stay stable while the host changes.
    f.state.repositoryUrl = otherUrl;
    await expect(resume(map)).rejects.toThrow(/repository/i);
    expect(f.posts).toHaveLength(1);

    f.state.repositoryUrl = inspectorRepositoryUrl;
    const retry = await resume(map);
    expect(retry.preview.resumed).toBe(true);
    retry.preview.requests[0]!.items[0]!.evidence.source_data![
      "sourceRepositoryUrl"
    ] = otherUrl;
    expect((await retry.publish()).verified).toBe(1);
    expect(f.posts).toEqual([firstBody, firstBody]);
  },
);

test("a repository reset retires an Inspector request even when the destination URL changed", async () => {
  const { f, map, prepare, loseResponse } = await inspectorPublicationFixture();
  const first = await prepare({
    ...inspectorOptions,
    inspectorProjectMap: map,
  });
  await loseResponse(first);
  f.state.marker = "generation-2";
  f.state.repositoryUrl = "https://github.com/example/new-destination";
  await expect(prepare()).rejects.toThrow("retired without uploading");
  await expect(prepare()).rejects.toThrow("does not match");
  expect(f.posts).toHaveLength(1);

  f.state.repositoryUrl = inspectorRepositoryUrl;
  const fresh = await prepare();
  expect(fresh.preview.resumed).toBe(false);
  const request = fresh.preview.requests[0]!;
  expect(request.repository.reset_marker).toBe("generation-2");
  expect(request.request_id).not.toBe(first.preview.requests[0]!.request_id);
});

test("publishing an Inspector retry adopts its project map without changing the pending request", async () => {
  const { f, map, prepare, loseResponse } = await inspectorPublicationFixture();
  const mappedOptions = { ...inspectorOptions, inspectorProjectMap: map };
  const body = await loseResponse(await prepare());
  const mapped = await prepare(mappedOptions);
  const withoutMap = await prepare(); // Previewing the map does not change the checkpoint.
  await loseResponse(mapped);
  await expect(prepare()).rejects.toThrow(
    "Supply the verified Inspector project binding",
  );
  await expect(withoutMap.publish()).rejects.toThrow(
    "Another publication prepared this input",
  );
  expect((await (await prepare(mappedOptions)).publish()).verified).toBe(1);
  expect(f.posts).toEqual([body, body, body]);
});

test.each(["inspector", "sonar"] as const)(
  "a normalized %s retry checks its typed repository without native evidence",
  async (provider) => {
    const f = await hostedFixture(provider);
    const finding = {
      source_finding_id: "vendor-1",
      evidence: {
        title: "Synthetic code finding",
        severity: "high" as const,
        details: {
          kind: "sast" as const,
          repository: { url: inspectorRepositoryUrl },
        },
      },
    };
    const prepare = () => f.prepareNormalized(selectedRows(finding));
    await f.loseResponse(await prepare());
    f.state.repositoryUrl = "https://github.com/different/project";
    await expect(prepare()).rejects.toThrow(cloudMismatch);
    expect(f.posts).toHaveLength(1);
  },
);

test("publishes a filtered numeric Veracode CWE that the previous reader rejected", async () => {
  const raw = veracodeMixedPolicyPage();
  raw._links.self.href += "&cwe=79";
  const f = await hostedFixture("veracode", raw);
  const prepared = await f.prepareFile(exampleRepository);
  expect((await prepared.publish()).verified).toBe(2);
});

const wizBranchAsset = {
  nativeType: "github#repositoryBranch",
  cloudProviderURL: exampleRepository + "/tree/main",
};

test.each(["wiz", "inspector"] as const)(
  "rechecks a projected Black Duck repository on a saved %s publication",
  async (provider) => {
    const f = await hostedFixture(provider);
    const source = f.state.repositoryUrl;
    const input = normalizeBlackDuckFindings([blackDuckBomRow()], source);
    input.findings[0]!.evidence.source_data = { sourceRepositoryUrl: source };
    const prepare = () => f.prepareNormalized(input);

    await f.loseResponse(await prepare());
    f.state.repositoryUrl = "https://github.com/example/different";
    await expect(prepare()).rejects.toThrow(cloudMismatch);
    expect(f.posts).toHaveLength(1);
    f.state.repositoryUrl = source;
    await f.verifyReplay(await prepare());
  },
);

const projectedId = "checkmarx-one:" + "a".repeat(64);

function sdkRow(id: string, source_data?: Record<string, unknown>) {
  const row = normalized(id);
  return {
    ...row,
    evidence: validateExternalEvidence({ ...row.evidence, source_data }),
  };
}

function sdkSelection(
  findings: ExternalFindings["findings"],
  report?: ExternalFindings["report"],
): ExternalFindings {
  return { ...selectedRows(...findings), report };
}

test.each(["row", "report", "Snyk SARIF"] as const)(
  "keeps the projected Checkmarx repository from the %s across retries",
  async (scope) => {
    const f = await fixture();
    const sourceRepositoryUrl = f.state.repositoryUrl;
    const snyk = scope === "Snyk SARIF";
    const selected = snyk ? { ...options, provider: "snyk" as const } : options;
    const report = scope === "report" ? { sourceRepositoryUrl } : undefined;
    const input = snyk
      ? normalizeSnykSarif(snykWithOrigin(sourceRepositoryUrl))
      : sdkSelection(
          [
            sdkRow(
              projectedId,
              scope === "row" ? { sourceRepositoryUrl } : undefined,
            ),
          ],
          report,
        );
    input.findings[0]!.source_finding_id = projectedId;
    const prepare = (selection: ExternalFindings = input) =>
      f.prepareNormalized(selection, selected);
    f.state.repositoryUrl = otherRepository;
    if (report)
      expect(
        (await prepare(sdkSelection([sdkRow("opaque-sdk-id")], report))).preview
          .requests,
      ).toHaveLength(1);
    await expect(prepare()).rejects.toThrow(/belongs to|does not match/);
    f.state.repositoryUrl = sourceRepositoryUrl;
    await f.loseResponse(await prepare());
    f.state.repositoryUrl = otherRepository;
    await expect(prepare()).rejects.toThrow(/belongs to|does not match/);
    expect(f.posts).toHaveLength(1);
    f.state.repositoryUrl = sourceRepositoryUrl;
    await f.verifyReplay(await prepare());
  },
);

test("Checkmarx projections under Wiz bind retained row URLs and native repository branch assets", async () => {
  const f = await fixture();
  const sourceRepositoryUrl = f.state.repositoryUrl;
  f.state.repositoryUrl = otherRepository;
  const report = { sourceRepositoryUrl: otherRepository };
  const prepare = (
    findings: ExternalFindings["findings"],
    metadata?: typeof report,
  ) => f.prepareNormalized(sdkSelection(findings, metadata));
  const branch = { vulnerableAsset: wizBranchAsset };
  const mismatch = `belongs to "${sourceRepositoryUrl}"`;
  const projected = sdkRow(projectedId, branch);
  await expect(prepare([projected], report)).rejects.toThrow(mismatch);
  await expect(prepare([projected])).rejects.toThrow(mismatch);
  for (const data of [branch, { sourceRepositoryUrl }]) {
    const sibling = sdkRow("wiz-finding", data);
    expect((await prepare([sibling], report)).preview.requests).toHaveLength(1);
    await expect(
      prepare([sdkRow(projectedId), sibling], report),
    ).rejects.toThrow(mismatch);
  }
  expect(f.posts).toHaveLength(0);
});

test("a Black Duck selection authenticates its project version and retained evidence", async () => {
  const f = await hostedFixture("blackduck", composer);
  const normalize = (raw: unknown) =>
    normalizeBlackDuckFindings(raw, exampleRepository).findings[0]!;
  const bom = normalize(composer);
  const release = normalize([blackDuckBomRow(undefined, "release-b")]);
  await expect(f.prepareNormalized(selectedRows(bom, release))).rejects.toThrow(
    /same project version/,
  );
  const wiz = () => f.prepareNormalized(selectedRows(bom), "wiz");
  await expect(wiz()).rejects.toThrow(/requires the blackduck provider/);
  const data = bom.evidence.source_data!;
  delete data["row"];
  delete data["format"];
  for (const source of [data, { sourceRepositoryUrl: exampleRepository }]) {
    bom.evidence.source_data = source;
    f.state.repositoryUrl = exampleRepository;
    expect((await wiz()).preview.findings).toHaveLength(1);
    f.state.repositoryUrl = otherRepository;
    await expect(wiz()).rejects.toThrow(cloudMismatch);
  }
  bom.evidence.source_data = { upstream: data };
  expect((await wiz()).preview.findings).toHaveLength(1);
  f.state.repositoryUrl = exampleRepository;
  for (const sourceRepositoryUrl of [
    "ssh://git@github.com/example/project.git",
    " " + exampleRepository,
  ]) {
    bom.evidence.source_data = { sourceRepositoryUrl };
    await expect(wiz()).rejects.toThrow(/repository/iu);
  }

  const select = () => f.prepareNormalized(selectedRows(bom));
  delete bom.evidence.source_data;
  await expect(select()).rejects.toThrow(/retained Black Duck/);
  bom.source_finding_id = "sdk-id";
  bom.evidence.source_data = {
    sourceRepositoryUrl: exampleRepository,
    projectVersionUrl: "https://scanner.example.test/dashboard/version",
  };
  expect((await select()).preview.findings).toHaveLength(1);
  delete bom.evidence.source_data;
  bom.evidence.details = {
    kind: "sast",
    repository: { url: exampleRepository },
  };
  await f.loseResponse(await select());
  f.state.repositoryUrl = otherRepository;
  await expect(select()).rejects.toThrow(/does not match/);
  f.state.repositoryUrl = exampleRepository;
  await f.verifyReplay(await select());
});

test("a Veracode policy row requires its original application and static scan context", async () => {
  const f = await hostedFixture("veracode", policy);
  const row = normalizeVeracodeFindings(policy, exampleRepository).findings[0]!;
  const select = () => f.prepareNormalized(selectedRows(row));
  const wiz = () => f.prepareNormalized(selectedRows(row), "wiz");

  const summary = structuredClone(row);
  summary.source_finding_id = "sdk-id";
  delete summary.evidence.source_data;
  summary.evidence.details!.repository!.url = otherRepository;
  await expect(f.prepareNormalized(selectedRows(row, summary))).rejects.toThrow(
    /does not match/,
  );
  const raw = row.evidence.source_data!;
  await expect(wiz()).rejects.toThrow(/requires the veracode provider/i);
  const original = raw["row"];
  const id = row.source_finding_id;
  row.source_finding_id = "sdk-id";
  for (const change of [
    { context_type: "SANDBOX" },
    { scan_type: "DYNAMIC" },
  ]) {
    raw["row"] = { ...veracodePolicyRow(1), ...change };
    await expect(select()).rejects.toThrow(/context|STATIC/);
  }
  raw["row"] = original!;
  delete raw["applicationUrl"];
  await expect(select()).rejects.toThrow(/retained application/i);
  for (const sourceId of [id, "sdk-id"]) {
    row.source_finding_id = sourceId;
    await expect(wiz()).rejects.toThrow(/requires the veracode provider/i);
  }
  // A generic upstream application's URL alone cannot identify its scanner.
  row.evidence.source_data = {
    sourceRepositoryUrl: exampleRepository,
    applicationUrl:
      "https://scanner.example.test/appsec/v1/applications/dashboard",
    row: { status: "ready" },
  };
  expect((await wiz()).preview.findings).toHaveLength(1);
  expect(f.posts).toHaveLength(0);
});

test("interactive publication summarizes the input and confirms exclusions before writing", async () => {
  const selected = normalized("vendor-selected");
  Object.assign(selected.evidence, {
    title: "Selected \u001b[31m evidence",
    source_data: { detail: "Original vendor detail" },
  });
  const f = await fixture([normalized("unsupported", "unsupported"), selected]);
  const cli = createCliTest(main);
  const confirm = mock(async (question: string, defaultValue: boolean) => {
    expect(question).toBe("Publish this finding and skip 1 excluded record?");
    expect(defaultValue).toBe(false);
    const preview = cli.stderr.text();
    for (const field of [
      f.state.repositoryUrl,
      options.sourceKey,
      f.state.accountId,
      "environment-example",
      "Excluded: 1",
      "vendor-selected [high]",
      f.file,
      "--dry-run --format json",
    ])
      expect(preview).toContain(field);
    expect(preview).not.toMatch(
      /Original vendor detail|\u001b|synthetic-token/,
    );
    expect(cli.stdout.text()).toBe("");
    expect(f.posts).toHaveLength(0);
    return true;
  });
  expect(
    await cli.runCli(f.command, {
      ...f.cliDeps,
      externalPublicationPrompt: { isInteractive: () => true, confirm },
    }),
  ).toBe(1);
  expect(confirm).toHaveBeenCalledTimes(1);
  expect(JSON.parse(cli.stdout.text())).toMatchObject({
    status: "partial",
    read: 2,
    ready: 1,
    counts: { created: 1, error: 0 },
    unacknowledged: 0,
    verified: 1,
    excluded: [{ source_finding_id: "unsupported", position: 1 }],
    cloudUrl:
      "https://chatgpt.com/mcp-app/connector_openai_defense_factory/open_defense_factory#/repositories/" +
      options.repository +
      "/findings",
  });
});

function startPublication(f: Awaited<ReturnType<typeof fixture>>) {
  const child = Bun.spawn(
    [
      Bun.which("bun")!,
      join(import.meta.dir, "fixtures", "external-findings-cli.ts"),
      String(f.port),
      ...f.command,
      "--yes",
    ],
    { env: f.environment, stdout: "pipe", stderr: "pipe" },
  );
  return { child, result: readSubprocess(child) };
}

test("a new publisher recovers a lost response and a killed publisher's acknowledged request", async () => {
  const f = await fixture();
  f.state.loseResponse = true;
  const lost = await startPublication(f).result;
  expect(lost.status).toBe(2);
  expect(lost.stderr).toContain("resume the saved request");
  expect(f.reports.size).toBe(1);
  const original = f.posts[0]!;
  const readback = Promise.withResolvers<void>();
  f.state.holdReadback = () => readback.resolve();
  const replay = startPublication(f);
  await readback.promise;
  replay.child.kill("SIGKILL");
  expect((await replay.result).status).not.toBe(0);
  expect(f.posts).toEqual([original, original]);
  f.state.holdReadback = null;
  const final = await startPublication(f).result;
  expect(final.status, final.stderr).toBe(0);
  expect(JSON.parse(final.stdout)).toMatchObject({
    counts: { created: 1 },
    verified: 1,
  });
  expect(f.posts).toHaveLength(2);
});

// Wait for SQLite to report actual contention before releasing the publisher.
async function startWaiting<T>(start: () => Promise<T>) {
  const blocked = Promise.withResolvers<void>();
  const exec = Database.prototype.exec;
  const spy = spyOn(Database.prototype, "exec").mockImplementation(function (
    this: Database,
    ...args: Parameters<typeof exec>
  ) {
    try {
      return exec.apply(this, args);
    } catch (error) {
      if (sqliteBusy(error)) blocked.resolve();
      throw error;
    }
  });
  try {
    const result = start();
    await Promise.race([
      blocked.promise,
      result.then(() => {
        throw new Error(
          "Publication completed before the active publisher released its lock",
        );
      }),
    ]);
    return { result };
  } finally {
    spy.mockRestore();
  }
}

async function pauseAtPublication(
  f: Awaited<ReturnType<typeof fixture>>,
  stage: "receipt" | "readback",
) {
  const arrived = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const publisher = await prepareExternalPublication(f.file, options, {
    ...f.deps,
    fetch: async (url, init) => {
      const response = await f.deps.fetch(url, init);
      const hold =
        stage === "receipt"
          ? init.method === "POST"
          : new URL(url).pathname.includes("/source_reports/");
      if (hold) {
        arrived.resolve();
        await release.promise;
      }
      return response;
    },
  });
  const completion = publisher.publish();
  await Promise.race([
    arrived.promise,
    completion.then(() => {
      throw new Error("Publication completed before reaching the pause.");
    }),
  ]);
  const finish = () => {
    release.resolve();
    return completion;
  };
  return {
    finish,
    async [Symbol.asyncDispose]() {
      await finish().catch(() => {});
    },
  };
}

test("reset retirement tolerates a checkpoint written while waiting for the active publisher", async () => {
  const f = await fixture();
  await using active = await pauseAtPublication(f, "receipt");
  f.state.marker = "generation-2";
  f.state.environmentId = "replacement-environment";
  f.state.brokenReadback = true;
  const { result: reset } = await startWaiting(() => f.prepareFile());
  await expect(active.finish()).rejects.toThrow("resume the saved request");
  await expect(reset).rejects.toThrow("retired without uploading");
  expect(f.posts).toHaveLength(1);
  f.state.brokenReadback = false;
  f.reports.clear();
  const fresh = await f.prepareFile();
  expect(fresh.preview.resumed).toBe(false);
  expect((await fresh.publish()).counts.created).toBe(1);
});

test.each(["receipt", "readback"] as const)(
  "canceling a waiting CLI during %s leaves the saved request for concurrent publishers",
  async (stage) => {
    const f = await fixture();
    if (stage === "readback") {
      await f.failReadback(await f.prepareFile());
      f.state.brokenReadback = false;
    }
    await using active = await pauseAtPublication(f, stage);
    const path = await f.pendingPath();
    const before = await readFile(path, "utf8");
    const cli = createCliTest(main);
    const { result: exit } = await startWaiting(() =>
      cli.runCli([...f.command, "--yes"], f.cliDeps),
    );
    f.signals.emit("SIGINT");
    expect(await exit).toBe(130);
    expect(JSON.parse(cli.stdout.text())).toMatchObject({
      status: "interrupted",
      counts: { created: stage === "readback" ? 1 : 0 },
      unacknowledged: stage === "readback" ? 0 : 1,
      verified: 0,
      receipts: JSON.parse(before).receipts ?? [],
      savedSubmission: path,
    });
    for (const listeners of f.signals.listeners.values())
      expect(listeners.size).toBe(0);
    expect(await readFile(path, "utf8")).toBe(before);
    const retry = await f.prepareFile();
    expect(retry.preview.resumed).toBe(true);
    expect(retry.preview.requests[0]!.request_id).toBe(
      JSON.parse(f.posts[0]!).request_id,
    );
    const { result: waiting } = await startWaiting(() => retry.publish());
    const result = await active.finish();
    expect(result).toMatchObject({
      status: "complete",
      counts: { created: 1 },
      verified: 1,
    });
    expect(await waiting).toEqual(result);
    expect(f.posts).toHaveLength(1);
  },
);

test("canceling before acquiring a new publication lock reports no saved work", async () => {
  const f = await fixture();
  const controller = new AbortController();
  const prepared = await prepareExternalPublication(f.file, options, {
    ...f.deps,
    signal: controller.signal,
  });
  controller.abort();
  const { result } = await publicationFailure(prepared);
  expect(result).toMatchObject({
    status: "interrupted",
    receipts: [],
    counts: { created: 0, updated: 0, unchanged: 0, error: 0 },
    unacknowledged: 1,
    verified: 0,
  });
  expect(result.savedSubmission).toBeUndefined();
  expect(f.posts).toEqual([]);
  expect(
    (
      await readdir(join(f.root, "state", "external-finding-publications"))
    ).filter((name) => name.endsWith(".pending.json")),
  ).toEqual([]);
});

test("retrying a URL by repository ID checks the saved account and metadata before preview and upload", async () => {
  const f = await fixture();
  const first = await f.prepareFile({
    ...options,
    repository: `${f.destination().url}.git`,
  });
  expect(first.preview.destination.id).toBe(options.repository);
  const path = await f.loseResponse(first);
  const saved = JSON.parse(await readFile(path, "utf8"));
  const retry = await f.prepareFile();
  const metadata = "Saved publication metadata";
  for (const [invalid, message] of [
    [{ approvedRepositoryPlatform: "github" }, metadata],
    [{ approvedRepositoryUrl: 17 }, metadata],
    [{ trivyRepositoryUrl: [] }, metadata],
    [{ inspectorProjectMapRequired: false }, metadata],
    [{ semgrepPartialScopeDigest: {} }, metadata],
    [{ receipts: null }, metadata],
    [{ receipts: {} }, metadata],
    [{ repositorySeverities: "not-high" }, "Saved repository severities"],
    [{ accountId: "other-account" }, "Saved import account"],
  ] as const) {
    const bytes = JSON.stringify({ ...saved, ...invalid });
    await writeFile(path, bytes);
    await expect(f.prepareFile()).rejects.toThrow(message);
    await expect(retry.publish()).rejects.toThrow(message);
    expect(await readFile(path, "utf8")).toBe(bytes);
  }
  await writeFile(path, JSON.stringify(saved));
  await f.verifyReplay(retry);
});

test("lock cancellation does not report a saved receipt for another request", async () => {
  const f = await fixture();
  await f.failReadback(await f.prepareFile());
  const path = await f.pendingPath();
  const saved = JSON.parse(await readFile(path, "utf8"));
  saved.receipts[0].id = "another-request";
  const bytes = JSON.stringify(saved);
  await writeFile(path, bytes);
  const controller = new AbortController();
  const prepared = await prepareExternalPublication(f.file, options, {
    ...f.deps,
    signal: controller.signal,
  });
  controller.abort();
  await expect(prepared.publish()).rejects.toThrow(
    "receipt for a different publication",
  );
  expect(await readFile(path, "utf8")).toBe(bytes);
  expect(f.posts).toHaveLength(1);
});

test.skipIf(process.platform !== "win32")(
  "Windows publication checkpoints inherit permissions from the state directory",
  async () => {
    const f = await fixture();
    const shared = join(f.root, "shared");
    await mkdir(shared);
    f.environment.CODEX_SECURITY_STATE_DIR = join(shared, "state");
    await icacls(shared, "/grant", "*S-1-1-0:(OI)(CI)R");
    const before = await aclDescriptor(shared);
    expect(before).toContain(";;;WD)");
    await f.failReadback(await f.prepareFile());
    const directory = join(
      f.environment.CODEX_SECURITY_STATE_DIR,
      "external-finding-publications",
    );
    for (const path of [
      f.environment.CODEX_SECURITY_STATE_DIR,
      directory,
      await f.pendingPath(),
    ]) {
      // The parent's read grant for Everyone is inherited (ID) at each level.
      expect(await aclDescriptor(path)).toMatch(/\(A;[^;]*ID[^;]*;FR;;;WD\)/u);
    }
    expect(await aclDescriptor(shared)).toBe(before);
    expect(
      (await f.verifyAcknowledged(await f.prepareFile())).counts.created,
    ).toBe(1);
  },
  60_000,
);

test("an older pending receipt can resume after newer evidence without rolling it back", async () => {
  const f = await fixture();
  await f.loseResponse(await f.prepareFile());
  const original = f.posts[0];
  await writeCompactJson(f.file, [normalized("vendor-1", "critical")]);
  expect((await (await f.prepareFile()).publish()).counts.updated).toBe(1);
  await writeCompactJson(f.file, [normalized()]);
  const replay = await (await f.prepareFile()).publish();
  expect(f.posts.at(-1)).toBe(original);
  expect(replay.receipts[0]!.results[0]!.version).toBe(1);
  expect(f.reports.get("vendor-1")).toMatchObject({
    version: 2,
    evidence: { severity: "critical" },
  });
});

test.each(["environment-example", "replacement-environment", null])(
  "repository reset retires a pending request with environment %p",
  async (environmentId) => {
    const f = await fixture();
    f.state.postBudget = 0;
    await expect((await f.prepareFile()).publish()).rejects.toThrow(
      "Retry-After: 1",
    );
    f.state.marker = "generation-2";
    f.state.environmentId = environmentId;
    await expect(f.prepareFile()).rejects.toThrow("retired without uploading");
    expect(f.posts).toHaveLength(1);
    if (environmentId === null) {
      await expect(f.prepareFile()).rejects.toThrow(
        "Configure an authorized Cloud environment",
      );
      f.state.environmentId = "replacement-environment";
    }
    f.state.postBudget = Infinity;
    const fresh = await f.prepareFile();
    expect(fresh.preview.resumed).toBe(false);
    expect(fresh.preview.requests[0]!.repository).toMatchObject({
      reset_marker: "generation-2",
      environment_id: f.state.environmentId,
    });
    expect((await fresh.publish()).counts.created).toBe(1);
    expect(f.posts).toHaveLength(2);
    expect(JSON.parse(f.posts[1]!).request_id).not.toBe(
      JSON.parse(f.posts[0]!).request_id,
    );
  },
);

test.each([0, 1])(
  "batching accounts for exactly 5 MiB plus %i UTF-8 bytes",
  async (extraByte) => {
    const f = await fixture();
    const findings = Array.from({ length: 21 }, (_, index) => ({
      source_finding_id: `vendor-${index}`,
      evidence: {
        title: 'Quoted "雪"\\\n🌱',
        severity: "high" as const,
        source_data: { padding: "" },
      },
    }));
    const prepare = () =>
      f.prepareNormalized(
        { read: findings.length, findings, excluded: [] },
        { ...options, sourceKey: 'tenant/"境界"' },
      );
    const template = (await prepare()).preview.requests[0]!;
    const targetBytes = 5 * 1024 * 1024 + extraByte;
    const padding = targetBytes - Buffer.byteLength(JSON.stringify(template));
    for (const [index, finding] of findings.entries())
      finding.evidence.source_data.padding = "x".repeat(
        Math.floor(padding / findings.length) +
          Number(index < padding % findings.length),
      );
    findings.push({ ...findings[0]!, source_finding_id: "trailing" });
    const { requests } = (await prepare()).preview;
    expect(requests.map((request) => request.items.length)).toEqual(
      extraByte === 0 ? [21, 1] : [20, 2],
    );
    const items = requests.flatMap((request) => request.items).slice(0, -1);
    expect(Buffer.byteLength(JSON.stringify({ ...requests[0], items }))).toBe(
      targetBytes,
    );
  },
);

test.each(["initial", "checkpoint", "result"])(
  "a failed %s installation cleans up and resumes from the last durable state",
  async (stage) => {
    const f = await fixture();
    const rename = fs.rename;
    const pending = stage !== "result";
    const suffix = pending ? ".pending.json" : ".result.json";
    const installation = spyOn(fs, "rename").mockImplementation(
      async (source, destination) => {
        if (
          String(destination).endsWith(suffix) &&
          (stage !== "checkpoint" || f.posts.length > 0)
        )
          throw new Error("File installation interrupted");
        return rename(source, destination);
      },
    );
    try {
      await expect((await f.prepareFile()).publish()).rejects.toThrow(
        "File installation interrupted",
      );
    } finally {
      installation.mockRestore();
    }
    const directory = join(f.root, "state", "external-finding-publications");
    const files = await readdir(directory);
    expect(files.filter((name) => name.endsWith(".tmp"))).toEqual([]);
    if (stage === "initial") {
      expect(files.some((name) => name.endsWith(".pending.json"))).toBe(false);
      expect(f.posts).toHaveLength(0);
    } else {
      const path = await f.pendingPath();
      const bytes = await readFile(path, "utf8");
      expect(bytes).not.toContain("synthetic-token");
      const saved = JSON.parse(bytes);
      expect(JSON.stringify(saved.requests[0])).toBe(f.posts[0]!);
      expect(saved.receipts ?? []).toHaveLength(stage === "result" ? 1 : 0);
      await writeFile(path + ".orphan.tmp", "{");
    }
    const retry = await f.prepareFile();
    expect(retry.preview.resumed).toBe(stage !== "initial");
    expect((await retry.publish()).counts.created).toBe(1);
    expect(f.posts).toHaveLength(stage === "checkpoint" ? 2 : 1);
    expect(f.receipts.size).toBe(1);
    if (stage === "checkpoint") expect(f.posts[1]).toBe(f.posts[0]);
  },
);

test("a pending receipt must match its request and counts before readback resumes", async () => {
  const f = await fixture();
  await f.failReadback(await f.prepareFile());
  f.state.brokenReadback = false;
  const file = await f.pendingPath();
  const saved = JSON.parse(await readFile(file, "utf8"));
  const receipt = saved.receipts[0];
  for (const [receipts, message] of [
    [
      [{ ...receipt, id: "00000000-0000-4000-8000-000000000000" }],
      /different publication/,
    ],
    [
      [{ ...receipt, counts: { ...receipt.counts, error: 1 } }],
      /inconsistent publication counts/,
    ],
    [[receipt, receipt], /more receipts than requests/],
    [
      [{ ...receipt, source: { ...receipt.source, provider: "unsupported" } }],
      /provider/,
    ],
  ] as const) {
    const invalid = JSON.stringify({ ...saved, receipts });
    await writeFile(file, invalid);
    await expect((await f.prepareFile()).publish()).rejects.toThrow(message);
    expect(await readFile(file, "utf8")).toBe(invalid);
  }
  await writeCompactJson(file, saved);
  const result = await (await f.prepareFile()).publish();
  expect(result.receipts).toEqual([receipt]);
  expect(f.posts).toHaveLength(1);
});

test("a held retry reports the acknowledged batch after another resumer retires the checkpoint", async () => {
  const f = await fixture(
    Array.from({ length: 101 }, (_, index) => normalized(`item-${index}`)),
  );
  f.state.postBudget = 1;
  const original = await f.prepareFile();
  await expect(original.publish()).rejects.toThrow("Slow down");
  const receipt = f.receipts.get(original.preview.requests[0]!.request_id)!;
  expect(receipt.item_count).toBe(100);
  const first = await f.prepareFile();
  const held = await f.prepareFile();
  f.state.postBudget = Infinity;
  f.state.marker = "generation-2";
  await expect(first.publish()).rejects.toThrow("HTTP 409");

  const error = await publicationFailure(held);
  expect(error.result).toMatchObject({
    status: "interrupted",
    counts: { created: 100, updated: 0, unchanged: 0, error: 0 },
    unacknowledged: 1,
  });
  expect(error.result.receipts).toEqual([receipt]);
  expect(error.result).not.toHaveProperty("savedSubmission");
  const bodies = original.preview.requests.map((request) =>
    JSON.stringify(request),
  );
  expect(f.posts).toEqual([bodies[0]!, bodies[1]!, bodies[1]!]);
  const directory = join(f.root, "state", "external-finding-publications");
  expect(
    (await readdir(directory)).filter((name) => name.endsWith(".pending.json")),
  ).toEqual([]);
});

test("a held retry returns its completed result until it is replaced or removed, leaving a newer request alone", async () => {
  const f = await fixture(
    Array.from({ length: 101 }, (_, i) => normalized("item-" + i)),
  );
  const submit = async (budget: number) => {
    f.state.postBudget = budget;
    return (await f.prepareFile()).publish();
  };
  await expect(submit(1)).rejects.toThrow("Slow down");
  const held = await f.prepareFile();
  const completed = await submit(1);
  await expect(submit(0)).rejects.toThrow("Slow down");
  const path = await f.pendingPath();
  const staged = await readFile(path, "utf8");
  const completedPath = path.replace(/\.pending\.json$/, ".result.json");
  const savedResult = await readFile(completedPath, "utf8");
  await writeCompactJson(completedPath, { ...completed, verified: "101" });
  expect((await publicationFailure(held)).result.status).toBe("interrupted");
  await writeFile(completedPath, savedResult);
  expect(await held.publish()).toEqual(completed);
  expect(await readFile(path, "utf8")).toBe(staged);
  expect(f.posts).toHaveLength(4);

  await submit(2);
  await expect(submit(0)).rejects.toThrow("Slow down");
  const latest = await readFile(path, "utf8");
  const expectInterrupted = async () => {
    const { result } = await publicationFailure(held);
    expect(result).toMatchObject({
      status: "interrupted",
      counts: { created: 100, updated: 0, unchanged: 0, error: 0 },
      unacknowledged: 1,
      receipts: [completed.receipts[0]!],
    });
    expect(result).not.toHaveProperty("savedSubmission");
    expect(f.posts).toHaveLength(7);
    expect(await readFile(path, "utf8")).toBe(latest);
  };
  await expectInterrupted();
  await rm(path.replace(/\.pending\.json$/, ".result.json"));
  await expectInterrupted();
});

test.each(["write", "sync", "collision"])(
  "does not submit a partially staged request after %s failure",
  async (fault) => {
    const f = await fixture();
    const open = fs.open;
    let foreign: string | undefined;
    const spy = spyOn(fs, "open").mockImplementation(async (...args) => {
      const path = String(args[0]);
      if (!path.endsWith(".tmp")) return open(...args);
      if (fault === "collision") {
        foreign = path;
        await writeFile(path, "other writer", { flag: "wx" });
        expect(args[1]).toBe("wx");
        throw Object.assign(new Error("EEXIST"), { code: "EEXIST" });
      }
      const handle = await open(...args);
      if (fault === "write") {
        const write = handle.writeFile.bind(handle);
        handle.writeFile = async () => {
          await write("{");
          throw new Error("Disk failure");
        };
      } else {
        handle.sync = async () => {
          throw new Error("Disk failure");
        };
        const close = handle.close.bind(handle);
        handle.close = async () => {
          await close();
          throw new Error("Cleanup failure");
        };
      }
      return handle;
    });
    try {
      const attempt = (await f.prepareFile()).publish();
      if (fault === "collision") {
        await expect(attempt).rejects.toThrow("EEXIST");
        expect(await readFile(foreign!, "utf8")).toBe("other writer");
      } else await expect(attempt).rejects.toThrow("Disk failure");
    } finally {
      spy.mockRestore();
    }
    const files = await readdir(
      join(f.root, "state", "external-finding-publications"),
    );
    expect(
      files.filter(
        (name) => name.endsWith(".tmp") || name.endsWith(".pending.json"),
      ),
    ).toEqual(foreign ? [basename(foreign)] : []);
    expect(f.posts).toHaveLength(0);
    expect((await (await f.prepareFile()).publish()).counts.created).toBe(1);
  },
);

test("malformed JSON and JSONL keep Node parser diagnostics terminal-safe", async () => {
  const f = await fixture();
  const invocation = await buildNodeModule("src/cli.ts");
  for (const prefix of ["", "{}\n"]) {
    await writeFile(f.file, prefix + "\u001b[2Jmalformed");
    const child = Bun.spawn(
      [Bun.which("node")!, invocation, ...f.command, "--dry-run"],
      {
        env: {
          ...f.environment,
          CODEX_SECURITY_CLOUD_BASE_URL: "http://127.0.0.1:" + f.port,
        },
        stdout: "pipe",
        stderr: "pipe",
      },
    );
    const { status: code, stdout, stderr } = await readSubprocess(child);
    expect(code, stderr).toBe(2);
    expect(JSON.parse(stdout)).toMatchObject({
      status: "failed",
      error: expect.stringContaining("malformed"),
    });
    expect(stdout).not.toContain("\u001b");
    expect(stderr).toContain(
      "Could not read vendor findings as JSON, JSONL, or Wiz CSV (UTF-8 or BOM-marked UTF-16):",
    );
    expect(stderr).toContain("malformed");
    expect(stderr).not.toContain("\u001b");
  }
});

test("receipt client IDs must match exactly once before checkpointing, in any order", async () => {
  const f = await fixture([
    normalized("vendor-first", "high"),
    normalized("vendor-second", "low"),
  ]);
  const send = f.deps.fetch;
  let reply = "";
  f.deps.fetch = async (url, init) => {
    const response = await send(url, init);
    if (init.method !== "POST" || !response.ok) return response;
    const receipt = (await response.json()) as FindingImportReceipt;
    const { results } = receipt;
    if (reply === "duplicate") results[1]!.client_id = results[0]!.client_id;
    if (reply === "missing") results.pop();
    if (reply === "unexpected") results[0]!.client_id = "unexpected-client";
    if (reply === "reordered") results.reverse();
    return Response.json(receipt);
  };
  for (reply of ["duplicate", "missing", "unexpected"]) {
    await expect((await f.prepareFile()).publish(), reply).rejects.toThrow(
      "Cloud returned a receipt for a different publication",
    );
    const saved = JSON.parse(await readFile(await f.pendingPath(), "utf8"));
    expect(saved.receipts ?? []).toEqual([]);
  }

  reply = "reordered";
  await f.failReadback(await f.prepareFile());
  const result = await f.verifyAcknowledged(await f.prepareFile(), 2, 4);
  expect(result.counts.created).toBe(2);
  expect(result.receipts[0]!.results.map((item) => item.client_id)).toEqual([
    "item-2",
    "item-1",
  ]);
  expect(f.posts).toEqual(Array(4).fill(f.posts[0]));
});

test.each(["replacement-environment", null])(
  "saved publication preserves its environment when discovery changes to %p",
  async (environmentId) => {
    const f = await fixture();
    await f.loseResponse(await f.prepareFile());
    const original = f.posts[0]!;
    f.state.environmentId = environmentId;
    const retry = await f.prepareFile();
    expect(retry.preview.resumed).toBe(true);
    expect(retry.preview.requests[0]!.repository.environment_id).toBe(
      "environment-example",
    );
    expect((await retry.publish()).counts.created).toBe(1);
    expect(f.posts.at(-1)).toBe(original);
  },
);

test("mixed environments preserve input order and are shown before confirmation", async () => {
  const f = await fixture([normalized("existing-a"), normalized("existing-c")]);
  await (await f.prepareFile()).publish();
  f.state.environmentId = "replacement-environment";
  await writeCompactJson(f.file, [
    normalized("existing-a", "critical"),
    normalized("new-b"),
    normalized("existing-c", "critical"),
  ]);
  const prepared = await f.prepareFile();
  expect(
    prepared.preview.requests.flatMap(({ items, repository }) =>
      items.map(({ source_finding_id, expected_version }) => [
        source_finding_id,
        expected_version,
        repository.environment_id,
      ]),
    ),
  ).toEqual([
    ["existing-a", 1, "environment-example"],
    ["new-b", 0, "replacement-environment"],
    ["existing-c", 1, "environment-example"],
  ]);
  f.state.postBudget = 0;
  await expect(prepared.publish()).rejects.toThrow("Retry-After");
  f.state.postBudget = Infinity;
  f.state.environmentId = "changed-default";
  const cli = createCliTest(main);
  expect(
    await cli.runCli(f.command, {
      ...f.cliDeps,
      externalPublicationPrompt: {
        isInteractive: () => true,
        confirm: async () => {
          expect(cli.stderr.text()).toContain(
            "Environment: environment-example, replacement-environment",
          );
          expect(cli.stderr.text()).not.toContain("changed-default");
          expect(f.posts).toHaveLength(2);
          return true;
        },
      },
    }),
  ).toBe(0);
  expect(f.posts.slice(2)).toEqual(
    prepared.preview.requests.map((request) => JSON.stringify(request)),
  );
  expect(f.posts[2]).toBe(f.posts[1]);
  expect(JSON.parse(cli.stdout.text())).toMatchObject({
    counts: { created: 1, updated: 2, unchanged: 0, error: 0 },
    receipts: prepared.preview.requests.map((request) => ({
      id: request.request_id,
    })),
  });
});

test("existing source updates do not need a newly discovered default environment", async () => {
  const f = await fixture();
  await (await f.prepareFile()).publish();
  f.state.environmentId = null;
  await writeCompactJson(f.file, [normalized("vendor-1", "critical")]);
  const prepared = await f.prepareFile();
  expect(prepared.preview.requests[0]!.repository.environment_id).toBe(
    "environment-example",
  );
  expect((await prepared.publish()).counts.updated).toBe(1);
  const posts = f.posts.length;
  await writeCompactJson(f.file, [normalized("new-vendor")]);
  await expect(f.prepareFile()).rejects.toThrow(
    "Configure an authorized Cloud environment",
  );
  expect(f.posts).toHaveLength(posts);
});

test("a cancelled upload can retry through the server's 45 second publication budget", async () => {
  const f = await fixture();
  let elapsed = new AbortController();
  function prepare(cancel: boolean) {
    const caller = new AbortController();
    return prepareExternalPublication(f.file, options, {
      ...f.deps,
      signal: caller.signal,
      fetch: (url, init) => {
        if (init.method === "POST") {
          if (cancel) caller.abort(new Error("Synthetic cancellation"));
          // Advance every short deadline while the request is in the transport.
          elapsed.abort(
            new DOMException("Publication deadline elapsed", "TimeoutError"),
          );
          elapsed = new AbortController();
        }
        return f.deps.fetch(url, init);
      },
    });
  }
  const timeout = spyOn(AbortSignal, "timeout").mockImplementation((ms) =>
    ms <= 45_000 ? elapsed.signal : new AbortController().signal,
  );
  try {
    const original = await prepare(true);
    await expect(original.publish()).rejects.toThrow("Synthetic cancellation");
    expect(f.posts).toHaveLength(0);
    const retry = await prepare(false);
    expect(retry.preview.resumed).toBe(true);
    expect((await retry.publish()).counts.created).toBe(1);
    expect(f.posts).toEqual([JSON.stringify(original.preview.requests[0])]);
  } finally {
    timeout.mockRestore();
  }
});

test("numeric evidence size excludes an oversized item and preserves a valid mixed-format sibling", async () => {
  const oversized = {
    ...normalized("oversized-numbers"),
    evidence: {
      ...normalized().evidence,
      source_data: { metrics: Array(48_000).fill(1e-7) },
    },
  };
  const accepted = {
    ...normalized("accepted-numbers"),
    evidence: {
      ...normalized().evidence,
      source_data: {
        metrics: [...Array(10_000).fill(1e-7), ...Array(30_000).fill(1e-6)],
      },
    },
  };
  expect(Buffer.byteLength(JSON.stringify(accepted.evidence))).toBeGreaterThan(
    256 * 1024,
  );
  const f = await fixture([oversized, accepted]);
  const prepared = await f.prepareFile();
  expect(
    prepared.preview.findings.map((finding) => finding.source_finding_id),
  ).toEqual(["accepted-numbers"]);
  expect(prepared.preview.excluded).toHaveLength(1);
  expect(prepared.preview.excluded[0]!.reason).toContain("256 KiB");
  expect((await prepared.publish()).counts.created).toBe(1);
  expect(f.posts).toHaveLength(1);
  expect(JSON.parse(f.posts[0]!).items[0].evidence.source_data).toEqual(
    accepted.evidence.source_data,
  );
  expect(f.reports.has("oversized-numbers")).toBe(false);
});

test("invalid UTF-8 bytes cannot change a source identity", async () => {
  const f = await fixture();
  await writeFile(
    f.file,
    Buffer.concat([
      Buffer.from('{"source_finding_id":"vendor-'),
      Buffer.from([0xff]),
      Buffer.from('","evidence":{"title":"Example","severity":"high"}}'),
    ]),
  );
  await expect(f.prepareFile()).rejects.toThrow("UTF-8");
  expect(f.posts).toHaveLength(0);
  await writeFile(
    f.file,
    `\uFEFF${JSON.stringify(normalized("vendor-\uFFFD"))}`,
  );
  const { findings: parsed } = await readWizSelection(f.file, "cloud");
  expect(parsed.findings[0]!.source_finding_id).toBe("vendor-\uFFFD");
});

test("unsafe evidence integers are rejected while exact strings and safe integers survive", async () => {
  const f = await fixture();
  await writeFile(
    f.file,
    `[
    {"source_finding_id":"unsafe-a","evidence":{"title":"Example","severity":"high","source_data":{"counter":9007199254740992}}},
    {"source_finding_id":"unsafe-b","evidence":{"title":"Example","severity":"high","source_data":{"counter":9007199254740993}}},
    {"source_finding_id":"unsafe-negative","evidence":{"title":"Example","severity":"high","source_data":{"counter":-9007199254740993}}},
    {"source_finding_id":"exact","evidence":{"title":"Example","severity":"high","source_data":{"counter":"9007199254740993","safe":9007199254740991,"fraction":0.125}}}
  ]`,
  );
  const { findings: parsed } = await readWizSelection(f.file, "cloud");
  expect(parsed.excluded.map((item) => item.source_finding_id)).toEqual([
    "unsafe-a",
    "unsafe-b",
    "unsafe-negative",
  ]);
  expect(
    parsed.excluded.every((item) => item.reason.includes("safe integer")),
  ).toBe(true);
  expect(parsed.findings[0]!.evidence.source_data).toEqual({
    counter: "9007199254740993",
    safe: Number.MAX_SAFE_INTEGER,
    fraction: 0.125,
  });
});

test("Cloud row failures produce partial results with or without local exclusions", async () => {
  const row = normalized("rejected-vendor");
  const f = await fixture([normalized("invalid", "unsupported"), row]);
  f.state.finalError = true;
  const submit = () => runJson([...f.command, "--yes"], f.cliDeps, 1);
  const expected = {
    status: "partial",
    verified: 0,
    unacknowledged: 0,
    counts: { error: 1 },
    failures: [
      {
        source_finding_id: row.source_finding_id,
        code: "version_conflict",
        message: "Reload current evidence",
      },
    ],
    receipts: [
      { results: [{ outcome: "error", error: { code: "version_conflict" } }] },
    ],
  };
  expect(await submit()).toMatchObject({
    ...expected,
    excluded: [{ position: 1 }],
  });
  await writeCompactJson(f.file, [row]);
  expect(await submit()).toMatchObject({ ...expected, excluded: [] });
  const filtered = await runJson(
    [...f.command, "--yes", "--filter-output=counts"],
    f.cliDeps,
    1,
  );
  expect(filtered).toMatchObject({
    status: "partial",
    counts: { error: 1 },
    verified: 0,
  });
  expect(filtered).not.toHaveProperty("receipts");
  expect(filtered).not.toHaveProperty("cloudApiUrl");
});

test("a restarted CLI resumes at the rate-limited batch and submits the remaining tail", async () => {
  const records = Array.from({ length: 1_101 }, (_, i) =>
    normalized(`vendor-${i}`),
  );
  const f = await fixture(records);
  f.state.postBudget = 10;
  const first = await startPublication(f).result;
  expect(first.status).toBe(2);
  expect(first.stderr).toContain("HTTP 429");
  const partial = JSON.parse(first.stdout);
  expect(partial).toMatchObject({
    status: "interrupted",
    ready: 1_101,
    counts: { created: 1_000 },
    unacknowledged: 101,
    verified: 0,
  });
  const saved = JSON.parse(await readFile(await f.pendingPath(), "utf8"));
  const batches: FindingImportRequest[] = saved.requests;
  expect(batches.map((batch) => batch.items.length)).toEqual([
    ...Array<number>(11).fill(100),
    1,
  ]);
  expect(
    batches.flatMap((batch) =>
      batch.items.map((item) => item.source_finding_id),
    ),
  ).toEqual(records.map((row) => row.source_finding_id));
  expect(batches[10]!.items[0]!.client_id).toBe("item-1001");
  expect(f.posts.map((body) => JSON.parse(body))).toEqual(batches.slice(0, 11));
  expect(saved.receipts).toEqual(partial.receipts);
  expect(partial.receipts).toMatchObject(
    batches.slice(0, 10).map((batch) => ({ id: batch.request_id })),
  );
  expect(f.reports.size).toBe(1_000);
  expect(partial.savedSubmission).toBe(await f.pendingPath());
  expect(partial.error).toContain("Repeat the same command");

  f.state.postBudget = 2;
  const retry = await startPublication(f).result;
  expect(retry.status, retry.stderr).toBe(0);
  const complete = JSON.parse(retry.stdout);
  expect(complete).toMatchObject({
    status: "complete",
    counts: { created: 1_101 },
    unacknowledged: 0,
    verified: 1_101,
  });
  expect(f.reports.size).toBe(1_101);
  expect(f.posts).toHaveLength(13);
  expect(f.posts[11]).toBe(f.posts[10]);
  expect(JSON.parse(f.posts[12]!)).toEqual(batches[11]);
  expect(complete.receipts).toEqual(
    batches.map((batch) => f.receipts.get(batch.request_id)),
  );
});

test("readback retry preserves acknowledged findings and scanner diagnostics", async () => {
  const input = opengrepJson();
  const f = await fixture(input);
  const settings = {
    ...options,
    provider: "opengrep" as const,
    sourceRepositoryUrl: f.destination().url,
  };
  const { result } = await f.failReadback(await f.prepareFile(settings));
  expect(result).toMatchObject({
    status: "interrupted",
    counts: { created: 1 },
    unacknowledged: 0,
    verified: 0,
  });
  (result.report!["errors"] as unknown[]).pop();
  const changed = structuredClone(input);
  changed.errors[0]!.message = "A different scanner diagnostic";
  await writeCompactJson(f.file, changed);
  const different = await f.prepareFile(settings);
  expect(different.preview.resumed).toBe(false);
  expect(different.preview.report?.["errors"]).toEqual(changed.errors);
  await writeCompactJson(f.file, input);
  const retried = await f.verifyAcknowledged(await f.prepareFile(settings));
  expect(retried.report?.["errors"]).toEqual(input.errors);
});

test.each([1, 2, "both"])("catalog match on page %p", async (page) => {
  const f = await fixture(blackDuckBomReport());
  const repository = `${f.destination().url}.git`;
  const queries: URLSearchParams[] = [];
  const preparing = prepareExternalPublication(
    f.file,
    {
      ...options,
      repository,
      provider: "blackduck",
      sourceRepositoryUrl: f.destination().url,
    },
    {
      ...f.deps,
      fetch: async (input, init) => {
        const url = new URL(input);
        if (!url.pathname.endsWith("/repositories"))
          return f.deps.fetch(input, init);
        queries.push(url.searchParams);
        const first = queries.length === 1;
        const matched = page === "both" || queries.length === page;
        return Response.json(
          {
            object: "page",
            data: matched ? [f.destination()] : [],
            has_more: first,
            next: first ? "next-page" : null,
          },
          {
            headers: first
              ? {
                  "Codex-Security-Private-Import-Job-Version": "3",
                  "Codex-Security-Private-Import-Providers": "blackduck",
                }
              : {},
          },
        );
      },
    },
  );
  if (page === "both") {
    await expect(preparing).rejects.toThrow("matches multiple connectors");
    expect(f.posts).toHaveLength(0);
    return;
  }
  const prepared = await preparing;
  expect(prepared.preview.privateImport).toBeUndefined();
  expect(prepared.preview.destination.id).toBe(options.repository);
  expect(queries.map((query) => query.get("repository"))).toEqual([
    repository,
    repository,
  ]);
  expect(queries.map((query) => query.get("page"))).toEqual([
    null,
    "next-page",
  ]);
  expect(f.posts).toHaveLength(0);
});

test("repository URLs and IDs share the same resumable destination", async () => {
  const f = await fixture();
  const first = await f.prepareFile({
    ...options,
    repository: `${f.destination().url}.git`,
  });
  expect(first.preview.destination.id).toBe(options.repository);
  await f.loseResponse(first);
  await f.verifyReplay(await f.prepareFile());
});

test("scanner discovery keeps the deployment paired with its credentials while reading the file", async () => {
  const f = await fixture();
  const origin = "https://cloud.example.test";
  const deps = {
    environment: {
      ...f.deps.environment,
      CODEX_SECURITY_CLOUD_BASE_URL: origin,
    },
    credentials: async () => ({
      account_id: f.state.accountId,
      access_token: "synthetic-token",
    }),
    fetch: (url: string, init: RequestInit) => {
      expect(new URL(url).origin).toBe(origin);
      return f.deps.fetch(url, init);
    },
  };
  const preparing = prepareExternalPublication(f.file, options, deps);
  deps.environment.CODEX_SECURITY_CLOUD_BASE_URL = "https://other.example.test";
  deps.credentials = async () => ({
    account_id: "another-account",
    access_token: "another-token",
  });
  const { preview } = await preparing;
  expect(preview.cloudApiUrl).toBe(`${origin}/external`);
  expect(preview.accountId).toBe(f.state.accountId);
  expect(f.state.catalogReads).toBeGreaterThan(0);
});

test("Cloud deployment routing covers every request and isolates saved retries", async () => {
  const f = await fixture();
  const cloudBase = "https://cloud.example.test/pilot/backend-api/aardvark";
  const requested: string[] = [];
  const deps = {
    ...f.deps,
    environment: {
      ...f.deps.environment,
      CODEX_SECURITY_CLOUD_BASE_URL: `${cloudBase}///`,
    },
    fetch: async (url: string, init: RequestInit) => {
      requested.push(url);
      expect(url.startsWith(`${cloudBase}/external/`)).toBe(true);
      return f.deps.fetch(url, init);
    },
  };
  const prepared = await prepareExternalPublication(f.file, options, deps);
  expect(prepared.preview.cloudApiUrl).toBe(`${cloudBase}/external`);
  await f.failReadback(prepared);
  const otherDeployment = await prepareExternalPublication(f.file, options, {
    ...f.deps,
    environment: {
      ...f.deps.environment,
      CODEX_SECURITY_CLOUD_BASE_URL:
        "https://other-cloud.example.test/backend-api/aardvark",
    },
  });
  expect(otherDeployment.preview.resumed).toBe(false);
  const retry = await prepareExternalPublication(f.file, options, deps);
  expect(retry.preview.requests).toEqual(prepared.preview.requests);
  const result = await f.verifyAcknowledged(retry);
  expect(result.cloudApiUrl).toBe(`${cloudBase}/external`);
  expect(result.cloudUrl).toBeUndefined();
  expect(requested.some((url) => url.includes("/repositories?"))).toBe(true);
  expect(requested.some((url) => url.includes("/source_reports?"))).toBe(true);
  expect(requested.some((url) => url.endsWith("/finding_imports"))).toBe(true);
  expect(requested.some((url) => url.includes("/source_reports/"))).toBe(true);
  expect(requested.some((url) => url.includes("/external/v2/"))).toBe(false);
});

test("loopback Cloud API bases allow HTTP for local publication", async () => {
  const f = await fixture();
  for (const host of ["localhost", "127.0.0.1", "127.0.0.2", "[::1]"]) {
    const base = "http://" + host + ":4200/backend-api/aardvark";
    Object.assign(f.environment, { CODEX_SECURITY_CLOUD_BASE_URL: base });
    expect((await f.prepareFile()).preview.cloudApiUrl).toBe(
      base + "/external",
    );
  }
});

test("a separate Cloud app URL follows the resolved repository without changing API routing", async () => {
  const f = await fixture([
    normalized(),
    normalized("excluded", "unsupported"),
  ]);
  const environment = {
    ...f.environment,
    CODEX_SECURITY_CLOUD_BASE_URL:
      "https://api.example.test/backend-api/aardvark",
    CODEX_SECURITY_CLOUD_WEB_URL:
      "http://localhost:4200/security?preview=true#/old",
  };
  const fetch = mock(f.deps.fetch);
  const prepared = await prepareExternalPublication(
    f.file,
    { ...options, repository: f.destination().url },
    { environment, fetch },
  );
  const link = `http://localhost:4200/security?preview=true#/repositories/${options.repository}/findings`;
  expect(prepared.preview.cloudUrl).toBe(link);
  expect((await prepared.publish()).cloudUrl).toBe(link);
  expect(fetch).toHaveBeenCalled();
  for (const [url] of fetch.mock.calls)
    expect(url).toStartWith(environment.CODEX_SECURITY_CLOUD_BASE_URL + "/");

  const cli = await expectCliExit(
    1,
    f.command
      .filter((value) => !["--format", "json"].includes(value))
      .concat("--yes"),
    { ...f.cliDeps, environment },
  );
  expect(cli.stdout).toMatch(/Excluded item 2 \(excluded\): .*severity/);
  expect(cli.stdout).toContain(`View Cloud repository: ${link}`);
});

test("invalid Cloud endpoints fail before authentication", async () => {
  const input = selectedRows(localFinding());
  const invalid = [
    "  ",
    "/relative",
    "file:///tmp/cloud",
    "https://user:password@example.test",
  ];
  const deps = rejectCloudAccess();
  for (const [key, values] of Object.entries({
    CODEX_SECURITY_CLOUD_WEB_URL: invalid,
    CODEX_SECURITY_CLOUD_BASE_URL: [
      ...invalid,
      "https://example.test/?",
      "https://example.test/#",
      "https://example.test?deployment=pilot",
      "https://example.test#pilot",
      "http://localhost.example.test",
      "http://127.example.test",
      "http://192.0.2.1",
    ],
  })) {
    for (const value of values)
      await expect(
        prepareNormalizedExternalPublication(input, options, {
          ...deps,
          environment: { [key]: value },
        }),
      ).rejects.toThrow(key);
  }
  expect(deps.credentials).not.toHaveBeenCalled();
});

test("lookups and readback each preserve bounded concurrency, ordering and progress when observers fail", async () => {
  const count = 9;
  const ids = Array.from({ length: count }, (_, i) => "vendor-" + i);
  const f = await fixture(ids.map((id) => normalized(id)));
  const progress: ExternalPublicationProgress[] = [];
  let active = 0,
    peak = 0;
  const checkBound = () => {
    expect(active).toBe(0);
    expect(peak).toBeGreaterThan(1);
    expect(peak).toBeLessThanOrEqual(4);
    peak = 0;
  };
  const prepared = await prepareExternalPublication(f.file, options, {
    ...f.deps,
    onProgress: (event) => {
      progress.push(event);
      if (event.phase === "reading")
        return Promise.reject(new Error("Optional async observer failed"));
      throw Error("Optional observer failed");
    },
    fetch: async (url, init) => {
      peak = Math.max(peak, ++active);
      try {
        return await f.deps.fetch(url, init);
      } finally {
        active--;
      }
    },
  });
  checkBound();
  expect(
    prepared.preview.requests[0]!.items.map((item) => item.source_finding_id),
  ).toEqual(ids);
  expect((await prepared.publish()).verified).toBe(count);
  checkBound();
  const steps = (phase: ExternalPublicationProgress["phase"]) =>
    Array.from({ length: count + 1 }, (_, completed) => ({
      phase,
      completed,
      total: count,
    }));
  expect(progress).toStrictEqual([
    { phase: "reading", completed: 0 },
    { phase: "discovering", completed: 0 },
    ...steps("preparing"),
    { phase: "waiting", completed: 0 },
    { phase: "uploading", completed: 0, total: count },
    { phase: "uploading", completed: count, total: count },
    ...steps("verifying"),
  ]);
});

test("human previews stay compact while JSON previews retain complete evidence", async () => {
  const records = Array.from({ length: 6 }, (_, i) => ({
    ...normalized(`vendor-${i}`),
    evidence: {
      ...normalized().evidence,
      source_data: { detail: `complete-vendor-evidence-${i}` },
    },
  }));
  const f = await fixture(records);
  const human = await expectCliExit(
    0,
    [...f.command.slice(0, -2), "--dry-run"],
    f.cliDeps,
  );
  expect(human.stderr).toContain("Showing 5 of 6 findings");
  expect(human.stderr).not.toContain("complete-vendor-evidence-");
  expect(human.stdout).not.toContain("request_id");
  const preview = await runJson(
    ["--json", ...f.command, "--dry-run", "--yes"],
    f.cliDeps,
  );
  expect(preview).toMatchObject({
    dryRun: true,
    accountId: "synthetic-account",
    destination: {
      id: options.repository,
      import_environment_id: "environment-example",
    },
    read: 6,
  });
  expect(preview.findings).toHaveLength(6);
  expect(preview.findings[5].evidence.source_data.detail).toBe(
    "complete-vendor-evidence-5",
  );
  expect(f.posts).toHaveLength(0);
  expect(await readdir(join(f.root, "state")).catch(() => [])).toEqual([]);
});

test("publication requires an affirmative confirmation to write findings", async () => {
  const f = await fixture();
  const declined = await runJson(f.command, {
    ...f.cliDeps,
    externalPublicationPrompt: {
      isInteractive: () => true,
      confirm: async () => false,
    },
  });
  expect(declined.published).toBe(false);
  const headless = await expectCliExit(2, f.command, f.cliDeps);
  expect(headless.stderr).toContain("needs confirmation");
  expect(f.posts).toHaveLength(0);
  expect(await readdir(join(f.root, "state")).catch(() => [])).toEqual([]);
});

test.each(["repository", "private"])(
  "a prepared %s publication keeps its account and selection through a retry",
  async (transport) => {
    const { f, deps, inbox } = await privateUploadFixture([], "wiz");
    if (transport === "repository") {
      delete f.state.catalogHeaders[privateProvidersHeader];
      f.state.brokenReadback = true;
    }
    const input = {
      read: 2,
      findings: [localFinding()],
      excluded: [
        { position: 2, source_finding_id: null, reason: "Unsupported row" },
      ],
      report: { scanner: "example" },
    };
    const credentials = {
      account_id: f.state.accountId,
      access_token: "synthetic-token",
    };
    const prepared = await prepareNormalizedExternalPublication(
      input,
      options,
      {
        ...deps,
        credentials: async () => credentials,
        onProgress({ phase }) {
          if (phase === "uploading") {
            credentials.account_id = "another-account";
            credentials.access_token = "another-token";
          }
        },
      },
    );
    expect(prepared.preview.accountId).toBe(f.state.accountId);
    const failure = await publicationFailure(prepared);
    expect(failure.message).toContain(
      transport === "repository"
        ? "Readback unavailable"
        : "Interrupted private upload",
    );
    failure.result.excluded.length = 0;
    failure.result.report!["scanner"] = "changed";
    f.state.brokenReadback = false;
    inbox.recoverUpload = true;
    expect(await prepared.publish()).toMatchObject({
      status: "partial",
      excluded: input.excluded,
      report: input.report,
    });
  },
);

test("invalid supplied credentials fail before discovery without reflecting their contents", async () => {
  const deps = rejectCloudAccess();
  await expect(
    prepareNormalizedExternalPublication(
      selectedRows(localFinding()),
      options,
      {
        ...deps,
        credentials: async () => ({
          access_token: "synthetic-token",
          account_id: " ",
        }),
      },
    ),
  ).rejects.toMatchObject({
    message: "Cloud publication requires an access token and account ID.",
  });
  expect(deps.fetch).not.toHaveBeenCalled();
});

test("normalized SDK publication preserves caller evidence and exclusion accounting", async () => {
  const f = await fixture();
  const input = {
    read: 2,
    findings: [localFinding()],
    snykRestContext: undefined,
    excluded: [
      {
        position: 2,
        source_finding_id: null,
        reason: "Unsupported source record.",
      },
    ],
  };
  const invalid = { ...input, snykRestContext: {} };
  await expect(
    f.prepareNormalized(invalid, { ...options, provider: "snyk" }),
  ).rejects.toThrow("Expected a versioned Snyk REST report context");

  const original = structuredClone(input);
  const prepared = await f.prepareNormalized(
    input,
    Object.create({
      ...options,
      provider: "endor",
    }) as NormalizedExternalPublicationOptions,
  );
  expect(input).toEqual(original);
  expect(prepared.preview.read).toBe(2);
  const result = await prepared.publish();
  expect(JSON.parse(f.posts[0]!).source.provider).toBe("endor");
  expect(result.status).toBe("partial");
  expect(result.counts.created).toBe(1);
  expect(result.excluded).toEqual(input.excluded);
  expect(result.verified).toBe(1);
});

test("GitHub publication resumes a changed alert and creates a separate occurrence for another ref", async () => {
  const imported = importedAlert();
  const f = await hostedFixture("github", [imported]);
  const cli = await expectCliExit(
    0,
    [...f.commandFor("github"), "--yes"],
    f.cliDeps,
    { stderr: true },
  );
  expect(cli.stderr).toContain("Preparing findings");
  expect(cli.stderr).toContain("Verifying source records: 1/1");
  expect(cli.stderr).not.toContain("Selected findings and evidence:");
  expect(JSON.parse(cli.stdout)).toMatchObject({
    counts: { created: 1 },
    verified: 1,
  });
  const repeated = await f.prepareFile();
  expect(repeated.preview.resumed).toBe(false);
  expect((await repeated.publish()).counts.unchanged).toBe(1);
  imported.alert.most_recent_instance.state = "fixed";
  await writeCompactJson(f.file, [imported]);
  const changed = await f.prepareFile();
  expect(changed.preview.requests[0]!.items[0]!.expected_version).toBe(1);
  await f.loseResponse(changed);
  const retry = await f.prepareFile();
  expect(retry.preview.resumed).toBe(true);
  expect(await retry.publish()).toMatchObject({
    counts: { updated: 1 },
    verified: 1,
  });
  expect(f.posts[3]).toBe(f.posts[2]!);
  expect([...f.reports.values()][0]).toMatchObject({
    source: { provider: "github" },
    version: 2,
    evidence: { details: { source_status: "fixed" }, source_data: imported },
    assessment: { state: "not_assessed" },
  });
  await writeCompactJson(f.file, [importedAlert("refs/heads/review")]);
  const differentRef = await (await f.prepareFile()).publish();
  expect(differentRef.counts.created).toBe(1);
  expect(f.reports.size).toBe(2);
});

test.each([
  ["code scanning", () => normalizeGitHubCodeScanningAlerts([importedAlert()])],
  [
    "repository advisory",
    () => normalizeGitHubAdvisories([importedAdvisory()]),
  ],
] as const)(
  "the retained GitHub %s export binds its SDK projection to the original repository",
  async (_, make) => {
    const input = make();
    const evidence = input.findings[0]!.evidence;
    const f = await hostedFixture("github", undefined, otherRepository);
    const prepare = () => f.prepareNormalized(input);
    evidence.details!.repository!.url = otherRepository;
    await expect(prepare()).rejects.toThrow(
      "does not match the original GitHub finding",
    );
    delete evidence.details;
    await expect(prepare()).rejects.toThrow(cloudMismatch);
    expect(f.posts).toHaveLength(0);

    f.state.repositoryUrl = exampleRepository;
    await f.loseResponse(await prepare());
    f.state.repositoryUrl = otherRepository;
    await f.verifyReplay(await prepare());
  },
);

test("GitHub imports reject a different Cloud destination before uploading", async () => {
  const imported = importedAlert("refs/heads/main", "git.example.test");
  const f = await hostedFixture("github", [imported]);
  await expect(f.prepareFile()).rejects.toThrow(cloudMismatch);
  expect(f.posts).toHaveLength(0);
});

test("global GHSA publication retains unassessed applicability through repeat import and withdrawal", async () => {
  const imported = importedAdvisory("global");
  const f = await fixture([imported]);
  const selected = {
    ...options,
    provider: "github" as const,
    sourceKey: "github.com/example/project/security-advisories",
  };
  expect((await (await f.prepareFile(selected)).publish()).counts.created).toBe(
    1,
  );
  expect(
    (await (await f.prepareFile(selected)).publish()).counts.unchanged,
  ).toBe(1);
  const withdrawn = {
    ...imported,
    advisory: { ...imported.advisory, withdrawn_at: "2026-01-03T00:00:00Z" },
  };
  await writeCompactJson(f.file, [withdrawn]);
  const result = await (await f.prepareFile(selected)).publish();
  expect(result.counts.updated).toBe(1);
  expect(result.verified).toBe(1);
  const report = [...f.reports.values()][0]!;
  expect(report.evidence.details).toMatchObject({
    kind: "advisory",
    advisory: { source: "global" },
    source_status: "withdrawn",
  });
  expect(report.evidence.details).not.toHaveProperty("repository");
  expect(report.assessment?.state).toBe("not_assessed");
  expect(report.evidence.packages![0]!.installed_version).toBeNull();
});

test("saved GitHub JSONL and gzip preserve evidence while malformed UTF-8 cannot change identities", async () => {
  const imported = [importedAlert(), importedAdvisory("global")];
  const f = await fixture(imported);
  const jsonl = imported.map((record) => JSON.stringify(record)).join("\n");
  for (const bytes of [Buffer.from(jsonl), gzipSync(jsonl)]) {
    await writeFile(f.file, bytes);
    const parsed = await readGitHubFindings(f.file);
    expect(parsed.read).toBe(2);
    expect(parsed.excluded).toEqual([]);
    expect(
      parsed.findings.map((finding) => finding.evidence.source_data) as unknown,
    ).toEqual(imported);
  }
  await writeFile(f.file, Buffer.from([0xff]));
  await expect(readGitHubFindings(f.file)).rejects.toThrow("UTF-8");
});

test("normalized publication omits only new null fields to match canonical Cloud readback", async () => {
  const f = await fixture();
  f.state.materializeDefaults = true;
  const evidence = {
    title: "Synthetic advisory without known package range",
    severity: "unknown" as const,
    packages: [
      {
        name: "example-package",
        vulnerable_version_range: null,
        installed_version: null,
      },
    ],
    details: {
      kind: "advisory" as const,
      repository: null,
      advisory: { source: "global" as const },
    },
  };
  const prepared = await f.prepareNormalized({
    read: 1,
    findings: [{ source_finding_id: "synthetic-global-advisory", evidence }],
    excluded: [],
  });
  expect((await prepared.publish()).verified).toBe(1);
  const sent = JSON.parse(f.posts[0]!).items[0].evidence;
  expect(sent).toMatchObject({
    advisory_ids: [],
    packages: [{ fixed_versions: [] }],
    locations: [],
    image_digests: [],
    source_data: {},
  });
  expect(sent.packages![0]).not.toHaveProperty("vulnerable_version_range");
  expect(sent.packages![0]!.installed_version).toBeNull();
  expect(sent.details).not.toHaveProperty("repository");
  expect(evidence.details.repository).toBeNull();

  await writeCompactJson(f.file, [
    {
      source_finding_id: "synthetic-sast",
      evidence: {
        title: "Synthetic SAST evidence",
        severity: "high",
        packages: [{ name: "example-package", vulnerable_version_range: null }],
        details: {
          kind: "sast",
          repository: { url: "https://github.com/example/project" },
          advisory: null,
        },
      },
    },
  ]);
  const wiz = await f.prepareFile();
  expect(wiz.preview.findings[0]!.evidence.details).not.toHaveProperty(
    "advisory",
  );
  expect(wiz.preview.findings[0]!.evidence.details!.scanner_origin).toBeNull();
  expect((await wiz.publish()).verified).toBe(1);
});

test("normalized SDK publication detaches raw evidence aliases before validating every finding", async () => {
  const f = await fixture();
  const sharedPackage = { name: "example-package" };
  const input = {
    read: 2,
    report: { package: sharedPackage },
    findings: [
      {
        source_finding_id: "shared-first",
        evidence: {
          title: "First report",
          severity: "high" as const,
          packages: [sharedPackage],
          source_data: { package: sharedPackage },
        },
      },
      {
        source_finding_id: "shared-second",
        evidence: {
          title: "Second report",
          severity: "high" as const,
          source_data: { earlier_package: sharedPackage },
        },
      },
    ],
    excluded: [],
  };
  const original = JSON.stringify(input);
  const prepared = await f.prepareNormalized(input);
  expect(JSON.stringify(input)).toBe(original);
  expect(prepared.preview.report).toEqual({
    package: { name: "example-package" },
  });
  expect(prepared.preview.findings[0]!.evidence.source_data).toEqual({
    package: { name: "example-package" },
  });
  expect(prepared.preview.findings[1]!.evidence.source_data).toEqual({
    earlier_package: { name: "example-package" },
  });
  await writeCompactJson(f.file, input.findings);
  const fromFile = await f.prepareFile();
  expect(prepared.preview.findings).toEqual(fromFile.preview.findings);
});

test.each(["code-scanning", "advisory"])(
  "%s imports bind an explicit default port to the matching Cloud repository",
  async (family) => {
    const alert = importedAlert("refs/heads/main", "github.com:443");
    const advisory = importedAdvisory();
    advisory.githubHost = "github.com:443";
    advisory.url = advisory.advisory.html_url = advisory.url.replace(
      "github.com",
      advisory.githubHost,
    );
    const f = await hostedFixture("github", [
      family === "code-scanning" ? alert : advisory,
    ]);
    await expect(f.prepareFile()).rejects.toThrow(cloudMismatch);
    expect(f.posts).toHaveLength(0);
    f.state.repositoryUrl = "https://github.com:443/example/project";
    const result = await (await f.prepareFile()).publish();
    expect(result.counts.created).toBe(1);
    expect(result.verified).toBe(1);
  },
);

function scoredFindings(score: unknown, report?: Record<string, unknown>) {
  const evidence = {
    title: "Scanner score",
    severity: "high" as const,
    source_data: { score },
  };
  return {
    read: 1,
    excluded: [],
    findings: [
      {
        source_finding_id: "boxed-score",
        evidence,
      },
    ],
    report,
  };
}

test("serialization can compact cycles, shared trees and boxed BigInt before publication", async () => {
  let tree: unknown = {};
  for (let n = 0; n < 24; n++) tree = [tree, tree];
  const cycle: Record<string, unknown> = {};
  cycle["self"] = cycle;
  class Compact {
    constructor(readonly content: unknown) {}
    toJSON() {
      return 4;
    }
  }
  const input = scoredFindings({
    tree: new Compact(tree),
    cycle: new Compact(cycle),
  });
  Object.assign(input.findings[0]!, {
    cursor: Object.assign(Object(17n), { toJSON: () => "17" }),
  });
  const f = await fixture();
  await (await f.prepareNormalized(input)).publish();
  expect(JSON.parse(f.posts[0]!).items[0].evidence.source_data.score).toEqual({
    tree: 4,
    cycle: 4,
  });
});

test("a boxed false flag remains independent of an approved empty object", async () => {
  const f = await fixture();
  const prepare = (score: unknown, flag: unknown) => {
    const input = scoredFindings(score);
    Object.assign(input.findings[0]!.evidence.source_data, { flag });
    return f.prepareNormalized(input);
  };
  f.state.postBudget = 0;
  const original = await prepare(1, {});
  await expect(original.publish()).rejects.toThrow("Slow down");
  const boxed = await prepare(new Number(1), new Boolean(false));
  expect(boxed.preview.resumed).toBe(false);
  expect(boxed.preview.requests[0]!.request_id).not.toBe(
    original.preview.requests[0]!.request_id,
  );
  await expect(boxed.publish()).rejects.toThrow("Slow down");
  expect(JSON.parse(f.posts[1]!).items[0].evidence.source_data).toEqual({
    score: 1,
    flag: false,
  });
  const primitive = await prepare(1, false);
  expect(primitive.preview.resumed).toBe(true);
  f.state.postBudget = Infinity;
  expect((await primitive.publish()).receipts[0]!.id).toBe(
    boxed.preview.requests[0]!.request_id,
  );
  expect(f.posts[2]).toBe(f.posts[1]);
  const empty = await prepare(1, {});
  expect(empty.preview.resumed).toBe(true);
  expect(JSON.stringify(empty.preview.requests[0])).toBe(f.posts[0]!);
});

test("rejects a nonfinite score and unserializable report metadata before discovery", async () => {
  const deps = rejectCloudAccess();
  const prepare = (score: unknown, report?: Record<string, unknown>) =>
    prepareNormalizedExternalPublication(
      scoredFindings(score, report),
      options,
      deps,
    );
  await expect(prepare(Infinity)).rejects.toThrow("finite JSON numbers");
  await expect(prepare(4, { elapsedNs: 1n })).rejects.toThrow(/bigint/i);
  await expect(prepare(4, { elapsed: new Number(Infinity) })).rejects.toThrow(
    "finite JSON numbers",
  );
  await expect(prepare(4, { toJSON: () => Infinity })).rejects.toThrow(
    "finite JSON numbers",
  );
  expect(deps.credentials).not.toHaveBeenCalled();
});

test("publication JSON retains native Error messages and scanner diagnostics", async () => {
  const scannerErrors = opengrepJson().errors;
  const error = Object.assign(
    runInNewContext(
      'new TypeError(undefined, { cause: "scanner failure" })',
    ) as TypeError,
    { code: "RULE_TIMEOUT", message: "Scanner rule timed out." },
  );
  const nested = {
    path: "src/example.ts",
    cause: new Error("Parser stopped."),
  };
  const report = { errors: [error, nested, ...scannerErrors] };
  const jsonErrors = [
    { message: error.message, code: error.code },
    { path: nested.path, cause: { message: nested.cause.message } },
    ...scannerErrors,
  ];
  const f = await fixture();
  await expect(
    f.prepareNormalized({ read: 0, findings: [], excluded: [], report }),
  ).rejects.toThrow(`Scanner diagnostics: ${JSON.stringify(jsonErrors)}`);
  expect(f.posts).toHaveLength(0);

  const prepared = await f.prepareNormalized({
    ...selectedRows(localFinding()),
    report,
  });
  nested.cause.message = "Caller changed the diagnostic.";
  const completed = await prepared.publish();
  expect(completed.verified).toBe(1);
  for (const value of [prepared.preview.report, completed.report]) {
    const errors = value?.["errors"] as Error[];
    expect(errors[0]).toBeInstanceOf(TypeError);
    expect(errors[0]).toHaveProperty("code", error.code);
    expect(errors[0]!.message).toBe(error.message);
    expect(errors[0]!.cause).toBe(structuredClone(error).cause);
    expect(errors[1]?.cause).toHaveProperty("message", "Parser stopped.");
    expect(value?.["errors"]).toEqual([
      expect.any(Error),
      { path: nested.path, cause: expect.any(Error) },
      ...scannerErrors,
    ]);
  }
  const dir = join(f.root, "state", "external-finding-publications");
  const receipt = (await readdir(dir)).find((name) =>
    name.endsWith(".result.json"),
  )!;
  expect(JSON.parse(await readFile(join(dir, receipt), "utf8")).report).toEqual(
    {
      errors: jsonErrors,
    },
  );
});

test("invalid source namespaces fail before authentication", async () => {
  const input = selectedRows(localFinding());
  const deps = rejectCloudAccess();
  for (const sourceKey of [" ", "é".repeat(257), "tenant\0namespace"])
    await expect(
      prepareNormalizedExternalPublication(
        input,
        { ...options, sourceKey },
        deps,
      ),
    ).rejects.toThrow("source key must contain");
  expect(deps.credentials).not.toHaveBeenCalled();
});

test.each([
  { run: "scan-123" },
  { run: { versionControlProvenance: "opaque scanner metadata" } },
])(
  "normalized Snyk publication preserves opaque source metadata: %j",
  async (sourceData) => {
    const f = await fixture();
    const prepared = await f.prepareNormalized(
      selectedRows(sdkRow("opaque", sourceData)),
      { ...options, provider: "snyk" },
    );
    expect((await prepared.publish()).verified).toBe(1);
    expect([...f.reports.values()][0]!.evidence.source_data).toEqual(
      sourceData,
    );
  },
);

for (const [provider, report, normalize] of [
  ["snyk", snykSarif, normalizeSnykSarif],
  ["endor", endorSarif, normalizeEndorFindings],
] as const) {
  test(`${provider} checks an explicit repository for unbound SARIF`, async () => {
    const f = await hostedFixture(provider, report());
    expect(
      (await f.prepareFile(exampleRepository)).preview.findings,
    ).toHaveLength(1);
    await expect(f.prepareFile(otherRepository)).rejects.toThrow(
      /does not match/iu,
    );
    for (const url of ["", `${exampleRepository}#main`])
      await expect(f.prepareFile(url)).rejects.toThrow(/repository/iu);
    expect(f.posts).toHaveLength(0);
  });
  test(`${provider} checks empty SARIF runs before a fresh submission`, async () => {
    const source = report();
    const run = {
      ...source.runs[0]!,
      results: [],
      versionControlProvenance: [
        {
          repositoryUri:
            provider === "snyk"
              ? "git+ssh://git@github.com/example/project.git"
              : exampleRepository,
        },
      ],
    };
    const input = { ...source, runs: [...source.runs, run] };
    const f = await hostedFixture(provider, input);
    const prepare = f.prepareFile;
    expect((await prepare()).preview.findings).toHaveLength(1);

    run.versionControlProvenance[0]!.repositoryUri = otherRepository;
    await writeCompactJson(f.file, input);
    await expect(prepare()).rejects.toThrow(cloudMismatch);
    expect(f.posts).toHaveLength(0);

    // An SDK selection carries only its result-bearing run. Existing approved
    // requests must send those exact bytes, even if the native file has other runs.
    const projection = { ...normalize(input), snykRestContext: undefined };
    const sdk = await f.prepareNormalized(projection);
    await f.loseResponse(sdk);
    await f.verifyReplay(await prepare());
    await expect(prepare()).rejects.toThrow(cloudMismatch);
  });

  test(`${provider} checks every SARIF repository URI through both publication entrypoints`, async () => {
    const input = report();
    const f = await hostedFixture(provider, input);
    for (const repositoryUri of [
      otherRepository,
      "https://github.com:443/example/project",
    ]) {
      Object.assign(input.runs[0]!, {
        versionControlProvenance: [
          { repositoryUri: exampleRepository },
          { repositoryUri },
        ],
      });
      await writeCompactJson(f.file, input);
      await expect(f.prepareFile()).rejects.toThrow(cloudMismatch);
      await expect(f.prepareNormalized(normalize(input))).rejects.toThrow(
        cloudMismatch,
      );
    }
    expect(f.posts).toHaveLength(0);
  });
}

test("Snyk checks empty projects alongside findings in a CLI JSON export", async () => {
  const project = { ...snykJson(), path: exampleRepository };
  const other = {
    ...project,
    ok: true,
    vulnerabilities: [],
    path: otherRepository,
  };
  const f = await hostedFixture("snyk", [project, other]);
  await expect(f.prepareFile()).rejects.toThrow(cloudMismatch);
  expect(f.posts).toHaveLength(0);
});

test("native Snyk remote tests bind file and normalized imports to the reported GitHub repository", async () => {
  const input = snykJson();
  const f = await hostedFixture("snyk", input);
  const local = await f.prepareFile();
  expect(local.preview.findings[0]?.evidence.source_data).toMatchObject({
    project: { path: input.path },
  });
  input.path = "https://github.com/other/project#release/v1";
  await writeCompactJson(f.file, input);
  await expect(f.prepareFile()).rejects.toThrow(cloudMismatch);
  await expect(f.prepareNormalized(normalizeSnykJson(input))).rejects.toThrow(
    cloudMismatch,
  );
  expect(f.posts).toHaveLength(0);

  input.path = "https://github.com/example/project.git#release/v1";
  await writeCompactJson(f.file, input);
  const prepared = await f.prepareFile();
  expect((await prepared.publish()).verified).toBe(1);
  expect([...f.reports.values()][0]!.evidence).toMatchObject({
    locations: [],
    packages: [{ name: "@example/package", manifest_path: null }],
    source_data: {
      vulnerability: input.vulnerabilities[0],
      project: { path: input.path },
    },
  });
  expect((await (await f.prepareFile()).publish()).counts.unchanged).toBe(1);
});

const gitHubProject = exampleRepository;
const connectedProject = "https://git.example.test/example/project";
const foreignArtifactUrl = otherRepository;

const trivyOptions = {
  ...options,
  provider: "trivy" as const,
  trivyScanRoot: ".",
};

async function trivyCloud(
  report: unknown = trivyReport(),
  destination = gitHubProject,
) {
  const f = await fixture(report, destination);
  return {
    ...f,
    fileImport: () => f.prepareFile(trivyOptions),
    selected: (rows: ExternalFindings, settings = trivyOptions) =>
      f.prepareNormalized(rows, settings),
  };
}

test("Trivy CLI keeps corroborated HTTP origins and refuses a report that omits its SSH user", async () => {
  const remote = "http://git.example.test/example/project";
  const report = {
    ...trivyReport(),
    ArtifactName: "http://git.example.test/Example/Project",
    Metadata: { RepoURL: remote + ".git" },
  };
  const cloud = await trivyCloud(report, remote);
  const args = [
    ...cloud.commandFor("trivy"),
    "--trivy-scan-root",
    ".",
    "--yes",
  ];
  const cli = createCliTest(main);
  expect(await cli.runCli(args, cloud.cliDeps)).toBe(0);
  const request = JSON.parse(cloud.posts[0]!);
  expect(request.source.provider).toBe("trivy");
  expect(request.items[0].evidence.source_data.report.Metadata).toEqual(
    report.Metadata,
  );
  const missingUser = {
    ...report,
    ArtifactName: "ssh://tenant-a@git.example.test/example/project",
    Metadata: { RepoURL: "ssh://git.example.test/example/project" },
  };
  await writeCompactJson(cloud.file, missingUser);
  expect(await cli.runCli(args, cloud.cliDeps)).toBe(2);
  expect(cli.stderr.text()).toContain("Trivy omitted the SSH user");
  expect(cloud.posts).toHaveLength(1);
});
// A selected row can be imported without the original batch header.
function selectedTrivyRows(report: unknown = trivyReport()) {
  const { findings, read, excluded } = normalizeTrivyFindings(
    report,
    "cloud",
    ".",
  );
  return { findings, read, excluded };
}

async function trivyBoundaries() {
  const cloud = await fixture();
  const local = cloud.cleanup.use(
    await localFindingsFixture({ remote: gitHubProject }),
  );
  return async (
    rows: ExternalFindings,
    error?: RegExp,
    provider: "wiz" | "trivy" = "trivy",
  ) => {
    const settings = { ...options, provider };
    const attempts = [
      () =>
        prepareNormalizedLocalImport(
          rows,
          { ...settings, repository: local.repository },
          { environment: local.environment },
        ),
      () => cloud.prepareNormalized(rows, settings),
    ];
    for (const prepare of attempts) {
      if (error) await expect(prepare()).rejects.toThrow(error);
      else expect((await prepare()).preview.findings).toHaveLength(1);
    }
  };
}
const wrongRepository = /does not match|different repositories/;
const requiresTrivy = /requires the trivy provider/;
const credentialUrl = "https://scanner:fixture@github.com/example/project";
const ambiguousPath = "https://github.com/example/%2e%2e/../project";
const ambiguousPathError = /HTTP path that does not match its Git path/u;

test("a projected Trivy occurrence must retain its provider and source even without a batch header", async () => {
  const check = await trivyBoundaries();
  const input = selectedTrivyRows();
  const row = input.findings[0]!;
  const metadata = { RepoURL: gitHubProject };
  // Only the occurrence ID identifies this first projection.
  row.evidence.source_data = { report: { Metadata: metadata } };
  await check(input);
  await check(input, requiresTrivy, "wiz");
  metadata.RepoURL = foreignArtifactUrl;
  await check(input, wrongRepository);

  row.source_finding_id = "caller-id";
  row.evidence.source_data = { report: trivyRepositoryHeader(gitHubProject) };
  await check(input);
  await check(input, requiresTrivy, "wiz");
  row.evidence.source_data = {
    report: {
      SchemaVersion: 2,
      Trivy: { Version: "0.76.1" },
      Metadata: metadata,
    },
  };
  await check(input, wrongRepository);
  await check(input, requiresTrivy, "wiz");

  const bound = {
    ...selectedTrivyRows(),
    report: trivyRepositoryHeader(gitHubProject),
  };
  delete row.evidence.source_data;
  bound.findings.push(row);
  bound.read++;
  await check(bound, /retain/i);
  await check({ ...input, report: bound.report }, requiresTrivy, "wiz");
});

test("Trivy validates repository and filesystem display labels independently of their credentials", async () => {
  const check = await trivyBoundaries();
  const input = selectedTrivyRows({
    ...trivyReport(),
    ArtifactType: "filesystem",
    ArtifactName: "git@github.com:example/other",
    Metadata: {},
  });
  await check(input);
  const data = input.findings[0]!.evidence.source_data!;
  const label = { SchemaVersion: 2, ArtifactName: foreignArtifactUrl };
  data["report"] = label;
  await check(input, wrongRepository);
  data["report"] = { ...label, ArtifactType: "filesystem" };
  await check(input);
  for (const ArtifactType of [undefined, "filesystem", "unknown"]) {
    data["report"] = {
      SchemaVersion: 2,
      ArtifactName: credentialUrl,
      ArtifactType,
    };
    await check(input, /without credentials/);
  }
});

test("Trivy compares each raw Git transport independently of the typed URL and batch selection", async () => {
  const check = await trivyBoundaries();
  const input = {
    ...selectedTrivyRows(),
    report: trivyRepositoryHeader(gitHubProject),
  };
  const evidence = input.findings[0]!.evidence;
  const metadata = { RepoURL: "ssh://git@github.com/example/project" };
  evidence.source_data!["report"] = { ...input.report, Metadata: metadata };
  const typed = { url: "HTTPS://github.com/Example/Project" };
  evidence.details = { kind: "sast", repository: typed };
  await check(input);
  typed.url = foreignArtifactUrl;
  await check(input, wrongRepository);
  typed.url = ambiguousPath;
  await check(input, ambiguousPathError);
  const unbound = selectedTrivyRows({
    ...trivyReport(),
    ArtifactName: ".",
    Metadata: {},
  });
  unbound.findings[0]!.evidence.details = evidence.details;
  await check(unbound, ambiguousPathError);
  typed.url = gitHubProject;
  for (const raw of [
    "HTTPS://github.com/example/project",
    "Git+SSH://git@github.com/example/project",
    "git@github.com:example/project.git.git",
  ]) {
    metadata.RepoURL = raw;
    await check(input, wrongRepository);
  }
  metadata.RepoURL = "ssh://github.com/example/project";
  await check(input, /omitted the SSH user/);
});
test("Wiz SAST can carry upstream Trivy evidence while binding its own repository through inventory", async () => {
  const record = {
    ...selectedTrivyRows().findings[0]!.evidence.source_data,
    id: "example-occurrence",
    name: "Synthetic finding",
    severity: "HIGH",
    repository: { id: "wiz-repository" },
  };
  const cloud = await fixture(
    {
      data: {
        sastFindings: { nodes: [record] },
        versionControlResources: {
          nodes: [
            {
              platform: "GITHUB",
              repository: { ...record.repository, url: foreignArtifactUrl },
            },
          ],
        },
      },
    },
    foreignArtifactUrl,
  );
  const { findings: rows } = await readWizSelection(cloud.file, "cloud");
  expect(rows.findings[0]).toMatchObject({
    source_finding_id: `sast:${record.id}`,
    evidence: {
      details: { repository: { url: foreignArtifactUrl } },
      source_data: record,
    },
  });
  await using local = await localFindingsFixture({
    remote: foreignArtifactUrl,
  });
  const prepared = await prepareNormalizedLocalImport(
    rows,
    { ...options, repository: local.repository },
    { environment: local.environment },
  );
  expect((await prepared.import()).counts.created).toBe(1);
  const publication = await cloud.prepareFile();
  expect((await publication.publish()).counts.created).toBe(1);
});

test("Wiz-like fields alone cannot relabel a selected native Trivy occurrence", async () => {
  const check = await trivyBoundaries();
  const input = selectedTrivyRows();
  const row = input.findings[0]!;
  const data = row.evidence.source_data!;
  // Project away the header. The native row and scan root remain.
  delete data["report"];
  const id = "selected";
  data["id"] = id;
  row.source_finding_id = "sast:" + id;
  row.evidence.details = {
    kind: "sast",
    repository: { id: "repo", url: gitHubProject },
  };
  await check(input, requiresTrivy, "wiz");
  row.source_finding_id = id;
  delete row.evidence.details;
  Object.assign(data, {
    name: "CVE-2099-0001",
    detailedName: "pkg",
    vendorSeverity: "HIGH",
    vulnerableAsset: { id: "asset" },
  });
  await check(input, requiresTrivy, "wiz");
});

test("a connected Trivy host authorizes its SSH alias, preserving transport, port and path", async () => {
  const cloud = await trivyCloud(undefined, connectedProject);
  const prepare = (RepoURL: string) =>
    cloud.selected(
      selectedTrivyRows({
        ...trivyReport(),
        ArtifactName: connectedProject,
        Metadata: { RepoURL },
      }),
    );
  const alias = "git@git.example.test:example/project.git";
  const ready = await prepare(alias);
  expect(ready.preview.findings[0]?.evidence.source_data).toMatchObject({
    report: { ArtifactName: connectedProject, Metadata: { RepoURL: alias } },
  });
  for (const remote of [
    "http://git.example.test/example/project.git",
    "ssh://git@git.example.test/other/../example/project.git",
    "ssh://git@git.example.test:2222/example/project.git",
  ])
    await expect(prepare(remote)).rejects.toThrow(wrongRepository);
});

test("Trivy compares catalog, typed and native repository URLs as bytes", async () => {
  const kelvin = gitHubProject + "/Kit";
  const ascii = gitHubProject + "/Kit";
  const cloud = await trivyCloud(undefined, gitHubProject + "/%E2%84%AAit");
  const input = selectedTrivyRows({
    ...trivyReport(),
    Metadata: { RepoURL: kelvin },
  });
  const evidence = input.findings[0]!.evidence;
  const typed = { url: kelvin };
  evidence.details = { kind: "sast", repository: typed };
  const selected = (repository = trivyOptions.repository) =>
    cloud.selected(input, { ...trivyOptions, repository });
  expect((await selected(kelvin)).preview.findings).toHaveLength(1);
  for (const [catalog, raw] of [
    [kelvin, ascii],
    ["https://127.0.0.1/org/project", "https://0177.1./org/project"],
  ] as const) {
    cloud.state.repositoryUrl = catalog;
    typed.url = catalog;
    evidence.source_data!["report"] = trivyRepositoryHeader(catalog);
    await expect(selected(raw)).rejects.toThrow(
      "destination repository is not available",
    );
    typed.url = raw;
    await expect(selected()).rejects.toThrow(wrongRepository);
    typed.url = catalog;
    evidence.source_data!["report"] = trivyRepositoryHeader(raw);
    await expect(selected()).rejects.toThrow(wrongRepository);
  }
  await expect(selected(ambiguousPath)).rejects.toThrow(ambiguousPathError);
  cloud.state.repositoryUrl = ambiguousPath;
  await expect(selected()).rejects.toThrow(ambiguousPathError);
});
test("Trivy preparation rejects retained Inspector findings", async () => {
  const input = normalizeInspectorFindings(inspectorReport(), gitHubProject);
  const cloud = await fixture();
  await expect(cloud.prepareNormalized(input, trivyOptions)).rejects.toThrow(
    "Retained Inspector evidence requires the inspector provider.",
  );
});

test("Trivy checks empty and excluded headers for credentials before catalog access", async () => {
  const report = {
    ...trivyReport(),
    Metadata: { RepoURL: "ssh://git.example.test/example/project" },
    Results: [],
  };
  const cloud = await fixture(report);
  const deps = rejectCloudAccess();
  await expect(
    prepareExternalPublication(cloud.file, trivyOptions, deps),
  ).rejects.toThrow("No supported findings");
  const input = normalizeTrivyFindings(
    { ...report, Results: [{ Class: "os-pkgs" }] },
    "cloud",
    ".",
  );
  const prepare = () =>
    prepareNormalizedExternalPublication(input, trivyOptions, deps);
  await expect(prepare()).rejects.toThrow(
    "Unsupported Trivy result class: os-pkgs",
  );
  input.report = trivyRepositoryHeader(credentialUrl);
  await expect(prepare()).rejects.toThrow("without credentials");
});

test("Trivy reserves scan-root for its reader and obtains repository provenance from the export", async () => {
  const cloud = await fixture(trivyReport());
  for (const [settings, error] of [
    [
      { ...trivyOptions, sourceRepositoryUrl: gitHubProject },
      "--source-repository-url",
    ],
    [{ ...options, provider: "trivy" }, "--trivy-scan-root"],
    [{ ...options, trivyScanRoot: "." }, "only to --provider trivy"],
  ] as const)
    await expect(cloud.prepareFile(settings)).rejects.toThrow(error);
});

const tenantProject = "https://tenant.ghe.com/example/project";
const snykSettings = { ...options, provider: "snyk" as const };

test("Snyk plugin evidence retains the approved tenant SSH remote when the SDK retries its native file", async () => {
  const plugin = snykPluginExport();
  const target = plugin.collection.target;
  target.repository = "ssh://tenant@tenant.ghe.com:22/example/project.git";
  const cloud = await fixture(plugin, tenantProject, "connector-selected");
  const select = () =>
    cloud.prepareNormalized(normalizeSnykFindingsExport(plugin), snykSettings);
  await cloud.loseResponse(await cloud.prepareFile(snykSettings));
  const request = JSON.parse(cloud.posts[0]!);
  expect(request.repository.repo_connector_id).toBe("connector-selected");
  expect(request.items[0]?.evidence.source_data).toMatchObject({
    collection: plugin.collection,
    finding: plugin.findings[0],
  });
  await cloud.verifyReplay(await select());
  target.repository = "unknown";
  expect((await select()).preview.findings).toHaveLength(1);
  target.repository = "other@tenant.ghe.com:example/project.git";
  await writeCompactJson(cloud.file, plugin);
  await expect(cloud.prepareFile(snykSettings)).rejects.toThrow(cloudMismatch);
  await expect(select()).rejects.toThrow(cloudMismatch);
});

function snykWithOrigin(repositoryUri: string) {
  const input = snykSarif();
  Object.assign(input.runs[0]!, {
    versionControlProvenance: [{ repositoryUri }],
  });
  return input;
}
test("Snyk SARIF binds the public SSH-over-443 alias and rejects an unknown origin", async () => {
  const uri = "ssh://git@ssh.github.com:443/example/project.git";
  const cloud = await fixture(snykWithOrigin("unknown"));
  const select = (origin: string) =>
    cloud.prepareNormalized(
      normalizeSnykSarif(snykWithOrigin(origin)),
      snykSettings,
    );
  expect(
    (await select(uri)).preview.findings[0]?.evidence.source_data,
  ).toMatchObject({
    run: { versionControlProvenance: [{ repositoryUri: uri }] },
  });
  await expect(cloud.prepareFile(snykSettings)).rejects.toThrow(cloudMismatch);
  await expect(select("unknown")).rejects.toThrow(cloudMismatch);
});

test("Cloud authorizes Snyk aliases only for the selected SCM host, tenant, user, port and path", async () => {
  const cloud = await fixture();
  const input = snykPluginExport();
  const select = (repository: string, destination: string) => {
    input.collection.target.repository = repository;
    cloud.state.repositoryUrl = destination;
    return cloud.prepareNormalized(
      normalizeSnykFindingsExport(input),
      snykSettings,
    );
  };
  for (const [remote, destination] of [
    ["git@GIT.EXAMPLE.TEST:example/project.git", connectedProject],
    ["tenant@tenant.ghe.com:example/project.git", tenantProject],
    ["ssh://git@tenant.ghe.com:22/example/project.git", tenantProject],
  ] as const)
    expect((await select(remote, destination)).preview.destination.url).toBe(
      destination,
    );
  for (const [remote, destination] of [
    ["ssh://tenant@tenant.ghe.com/example/pro\rject.git", tenantProject],
    ["ssh://gi\nt@ssh.github.com:443/example/project.git", gitHubProject],
    ["ssh://git@github.\tcom/example/project.git", gitHubProject],
    [
      "ssh://tenant@other:synthetic@tenant.ghe.com/example/project.git",
      tenantProject,
    ],
    ["ssh://tenant:@tenant.ghe.com/example/project.git", tenantProject],
    [
      "tenant@tenant.ghe.com:example/project.git",
      "https://other.ghe.com/example/project",
    ],
    ["ssh://tenant@git.example.test/example/project.git", connectedProject],
    [
      "ssh://tenant@api.tenant.ghe.com/example/project.git",
      "https://api.tenant.ghe.com/example/project",
    ],
    ["ssh://tenant@ssh.github.com:443/example/project.git", gitHubProject],
    ["ssh://git@ssh.github.com:2222/example/project.git", gitHubProject],
    [
      "ssh://git@git.example.test:2222/example/project.git",
      "https://git.example.test:2222/example/project",
    ],
    [
      "ssh://git@github.com:443/example/project.git",
      "https://github.com:443/example/project",
    ],
    ["git@git.example.test:other/project.git", connectedProject],
    [
      "git@git.example.test:example/project.git",
      "https://git.example.test:443/example/project",
    ],
    [
      "ssh://git@git.example.test/example/project.git",
      "http://git.example.test/example/project",
    ],
    ["ssh://git@github.com/example/project.git?other", gitHubProject],
  ] as const)
    await expect(select(remote, destination), remote).rejects.toThrow(
      cloudMismatch,
    );
});
test("OpenGrep publication retains grouped evidence through Cloud readback and replay", async () => {
  const input = opengrepTraceJson();
  const { results, ...report } = input;
  const f = await fixture(input);
  const settings = {
    ...options,
    provider: "opengrep" as const,
    sourceKey: "organization/project/main/opengrep",
    sourceRepositoryUrl: "https://github.com/example/project",
  };
  const prepared = await f.prepareFile(settings);
  expect(prepared.preview.source).toEqual({
    provider: "semgrep",
    source_key: settings.sourceKey,
  });
  expect(prepared.preview.report).toEqual(report);
  expect(prepared.preview.findings).toHaveLength(1);
  expect(prepared.preview.excluded).toEqual([]);
  prepared.preview.report!["errors"] = [];
  const first = await prepared.publish();
  expect(first.counts.created).toBe(1);
  expect(first.verified).toBe(1);
  expect(first.report).toEqual(report);
  const original = structuredClone([...f.reports.values()][0]!);
  expect(original).toMatchObject({
    origin: "imported",
    source: { provider: "semgrep" },
    assessment: { state: "not_assessed" },
    evidence: {
      details: { kind: "sast", scanner_origin: "OpenGrep" },
      source_data: { scan_error_count: input.errors.length },
    },
  });
  expect(original.evidence.source_data!["results"]).toHaveLength(2);
  expect(original.evidence.source_data!["results"]).toEqual(
    expect.arrayContaining(results),
  );
  expect(original.evidence).not.toHaveProperty("confidence");
  expect(JSON.parse(f.posts[0]!).source.provider).toBe("semgrep");
  const repeated = await (await f.prepareFile(settings)).publish();
  expect(repeated.counts.unchanged).toBe(1);
  expect(repeated.report).toEqual(report);

  input.results[0]!.extra.message = "Updated OpenGrep evidence";
  input.results[0]!.extra.fingerprint = "new-scanner-fingerprint_9";
  await writeCompactJson(f.file, input);
  const changed = await (await f.prepareFile(settings)).publish();
  expect(changed.counts.updated).toBe(1);
  expect(changed.verified).toBe(1);
  expect(changed.report).toEqual(report);
  expect([...f.reports.values()]).toHaveLength(1);
  const updated = [...f.reports.values()][0]!;
  expect(updated).toMatchObject({
    id: original.id,
    canonical_finding_id: original.canonical_finding_id,
    source_finding_id: original.source_finding_id,
    version: 2,
    origin: "imported",
    assessment: { state: "not_assessed" },
  });
  expect(updated.evidence.source_data!["results"]).toHaveLength(2);
  expect(updated.evidence.source_data!["results"]).toEqual(
    expect.arrayContaining(input.results),
  );
});

test("repository severity exclusions identify every original OpenGrep trace", async () => {
  const report = opengrepTraceJson();
  const [first, second] = report.results;
  const other = { ...first!, path: "src/other.ts" };
  const input = {
    ...report,
    errors: [],
    results: [first, other, null, second],
  };
  const f = await fixture(input);
  const settings = {
    ...options,
    provider: "opengrep" as const,
    sourceRepositoryUrl: "https://github.com/example/project",
  };
  const parsed = normalizeOpenGrepFindings(input, settings);
  const ids = new Map(
    parsed.findings.map(({ source_finding_id, evidence }) => [
      evidence.locations![0]!.path,
      source_finding_id,
    ]),
  );
  f.state.catalogHeaders["Codex-Security-Repository-Import-Severities"] =
    "high";
  const prepare = (input: ExternalFindings) =>
    f.prepareNormalized(input, { ...settings, provider: "semgrep" });
  const originalIds = [
    ids.get(first!.path)!,
    ids.get(other.path)!,
    null,
    ids.get(first!.path)!,
  ];
  for (const [load, expectedIds] of [
    [() => f.prepareFile(settings), originalIds],
    [() => prepare({ ...parsed }), originalIds],
    [() => prepare(structuredClone(parsed)), [null, null, null, null]],
    [
      () => prepare(JSON.parse(JSON.stringify(parsed))),
      [null, null, null, null],
    ],
  ] as const) {
    const failure = await load().catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(NoPublishableFindingsError);
    const { selection, summary } = failure as NoPublishableFindingsError;
    expect(summary).toContain("4 read, 4 excluded");
    expect(selection.excluded.map(({ position }) => position)).toEqual([
      1, 2, 3, 4,
    ]);
    expect(
      selection.excluded.map(({ source_finding_id }) => source_finding_id),
    ).toEqual([...expectedIds]);
    expect(selection.excluded[2]).toEqual(parsed.excluded[0]);
  }
  expect(f.posts).toHaveLength(0);
});

test("empty OpenGrep Cloud imports retain scanner diagnostics without uploading", async () => {
  const input = { ...opengrepJson(), results: [] };
  const f = await fixture(input);
  await expect(
    f.prepareFile({
      ...options,
      provider: "opengrep",
      sourceRepositoryUrl: "https://github.com/example/project",
    }),
  ).rejects.toThrow(input.errors[0].message);
  expect(f.posts).toHaveLength(0);
});

test("OpenGrep CLI Cloud preview forwards source provenance without uploading", async () => {
  const input = opengrepJson();
  const f = await fixture(input);
  const flags = ["--dry-run", "--source-repository-url", exampleRepository];
  const command = f.commandFor("opengrep");
  expect(await runJson([...command, ...flags], f.cliDeps)).toMatchObject({
    source: { provider: "semgrep", source_key: options.sourceKey },
    report: { errors: input.errors },
    findings: [
      {
        evidence: {
          details: { scanner_origin: "OpenGrep" },
          source_data: { results: input.results },
        },
      },
    ],
  });
  const humanCommand = [...command.slice(0, -2), ...flags];
  const human = await expectCliExit(0, humanCommand, f.cliDeps);
  expect(human.stderr).toContain(input.errors[0]!.message);
  expect(f.posts).toHaveLength(0);
});

test("Semgrep publication updates each percent path and the unlocated SARIF result under its original identity", async () => {
  const { paths, json, sarif } = semgrepPercentPathReports();
  const external = semgrepSarif();
  const run = Object.assign(external.runs[0], {
    originalUriBaseIds: { ROOT: { uri: "file:///outside/" } },
  });
  run.results[0].locations[0].physicalLocation.artifactLocation.uriBaseId =
    "ROOT";
  const cloud = await hostedFixture("semgrep");
  async function upload(input: unknown) {
    await writeCompactJson(cloud.file, input);
    return (await cloud.prepareFile(exampleRepository)).publish();
  }
  expect(await upload(external)).toMatchObject({
    counts: { created: 1 },
    verified: 1,
  });
  const [key, unlocated] = [...cloud.reports][0]!;
  expect(unlocated.evidence).toMatchObject({
    locations: [],
    source_data: {
      result: run.results[0],
      runContext: { originalUriBaseIds: run.originalUriBaseIds },
    },
  });
  expect(JSON.parse(cloud.posts[0]!).items[0].evidence.locations).toEqual([]);
  expect(await upload(json)).toMatchObject({
    counts: { created: paths.length },
    verified: paths.length,
  });
  const identities = () =>
    Array.from(cloud.reports, ([id, report]) => ({
      id,
      reportId: report.id,
      findingId: report.canonical_finding_id,
      locations: report.evidence.locations,
    }));
  const original = identities();
  expect(
    original
      .flatMap(({ locations }) => locations?.map(({ path }) => path) ?? [])
      .sort(),
  ).toEqual(paths.toSorted());

  run.originalUriBaseIds.ROOT.uri = "subproject/";
  const both = { ...sarif, runs: [...sarif.runs, run] };
  const count = paths.length + 1;
  expect(await upload(both)).toMatchObject({
    counts: { created: 0, updated: count },
    verified: count,
  });
  expect(identities()).toEqual(original);
  expect(cloud.reports.get(key)?.evidence.source_data).toMatchObject({
    runContext: { originalUriBaseIds: run.originalUriBaseIds },
  });
  expect((await upload(both)).counts.unchanged).toBe(count);
});

test("Semgrep refuses missing source identity and a conflicting Cloud destination without uploads", async () => {
  const f = await hostedFixture("semgrep", semgrepJson());
  await expect(f.prepareFile()).rejects.toThrow("sourceRepositoryUrl");
  await expect(f.prepareFile(otherRepository)).rejects.toThrow(cloudMismatch);
  expect(f.posts).toHaveLength(0);
});

const updatedSnyk = snykSarif();
updatedSnyk.runs[0]!.results[0]!.message.text = "Updated source evidence";
test.each([
  ["semgrep", semgrepJson(), semgrepSarif()],
  ["endor", endorFinding(), endorSarif()],
  ["snyk", snykSarif(), updatedSnyk],
] as const)(
  "%s CLI imports a changed SARIF result as a new version of the same occurrence",
  async (provider, original, sarif) => {
    const f = await fixture(original);
    const args = [...f.commandFor(provider), "--yes"];
    if (provider === "semgrep")
      args.push("--source-repository-url", exampleRepository);
    const publish = () => runJson(args, f.cliDeps);
    expect(await publish()).toMatchObject({
      counts: { created: 1 },
      verified: 1,
    });
    const first = JSON.parse(f.posts[0]!);
    expect(first.source).toEqual({ provider, source_key: options.sourceKey });
    expect((await publish()).counts.unchanged).toBe(1);
    await writeCompactJson(f.file, sarif);
    expect((await publish()).counts.updated).toBe(1);
    const last = JSON.parse(f.posts[2]!);
    expect(last.items).toMatchObject([
      {
        source_finding_id: first.items[0].source_finding_id,
        expected_version: 1,
        evidence: { source_data: { result: sarif.runs[0]!.results[0] } },
      },
    ]);
  },
);

test("Trivy checks the original source on both entrypoints until a renamed repository's request completes", async () => {
  const report = {
    ...trivyReport(),
    Metadata: {},
    ArtifactName: "ssh://git@github.com/example/project.git",
  };
  const cloud = await trivyCloud(report);
  const selected = (RepoURL: string) =>
    cloud.selected({
      ...selectedTrivyRows(report),
      report: trivyRepositoryHeader(RepoURL),
    });
  const first = await selected(gitHubProject);
  await cloud.loseResponse(first);
  const body = JSON.parse(cloud.posts[0]!);
  expect(body).toEqual(first.preview.requests[0]);
  expect(body.items[0].evidence.source_data.report.ArtifactName).toBe(
    report.ArtifactName,
  );

  await writeCompactJson(cloud.file, {
    ...report,
    ArtifactName: foreignArtifactUrl,
  });
  await expect(cloud.fileImport()).rejects.toThrow(wrongRepository);
  await writeCompactJson(cloud.file, report);
  cloud.state.repositoryUrl = "https://github.com/example/renamed";
  await expect(selected(cloud.state.repositoryUrl)).rejects.toThrow(
    wrongRepository,
  );
  expect((await selected(gitHubProject)).preview.resumed).toBe(true);
  await cloud.verifyReplay(await cloud.fileImport());
  await expect(cloud.fileImport()).rejects.toThrow(wrongRepository);
});

test.each([
  ["endor", endorSarif, "runContext"],
  ["snyk", snykSarif, "run"],
] as const)(
  "%s rechecks SARIF repository provenance after an approved request completes",
  async (provider, make, field) => {
    const input = make();
    const provenance = [
      {
        repositoryUri: "https://GITHUB.COM/EXAMPLE/PROJECT.git",
        revisionId: "synthetic-revision",
      },
    ];
    Object.assign(input.runs[0]!, { versionControlProvenance: provenance });
    const f = await hostedFixture(provider, input);
    const prepare = f.prepareFile;
    await f.loseResponse(await prepare());
    f.state.repositoryUrl = otherRepository;
    await f.verifyReplay(await prepare());
    expect(
      JSON.parse(f.posts[1]!).items[0].evidence.source_data[field],
    ).toMatchObject({ versionControlProvenance: provenance });
    await expect(prepare()).rejects.toThrow(cloudMismatch);
    expect(f.posts).toHaveLength(2);
  },
);

test("publication rejects malformed options without writing findings", async () => {
  const f = await fixture();
  const missingKey = [
    ...f.command.slice(0, f.command.indexOf("--source-key") + 1),
    "--dry-run",
    "--yes",
  ];
  const malformed = [
    [["--json", ...missingKey], "Missing value for flag: --source-key"],
    [
      ["--filter-output", "--token-limit", ...f.command],
      "Missing value for flag: --filter-output",
    ],
    [
      [
        "--filter-output",
        "status",
        "--token-limit",
        "5",
        ...f.command,
        "--yes",
        "extra",
      ],
      "Unexpected positional argument",
    ],
  ] as const;
  for (const [args, message] of malformed) {
    const cli = await expectCliExit(2, [...args], f.cliDeps);
    expect(cli.stderr).toContain(message);
  }
  expect(f.posts).toHaveLength(0);
});

test("a held primitive retry cannot republish after a newer boxed approval", async () => {
  const f = await fixture();
  const prepare = (elapsed: unknown) =>
    f.prepareNormalized(scoredFindings(12, { elapsed }));
  const original = await prepare(2.5);
  await f.loseResponse(original);
  const held = await prepare(2.5);
  expect(held.preview.resumed).toBe(true);
  const completed = await (await prepare(2.5)).publish();

  const newer = await prepare(new Number(2.5));
  const newerId = newer.preview.requests[0]!.request_id;
  expect(newerId).not.toBe(original.preview.requests[0]!.request_id);
  const pending = await f.loseResponse(newer);
  const before = [...f.posts];
  expect(await held.publish()).toEqual(completed);
  expect(f.posts).toEqual(before);

  const remaining = await prepare(2.5);
  expect(remaining.preview.requests).toEqual(newer.preview.requests);
  expect((await remaining.publish()).receipts[0]!.id).toBe(newerId);
  const resultPath = pending.replace(/\.pending\.json$/, ".result.json");
  const saved = await readFile(resultPath, "utf8");
  await expect(held.publish()).rejects.toThrow(/changed after preview/);
  expect(await readFile(resultPath, "utf8")).toBe(saved);
  expect(f.posts).toEqual([
    ...before,
    JSON.stringify(newer.preview.requests[0]),
  ]);
});

const sonarReport = sonarCapture(exampleRepository);
const trivy = trivyReport();
const endorSource = endorFinding();
const boundEndorSarif = endorSarif();
Object.assign(boundEndorSarif.runs[0]!, {
  versionControlProvenance: [{ repositoryUri: exampleRepository }],
});
const endorVulnerability = endorSource.spec.finding_metadata.vulnerability;
test.each(["package", "malware aliases"] as const)(
  "the Endor private upload retains the reviewed %s when its other enrichment exceeds Cloud limits",
  async (retained) => {
    const keepPackage = retained === "package";
    const packageName = keepPackage ? "alternate-package" : "x".repeat(513);
    const aliases = keepPackage
      ? Array.from({ length: 99 }, (_, i) => `MAL-${i}`)
      : ["MAL-example"];
    const raw = {
      ...endorSource,
      spec: {
        ...endorSource.spec,
        target_dependency_name: null,
        target_dependency_package_name: packageName,
        finding_metadata: {
          vulnerability: endorVulnerability,
          malware: { spec: { aliases } },
        },
      },
    };
    const { inbox, uploads, prepareFile } = await privateUploadFixture(
      raw,
      "endor",
    );
    inbox.formats = ["endor.findings_json.v1"];
    await expect(prepareFile()).rejects.toThrow("security.findings.v1");
    inbox.formats.push("security.findings.v1");
    const prepared = await prepareFile();
    expect(prepared.preview.privateImport?.format).toBe("security.findings.v1");
    await expect(prepared.publish()).rejects.toThrow(
      "Interrupted private upload",
    );
    const { findings, format } = JSON.parse(uploads[0]!.bytes);
    expect(format).toBe("security.findings.v1");
    expect(findings).toHaveLength(1);
    const { evidence } = findings[0];
    expect(evidence.source_data).toEqual(raw);
    expect(evidence.advisory_ids).toEqual([
      endorVulnerability.meta.name,
      ...endorVulnerability.spec.aliases,
      ...(keepPackage ? [] : aliases),
    ]);
    expect(evidence.packages ?? []).toEqual(
      keepPackage
        ? endorSource.spec.dependency_file_paths.map((path) => ({
            name: packageName,
            ecosystem: "npm",
            installed_version: endorSource.spec.target_dependency_version,
            manifest_path: path,
            fixed_versions: [],
          }))
        : [],
    );
  },
);

const maliciousEndor = {
  uuid: "malware-example",
  meta: { name: "Malicious package" },
  spec: {
    project_uuid: "project",
    target_dependency_package_name: "npm://example@1.0.0",
    finding_metadata: { malware: { meta: { name: "MAL-2099-0001" } } },
  },
};
const checkmarx = {
  scanID: "scan-a",
  totalCount: 1,
  results: [checkmarxSastRow()],
};
const inspector = inspectorCodeFinding();
const awsFinding = continuumDetail();
const github = importedAlert();
const snyk = snykSarif();

for (const [provider, jobVersion, raw, sourceData, sourceRepositoryUrl, id] of [
  [
    "blackduck",
    3,
    blackDuckBomReport(),
    { row: blackDuckBomRow() },
    exampleRepository,
  ],
  ["checkmarx", 3, checkmarx, { row: checkmarx.results[0] }, exampleRepository],
  [
    "sonar",
    3,
    sonarReport,
    { issue: sonarReport.pages[0]!.issues[0] },
    exampleRepository,
  ],
  ["trivy", 3, trivy, { vulnerability: trivy.Results[0]!.Vulnerabilities[0] }],
  [
    "veracode",
    3,
    veracodePolicyPage(),
    { row: veracodePolicyRow() },
    exampleRepository,
  ],
  [
    "inspector",
    2,
    { findings: [inspector] },
    { finding: inspector },
    inspectorRepositoryUrl,
    inspector.findingArn,
  ],
  [
    "continuum",
    2,
    awsFinding,
    { finding: awsFinding },
    continuumRepository,
    awsFinding.findingArn,
  ],
  ["github", undefined, [github], github],
  ["snyk", undefined, snyk, { result: snyk.runs[0]!.results[0] }],
  [
    "endor",
    undefined,
    [maliciousEndor],
    maliciousEndor,
    undefined,
    maliciousEndor.uuid,
  ],
] as const)
  test(`${provider} uploads reviewed rows to the advertised private job API`, async () => {
    const { inbox, uploads, jobs, prepareFile } = await privateUploadFixture(
      raw,
      provider,
      undefined,
      jobVersion,
    );
    inbox.interruptUpload = false;
    const prepared = await prepareFile({
      sourceRepositoryUrl,
      ...(provider === "trivy" && { trivyScanRoot: "." }),
    });
    expect((await prepared.publish()).privateJob?.status).toBe("completed");
    const format = "security.findings.v1";
    expect(JSON.parse(uploads[0]!.bytes)).toMatchObject({
      format,
      findings: [
        {
          source_finding_id:
            id ?? prepared.preview.findings[0]!.source_finding_id,
          evidence: { source_data: sourceData },
        },
      ],
    });
    expect(jobs).toMatchObject([
      {
        source: { provider, source_key: options.sourceKey },
        input: { format },
      },
    ]);
  });

test("--yes respects another account's pending private upload but ignores terminal receipts", async () => {
  const { f, inbox, uploads, jobs, deps } = await privateUploadFixture(
    [normalized()],
    "wiz",
  );
  const cli = { ...f.cliDeps, cloudFetch: deps.fetch };
  const publish = [...f.command, "--yes"];
  const { accountId, accessToken } = f.state;
  const { savedSubmission } = await runJson(publish, cli, 2);
  const saved = await readFile(savedSubmission, "utf8");
  expect(saved).not.toContain(accessToken);
  await f.signIn("second-account", "second-token");
  inbox.interruptUpload = false;
  expect(await runJson(publish, cli, 2)).toMatchObject({
    status: "failed",
    error: expect.stringContaining("another Cloud account"),
  });
  expect(await readFile(savedSubmission, "utf8")).toBe(saved);
  expect(uploads).toHaveLength(1);
  expect(jobs).toHaveLength(0);
  await f.signIn(accountId, accessToken);
  expect((await runJson(publish, cli)).status).toBe("complete");
  expect(uploads).toEqual([uploads[0]!, uploads[0]!]);
  await f.signIn("second-account", "second-token");
  expect((await runJson(publish, cli)).status).toBe("complete");
  expect(uploads[2]!.id).not.toBe(uploads[0]!.id);
});

test("an older checkpoint protects only its upload and each account can resume its own approval", async () => {
  const first = await fixture();
  const pending = await first.loseResponse(await first.prepareFile());
  const legacy = JSON.parse(await readFile(pending, "utf8"));
  delete legacy.destinationUrl;
  await writeFile(pending, JSON.stringify(legacy));
  await writeFile(
    join(dirname(pending), "b".repeat(64) + ".pending.json"),
    "unrelated malformed data",
  );
  const second = await fixture();
  second.environment.CODEX_SECURITY_STATE_DIR =
    first.environment.CODEX_SECURITY_STATE_DIR;
  await second.signIn("second-account", "second-token");
  const publish = [...second.command, "--yes"];
  const refused = await runJson(publish, second.cliDeps, 2);
  expect(refused.error).toContain("another Cloud account");
  expect(second.posts).toHaveLength(0);

  await writeFile(second.file, JSON.stringify([normalized("different")]));
  expect((await runJson(publish, second.cliDeps)).status).toBe("complete");
  await writeFile(second.file, JSON.stringify([normalized()]));
  second.state.loseResponse = true;
  const approved = await runJson(
    second.command,
    {
      ...second.cliDeps,
      externalPublicationPrompt: {
        isInteractive: () => true,
        confirm: async () => true,
      },
    },
    2,
  );
  expect(approved.status).toBe("interrupted");
  expect(approved.savedSubmission).not.toBe(pending);
  expect(second.posts[1]).not.toBe(first.posts[0]);
  expect((await runJson(publish, second.cliDeps)).status).toBe("complete");
  expect(second.posts[2]).toBe(second.posts[1]);
  await first.verifyReplay(await first.prepareFile());
});

test("--yes recognizes the same repository URL across accounts with different catalog IDs", async () => {
  const first = await fixture([normalized("other"), normalized()]);
  const pending = await first.loseResponse(await first.prepareFile());
  const second = await fixture(
    undefined,
    exampleRepository + ".git",
    "other-connector",
  );
  second.environment.CODEX_SECURITY_STATE_DIR =
    first.environment.CODEX_SECURITY_STATE_DIR;
  second.state.repositoryId = "second-repository";
  await second.signIn("second-account", "second-token");
  const publish = (repository: string, exit = 0) =>
    runJson(
      [
        ...second.command.map((arg) =>
          arg === options.repository ? repository : arg,
        ),
        "--yes",
      ],
      second.cliDeps,
      exit,
    );
  expect((await publish(exampleRepository, 2)).error).toContain(
    "another Cloud account",
  );
  const bytes = await readFile(pending, "utf8");
  const { accountId, requests } = JSON.parse(bytes);
  await writeFile(pending, JSON.stringify({ accountId, requests }));
  expect((await publish(second.state.repositoryId, 2)).error).toContain(
    "another Cloud account",
  );
  await writeFile(pending, bytes);
  expect(second.posts).toHaveLength(0);
  second.state.repositoryUrl = otherRepository;
  expect((await publish(otherRepository)).status).toBe("complete");
  await first.verifyReplay(await first.prepareFile(), 2);
});

test("--yes rechecks account ownership when another submission starts during discovery", async () => {
  const first = await fixture();
  const second = await fixture();
  second.environment.CODEX_SECURITY_STATE_DIR =
    first.environment.CODEX_SECURITY_STATE_DIR;
  await second.signIn("second-account", "second-token");
  const prepared = await first.prepareFile();
  const result = await runJson(
    [...second.command, "--yes"],
    {
      ...second.cliDeps,
      async cloudFetch(url, init) {
        if (new URL(url).pathname.endsWith("/source_reports"))
          await first.loseResponse(prepared);
        return second.deps.fetch(url, init);
      },
    },
    2,
  );
  expect(result.error).toContain("another Cloud account");
  expect(first.posts).toHaveLength(1);
  expect(second.posts).toHaveLength(0);
  await first.verifyReplay(await first.prepareFile());
});

test("a private dry run shows the reviewed bytes and a changed inbox needs fresh approval", async () => {
  const { f, inbox, uploads, deps, prepareFile } = await privateUploadFixture(
    [normalized()],
    "wiz",
  );
  const approved = await prepareFile();
  const dryRun = [...f.command, "--dry-run"];
  dryRun[dryRun.indexOf("--format") + 1] = "toon";
  const cli = await expectCliExit(0, dryRun, {
    ...f.cliDeps,
    cloudFetch: deps.fetch,
  });
  expect(cli.stderr).toContain(
    `Report: security.findings.v1 (${approved.preview.privateImport!.bytes} bytes)`,
  );
  inbox.version = "different-inbox";
  await expect(approved.publish()).rejects.toThrow("private inbox changed");
  inbox.canCreate = false;
  await expect(prepareFile()).rejects.toThrow("unavailable");
  expect(uploads).toHaveLength(0);
  expect(f.posts).toHaveLength(0);
});

test.each([
  ["Sat, 01 Jan 2000 00:00:12 GMT", [12_000]],
  ["2147484", [2_147_483_647, 353]],
  ["later", [1_000]],
] as const)(
  "private import polling respects Retry-After %s",
  async (hint, expected) => {
    const { inbox, prepareFile, polls } = await privateUploadFixture(
      sonarReport,
      "sonar",
      undefined,
      3,
    );
    inbox.interruptUpload = false;
    inbox.status = "queued";
    inbox.retryAfter = hint;
    const prepared = await prepareFile({
      sourceRepositoryUrl: exampleRepository,
    });
    const wait = timers.setTimeout;
    using delay = spyOn(timers, "setTimeout").mockImplementation((_, value) =>
      wait(0, value),
    );
    const result = await prepared.publish();
    expect(delay.mock.calls.map(([ms]) => ms)).toEqual([...expected]);
    expect(polls).toEqual([result.privateJob!.id]);
  },
);

test("a private import recovers lost upload and job responses on the original versioned route", async () => {
  const { f, inbox, uploads, jobs, polls, prepareFile } =
    await privateUploadFixture(sonarReport, "sonar", undefined, 3);
  const prepare = () => prepareFile({ sourceRepositoryUrl: exampleRepository });
  delete f.state.catalogHeaders[privateProvidersHeader];
  const direct = await prepare();
  f.state.catalogHeaders[privateProvidersHeader] = "sonar";
  f.state.environmentId = null;
  const initial = await prepare();
  await expect(initial.publish()).rejects.toThrow("Interrupted private upload");
  await expect(direct.publish()).rejects.toThrow(
    "A private import already owns this selection",
  );
  expect(f.posts).toHaveLength(0);

  delete f.state.catalogHeaders[privateProvidersHeader];
  inbox.recoverUpload = true;
  inbox.status = "interrupted";
  const retry = await prepare();
  expect(retry.preview).toMatchObject({
    resumed: true,
    privateImport: initial.preview.privateImport,
  });
  await expect(retry.publish()).rejects.toThrow("Lost job response");

  delete f.state.catalogHeaders[jobVersionHeader];
  inbox.status = "queued";
  const result = await (await prepare()).publish();
  const id = result.privateJob!.id;
  expect(result).toMatchObject({
    status: "complete",
    counts: { created: 1 },
    receipts: [],
    verified: 0,
  });
  expect(jobs).toHaveLength(2);
  expect(jobs[1]).toEqual(jobs[0]);
  expect(polls).toEqual([id]);
  inbox.canCreate = false;
  expect((await (await prepare()).publish()).privateJob?.id).toBe(id);
  inbox.status = "unavailable";
  await expect((await prepare()).publish()).rejects.toMatchObject({
    result: {
      status: "interrupted",
      counts: { created: 1 },
      unacknowledged: 0,
      privateJob: { id },
    },
  });
  expect(polls).toEqual([id, id, id]);
  expect(uploads).toHaveLength(1);
});

test.each([
  ["endor", "endor.findings_json.v1", { list: { objects: [endorFinding()] } }],
  ["wiz", "wiz.vulnerability_json.v1", [wizPackage]],
] as const)(
  "a private %s upload keeps its original format and bytes until the inbox changes",
  async (provider, format, raw) => {
    const { inbox, jobs, uploads, prepareFile, fileId, settings, deps } =
      await privateUploadFixture(raw, provider);
    inbox.interruptUpload = false;
    inbox.formats = [format];
    const prepared = await prepareFile();
    const edited = selectedRows(structuredClone(prepared.preview.findings[0]!));
    edited.findings[0]!.evidence.title += " (reviewed)";
    await expect(
      prepareNormalizedExternalPublication(edited, settings, deps),
    ).rejects.toThrow("represented exactly");
    expect(uploads).toHaveLength(0);
    expect((await prepared.publish()).privateJob?.status).toBe("completed");
    const { id, bytes } = uploads[0]!;
    expect(JSON.parse(bytes)).toEqual(raw);
    expect(prepared.preview.privateImport).toMatchObject({
      format,
      sha256: hash("sha256", bytes),
      bytes: Buffer.byteLength(bytes),
    });
    expect(jobs).toEqual([
      {
        request_id: expect.any(String),
        context_version: inbox.version,
        source: { provider, source_key: options.sourceKey },
        input: { type: "file", file_id: fileId, format },
        default_targets: [
          {
            type: "repository",
            repo_id: options.repository,
            repo_connector_id: "github",
          },
        ],
      },
    ]);
    expect(jobs[0]!.request_id).not.toBe(id);
    inbox.formats = ["security.findings.v1"];
    expect((await prepareFile()).preview.privateImport?.format).toBe(format);
    inbox.version = "new-inbox";
    const fresh = await prepareFile();
    expect(fresh.preview).toMatchObject({
      resumed: false,
      privateImport: { format: "security.findings.v1" },
    });
    expect((await fresh.publish()).counts.created).toBe(1);
  },
);

test("a renamed Endor repository can finish an approved private import only with its saved checkpoint", async () => {
  const { f, inbox, uploads, prepareFile } = await privateUploadFixture(
    boundEndorSarif,
    "endor",
  );
  const failure = await publicationFailure(await prepareFile());
  const path = failure.result.savedSubmission!;
  const pending = await prepareFile();
  const saved = await readFile(path);
  await rm(path);
  await expect(pending.publish()).rejects.toThrow(
    "saved private import changed",
  );

  await writeFile(path, saved, { mode: 0o600 });
  inbox.recoverUpload = true;
  const renamed = "https://github.com/example/renamed";
  f.state.repositoryUrl = renamed;
  expect((await (await prepareFile()).publish()).counts.created).toBe(1);
  expect(uploads).toHaveLength(1);
  inbox.version = "new-inbox";
  await expect(prepareFile()).rejects.toThrow("does not match");
  f.state.repositoryUrl = exampleRepository;
  inbox.interruptUpload = false;
  inbox.status = "failed";
  expect((await (await prepareFile()).publish()).privateJob?.status).toBe(
    "failed",
  );
  f.state.repositoryUrl = renamed;
  await expect(prepareFile()).rejects.toThrow("does not match");
});

test.each(["failed", "cancelled"])(
  "a %s private job requires write access to replace its receipt",
  async (status) => {
    const { f, inbox, jobs, uploads, prepareFile } = await privateUploadFixture(
      sonarReport,
      "sonar",
      undefined,
      3,
    );
    const prepare = () =>
      prepareFile({ sourceRepositoryUrl: exampleRepository });
    inbox.interruptUpload = false;
    inbox.status = status;
    const original = await (await prepare()).publish();
    const id = original.privateJob!.id;
    f.state.catalogHeaders = {};
    const readOnly = await prepare();
    expect(readOnly.preview.privateImport?.retryOfJobId).toBeUndefined();
    expect((await readOnly.publish()).privateJob).toMatchObject({ id, status });
    const version = inbox.version;
    inbox.version = "different-inbox";
    await expect(prepare()).rejects.toThrow(
      "Private findings import is unavailable",
    );
    expect(uploads).toHaveLength(1);
    expect(jobs).toHaveLength(1);

    inbox.version = version;
    f.state.catalogHeaders[privateProvidersHeader] = "sonar";
    const retry = await prepare();
    expect(retry.preview).toMatchObject({
      resumed: false,
      privateImport: { retryOfJobId: id },
    });
    inbox.status = "completed";
    const replacement = await retry.publish();
    expect(replacement.privateJob!.status).toBe("completed");
    expect(replacement.privateJob!.id).not.toBe(id);
  },
);

test("another preview reuses the replacement job after its terminal receipt fails to save", async () => {
  const { inbox, jobs, uploads, prepareFile } = await privateUploadFixture(
    [normalized()],
    "wiz",
  );
  inbox.interruptUpload = false;
  inbox.status = "failed";
  const initial = await (await prepareFile()).publish();
  const retry = await prepareFile();
  const other = await prepareFile();

  inbox.status = "completed";
  const rename = fs.rename;
  const fault = spyOn(fs, "rename").mockImplementation(async (from, to) => {
    if (
      String(to).endsWith(".private-import.json") &&
      JSON.parse(await readFile(from, "utf8")).receipt?.status === "completed"
    )
      throw new Error("Checkpoint interrupted");
    return rename(from, to);
  });
  try {
    await expect(retry.publish()).rejects.toMatchObject({
      result: {
        status: "interrupted",
        counts: { created: 1 },
        unacknowledged: 0,
        privateJob: { status: "completed" },
      },
    });
  } finally {
    fault.mockRestore();
  }
  const replacement = await other.publish();
  expect(replacement.privateJob!.id).not.toBe(initial.privateJob!.id);
  expect(jobs).toHaveLength(3);
  expect(jobs[2]).toEqual(jobs[1]);
  expect(uploads).toHaveLength(2);
});

function privateFileMetadata(id: string, bytes: string) {
  return {
    object: "security.finding_import_file",
    id,
    purpose: "report",
    sha256: hash("sha256", bytes),
    bytes: Buffer.byteLength(bytes),
  };
}

function privateJobReceipt(
  request: object,
  id: string,
  status = "completed",
  total = 1,
  errors = 0,
) {
  const processed = status === "completed" ? total : 0;
  const error = status === "completed" ? errors : 0;
  return {
    ...request,
    object: "security.finding_import_job",
    id,
    status,
    counts: {
      total,
      discovered: total,
      created: processed - error,
      updated: 0,
      unchanged: 0,
      error,
      unprocessed: total - processed,
    },
    poll_after_seconds: null,
    error: null,
  };
}

function privateInboxContext(
  context_version = "generation-a",
  formats = ["security.findings.v1"],
  canCreate = true,
  source_checkpoint?: string,
) {
  return Response.json({
    object: "security.finding_import_context",
    context_version,
    source_checkpoint,
    can_read: true,
    can_upload: canCreate,
    can_create_import_jobs: canCreate,
    formats,
    limits: {
      max_direct_file_bytes: 32 * 1024 * 1024,
      max_record_bytes: 1024 * 1024,
    },
  });
}

test("a private structured report retains occurrence IDs, unknown severity and source lines", () => {
  const input = [
    {
      source_finding_id: "original-occurrence",
      evidence: {
        title: "Synthetic code finding",
        severity: "unknown" as const,
        locations: [
          { path: "src/sample.ts", line: 7 },
          { path: "src/other.ts", line: 10 },
        ],
        details: { kind: "sast" as const, code: { end_line: 9 } },
        source_data: { occurrence: "original-occurrence" },
      },
    },
  ];
  const limits = { max_record_bytes: 4096, max_direct_file_bytes: 8192 };
  const report = privateReport(input, limits);
  const record = JSON.parse(report.bytes).findings[0];
  expect(record.source_finding_id).toBe(input[0]!.source_finding_id);
  expect(record.evidence.severity).toBeNull();
  expect(record.evidence.locations).toEqual([
    { path: "src/sample.ts", start_line: 7, end_line: 9 },
    { path: "src/other.ts", start_line: 10 },
  ]);
  expect(record.evidence.source_data).toEqual(input[0]!.evidence.source_data);
  expect(() =>
    privateReport(input, { ...limits, max_record_bytes: 32 }),
  ).toThrow("record limit");
});

function localFinding(id?: string, severity?: string) {
  const row = normalized(id, severity);
  return { ...row, evidence: validateExternalEvidence(row.evidence, "local") };
}

/** Use one disposable checkout and SQLite database for import, review and receipt lookup. */
async function storedPublicationFixture(
  cloud: Awaited<ReturnType<typeof fixture>>,
  fetch = cloud.deps.fetch,
) {
  const local = await localFindingsFixture({
    remote: cloud.state.repositoryUrl,
  });
  const { repository } = local;
  const deps = {
    fetch,
    environment: {
      ...local.environment,
      CODEX_HOME: cloud.environment.CODEX_HOME,
    },
  };
  const prepare = (selection: LocalExternalFindingSelection) =>
    prepareStoredFindingsPublication(selection, options, deps);
  return {
    ...local,
    deps,
    prepare,
    async group(source: string | LocalExternalFindingSelection) {
      const { groups } = await prepare(
        typeof source === "string" ? { repository, importId: source } : source,
      );
      expect(groups).toHaveLength(1);
      return groups[0]!;
    },
    history: () => listLocalFindingPublications({ repository }, deps),
    async store(
      provider: string,
      input: ExternalFindings,
      sourceRepositoryUrl?: string,
    ) {
      const prepared = await prepareNormalizedLocalImport(
        input,
        { repository, provider, sourceKey: "selected", sourceRepositoryUrl },
        deps,
      );
      return prepared.import();
    },
  };
}

test("stored publication requires unique finding IDs per source before Cloud exclusions", async () => {
  const cloud = await fixture();
  await using local = await storedPublicationFixture(cloud);
  const { repository } = local;
  const row = {
    repository,
    provider: "wiz",
    sourceKey: "selected",
    sourceFindingId: "vendor-1",
    id: "ready",
    version: 1,
    evidence: { title: "Ready", severity: "high" },
    assessment: { state: "not_assessed" },
    createdAt: "2026-01-01",
    updatedAt: "2026-01-01",
  } satisfies StoredExternalFinding;
  const other = {
    ...row,
    id: "oversized",
    evidence: { ...row.evidence, title: "x".repeat(513) },
  };
  const findings = [row, other];
  const runWorkbench = mock(async () => ({ findings, read: 2, excluded: [] }));
  const deps = { ...local.deps, runWorkbench };
  await expect(
    prepareStoredFindingsPublication(
      { repository, importId: "saved" },
      options,
      deps,
    ),
  ).rejects.toThrow("unique source finding IDs");
  expect(runWorkbench).toHaveBeenCalledTimes(1);
  expect(cloud.state.catalogReads).toBe(0);
  expect(cloud.posts).toHaveLength(0);

  other.sourceKey = "another source";
  other.evidence.title = "Ready";
  const prepared = await prepareStoredFindingsPublication(
    { repository, findings },
    options,
    deps,
  );
  expect(prepared.groups).toHaveLength(2);
});

test("stored publication reports unsupported providers and Cloud-only exclusions against their local versions", async () => {
  const cloud = await fixture();
  await using local = await storedPublicationFixture(cloud);
  const { repository } = local;
  cloud.state.catalogHeaders["Codex-Security-Repository-Import-Severities"] =
    "high";
  const stored = await local.store(
    "wiz",
    selectedRows(
      localFinding("ready"),
      localFinding("unscored", "unknown"),
      localFinding("x".repeat(513)),
    ),
    cloud.state.repositoryUrl,
  );
  const tenant = await local.store(
    "tenant-scanner",
    selectedRows(localFinding("local-only")),
    cloud.state.repositoryUrl,
  );
  const selection = {
    repository,
    findings: [...stored.findings, ...tenant.findings].map(
      ({ id, version }) => ({ id, version }),
    ),
  };
  const prepared = await local.prepare(selection);
  const [ready, unscored, oversized, unsupported] = selection.findings;
  expect(selection.findings).toHaveLength(4);
  const group = prepared.groups[0]!;
  expect(group.preview.findings).toMatchObject([
    { source_finding_id: "ready" },
  ]);
  expect(prepared.excluded).toHaveLength(3);
  for (const [row, reason] of [
    [unscored, "unknown"],
    [oversized, "512"],
    [unsupported, "tenant-scanner"],
  ] as const)
    expect(prepared.excluded).toContainEqual(
      expect.objectContaining({
        ...row,
        reason: expect.stringContaining(reason),
      }),
    );
  expect((await group.publish(group.reviewId)).status).toBe("partial");
  expect(await local.history()).toMatchObject([ready!]);
  const failed = await local.store(
    "wiz",
    {
      ...selectedRows(localFinding("z".repeat(513))),
      report: { errors: ["scanner permission denied"] },
    },
    cloud.state.repositoryUrl,
  );
  await expect(
    local.prepare({ repository, importId: failed.importId! }),
  ).rejects.toThrow(/scanner permission denied/);
  cloud.state.repositoryUrl = "https://github.com/example/another";
  await expect(local.prepare(selection)).rejects.toThrow(/does not match/);
  expect(cloud.posts).toHaveLength(1);
});

const scannerMedia =
  "application/vnd.openai.codex-security.scanner-imports.v1+json";
const scopeHeader = "Codex-Security-Import-Scope";
function crowdstrikeReport(file: string) {
  return {
    fcs_version: "4.2.3",
    rule_detections: [
      {
        rule_uuid: "10000000-0000-4000-8000-000000000001",
        rule_name: "Public port",
        severity: "High",
        detections: [{ file, file_sha256: hash("sha256", ""), line: 7 }],
      },
    ],
  };
}

test("CrowdStrike Cloud locations and identities use the Git root across entrypoints", async () => {
  const {
    f: cloud,
    deps: privateDeps,
    inbox,
    uploads,
  } = await privateUploadFixture(
    crowdstrikeReport("main.tf"),
    "crowdstrike",
    exampleRepository,
  );
  cloud.state.mediaType = scannerMedia;
  cloud.state.catalogHeaders = { [scopeHeader]: "personal" };
  await using local = await storedPublicationFixture(cloud);
  const checkout = join(local.repository, "infra", "network files");
  await mkdir(checkout, { recursive: true });
  await writeFile(join(checkout, "main.tf"), "");
  await writeFile(join(local.repository, "main.tf"), "different root file");
  const settings = {
    ...options,
    provider: "crowdstrike",
    sourceRepositoryUrl: exampleRepository,
  } as const;
  const deps = { ...local.deps, sourceCheckout: checkout };
  const command = cloud.commandFor("crowdstrike");
  command.splice(command.indexOf("--provider"), 2);
  const detected = await runJson(
    [...command, "--source-repository-url", exampleRepository, "--dry-run"],
    {
      ...cloud.cliDeps,
      environment: local.deps.environment,
      currentDirectory: () => checkout,
    },
  );
  const input = await readCrowdStrikeFindings(cloud.file, exampleRepository);
  const raw = await prepareExternalPublication(cloud.file, settings, deps);
  expect(detected.findings).toEqual(raw.preview.findings);
  const normalized = await prepareNormalizedExternalPublication(
    input,
    settings,
    deps,
  );
  const imported = await prepareLocalExternalImport(
    cloud.file,
    { ...settings, repository: checkout },
    deps,
  );
  await imported.import();
  const [row] = await listLocalExternalFindings({ repository: checkout }, deps);
  const selection = {
    repository: checkout,
    findings: [{ id: row!.id, version: row!.version }],
  };
  await rm(cloud.file);
  cloud.state.repositoryUrl = "https://github.com/example/other";
  await expect(local.prepare(selection)).rejects.toThrow(
    /selected Cloud repository/,
  );
  cloud.state.repositoryUrl = exampleRepository;
  const { groups, excluded } = await local.prepare(selection);
  expect(excluded).toEqual([]);
  const path = "infra/network files/main.tf";
  const rootReport = join(cloud.root, "root.json");
  await writeFile(rootReport, JSON.stringify(crowdstrikeReport(path)));
  const root = await readCrowdStrikeFindings(rootReport, exampleRepository);
  const publishedId = root.findings[0]!.source_finding_id;
  expect(row!.sourceFindingId).toBe(input.findings[0]!.source_finding_id);
  expect(row!.sourceFindingId).not.toBe(publishedId);
  for (const preview of [raw.preview, normalized.preview, groups[0]!.preview]) {
    expect(preview.findings[0]!.source_finding_id).toBe(publishedId);
    const evidence = preview.findings[0]!.evidence;
    expect(evidence.locations).toEqual([{ path, line: 7 }]);
    expect(evidence.source_data).toEqual(
      input.findings[0]!.evidence.source_data,
    );
  }
  expect(input.findings[0]!.evidence.locations?.[0]?.path).toBe("main.tf");
  expect(row!.evidence.locations?.[0]?.path).toBe("main.tf");
  expect(cloud.posts).toHaveLength(0);
  expect((await groups[0]!.publish(groups[0]!.reviewId)).verified).toBe(1);
  const sibling = join(local.repository, "sibling");
  await mkdir(sibling);
  await writeFile(join(sibling, "main.tf"), "");
  const other = await prepareNormalizedExternalPublication(input, settings, {
    ...deps,
    sourceCheckout: sibling,
  });
  expect((await other.publish()).counts.created).toBe(1);
  expect(cloud.reports.size).toBe(2);
  expect(cloud.reports.get(publishedId)?.evidence).toMatchObject({
    locations: [{ path }],
    source_data: row!.evidence.source_data,
  });
  const fromRoot = await prepareExternalPublication(rootReport, settings, {
    ...deps,
    sourceCheckout: local.repository,
  });
  expect(fromRoot.preview.requests[0]!.items[0]).toMatchObject({
    source_finding_id: publishedId,
    expected_version: 1,
  });
  // FCS has no detection ID. A line move changes identity even at the same path.
  const moved = crowdstrikeReport(path);
  moved.rule_detections[0]!.detections[0]!.line++;
  await writeFile(rootReport, JSON.stringify(moved));
  const movedPreview = await prepareExternalPublication(rootReport, settings, {
    ...deps,
    sourceCheckout: local.repository,
  });
  expect(movedPreview.preview.findings[0]!.source_finding_id).not.toBe(
    publishedId,
  );

  const renamed = structuredClone(root);
  renamed.findings[0]!.source_finding_id = "caller-supplied-id";
  const normalizedFromRoot = await prepareNormalizedExternalPublication(
    renamed,
    settings,
    { ...deps, sourceCheckout: local.repository },
  );
  expect(normalizedFromRoot.preview.requests[0]!.items[0]).toMatchObject({
    source_finding_id: publishedId,
    expected_version: 1,
  });

  cloud.state.catalogHeaders = {
    [scopeHeader]: "workspace",
    [privateProvidersHeader]: "crowdstrike",
  };
  inbox.interruptUpload = false;
  const {
    groups: [workspace],
  } = await prepareStoredFindingsPublication(selection, options, {
    ...deps,
    fetch: privateDeps.fetch,
  });
  expect(
    (await workspace!.publish(workspace!.reviewId)).privateJob?.status,
  ).toBe("completed");
  expect(JSON.parse(uploads[0]!.bytes).findings[0]).toMatchObject({
    source_finding_id: publishedId,
    evidence: {
      locations: [{ path, start_line: 7 }],
      source_data: input.findings[0]!.evidence.source_data,
    },
  });
  const receipts = await listLocalFindingPublications(
    { repository: checkout },
    deps,
  );
  for (const outcome of ["created", "private_job"])
    expect(receipts).toContainEqual(
      expect.objectContaining({
        ...selection.findings[0],
        outcome,
      }),
    );
});

async function crowdstrikePublicationFixture() {
  const cloud = await privateUploadFixture(
    crowdstrikeReport("main.tf"),
    "crowdstrike",
    exampleRepository,
  );
  const { f, deps } = cloud;
  const local = f.cleanup.use(await storedPublicationFixture(f));
  await writeFile(join(local.repository, "main.tf"), "");
  const prepare = (fetch = deps.fetch) =>
    prepareExternalPublication(
      f.file,
      {
        ...options,
        provider: "crowdstrike",
        sourceRepositoryUrl: exampleRepository,
      },
      { ...local.deps, fetch, sourceCheckout: local.repository },
    );
  return { ...cloud, prepare };
}

const scopeChanged = /invalid import scope/;
const providerChanged = /provider availability changed/;

test("CrowdStrike requires consistent scope and provider across catalog pages", async () => {
  const { f, prepare, deps, uploads, jobs } =
    await crowdstrikePublicationFixture();
  f.state.mediaType = scannerMedia;
  const workspace = {
    [scopeHeader]: "workspace",
    [privateProvidersHeader]: "crowdstrike",
  };
  const personal = { ...workspace, [scopeHeader]: "personal" };
  const unavailable = { ...workspace, [privateProvidersHeader]: "semgrep" };
  for (const [first, second, error] of [
    [personal, workspace, scopeChanged],
    [workspace, personal, scopeChanged],
    [unavailable, workspace, providerChanged],
    [workspace, unavailable, providerChanged],
  ] as const) {
    Object.assign(f.state.catalogHeaders, second);
    const reads = f.state.catalogReads;
    const discovery = prepare(async (input, init) => {
      const url = new URL(input);
      if (
        !url.pathname.endsWith("/repositories") ||
        url.searchParams.has("page")
      )
        return deps.fetch(input, init);
      return Response.json(
        { object: "page", data: [], has_more: true, next: "second" },
        { headers: { "Content-Type": scannerMedia, ...first } },
      );
    });
    await expect(discovery, JSON.stringify([first, second])).rejects.toThrow(
      error,
    );
    expect(f.state.catalogReads).toBe(reads + 1);
  }
  expect(uploads).toHaveLength(0);
  expect(jobs).toHaveLength(0);
  expect(f.posts).toHaveLength(0);
});

test.each(["personal", "workspace"])(
  "CrowdStrike rechecks the approved %s destination on every attempt",
  async (scope) => {
    const { f, uploads, jobs, prepare } = await crowdstrikePublicationFixture();
    const headers = f.state.catalogHeaders;
    f.state.mediaType = scannerMedia;
    headers[scopeHeader] = scope;
    const prepared = await prepare();
    headers[scopeHeader] = scope === "personal" ? "workspace" : "personal";
    await expect(prepared.publish()).rejects.toThrow(scopeChanged);
    headers[scopeHeader] = scope;
    if (scope === "workspace") {
      const authorized = await prepare();
      delete headers[privateProvidersHeader];
      await expect(authorized.publish()).rejects.toThrow(providerChanged);
      headers[privateProvidersHeader] = "crowdstrike";
    }
    const fresh = await prepare();
    if (scope === "personal") f.state.environmentId = "different";
    else f.state.repositoryUrl = "https://github.com/other/project";
    // A scope rejection must leave the original approval subject to the same checks.
    for (const attempt of [fresh, prepared])
      await expect(attempt.publish()).rejects.toThrow(/repository changed/);
    expect(uploads).toHaveLength(0);
    expect(jobs).toHaveLength(0);
    expect(f.posts).toHaveLength(0);
  },
);

test("a conflicting first confirmation page leaves the approved workspace route intact for retry", async () => {
  const { f, prepare, deps, uploads, jobs, inbox } =
    await crowdstrikePublicationFixture();
  f.state.mediaType = scannerMedia;
  f.state.catalogHeaders[scopeHeader] = "workspace";
  inbox.interruptUpload = false;
  let revoked = false;
  const prepared = await prepare(async (input, init) => {
    const url = new URL(input);
    if (!revoked || !url.pathname.endsWith("/repositories"))
      return deps.fetch(input, init);
    expect(url.searchParams.has("page")).toBe(false);
    return Response.json(
      { object: "page", data: [], has_more: true, next: "second" },
      { headers: { "Content-Type": scannerMedia, [scopeHeader]: "workspace" } },
    );
  });
  revoked = true;
  await expect(prepared.publish()).rejects.toThrow(providerChanged);
  expect(uploads).toHaveLength(0);
  expect(jobs).toHaveLength(0);
  expect(f.posts).toHaveLength(0);

  revoked = false;
  expect((await prepared.publish()).privateJob?.status).toBe("completed");
  expect(uploads).toHaveLength(1);
  expect(jobs).toHaveLength(1);
  expect(f.posts).toHaveLength(0);
});

test("CrowdStrike checks the Cloud representation, scope and private provider before uploading", async () => {
  const { f, uploads, prepare, inbox, jobs } =
    await crowdstrikePublicationFixture();
  f.state.catalogHeaders = { [scopeHeader]: "personal" };
  await expect(prepare()).rejects.toThrow(/representation/);
  f.state.mediaType = scannerMedia;
  delete f.state.catalogHeaders[scopeHeader];
  await expect(prepare()).rejects.toThrow(/invalid import scope/);
  f.state.catalogHeaders[scopeHeader] = "workspace";
  f.state.catalogHeaders[privateProvidersHeader] = "semgrep";
  await expect(prepare()).rejects.toThrow(/unavailable/);
  expect(uploads).toHaveLength(0);
  expect(f.posts).toHaveLength(0);

  f.state.catalogHeaders[privateProvidersHeader] = "crowdstrike";
  await expect((await prepare()).publish()).rejects.toThrow(
    "Interrupted private upload",
  );
  delete f.state.catalogHeaders[privateProvidersHeader];
  await expect(prepare()).rejects.toThrow(/unavailable/);
  expect(uploads).toHaveLength(1);
  expect(jobs).toHaveLength(0);

  f.state.catalogHeaders[privateProvidersHeader] = "crowdstrike";
  inbox.recoverUpload = true;
  const accepted = await (await prepare()).publish();
  expect(accepted.privateJob?.status).toBe("completed");
  delete f.state.catalogHeaders[privateProvidersHeader];
  expect((await (await prepare()).publish()).privateJob?.id).toBe(
    accepted.privateJob?.id,
  );
  expect(uploads).toHaveLength(1);
  expect(jobs).toHaveLength(1);
});

test("CrowdStrike excludes only rows that exceed Cloud limits after Git-root projection", async () => {
  const cloud = await fixture(crowdstrikeReport("main.tf"), exampleRepository);
  cloud.state.mediaType = scannerMedia;
  cloud.state.catalogHeaders = { [scopeHeader]: "personal" };
  await using local = await storedPublicationFixture(cloud);
  const checkout = join(local.repository, "infra");
  await mkdir(checkout);
  await writeFile(join(checkout, "main.tf"), "");
  await writeFile(join(checkout, "other.tf"), "");
  const settings = {
    ...options,
    provider: "crowdstrike",
    sourceRepositoryUrl: exampleRepository,
  } as const;
  const deps = { ...local.deps, sourceCheckout: checkout };
  const input = await readCrowdStrikeFindings(cloud.file, exampleRepository);
  // Exactly at the Cloud limit until the checkout prefix is added.
  const { evidence } = input.findings[0]!;
  const data = evidence.source_data!;
  data["padding"] = "";
  data["padding"] = "x".repeat(
    256 * 1024 - Buffer.byteLength(JSON.stringify(evidence)),
  );
  const prepare = () =>
    prepareNormalizedExternalPublication(input, settings, deps);
  await expect(prepare()).rejects.toBeInstanceOf(NoPublishableFindingsError);
  expect(cloud.state.catalogReads).toBe(0);
  await writeFile(cloud.file, JSON.stringify(crowdstrikeReport("other.tf")));
  const other = await readCrowdStrikeFindings(cloud.file, exampleRepository);
  input.findings.push(...other.findings);
  input.read = 3;
  input.excluded.push({
    position: 1,
    source_finding_id: null,
    reason: "Previous exclusion",
  });
  const { preview } = await prepare();
  expect(preview.excluded).toMatchObject([
    { position: 1 },
    {
      position: 2,
      source_finding_id: input.findings[0]!.source_finding_id,
      reason: expect.stringContaining("256 KiB"),
    },
  ]);
  expect(preview.findings).toMatchObject([
    { evidence: { locations: [{ path: "infra/other.tf" }] } },
  ]);
});

test("a stored CrowdStrike finding cannot borrow another import's verified repository", async () => {
  const cloud = await fixture(crowdstrikeReport("first.tf"), exampleRepository);
  cloud.state.mediaType = scannerMedia;
  cloud.state.catalogHeaders = { [scopeHeader]: "personal" };
  await using local = await storedPublicationFixture(cloud);
  await writeFile(join(local.repository, "first.tf"), "");
  await writeFile(join(local.repository, "second.tf"), "");
  const first = await local.store(
    "crowdstrike",
    await readCrowdStrikeFindings(cloud.file),
  );
  await writeFile(cloud.file, JSON.stringify(crowdstrikeReport("second.tf")));
  const second = await local.store(
    "crowdstrike",
    await readCrowdStrikeFindings(cloud.file, exampleRepository),
    exampleRepository,
  );
  const findings = [...first.findings, ...second.findings].map(
    ({ id, version }) => ({ id, version }),
  );
  await expect(
    local.prepare({ repository: local.repository, findings }),
  ).rejects.toThrow(/verified source repository/);
  expect(cloud.state.catalogReads).toBe(0);
});

test("a CrowdStrike readback cannot resume an interrupted replacement upload after access is revoked", async () => {
  const { f, prepare, inbox, uploads, jobs } =
    await crowdstrikePublicationFixture();
  f.state.mediaType = scannerMedia;
  f.state.catalogHeaders[scopeHeader] = "workspace";
  inbox.interruptUpload = false;
  inbox.status = "failed";
  expect((await (await prepare()).publish()).privateJob?.status).toBe("failed");
  delete f.state.catalogHeaders[privateProvidersHeader];
  const readback = await prepare();
  f.state.catalogHeaders[privateProvidersHeader] = "crowdstrike";
  inbox.interruptUpload = true;
  await expect((await prepare()).publish()).rejects.toThrow(
    "Interrupted private upload",
  );
  delete f.state.catalogHeaders[privateProvidersHeader];
  await expect(readback.publish()).rejects.toThrow(/unavailable/);
  expect(uploads).toHaveLength(2);
  expect(jobs).toHaveLength(1);
});

const tenableReport = {
  ...tenableSelection,
  repository_url: exampleRepository,
  findings: [tenableFinding],
};
test(`Tenable uses the verified enterprise remote for stored rows after the file is removed`, async () => {
  const url = "https://git.example.com/Org/Repo";
  const cloud = await fixture({ ...tenableReport, repository_url: url }, url);
  cloud.state.mediaType = scannerMedia;
  cloud.state.catalogHeaders[scopeHeader] = "personal";
  await using local = await storedPublicationFixture(cloud);
  const { repository, deps } = local;
  const prepared = await prepareLocalExternalImport(
    cloud.file,
    { ...options, provider: "tenable", repository, sourceRepositoryUrl: url },
    deps,
  );
  await prepared.import();
  const [row] = await listLocalExternalFindings({ repository }, deps);
  const selection = {
    repository,
    findings: [{ id: row!.id, version: row!.version }],
  };
  await rm(cloud.file);

  cloud.state.repositoryUrl = "https://git.example.com/Org/Another";
  await expect(local.prepare(selection)).rejects.toThrow(/repository/i);
  cloud.state.repositoryUrl = url.toLowerCase();
  await expect(
    prepareStoredFindingsPublication(selection, options, {
      ...deps,
      sourceRepositories: [{ url, platform: "gitlab" }],
    }),
  ).rejects.toThrow(/repository/i);
  expect(cloud.posts).toHaveLength(0);
  const group = await local.group(selection);
  expect((await group.publish(group.reviewId)).verified).toBe(1);
  expect(cloud.reports.get(row!.sourceFindingId)?.evidence.source_data).toEqual(
    row!.evidence.source_data,
  );
});

test(`Tenable requires workspace enrollment and uploads the reviewed native evidence`, async () => {
  const { f, inbox, uploads, jobs, prepareFile } = await privateUploadFixture(
    tenableReport,
    "tenable",
    exampleRepository,
  );
  const prepare = () => prepareFile({ sourceRepositoryUrl: exampleRepository });
  f.state.mediaType = scannerMedia;
  f.state.catalogHeaders = { [scopeHeader]: "workspace" };
  await expect(prepare()).rejects.toThrow("unavailable");
  expect(f.posts).toHaveLength(0);
  expect(uploads).toHaveLength(0);
  f.state.catalogHeaders[privateProvidersHeader] = "tenable";
  inbox.interruptUpload = false;
  const prepared = await prepare();
  expect((await prepared.publish()).privateJob?.status).toBe("completed");
  expect(jobs[0]).toMatchObject({
    source: { provider: "tenable" },
    input: { format: "security.findings.v1" },
  });
  expect(
    JSON.parse(uploads[0]!.bytes).findings[0].evidence.source_data.finding,
  ).toEqual(tenableFinding);
});
