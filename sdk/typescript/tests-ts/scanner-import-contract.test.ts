import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { expect, test } from "bun:test";
import tenzai from "../../../examples/tenzai/findings.json";
import { normalizeArmorCodeFindings } from "../src/armorcode-findings.js";
import { normalizeEndorSarif } from "../src/endor-findings.js";
import { prepareLocalExternalImport } from "../src/external-findings-import.js";
import { listLocalExternalFindings } from "../src/external-findings-local.js";
import { readExternalFindings } from "../src/external-findings-read.js";
import type { Provider } from "../src/external-import-models.js";
import { normalizeInspectorFindings } from "../src/inspector-findings.js";
import { readTenzaiFindings } from "../src/tenzai-findings.js";
import { normalizeTrivyFindings } from "../src/trivy-findings.js";
import { readWizSelection } from "../src/wiz-findings.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";
import { endorFinding, endorSarif } from "./support/endor-import-fixtures.js";
import { inspectorReport } from "./support/inspector-import-fixtures.js";
import { semgrepSarif } from "./support/semgrep-import-fixtures.js";
import { snykSarif, snykJson } from "./support/snyk-import-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { trivyReport } from "./support/trivy-import-fixtures.js";
import { csvReport, csvRow } from "./support/wiz-csv-fixture.js";

const repositoryUrl = "https://github.com/example/project";
const emptySelection = { read: 0, findings: [], excluded: [] };

test.each([
  ["", true],
  ["https://example.invalid/1", true],
  ["https://bad host/1", false],
  ["https://host:bad/1", false],
  ["https://[example.test]/1", false],
  ["https://[::1]:non-numeric/finding", true],
  ["https://[fe80::1%25eth0]:8443/1", true],
  ["https://[vF.example]:service/1", true],
] as const)("scanner imports agree on primary URL %s", async (url, keep) => {
  const sarif = endorSarif();
  sarif.runs[0]!.results[0]!.properties["finding-url"] = url;
  const report = trivyReport();
  report.Results[0]!.Vulnerabilities[0]!.PrimaryURL = url;
  const armorCode = [{ id: 1, title: "Example", url }];
  const inspector = inspectorReport();
  inspector.findings[0]!.packageVulnerabilityDetails.sourceUrl = url;
  const expected = keep
    ? { findings: [{ evidence: { url: url || null } }], excluded: [] }
    : { findings: [], excluded: [{ position: 1 }] };
  await using root = await scopedTemporaryDirectory("scanner-urls-");
  const path = join(root.path, "report");
  await writeFile(path, JSON.stringify([{ ...tenzai[0], ui_link: url }]));
  expect(await readTenzaiFindings(path, repositoryUrl)).toMatchObject(expected);
  await writeFile(path, csvReport([{ ...csvRow, WizURL: url }]));
  for (const target of ["local", "cloud"] as const) {
    expect(
      normalizeInspectorFindings(inspector, repositoryUrl, target),
    ).toMatchObject(expected);
    const { findings: wiz } = await readWizSelection(path, target);
    expect(wiz).toMatchObject(expected);
    expect(normalizeArmorCodeFindings(armorCode, target)).toMatchObject(
      expected,
    );
    expect(normalizeEndorSarif(sarif, target)).toMatchObject(expected);
    expect(normalizeTrivyFindings(report, target, ".")).toMatchObject(expected);
  }
});

test("GitHub and Wiz accept empty record streams and reject blank documents", async () => {
  await using root = await scopedTemporaryDirectory("scanner-import-contract-");
  async function read(
    provider: "wiz" | "github",
    name: string,
    bytes: Buffer | string,
  ) {
    const path = join(root.path, name);
    await writeFile(path, bytes);
    return (await readExternalFindings(path, { provider })).findings;
  }
  expect(await read("github", "selection", "")).toEqual(emptySelection);
  expect(await read("wiz", "selection.jsonl.gz", gzipSync(""))).toEqual(
    emptySelection,
  );
  await expect(read("github", "report.json", "")).rejects.toThrow("blank");
  await expect(read("wiz", "report.csv.gz", gzipSync(" "))).rejects.toThrow(
    "blank",
  );
  await expect(read("wiz", "selection.jsonl.gz", " ")).rejects.toThrow(
    "no gzip stream",
  );
});

test("overlapping vendor IDs and advisories stay distinct on SQLite replay", async () => {
  await using fixture = await localFindingsFixture({ remote: repositoryUrl });
  const { repository, environment } = fixture;
  const sourceKey = "example/project/main";
  const ingest = async (provider: Provider, report: unknown) => {
    const path = join(fixture.root, `${provider}.json`);
    await writeFile(path, JSON.stringify(report));
    const prepared = await prepareLocalExternalImport(
      path,
      { repository, sourceKey, provider },
      { environment },
    );
    expect(prepared.preview.excluded).toEqual([]);
    return (await prepared.import()).counts;
  };
  const read = () => listLocalExternalFindings({ repository }, { environment });
  const native = endorFinding();
  const sha = "a".repeat(40);
  Object.assign(native.spec, { source_code_version: { sha } });
  const wiz = {
    id: native.uuid,
    name: "CVE-2026-0001",
    detailedName: "example-package",
    version: "1.1.0",
    vendorSeverity: "HIGH",
    severity: "LOW",
    vulnerableAsset: { id: "synthetic-asset" },
  };
  const report = { data: { vulnerabilityFindings: { nodes: [wiz] } } };
  await ingest("wiz", report);
  await ingest("snyk", snykJson());
  await ingest("endor", { list: { objects: [native] } });
  const stored = await read();
  expect(stored).toHaveLength(3);
  const endor = (rows: typeof stored) =>
    rows.find((r) => r.provider === "endor")!;
  const others = (rows: typeof stored) =>
    rows.filter((r) => r.provider !== "endor");
  const original = endor(stored);
  expect(original).toMatchObject({
    sourceFindingId: native.uuid,
    sourceKey,
    version: 1,
    evidence: {
      advisory_ids: ["CVE-2099-0001", "GHSA-2222-3333-4444"],
      code_revision: sha,
      source_data: native,
    },
  });
  expect(stored.find((r) => r.provider === "wiz")).toMatchObject({
    sourceFindingId: native.uuid,
    sourceKey,
    version: 1,
    evidence: {
      severity: "high",
      packages: [{ name: wiz.detailedName, installed_version: wiz.version }],
      advisory_ids: [wiz.name],
      source_data: wiz,
    },
  });
  expect(stored.find((r) => r.provider === "snyk")).toMatchObject({
    sourceKey,
    version: 1,
    evidence: { advisory_ids: ["SNYK-EXAMPLE-1", "CVE-2099-0001"] },
  });
  const sarif = endorSarif();
  const run = sarif.runs[0]!;
  const claim = { repositoryUri: repositoryUrl + "-other" };
  Object.assign(run, { versionControlProvenance: [claim] });
  await expect(ingest("endor", sarif)).rejects.toThrow("does not match");
  expect((await ingest("wiz", report)).unchanged).toBe(1);
  expect(await read()).toEqual(stored);
  claim.repositoryUri = repositoryUrl;
  expect((await ingest("endor", sarif)).updated).toBe(1);
  const replaced = await read();
  expect(others(replaced)).toEqual(others(stored));
  expect(endor(replaced)).toMatchObject({
    sourceFindingId: native.uuid,
    id: original.id,
    createdAt: original.createdAt,
    version: 2,
    assessment: { state: "not_assessed" },
    evidence: {
      severity: "unknown",
      code_revision: null,
      advisory_ids: [],
      packages: [],
      source_data: { result: run.results[0], rule: run.tool.driver.rules[0] },
    },
  });
  expect(endor(replaced).evidence.source_data).not.toHaveProperty("spec");
  await ingest("endor", native);
  const restored = await read();
  expect(restored).toHaveLength(3);
  expect(others(restored)).toEqual(others(stored));
  expect(endor(restored)).toMatchObject({
    id: original.id,
    version: 3,
    evidence: original.evidence,
  });
});

const sarifCases = [
  ["endor", endorSarif],
  ["semgrep", semgrepSarif],
  ["snyk", snykSarif],
] as const;
test.each(sarifCases)(
  "%s distinguishes empty SARIF runs from failed scans and verifies their provenance",
  async (provider, fixture) => {
    const report = fixture();
    const first = report.runs[0]!;
    const { results: _results, ...missing } = first;
    const empty = { ...missing, results: [] };
    await using root = await scopedTemporaryDirectory(
      "scanner-import-contract-",
    );
    const path = join(root.path, "report.sarif");
    const read = async (runs: unknown) => {
      await writeFile(path, JSON.stringify({ ...report, runs }));
      const options =
        provider === "semgrep"
          ? { provider, sourceRepositoryUrl: repositoryUrl }
          : { provider };
      return readExternalFindings(path, options, "local");
    };
    expect((await read([])).findings).toMatchObject(emptySelection);
    expect((await read([empty])).findings).toMatchObject(emptySelection);
    expect((await read([first, empty])).findings.findings).toHaveLength(1);
    for (const invalid of [missing, { ...missing, results: null }]) {
      await expect(read([invalid])).rejects.toThrow("runs[0].results");
      await expect(read([first, invalid])).rejects.toThrow("runs[1].results");
    }
    if (provider === "endor") {
      const driver = { name: "endorctl", semanticVersion: "v1.2.3" };
      const run = { tool: { driver } };
      expect((await read([run])).findings).toMatchObject(emptySelection);
      await expect(read([first, run])).rejects.toThrow("runs[1].results");
      await expect(read([{ ...run, properties: {} }])).rejects.toThrow(
        "runs[0].results",
      );
    }
    await expect(read(null)).rejects.toThrow("must be an array");
    await expect(
      read([
        first,
        {
          ...missing,
          invocations: [
            {
              executionSuccessful: false,
              exitCodeDescription: "out of memory",
            },
          ],
        },
      ]),
    ).rejects.toThrow("out of memory");
    const here = { repositoryUri: repositoryUrl };
    await expect(
      read([{ ...empty, versionControlProvenance: here }]),
    ).rejects.toThrow("version control provenance must be an array");
    const url = "https://github.com/example/other";
    const foreign = {
      ...empty,
      versionControlProvenance: [{ repositoryUri: url }],
    };
    for (const runs of [
      [foreign],
      [{ ...first, versionControlProvenance: [here] }, foreign],
    ]) {
      const parsed = read(runs);
      if (provider === "semgrep")
        await expect(parsed).rejects.toThrow("does not match");
      else expect((await parsed).sourceRepositories).toContainEqual({ url });
    }
  },
);
