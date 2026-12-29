import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import modelscan from "../../../examples/modelscan/report.json";
import tenzai from "../../../examples/tenzai/findings.json";
import type { ExternalFindingsReader } from "../src/external-findings-read.js";
import { detectScannerProvider } from "../src/scanner-detection.js";
import { withScannerInput } from "../src/scanner-import.js";
import { expectLookupCancellation } from "./external-findings-local-helpers.js";
import { blackDuckBomReport } from "./support/blackduck-import-fixtures.js";
import {
  continuumDetail,
  continuumIssueExport,
} from "./support/continuum-import-fixtures.js";
import { endorFinding, endorSarif } from "./support/endor-import-fixtures.js";
import { githubDependabotAlert } from "./support/github-dependabot-fixtures.js";
import {
  importedAdvisory,
  importedAlert,
} from "./support/github-import-fixtures.js";
import { inspectorPackageFinding } from "./support/inspector-import-fixtures.js";
import { opengrepJson } from "./support/opengrep-import-fixtures.js";
import {
  semgrepJson,
  semgrepSarif,
} from "./support/semgrep-import-fixtures.js";
import {
  snykJson,
  snykPluginExport,
  snykSarif,
} from "./support/snyk-import-fixtures.js";
import { sonarCapture } from "./support/sonar-import-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { trivyReport } from "./support/trivy-import-fixtures.js";
import { veracodePolicyPage } from "./support/veracode-import-fixtures.js";

const repository = "https://github.com/example/project";
const emptyBomPage = blackDuckBomReport([]);
emptyBomPage._meta.href += "?offset=0&limit=250";
const reports = {
  armorcode: [
    { data: { findings: [{ id: 1, title: "Example", scanType: ["SAST"] }] } },
    { findings: [{ findingId: "AC-42", name: "Example", scanType: ["SAST"] }] },
    [{ finding_id: 42, findingName: "Example", scanType: ["SAST"] }],
    [{ source_finding_id: "AC-42", title: "Example", scanType: ["SAST"] }],
  ],
  blackduck: [blackDuckBomReport(), blackDuckBomReport([]), emptyBomPage],
  checkmarx: [{ scanID: "example", totalCount: 0, results: null }],
  continuum: [
    continuumDetail(),
    { items: [continuumDetail()] },
    continuumIssueExport(),
  ],
  crowdstrike: [{ fcs_version: "4.2.3", rule_detections: [] }],
  endor: [endorSarif(), { list: { objects: [endorFinding()] } }],
  github: [[importedAlert()], importedAdvisory(), [[githubDependabotAlert()]]],
  inspector: [{ findings: [inspectorPackageFinding()] }],
  modelscan: [modelscan],
  semgrep: [semgrepSarif()],
  snyk: [snykJson(), snykPluginExport(), snykSarif()],
  sonar: [sonarCapture(repository), sonarCapture(repository).pages],
  tenable: [
    {
      format: "tenable-one-code-repository/v1",
      asset: { asset_class: "CODE_REPOSITORY" },
      findings: [],
    },
  ],
  tenzai: [tenzai, { items: tenzai, page: 1, pages: 1, total: tenzai.length }],
  trivy: [trivyReport()],
  veracode: [
    veracodePolicyPage(),
    { ...veracodePolicyPage([]), _embedded: undefined },
  ],
  wiz: [{ data: { vulnerabilityFindings: { nodes: [] } } }],
} satisfies Record<Exclude<ExternalFindingsReader, "opengrep">, unknown[]>;

test("scanner selection uses report content even for gzip with a misleading filename", async () => {
  await using root = await scopedTemporaryDirectory("scanner-detection-");
  const report = join(root.path, "wiz.csv");
  for (const [provider, samples] of Object.entries(reports)) {
    for (const sample of samples) {
      await writeFile(report, gzipSync(JSON.stringify(sample)));
      expect<string>(await detectScannerProvider(report)).toBe(provider);
    }
  }
});

test("XML, CSV and JSONL use the same reader names as their JSON equivalents", async () => {
  await using root = await scopedTemporaryDirectory("scanner-detection-");
  const report = join(root.path, "export");
  await writeFile(
    report,
    '\uFEFF<?xml version="1.0"?><CxXMLResults ProjectId="1" ScanId="2"></CxXMLResults>',
    "utf16le",
  );
  expect(await detectScannerProvider(report)).toBe("checkmarx");
  await writeFile(
    report,
    "ID,Name,DetailedName,AssetID,WizURL,CloudPlatform,CloudProviderURL\n",
  );
  expect(await detectScannerProvider(report)).toBe("wiz");
  await writeFile(
    report,
    [importedAlert(), importedAdvisory()]
      .map((row) => JSON.stringify(row))
      .join("\n"),
  );
  expect(await detectScannerProvider(report)).toBe("github");
});

test("scanner selection reads UTF-16 JSON, JSONL and CSV", async () => {
  await using root = await scopedTemporaryDirectory("scanner-detection-");
  const report = join(root.path, "report");
  const jsonl = [importedAlert(), importedAdvisory()]
    .map((row) => JSON.stringify(row))
    .join("\r\n");
  for (const [provider, contents] of [
    ["trivy", JSON.stringify(trivyReport())],
    ["github", jsonl],
    [
      "wiz",
      "ID,Name,DetailedName,AssetID,WizURL,CloudPlatform,CloudProviderURL\r\n",
    ],
  ] as const) {
    const bytes = Buffer.from("\uFEFF" + contents, "utf16le");
    await writeFile(report, bytes);
    expect(await detectScannerProvider(report)).toBe(provider);
    await writeFile(report, bytes.swap16());
    expect(await detectScannerProvider(report)).toBe(provider);
  }
});

test("Checkmarx detection uses the XML root after comments and processing instructions", async () => {
  await using root = await scopedTemporaryDirectory("scanner-detection-");
  const report = join(root.path, "export.xml");
  const prolog = `<?xml version="1.0"?>
<?xml-stylesheet type="text/xsl" href="report.xsl"?>
<!-- <CxXMLResults ProjectId="1" ScanId="2"/> -->`;
  await writeFile(report, prolog + '<CxXMLResults ProjectId="1" ScanId="2"/>');
  expect(await detectScannerProvider(report)).toBe("checkmarx");
  await writeFile(report, prolog + "<other/>");
  await expect(detectScannerProvider(report)).rejects.toThrow("--provider");
});

test("ambiguous, mixed and unknown reports ask for a reader before any import", async () => {
  await using root = await scopedTemporaryDirectory("scanner-detection-");
  const report = join(root.path, "semgrep.json");
  for (const sample of [opengrepJson(), semgrepJson()]) {
    await writeFile(report, JSON.stringify(sample));
    await expect(detectScannerProvider(report)).rejects.toThrow(
      /semgrep, opengrep.*--provider/,
    );
  }
  for (const sample of [
    { version: "2.1.0", runs: [...snykSarif().runs, ...endorSarif().runs] },
    [importedAlert(), endorFinding()],
    { findings: [] },
    {
      page: { total_elements: 0 },
      _links: { application: { href: "https://example.com/app" } },
    },
    { provider: "snyk", results: [] },
    [],
    {},
  ]) {
    await writeFile(report, JSON.stringify(sample));
    await expect(detectScannerProvider(report)).rejects.toThrow("--provider");
  }
  await expect(
    detectScannerProvider(join(root.path, "missing"), AbortSignal.abort()),
  ).rejects.toThrow(/abort/i);
});

test("cancelling automatic detection stops waiting for the scanner snapshot", async () => {
  await using root = await scopedTemporaryDirectory("scanner-detection-");
  const path = join(root.path, "report.json");
  await writeFile(path, JSON.stringify(snykJson()));
  const controller = new AbortController();
  const { signal } = controller;
  await expectLookupCancellation("readFile", path, controller, () =>
    withScannerInput(path, () => detectScannerProvider(path, signal), signal),
  );
});
