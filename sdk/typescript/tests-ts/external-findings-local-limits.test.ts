import { expect, mock, spyOn, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
  snapshotNormalizedFindings,
  type ExternalFindings,
} from "../src/external-findings.js";
import { prepareNormalizedExternalPublication } from "../src/external-findings-publish.js";
import { readExternalFindings } from "../src/external-findings-read.js";
import {
  validateExternalEvidence,
  validateExternalEvidenceJson,
} from "../src/external-import-contract.js";
import type {
  ExternalFindingEvidence,
  Provider,
} from "../src/external-import-models.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { localReportFixture } from "./external-findings-local-helpers.js";
import { endorFinding, endorSarif } from "./support/endor-import-fixtures.js";
import {
  importedAdvisory,
  importedAlert,
} from "./support/github-import-fixtures.js";
import {
  semgrepJson,
  semgrepSarif,
} from "./support/semgrep-import-fixtures.js";
import {
  snykJson,
  snykPluginExport,
  snykSarif,
} from "./support/snyk-import-fixtures.js";
import { trivyReport } from "./support/trivy-import-fixtures.js";
import { csvReport, csvRow } from "./support/wiz-csv-fixture.js";

const repositoryUrl = "https://github.com/example/project";
const retainedEvidence = `begin-${"x".repeat(300 * 1024)}-end`;

function jsonWithEvidence(input: unknown, record: object): string {
  Object.assign(record, { retainedEvidence });
  return JSON.stringify(input);
}

function normalized() {
  return {
    source_finding_id: "synthetic-finding",
    evidence: { title: "Synthetic finding", severity: "high" as const },
  };
}

function retained<T>(make: () => T, select: (value: T) => object) {
  return () => {
    const report = make();
    return jsonWithEvidence(report, select(report));
  };
}
function firstResult(sarif: { runs: { results: object[] }[] }) {
  return sarif.runs[0]!.results[0]!;
}
const formats: [string, Provider, () => string][] = [
  [
    "Semgrep JSON",
    "semgrep",
    retained(semgrepJson, (v) => v.results[0]!.extra.metadata),
  ],
  ["Semgrep SARIF", "semgrep", retained(semgrepSarif, firstResult)],
  ["Snyk JSON", "snyk", retained(snykJson, (v) => v.vulnerabilities[0]!)],
  [
    "Snyk plugin export",
    "snyk",
    retained(snykPluginExport, (v) => v.findings[0]!),
  ],
  ["Snyk SARIF", "snyk", retained(snykSarif, firstResult)],
  ["Endor JSON", "endor", retained(endorFinding, (v) => v)],
  ["Endor SARIF", "endor", retained(endorSarif, firstResult)],
  ["GitHub code scanning", "github", retained(importedAlert, (v) => v.alert)],
  [
    "GitHub repository advisory",
    "github",
    retained(importedAdvisory, (v) => v.advisory),
  ],
  [
    "Wiz package JSON",
    "wiz",
    () => {
      const input = {
        id: "synthetic-finding",
        name: "CVE-2099-0001",
        detailedName: "example-package",
        severity: "HIGH",
        vulnerableAsset: { id: "synthetic-asset" },
      };
      return jsonWithEvidence(input, input);
    },
  ],
  [
    "Wiz SAST JSON",
    "wiz",
    () => {
      const finding = {
        id: "synthetic-finding",
        name: "Synthetic finding",
        severity: "HIGH",
        repository: {
          id: "synthetic-repository",
          name: "example/project",
          url: repositoryUrl,
        },
      };
      return jsonWithEvidence({ sastFindings: { nodes: [finding] } }, finding);
    },
  ],
  ["Wiz CSV", "wiz", () => csvReport([{ ...csvRow, retainedEvidence }])],
];

test.each(formats)(
  "%s retains large evidence locally and excludes it from Cloud",
  async (_name, provider, contents) => {
    await using temp = await scopedTemporaryDirectory("scanner-limits-");
    const file = join(temp.path, "report");
    await writeFile(file, contents());
    const options = { provider, sourceRepositoryUrl: repositoryUrl };
    const cloud = await readExternalFindings(file, options);
    expect(cloud.findings.findings).toEqual([]);
    expect(cloud.findings.excluded).toHaveLength(1);
    expect(cloud.findings.excluded[0]!.reason).toContain("256 KiB");

    const local = await readExternalFindings(file, options, "local");
    expect(local.findings.excluded).toEqual([]);
    expect(local.findings.findings).toHaveLength(1);
    expect(
      JSON.stringify(local.findings.findings[0]!.evidence.source_data),
    ).toContain(retainedEvidence);
  },
);

let nested: Record<string, unknown> = { leaf: "retained" };
for (let index = 0; index < 24; index++) nested = { child: nested };

const identity = "x".repeat(513);
const evidenceLimits: [string, Partial<ExternalFindingEvidence>, string][] = [
  [
    "raw evidence size",
    { source_data: { raw: "x".repeat(256 * 1024) } },
    "256 KiB",
  ],
  ["UTF-8 field bytes", { title: "é".repeat(257) }, "512"],
  ["description length", { description: "x".repeat(65537) }, "65536"],
  [
    "nested detail length",
    {
      details: {
        kind: "sast",
        repository: { url: repositoryUrl },
        code: { snippet: "x".repeat(65537) },
      },
    },
    "65536",
  ],
  [
    "location count",
    {
      locations: Array.from({ length: 101 }, (_, index) => ({
        path: `src/file-${index}.ts`,
      })),
    },
    "100",
  ],
  ["JSON depth", { source_data: nested }, "depth limit of 20"],
  [identity, {}, "512"],
];

const fixture = (provider: Provider) =>
  localReportFixture(
    "report",
    { provider, sourceKey: "project" },
    { remote: repositoryUrl },
  );

test("SQLite retains oversize fields and identities that Cloud rejects before authentication", async () => {
  await using f = await fixture("wiz");
  const inputs = evidenceLimits.map(([id, fields]) => ({
    source_finding_id: id,
    evidence: { ...normalized().evidence, ...fields },
  }));
  await writeFile(
    f.file,
    inputs.map((item) => JSON.stringify(item)).join("\n"),
  );
  const prepared = await f.prepare();
  expect(prepared.preview.excluded).toEqual([]);
  expect((await prepared.import()).counts.created).toBe(inputs.length);
  const records = await f.read();
  const options = {
    provider: "wiz" as const,
    sourceKey: f.sourceKey,
    repository: f.repository,
  };
  const { findings: cloud } = await readExternalFindings(f.file, options);
  expect(cloud.findings).toEqual([]);
  expect(cloud.excluded.map((row) => row.source_finding_id)).toEqual(
    inputs.map((row) => row.source_finding_id),
  );
  const credentials = mock(async () => {
    throw new Error("Unexpected credential access");
  });
  for (const [index, row] of inputs.entries()) {
    const limit = evidenceLimits[index]![2];
    expect(cloud.excluded[index]!.reason).toContain(limit);
    expect(
      records.find((item) => item.sourceFindingId === row.source_finding_id)
        ?.evidence,
    ).toMatchObject(row.evidence);
    await expect(
      prepareNormalizedExternalPublication(
        { read: 1, findings: [row], excluded: [] },
        options,
        { environment: f.environment, credentials },
      ),
    ).rejects.toThrow(limit);
  }
  expect(credentials).not.toHaveBeenCalled();
});

test("Endor’s native identity can exceed the 512 byte Cloud limit locally", async () => {
  await using f = await fixture("endor");
  await f.writeJson({ ...endorFinding(), uuid: identity });
  expect((await f.prepare()).preview.findings).toMatchObject([
    { source_finding_id: identity },
  ]);
  const { findings: cloud } = await readExternalFindings(f.file, {
    provider: "endor",
  });
  expect(cloud.excluded[0]!.reason).toContain("512");
});

test("Cloud counts boxed numbers, getters and toJSON at their exported Python wire sizes", () => {
  const limit = 256 * 1024;
  const input = {
    scores: [
      new Number(1e-7),
      { hidden: 1e-7, toJSON: () => 0.00001 },
      { toJSON: () => Object.assign(new Number(1), { valueOf: () => 1e-7 }) },
    ],
    metrics: new (class {
      score = Object.assign(new Number(1), { toJSON: () => 1e-7 });
    })(),
    get direct() {
      return Object.assign(new Number(1), { toJSON: () => 1e-7 });
    },
  };
  const bytes =
    '{"scores":[1e-07,1e-05,1e-07],"metrics":{"score":1e-07},"direct":1e-07}'
      .length;
  expect(validateExternalEvidenceJson(input, "cloud", limit - bytes)).toBe(
    limit,
  );
  expect(() =>
    validateExternalEvidenceJson(input, "cloud", limit - bytes + 1),
  ).toThrow("256 KiB");
});

test("local reports and findings need only fit in separate JSON strings", () => {
  const padding = "x".repeat(3_000);
  const observations: string[] = [];
  const report = {
    toJSON(key: string) {
      observations.push(key);
      return {
        padding,
        toJSON() {
          throw new Error("Report was serialized twice");
        },
      };
    },
  };
  const input: ExternalFindings = {
    report,
    get findings() {
      observations.push("findings");
      return [
        {
          ...normalized(),
          evidence: { ...normalized().evidence, source_data: { padding } },
        },
      ];
    },
    read: 1,
    excluded: [],
  };
  const stringify = JSON.stringify;
  // Exercise the string boundary in CI without allocating hundreds of MiB.
  using _bounded = spyOn(JSON, "stringify").mockImplementation((...args) => {
    const json: string = Reflect.apply(stringify, JSON, args);
    if (json?.length > 4_000) throw new RangeError("Invalid string length");
    return json;
  });
  const snapshot = snapshotNormalizedFindings(input);
  expect(snapshot.report).toEqual({ padding });
  expect(snapshot.findings[0]!.evidence.source_data).toEqual({ padding });
  expect(observations).toEqual(["report", "findings"]);
});

function runInNode(entrypoint: string, script: string, heapMiB = 64) {
  const sdk = join(import.meta.dir, "..");
  const source = execFileSync(
    process.execPath,
    [
      "build",
      join(sdk, "src", entrypoint + ".ts"),
      "--target=node",
      "--format=cjs",
      "--packages=external",
    ],
    { encoding: "utf8" },
  );
  return execFileSync(
    "node",
    [`--max-old-space-size=${heapMiB}`, "--input-type=commonjs"],
    {
      input: `${source}\n{${script}}`,
      cwd: sdk,
      encoding: "utf8",
    },
  );
}

test("Trivy releases each manifest's package index before reading the next", () => {
  const result = runInNode(
    "trivy-findings",
    `
    const report = ${JSON.stringify(trivyReport())};
    const [manifest] = report.Results;
    const Packages = Array.from({length: 2000}, (_, i) => ({
      ID: "pkg@" + i, Name: "pkg", Version: String(i),
    }));
    Packages.push(manifest.Packages[0]);
    report.Results = Array.from({length: 120}, (_, i) => ({
      ...manifest, Target: "apps/" + i + "/package-lock.json", Packages,
    }));
    const {findings, excluded} = module.exports.normalizeTrivyFindings(report, "local", ".");
    process.stdout.write(JSON.stringify([
      findings.length, excluded.length, findings.every(row => row.evidence.locations[0].line === 12),
    ]));
    `,
  );
  expect(JSON.parse(result)).toEqual([120, 0, true]);
});

test("Cloud excludes an oversized Trivy package shared by 200 advisories in a 64 MiB Node heap", () => {
  const result = runInNode(
    "trivy-findings",
    `
    const report = ${JSON.stringify(trivyReport())};
    const result = report.Results[0];
    result.Packages[0].Locations = Array.from({length: 8192}, (_, i) => ({StartLine: i + 1, EndLine: i + 3}));
    result.Vulnerabilities = Array.from({length: 200}, (_, i) => ({
      ...result.Vulnerabilities[0], VulnerabilityID: "CVE-2099-" + (1000 + i),
    }));
    const {findings, excluded} = module.exports.normalizeTrivyFindings(report, "cloud", ".");
    process.stdout.write(JSON.stringify([
      findings.length, excluded.length, new Set(excluded.map(item => item.source_finding_id)).size,
      excluded.every((item, i) => item.position === i + 1 && item.reason.includes("256 KiB")),
    ]));
    `,
  );
  expect(JSON.parse(result)).toEqual([0, 200, 200, true]);
});

test("Trivy retains shared matches locally and rejects oversized evidence after a JSON round trip", async () => {
  await using temp = await scopedTemporaryDirectory("trivy-replay-");
  const path = JSON.stringify(join(temp.path, "finding.json"));
  const trivy = runInNode(
    "trivy-findings",
    `
    const report = ${JSON.stringify(trivyReport())};
    const result = report.Results[0];
    result.Packages[0].Locations = Array.from({length: 1024}, (_, i) => ({StartLine: i + 1}));
    result.Vulnerabilities = Array.from({length: 512}, () => structuredClone(result.Vulnerabilities[0]));
    const output = module.exports.normalizeTrivyFindings(report, "local", ".");
    const [finding] = output.findings;
    const positions = output.report.trivySourceIds.filter(id => id === finding.source_finding_id);
    // Distinct fingerprints must retain the native matches without expanding
    // the shared package inventory into 512 copies before checking Cloud limits.
    result.Vulnerabilities.forEach((row, i) => { row.Fingerprint = "sha256:" + i.toString(16).padStart(64, "0"); });
    const cloud = module.exports.normalizeTrivyFindings(report, "cloud", ".");
    const local = module.exports.normalizeTrivyFindings(report, "local", ".");
    const [group] = local.findings;
    require("node:fs").writeFileSync(${path}, JSON.stringify(group));
    process.stdout.write(JSON.stringify({
      repeated: [output.read, output.findings.length, positions.length, finding.evidence.locations.length],
      cloud: [cloud.findings.length, cloud.excluded.length, cloud.excluded.every(row => row.reason.includes("256 KiB"))],
      local: [local.findings.length, group.evidence.locations.length, group.evidence.source_data.additional_matches.length],
    }));
  `,
  );
  expect(JSON.parse(trivy)).toEqual({
    repeated: [512, 1, 512, 1024],
    cloud: [0, 512, true],
    local: [1, 1024, 511],
  });

  const replay = runInNode(
    "stored-finding-projection",
    `
    const {source_finding_id: sourceFindingId, evidence} = JSON.parse(require("node:fs").readFileSync(${path}, "utf8"));
    const row = {provider: "trivy", sourceFindingId, evidence};
    const projected = module.exports.projectStoredFinding(row, []);
    process.stdout.write(JSON.stringify(projected));
    `,
    128,
  );
  expect(JSON.parse(replay)).toMatchObject({
    findings: [],
    excluded: [{ reason: expect.stringContaining("256 KiB") }],
  });
});

test("local numeric evidence and GitHub batches fit in a 64 MiB Node heap", () => {
  const direct = runInNode(
    "external-import-contract",
    `
    const samples = Array.from({length: 400_000}, (_, index) => index % 10);
    const input = {title: "Samples", severity: "low", source_data: {samples}};
    const result = module.exports.validateExternalEvidence(input, "local");
    process.stdout.write(String(result.source_data.samples.length));
  `,
  );
  expect(direct).toBe("400000");

  for (const kind of ["alert", "advisory"] as const) {
    const alert = kind === "alert";
    const record = alert ? importedAlert() : importedAdvisory();
    const reader = alert
      ? "normalizeGitHubCodeScanningAlerts"
      : "normalizeGitHubAdvisories";
    const samples = alert
      ? "Array(650_000).fill(1)"
      : "Buffer.alloc(512 * 1024)";
    const retained = runInNode(
      "github-findings",
      `
      const record = ${JSON.stringify(record)};
      const samples = ${samples};
      const score = Object.assign(new Number(7), {toJSON: () => 9});
      record.${kind}.samples = samples;
      record.${kind}.score = score;
      if (Array.isArray(samples)) samples[samples.length - 1] = score;
      const result = module.exports.${reader}([record], "local");
      const row = result.findings[0].evidence.source_data.${kind};
      const values = Array.isArray(row.samples) ? row.samples : row.samples.data;
      process.stdout.write(JSON.stringify([values.length, values.at(-1), row.score]));
    `,
    );
    expect(JSON.parse(retained)).toEqual(
      alert ? [650_000, 9, 9] : [524_288, 0, 9],
    );
  }
});

test("local evidence validation keeps structure, paths, links and numeric integrity", () => {
  const circular: Record<string, unknown> = {};
  circular["self"] = circular;
  expect(() =>
    validateExternalEvidence(
      { ...normalized().evidence, source_data: circular },
      "local",
    ),
  ).toThrow();
  const invalid: [unknown, string][] = [
    [{ ...normalized().evidence, severity: "not-a-severity" }, "severity"],
    [
      { ...normalized().evidence, locations: [{ path: "../outside.ts" }] },
      "repository-relative",
    ],
    [
      { ...normalized().evidence, url: "https://user@example.test/finding" },
      "without credentials",
    ],
    [{ ...normalized().evidence, source_data: { value: Infinity } }, "finite"],
    [
      {
        ...normalized().evidence,
        source_data: { value: Number.MAX_SAFE_INTEGER + 1 },
      },
      "safe integer",
    ],
  ];
  for (const [evidence, message] of invalid)
    expect(() => validateExternalEvidence(evidence, "local")).toThrow(message);
});

test("large evidence still requires unique identities and a matching repository", async () => {
  await using f = await fixture("wiz");
  const input = {
    ...normalized(),
    evidence: { ...normalized().evidence, source_data: { retainedEvidence } },
  };
  await f.writeJson([input, input]);
  await expect(f.prepare()).rejects.toThrow("Duplicate source");
  await f.writeJson({
    ...input,
    evidence: {
      ...input.evidence,
      details: { kind: "sast", repository: { url: repositoryUrl + "-other" } },
    },
  });
  await expect(f.prepare()).rejects.toThrow("does not match");
  expect(await f.read()).toEqual([]);
});
