import { access, writeFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { prepareLocalExternalImport } from "../src/external-findings-import.js";
import { prepareNormalizedLocalImport } from "../src/external-findings-local.js";
import {
  normalizeSemgrepFindings,
  normalizeSemgrepSarif,
  readSemgrepFindings,
} from "../src/semgrep-findings.js";
import {
  localReportFixture,
  withSarifRepositories,
} from "./external-findings-local-helpers.js";
import {
  semgrepJson,
  semgrepSarif,
} from "./support/semgrep-import-fixtures.js";
import { normalizeOpenGrepFindings } from "../src/opengrep-findings.js";
import {
  opengrepJson,
  opengrepTraceJson,
} from "./support/opengrep-import-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const repositoryUrl = "https://github.com/example/project";
const formats = ["JSON", "SARIF"] as const;
const sarifWithRepositories = (urls: string[]) =>
  withSarifRepositories(semgrepSarif(), urls);

const loginPlaceholder = "requires login";
function jsonPair(line: number) {
  const input = semgrepJson();
  const result = input.results[0]!;
  result.start.line = result.end.line = line;
  input.results.push({
    ...result,
    extra: { ...result.extra, fingerprint: loginPlaceholder },
  });
  return input;
}

function sarifPair(line: number) {
  const input = semgrepSarif();
  const results = input.runs[0]!.results;
  const result = results[0]!;
  const region = result.locations[0]!.physicalLocation.region;
  region.startLine = region.endLine = line;
  result.message.text = "Edited finding";
  results.push({
    ...result,
    fingerprints: { "matchBasedId/v1": loginPlaceholder },
  });
  return input;
}

test("a marked Platform report accepts the Semgrep and OpenGrep readers' ordinary findings", async () => {
  await using fixture = await localReportFixture(
    "report.json",
    {
      provider: "semgrep",
      sourceKey: "example/topic",
    },
    { remote: repositoryUrl },
  );
  const options = { sourceRepositoryUrl: repositoryUrl };
  for (const ordinary of [
    normalizeSemgrepFindings(semgrepJson(), options, "local"),
    normalizeSemgrepFindings(semgrepSarif(), options, "local"),
    normalizeOpenGrepFindings(opengrepJson(), options, "local"),
    normalizeOpenGrepFindings(opengrepTraceJson(), options, "local"),
  ]) {
    expect(ordinary.findings.length).toBeGreaterThan(0);
    const input = {
      ...ordinary,
      ...options,
      sourceFormat: "semgrep-platform-findings/v2",
      semgrepPlatformScope: {
        deployment: "example",
        projectId: "14",
        ref: "refs/heads/topic",
        product: "sast",
      },
    };
    expect((await fixture.prepareNormalized(input)).preview.findings).toEqual(
      ordinary.findings,
    );
  }
});

test("Semgrep file reader rejects malformed SARIF repository provenance", async () => {
  await using directory = await scopedTemporaryDirectory("semgrep-reader-");
  const file = join(directory.path, "semgrep.sarif");
  const input = sarifWithRepositories(['http://""?\nX']);
  await writeFile(file, JSON.stringify(input));
  await expect(
    readSemgrepFindings(file, { sourceRepositoryUrl: repositoryUrl }),
  ).rejects.toThrow(
    "SARIF source repository does not match the declared source repository URL.",
  );
});

const checkout = (url = repositoryUrl) =>
  localReportFixture(
    "semgrep.json",
    { provider: "semgrep", sourceKey: "project", sourceRepositoryUrl: url },
    { remote: url },
  );

test("JSON and SARIF update the same occurrences until one without a fingerprint moves", async () => {
  await using f = await checkout();
  const stable =
    "semgrep:100bac96b3041ed3ef5c1b45291e7c123ab8ef615eed54af962d675f6194dd76";
  async function save(input: unknown) {
    await f.writeJson(input);
    return (await (await f.prepare()).import()).counts;
  }
  expect((await save(jsonPair(3))).created).toBe(2);
  expect((await save(sarifPair(3))).updated).toBe(2);
  const sarif = sarifPair(9);
  expect(await save(sarif)).toEqual({ created: 1, updated: 1, unchanged: 0 });
  const records = await f.read();
  const first = records.find((r) => r.version === 2)!;
  expect(first.evidence.locations).toEqual([
    { path: "src/example.ts", line: 3 },
  ]);
  const changed = records.find((r) => r.sourceFindingId === stable)!;
  expect(changed).toMatchObject({
    version: 3,
    assessment: { state: "not_assessed" },
    evidence: {
      description: "Edited finding",
      locations: [{ line: 9 }],
      severity: "high",
      details: { source_status: "suppressed" },
    },
  });
  expect(changed.evidence.source_data?.["result"]).toEqual(
    sarif.runs[0]!.results[0],
  );
  const json = jsonPair(9);
  expect((await save(json)).updated).toBe(2);
  const rows = await f.read();
  expect(rows).toHaveLength(3);
  expect(rows.find((r) => r.id === first.id)).toEqual(first);
  const moved = rows.find((r) => r.sourceFindingId === stable)!;
  expect(moved).toMatchObject({
    version: 4,
    evidence: {
      locations: [{ line: 9 }],
      severity: "critical",
      details: { source_status: "ignored" },
    },
  });
  expect(moved.evidence.source_data?.["result"]).toEqual(json.results[0]);
});

test("sparse Semgrep reports keep empty messages and only retain outside paths in the native record", () => {
  const json = semgrepJson();
  const result = json.results[0]!;
  result.path = "../outside.ts";
  result.extra.severity = "EXPERIMENT";
  result.extra.lines = loginPlaceholder;
  result.extra.message = "";
  const sarif = semgrepSarif();
  const run = sarif.runs[0]!;
  const finding = run.results[0]!;
  finding.locations[0]!.physicalLocation.artifactLocation.uri = "../outside.ts";
  run.tool.driver.rules[0]!.defaultConfiguration.level = "none";
  finding.message.text = "";
  for (const [input, raw] of [
    [json, result],
    [sarif, finding],
  ] as const) {
    const normalized = normalizeSemgrepFindings(
      input,
      { sourceRepositoryUrl: repositoryUrl },
      "local",
    );
    expect(normalized.findings[0]?.evidence).toMatchObject({
      description: null,
      severity: "unknown",
      locations: [],
      code_revision: null,
      details: { code: { end_line: null, snippet: null } },
      source_data: { result: raw },
    });
  }
});

test.each(formats)(
  "empty Semgrep %s still validates its source against the checkout",
  async (format) => {
    await using fixture = await checkout();
    const input = format === "JSON" ? semgrepJson() : semgrepSarif();
    await fixture.writeJson(
      "runs" in input
        ? { ...input, runs: [{ ...input.runs[0], results: [] }] }
        : { ...input, results: [] },
    );
    await expect(
      fixture.prepare({ sourceRepositoryUrl: repositoryUrl + "-other" }),
    ).rejects.toThrow("does not match");
    const empty = await fixture.prepare({ sourceRepositoryUrl: repositoryUrl });
    expect((await empty.import()).counts).toEqual({
      created: 0,
      updated: 0,
      unchanged: 0,
    });
    await expect(access(fixture.stateDirectory)).rejects.toThrow();
    expect(await fixture.read()).toEqual([]);
  },
);

test("an Azure SSH preview preserves Unicode names and literal .git over HTTPS", async () => {
  const source = "https://dev.azure.com/example/Café/_git/repo";
  const url = new URL(source).href;
  await using fixture = await checkout(source);
  const setRemote = (remote: string) =>
    fixture.git("remote", "set-url", "origin", remote);
  setRemote("git@ssh.dev.azure.com:v3/example/Café/repo");
  await fixture.writeJson(semgrepJson());
  const preview = await fixture.prepare();
  expect(preview.matchesRepositoryRemote).toBe(true);

  setRemote(url + ".git");
  await expect(preview.import()).rejects.toThrow("does not match");
  expect(await fixture.read()).toEqual([]);
  setRemote(url);
  expect((await (await fixture.prepare()).import()).counts.created).toBe(1);
});

test.each([
  ["repo", "repo.git"],
  ["repo.git", "repo"],
] as const)(
  "checks the declaration and retained SARIF provenance for Azure SSH repository %s",
  async (name, other) => {
    const base = "https://dev.azure.com/example/project/_git/";
    const ssh = "git@ssh.dev.azure.com:v3/example/project/";
    await using fixture = await localReportFixture("report.sarif", {
      provider: "semgrep",
      sourceKey: "project",
    });
    const options = { sourceRepositoryUrl: base + name };
    const wrong = { sourceRepositoryUrl: base + other };
    const normalize = (repo: string) =>
      normalizeSemgrepSarif(sarifWithRepositories([base + repo]), options);
    const { prepareNormalized: prepare } = fixture;
    const mapping = (repo: string) => ({
      sourceRepositories: [{ url: base + repo }],
    });
    const mismatch = "does not match";
    const exact = normalize(name);
    await fixture.writeJson(sarifWithRepositories([base + name]));
    expect((await fixture.prepare(options)).matchesRepositoryRemote).toBe(
      false,
    );
    await expect(fixture.prepare(wrong)).rejects.toThrow(mismatch);
    await expect(prepare(exact, wrong)).rejects.toThrow(mismatch);
    fixture.git("remote", "add", "origin", ssh + name);
    expect((await prepare(exact, options)).matchesRepositoryRemote).toBe(true);
    await expect(prepare(exact, wrong)).rejects.toThrow(mismatch);
    const conflict = normalize(other);
    await expect(prepare(conflict, options)).rejects.toThrow(mismatch);
    await expect(prepare(conflict)).rejects.toThrow(mismatch);
    const projected = normalize(other);
    delete projected.findings[0]!.evidence.details;
    await expect(prepare(projected, mapping(name))).rejects.toThrow(mismatch);
    const input = sarifWithRepositories([base + name]);
    await fixture.writeJson({
      ...input,
      runs: [{ ...input.runs[0], results: [] }],
    });
    await expect(fixture.prepare(wrong)).rejects.toThrow(mismatch);

    // A second remote cannot make two different declarations consistent.
    fixture.git("remote", "add", "second", ssh + other);
    await fixture.writeJson(input);
    await expect(fixture.prepare(wrong)).rejects.toThrow(mismatch);
    await expect(prepare(conflict, mapping(other))).rejects.toThrow(mismatch);
    const projection = "https://ssh.dev.azure.com:0443/v3/example/project/";
    const repository = conflict.findings[0]!.evidence.details!.repository!;
    repository.url = projection + name;
    await expect(prepare(conflict, mapping(other))).rejects.toThrow(mismatch);
    repository.url = projection + other;
    expect(
      (await prepare(conflict, mapping(other))).matchesRepositoryRemote,
    ).toBe(true);
  },
);

test("a private SARIF capture needs independent provenance for the second case-distinct reference", async () => {
  const sourceRepositoryUrl = "https://git.example.test/team/project";
  const original = "https://git.example.test/Team/Project";
  const input = sarifWithRepositories([sourceRepositoryUrl, original]);
  const options = {
    sourceRepositoryUrl,
    provider: "semgrep" as const,
    sourceKey: "project",
  };
  await using fixture = await localReportFixture("semgrep", options);
  const selected = { ...options, repository: fixture.repository };
  const trusted = {
    environment: fixture.environment,
    sourceRepositories: [{ url: original, platform: "github" as const }],
  };
  const file = () =>
    prepareLocalExternalImport(fixture.file, selected, trusted);
  const empty = { ...input, runs: [{ ...input.runs[0], results: [] }] };
  await fixture.writeJson(empty);
  await expect(fixture.prepare()).rejects.toThrow("does not match");
  await writeFile(fixture.file, gzipSync(JSON.stringify(input)));
  const saved = JSON.parse(
    JSON.stringify(normalizeSemgrepSarif(input, options)),
  );
  await expect(
    prepareNormalizedLocalImport(saved, selected, {
      environment: fixture.environment,
      sourceRepositories: [{ url: original }],
    }),
  ).rejects.toThrow("does not match");
  expect((await (await file()).import()).counts.created).toBe(1);
  fixture.git(
    "remote",
    "add",
    "origin",
    "git@git.example.test:Team/Project.git",
  );
  const direct = await prepareNormalizedLocalImport(saved, selected, trusted);
  expect(direct.preview.findings).toEqual(saved.findings);
  const [stored] = await fixture.read();
  expect(stored?.evidence).toMatchObject({
    details: { repository: { url: sourceRepositoryUrl } },
    source_data: {
      runContext: {
        versionControlProvenance: input.runs[0]!.versionControlProvenance,
      },
    },
  });
  await fixture.writeJson(
    sarifWithRepositories([sourceRepositoryUrl, original + "-other"]),
  );
  await expect(file()).rejects.toThrow("does not match");
  expect(await fixture.read()).toEqual([stored!]);
});

test("public GitHub SARIF references use case-insensitive aliases without a mapping", async () => {
  await using fixture = await checkout();
  const input = sarifWithRepositories([
    repositoryUrl,
    "https://github.com/Example/Project",
  ]);
  await fixture.writeJson(input);
  expect((await fixture.prepare()).preview.findings).toHaveLength(1);
});

test("Semgrep gzipped JSON uses the caller source URL without treating rule metadata as repository provenance", async () => {
  const sourceRepositoryUrl = "https://git.example.test/Team/Project";
  await using fixture = await localReportFixture(
    "semgrep-report",
    {
      provider: "semgrep",
      sourceKey: "example-project:main",
      sourceRepositoryUrl,
    },
    {
      remote: "git@git.example.test:Team/Project.git",
    },
  );
  const input = semgrepJson();
  const metadata = "https://rules.example.test/Other/Repository";
  Object.assign(input.results[0]!.extra.metadata, { source: metadata });
  await writeFile(fixture.file, gzipSync(JSON.stringify(input)));
  const prepared = await fixture.prepare();
  expect((await prepared.import()).counts.created).toBe(1);
  const stored = await fixture.read();
  expect(stored[0]!.evidence).toMatchObject({
    details: { repository: { url: sourceRepositoryUrl } },
    source_data: { result: input.results[0] },
  });
  await expect(
    fixture.prepare({
      sourceRepositoryUrl: "https://git.example.test/team/project",
    }),
  ).rejects.toThrow("does not match");
  expect(await fixture.read()).toEqual(stored);
});
