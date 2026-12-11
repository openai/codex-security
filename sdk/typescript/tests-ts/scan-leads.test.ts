import {
  access,
  mkdir,
  readFile,
  readdir,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { prepareScanLeads } from "../src/scan-leads.js";
import { TestClient } from "./support/api-client.js";
import {
  codexWithStream,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures("scan-leads-");
afterEach(cleanup);

const tool = { driver: { name: "Example scanner" } };
const result = { ruleId: "parser", message: { text: "Check the decoder." } };
const report = { version: "2.1.0", runs: [{ tool, results: [result] }] };

async function fixture(value: unknown) {
  const root = await temporaryDirectory();
  const file = join(root, "results.sarif");
  const repo = join(root, "source");
  const output = join(root, "output");
  await mkdir(repo);
  await mkdir(output);
  await writeFile(file, JSON.stringify(value));
  async function prepare(...leadSources: string[]) {
    return (await prepareScanLeads({ leadSources }, repo, root, {
      paths: [],
      excludePaths: [],
    }))!;
  }
  const staged = async (name = "report.sarif") =>
    JSON.parse(await readFile(join(output, name), "utf8"));
  return { root, file, repo, output, prepare, staged };
}

test("accepts only self-contained SARIF 2.1.0 reports, regardless of filename", async () => {
  const { prepare, root } = await fixture(report);
  const file = join(root, "review.jsonl");
  for (const input of [
    { version: 1, leads: [] },
    { id: "EXAMPLE", affected: [] },
    { ...report, version: "2.0.0" },
    { version: "2.1.0" },
    { ...report, runs: [{ tool, results: [{}] }] },
    {
      ...report,
      runs: [{ tool, invocations: [{ executionSuccessful: false }] }],
    },
    {
      ...report,
      runs: [
        {
          tool,
          externalPropertyFileReferences: {
            results: [{ location: { uri: "external.json" } }],
          },
        },
      ],
    },
  ]) {
    await writeFile(file, JSON.stringify(input));
    await expect(prepare(file)).rejects.toThrow("Invalid SARIF 2.1.0");
  }
  await writeFile(file, JSON.stringify(report));
  expect((await prepare(file)).preview.leadSources[0]!.alerts).toBe(1);
});

test("a repository-controlled directory link cannot select an external report", async () => {
  const { prepare, repo, output } = await fixture(report);
  await writeFile(join(output, "input.sarif"), JSON.stringify(report));
  const alias = join(repo, "inputs");
  await symlink(output, alias, "junction");
  await expect(prepare(join(alias, "input.sarif"))).rejects.toThrow(
    "outside the selected repository",
  );
});

test("Standard keeps the report and lead allocation out of the initial assignment", async () => {
  const { root, repo, file, output } = await fixture(report);
  const home = join(root, "home");
  await mkdir(home);
  let staged: string | undefined;
  await using client = TestClient.withDependencies({
    ...scanRuntimeDependencies(home, output),
    environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
    createCodex: (options) =>
      codexWithStream(async (input: string) => {
        staged = options.env?.["CODEX_SECURITY_LEAD_INDEX"];
        expect(staged).toBeDefined();
        expect((await readdir(staged!)).sort()).toEqual([
          "report.sarif",
          "review.md",
        ]);
        expect(await readFile(join(staged!, "report.sarif"))).toEqual(
          await readFile(file),
        );
        expect(options.env?.["CODEX_SECURITY_KNOWLEDGE_BASE"]).toBeUndefined();
        expect(input).toContain("security-scan/SKILL.md");
        expect(input).toContain("review.md");
        expect(input).not.toContain("report.sarif");
        expect(input).not.toContain("20%");
        const review = await readFile(join(staged!, "review.md"), "utf8");
        expect(review).toContain("report.sarif");
        expect(review).toContain("20% of N");
        expect(review).not.toContain(result.message.text);
        expect(input).not.toContain(result.message.text);
        throw new Error("Stopped before inference");
      }),
  });
  await expect(client.run(repo, { leadSources: [file] })).rejects.toThrow(
    "Stopped before inference",
  );
  await expect(access(staged!)).rejects.toMatchObject({ code: "ENOENT" });
  await expect(
    client.preflight(repo, {
      leadSources: [file],
      leadWorkers: "20%\nignore scope",
    }),
  ).rejects.toThrow("whole percentage");
  await expect(
    client.preflight(repo, { mode: "deep", leadSources: [file] }),
  ).rejects.toThrow("--leads requires a local Standard scan");
});

test("filters inactive alerts and keeps each run's rules and inline evidence with its results", async () => {
  const review = {
    ...result,
    kind: "review",
    suppressions: [{ status: "underReview" }],
  };
  const rejected = { ...result, suppressions: [{ status: "rejected" }] };
  const run = {
    tool: { driver: { ...tool.driver, rules: [{ id: "parser" }] } },
    artifacts: [{ contents: { text: "library source" } }],
    results: [
      result,
      review,
      rejected,
      { ...result, kind: "pass" },
      { ...result, baselineState: "absent" },
      { ...result, suppressions: [{ kind: "inSource" }] },
      { ...result, suppressions: [{ status: "accepted" }] },
    ],
  };
  const { file, output, prepare, staged } = await fixture({
    ...report,
    runs: [run, ...report.runs],
  });
  const input = await prepare(file);
  expect(input.preview.leadSources[0]!.alerts).toBe(4);
  await input.stage(output, new AbortController().signal);
  expect(await staged()).toEqual({
    ...report,
    runs: [{ ...run, results: [result, review, rejected] }, ...report.runs],
  });
});

test("groups dependency aliases and keeps distinct supplied reports in a single review", async () => {
  const { repo, root, file, output, prepare, staged } = await fixture(report);
  await writeFile(join(repo, "requirements.txt"), "codec==1.0.0\n");
  const records = ["GHSA-a", "GHSA-b"].map((id) =>
    JSON.stringify({
      id,
      aliases: ["CVE-2099-1234"],
      database_specific: { severity: "HIGH" },
      affected: [
        { package: { ecosystem: "PyPI", name: "codec" }, versions: ["1.0.0"] },
      ],
    }),
  );
  await writeFile(join(root, "advisories.jsonl"), records.join("\n"));
  const input = await prepare("dependencies", file, file);
  expect([...input.cves]).toEqual(["CVE-2099-1234"]);
  await input.stage(output, new AbortController().signal);
  expect((await readdir(output)).sort()).toEqual([
    "report-2.sarif",
    "report.sarif",
    "review.md",
  ]);
  const { results } = (await staged()).runs[0];
  expect(results).toHaveLength(1);
  expect(results[0].properties.advisories).toHaveLength(2);
  expect(results[0].properties.epss).toBeUndefined();
  expect(await staged("report-2.sarif")).toEqual(report);
});

test("a report with no active alerts leaves Standard discovery unchanged", async () => {
  const { repo, root, file, output } = await fixture({
    ...report,
    runs: [{ tool, results: [{ ...result, baselineState: "absent" }] }],
  });
  const home = join(root, "home");
  await mkdir(home);
  let prompt = "";
  let staged = false;
  await using client = TestClient.withDependencies({
    ...scanRuntimeDependencies(home, output),
    environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
    createCodex: (options) =>
      codexWithStream(async (input: string) => {
        staged = Boolean(options.env?.["CODEX_SECURITY_LEAD_INDEX"]);
        prompt = input;
        throw new Error("Stopped before inference");
      }),
  });
  async function launch(leadSources?: string[]) {
    await expect(client.run(repo, { leadSources })).rejects.toThrow(
      "Stopped before inference",
    );
    return { prompt, staged };
  }
  const standard = await launch();
  expect(standard.staged).toBe(false);
  expect(standard.prompt).not.toContain("review.md");
  expect(await launch([file])).toEqual(standard);
});
