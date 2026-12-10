import { createHash } from "node:crypto";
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
import { readScanLeads } from "../src/scan-leads.js";
import { copyCredentialTestPlugin } from "./plugin-root.js";
import { TestClient } from "./support/api-client.js";
import {
  codexWithStream,
  preparedRuntime,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures("scan-leads-");
afterEach(cleanup);

const tool = { driver: { name: "Example scanner" } };
const result = { ruleId: "parser", message: { text: "Check the decoder." } };
const report = { version: "2.1.0", runs: [{ tool, results: [result] }] };
const location = (artifactLocation: object) => ({
  physicalLocation: { artifactLocation },
});

async function fixture(value: unknown) {
  const root = await temporaryDirectory();
  const file = join(root, "results.sarif");
  const repo = join(root, "source");
  const output = join(root, "output");
  await mkdir(repo);
  await mkdir(output);
  await writeFile(file, JSON.stringify(value));
  async function rows(name: string) {
    return (await readFile(join(output, name), "utf8"))
      .trimEnd()
      .split("\n")
      .map((row) => JSON.parse(row));
  }
  return { root, file, repo, output, rows };
}

test("keeps each OSV-Scanner result with its advisory, package and manifest", async () => {
  const rule = {
    id: "CVE-2099-1234",
    deprecatedIds: ["EXAMPLE-1"],
    help: { text: "Check `pkg.decode()` when a document spans two frames." },
    properties: { "security-severity": "8.5" },
  };
  const results = ["api", "cli"].map((name) => ({
    ruleId: rule.id,
    ruleIndex: 0,
    level: "warning",
    message: { text: "Package 'codec@1.0' is vulnerable to 'CVE-2099-1234'." },
    locations: [
      location({ uri: `file:///checkout/${name}/Cargo.lock`, index: -1 }),
    ],
  }));
  const { repo, file, output, rows } = await fixture({
    version: "2.1.0",
    runs: [
      { tool: { driver: { name: "osv-scanner", rules: [rule] } }, results },
    ],
  });
  const inputs = await readScanLeads({ sarif: file }, repo);
  expect(inputs.summary).toEqual({
    sha256: createHash("sha256")
      .update(await readFile(file))
      .digest("hex"),
    packages: 0,
    leads: 2,
    sources: 0,
  });
  await writeFile(file, "{}");
  await inputs.stage(output, new AbortController().signal);
  const [run] = await rows("index.jsonl");
  expect(await readFile(join(output, run.terms), "utf8")).toBe("decode\n");
  const [first, second] = await rows(run.leads);
  expect(first).toMatchObject({
    origin: "osv-scanner",
    ruleId: rule.id,
    summary: results[0]!.message.text,
    artifactLocation:
      results[0]!.locations[0]!.physicalLocation.artifactLocation,
    level: "warning",
  });
  expect(second.id).not.toBe(first.id);
  expect(first.rule).toBe(second.rule);
  expect(await rows(first.rule)).toEqual([rule]);
  expect(await rows(first.detail)).toEqual([results[0]]);
  expect(await rows(second.detail)).toEqual([results[1]]);
});

test("resolves rules within each run and keeps only referenced inline artifacts", async () => {
  const uri = "../../outside.js";
  const contents = { text: "export const marker = 17;\n" };
  const rule = {
    id: "trace",
    messageStrings: { check: { text: "Check {0}." } },
  };
  const flow = {
    ruleIndex: 0,
    message: { id: "check", arguments: ["upload"] },
    locations: [location({ index: 0, uri: "https://example.org/codec.js" })],
    codeFlows: [
      { threadFlows: [{ locations: [{ location: location({ uri }) }] }] },
    ],
  };
  const { repo, file, output, rows } = await fixture({
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "Tracer", rules: [rule] } },
        results: [flow],
        artifacts: [
          { location: { uri: "https://example.org/codec.js" }, contents },
          { location: { uri }, contents },
          // The explicit index distinguishes artifacts with the same label.
          {
            location: { uri: "https://example.org/codec.js" },
            contents: { text: "unrelated" },
          },
        ],
      },
      { tool, results: [result, { message: { text: "No rule" } }] },
    ],
  });
  const inputs = await readScanLeads({ sarif: file }, repo);
  expect(inputs.summary).toMatchObject({ leads: 3, sources: 2 });
  await inputs.stage(output, new AbortController().signal);
  const [run, other] = await rows("index.jsonl");
  const [lead] = await rows(run.leads);
  expect(lead).toMatchObject({ origin: "Tracer", ruleId: "trace" });
  expect(await readFile(join(output, lead.template), "utf8")).toBe(
    "Check {0}.",
  );
  expect(await rows(lead.detail)).toEqual([flow]);
  const artifacts = await rows(run.artifacts);
  expect(artifacts).toHaveLength(2);
  const [a, b] = artifacts;
  expect(a.blob).toMatch(/^text\/\d+$/);
  expect(b).toEqual({ index: 1, location: { uri }, blob: a.blob });
  expect(await readFile(join(output, a.blob), "utf8")).toBe(contents.text);
  expect(await readdir(repo)).toEqual([]);
  const leads = await rows(other.leads);
  expect(leads).toMatchObject([
    { origin: tool.driver.name, ruleId: result.ruleId },
    { origin: tool.driver.name },
  ]);
  expect(leads[0].rule).toBeUndefined();
});

test("follows cached flow locations and uses the rule owner's message template", async () => {
  const step = { location: location({ index: 1 }) };
  const key = { id: "check" };
  const extension = {
    name: "Extension",
    rules: [key],
    globalMessageStrings: { call: { text: "Inspect {0}." } },
  };
  const results = ["upload", "parse"].map((name) => ({
    rule: { ...key, toolComponent: { index: 0 } },
    message: { id: "call", arguments: [name] },
    codeFlows: [{ threadFlows: [{ locations: [{ index: 0 }] }] }],
  }));
  const { repo, file, output, rows } = await fixture({
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Driver",
            globalMessageStrings: { call: { text: "Unrelated" } },
          },
          extensions: [extension],
        },
        results,
        threadFlowLocations: [step],
        artifacts: ["unrelated", "source"].map((text) => ({
          contents: { text },
        })),
      },
    ],
  });
  const inputs = await readScanLeads({ sarif: file }, repo);
  expect(inputs.summary.sources).toBe(1);
  await inputs.stage(output, new AbortController().signal);
  const [run] = await rows("index.jsonl");
  const [a, b] = await rows(run.leads);
  expect(a.template).toBe(b.template);
  expect(await readFile(join(output, a.template), "utf8")).toBe("Inspect {0}.");
  expect(await rows(b.detail)).toEqual([results[1]]);
  expect(await rows(run.threadFlowLocations)).toEqual([{ 0: step }]);
  const [artifact] = await rows(run.artifacts);
  expect(artifact.index).toBe(1);
  expect(await readFile(join(output, artifact.blob), "utf8")).toBe("source");
});

test("skips absent, suppressed and non-finding results, retaining pending reviews", async () => {
  const results = [
    { ...result, kind: "pass" },
    { ...result, kind: "notApplicable" },
    { ...result, baselineState: "absent" },
    { ...result, suppressions: [{ kind: "external" }] },
    { ...result, suppressions: [{ kind: "external", status: "accepted" }] },
    { ...result, suppressions: [{ kind: "external", status: "underReview" }] },
    {
      ...result,
      kind: "review",
      suppressions: [{ kind: "external", status: "rejected" }],
    },
  ];
  const { file, repo, output, rows } = await fixture({
    ...report,
    runs: [{ tool, results }],
  });
  const inputs = await readScanLeads({ sarif: file }, repo);
  expect(inputs.summary.leads).toBe(2);
  await inputs.stage(output, new AbortController().signal);
  const [run] = await rows("index.jsonl");
  const [pending, rejected] = await rows(run.leads);
  expect(await rows(pending.detail)).toEqual([results.at(-2)]);
  expect(await rows(rejected.detail)).toEqual([results.at(-1)]);
});

test("accepts only self-contained SARIF 2.1.0 reports, regardless of filename", async () => {
  const { repo, root } = await fixture(report);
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
    await expect(readScanLeads({ sarif: file }, repo)).rejects.toThrow(
      "Invalid SARIF 2.1.0",
    );
  }
  await writeFile(file, JSON.stringify(report));
  expect((await readScanLeads({ sarif: file }, repo)).summary.leads).toBe(1);
});

test("a repository-controlled directory link cannot select an external report", async () => {
  const { repo, output } = await fixture(report);
  await writeFile(join(output, "input.sarif"), JSON.stringify(report));
  const alias = join(repo, "inputs");
  await symlink(output, alias, "junction");
  await expect(
    readScanLeads({ sarif: join(alias, "input.sarif") }, repo),
  ).rejects.toThrow("outside the selected repository");
});

test("without selected evidence Leads uses the Standard prompt and stages no catalog", async () => {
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
  async function launch(mode: "standard" | "leads", leadsFile?: string) {
    await expect(client.run(repo, { mode, leadsFile })).rejects.toThrow(
      "Stopped before inference",
    );
    return { prompt, staged };
  }
  const standard = await launch("standard");
  expect(standard.prompt).toContain("security-scan/SKILL.md");
  expect(standard.staged).toBe(false);
  expect(await launch("leads")).toEqual(standard);
  expect(await launch("leads", file)).toEqual(standard);
  await mkdir(join(root, "state"), { recursive: true });
  await writeFile(join(root, "state", "advisories.jsonl"), "");
  expect(await launch("leads")).toEqual(standard);

  await writeFile(file, JSON.stringify(report));
  const guided = await launch("leads", file);
  expect(guided.staged).toBe(true);
  expect(guided.prompt).toContain("security-scan/references/leads.md");
  expect(guided.prompt).toContain(
    "Standard scan workflow with the supplied catalog",
  );
});

test("Leads requires the selected workflow and an explicit plugin capability before inference", async () => {
  const { repo, root, file, output } = await fixture(report);
  const home = join(root, "home");
  await mkdir(home);
  const plugin = await copyCredentialTestPlugin(root);
  const path = join(plugin, ".codex-plugin", "plugin.json");
  const manifest = JSON.parse(await readFile(path, "utf8"));
  const runtime = preparedRuntime(home);
  runtime.plugin.pluginRoot = runtime.plugin.installedRoot = plugin;
  await using client = TestClient.withDependencies({
    ...scanRuntimeDependencies(home, output),
    prepareRuntime: async () => runtime,
    environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
    async createCodex() {
      throw new Error("Unexpected model invocation");
    },
  });
  await expect(
    client.run(repo, { mode: "leads", leadsFile: file }),
  ).rejects.toThrow("missing scan skill: security-scan/references/leads.md");
  const guides = join(plugin, "skills/security-scan/references");
  await mkdir(guides);
  await writeFile(join(guides, "leads.md"), "Read lead-catalog.md");
  await expect(
    client.run(repo, { mode: "leads", leadsFile: file }),
  ).rejects.toThrow(
    "missing scan skill: security-scan/references/lead-catalog.md",
  );
  delete manifest.codexSecurity.leadScan;
  await writeFile(path, JSON.stringify(manifest));
  await expect(client.run(repo, { mode: "leads" })).rejects.toThrow(
    "does not support leads mode",
  );
});

test("the SDK stages selected data for one scan and cleans it up on failure", async () => {
  const { repo, root, file, output } = await fixture(report);
  const home = join(root, "home");
  await mkdir(home);
  let staged: string | undefined;
  await using client = TestClient.withDependencies({
    ...scanRuntimeDependencies(home, output),
    environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
    async createCodex(options) {
      staged = options.env!["CODEX_SECURITY_LEAD_INDEX"];
      expect(staged).toBeDefined();
      await access(join(staged!, "index.jsonl"));
      throw new Error("Inference unavailable");
    },
  });
  await expect(client.preflight(repo, { leadsFile: file })).rejects.toThrow(
    "requires leads mode",
  );
  await expect(
    client.preflight(repo, {
      mode: "leads",
      leadsFile: file,
      maxTimeMinutes: 1,
    }),
  ).resolves.toMatchObject({
    mode: "leads",
    leadsFile: file,
    leadCatalog: { packages: 0, leads: 1, sources: 0 },
    maxTimeMinutes: 1,
  });
  await expect(
    client.run(repo, { mode: "leads", leadsFile: file }),
  ).rejects.toThrow("Inference unavailable");
  await expect(access(staged!)).rejects.toMatchObject({ code: "ENOENT" });
  expect(await readdir(repo)).toEqual([]);
});
