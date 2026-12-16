import { expect, test } from "bun:test";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { prepareScanLeads } from "../src/scan-leads.js";
import { reviewLeads } from "../src/lead-review.js";
import { writeJson } from "./support/json.js";
import { exampleLeadFinding, toolServer } from "./support/lead-tools.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("lead citations resolve named SARIF extensions and reject conflicting references", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-leads-");
  const file = join(tmp.path, "input.sarif");
  const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const extension = {
    name: "checks",
    rules: [{ id: "extension-a", guid }, { id: "extension-b" }],
  };
  const toolComponent = { name: extension.name };
  const read = async (results: object[], extensions = [extension]) => {
    const driver = { name: "scanner", rules: [{ id: "driver" }] };
    const message = { text: "Check the decoder." };
    await writeJson(file, {
      version: "2.1.0",
      runs: [
        {
          tool: { driver, extensions },
          results: results.map((result) => ({ ...result, message })),
        },
      ],
    });
    return prepareScanLeads({ leadSources: [file] }, tmp.path);
  };
  const leads = await read([
    { ruleIndex: 0 },
    { ruleId: "driver/variant", ruleIndex: 0, rule: { toolComponent: {} } },
    { rule: { toolComponent, index: 0 } },
    { rule: { toolComponent: { index: 0 }, guid: guid.toUpperCase() } },
    { ruleId: "standalone" },
    {},
  ]);
  const [report] = leads!.supplied.values();
  expect(report!.runs[0]!.map((result) => result.ruleId)).toEqual([
    "driver",
    "driver/variant",
    "extension-a",
    "extension-a",
    "standalone",
    null,
  ]);

  const rule = { toolComponent, index: 0 };
  for (const result of [
    { ruleId: "conflict", ruleIndex: 0 },
    { rule: { index: 1 } },
    { rule: { toolComponent, index: 1, guid } },
    { rule: { ...rule, toolComponent: { index: 0, name: "scanner" } } },
    { rule: { ...rule, toolComponent: { name: "missing" } } },
    { rule: { ...rule, toolComponent: { id: "checks" } } },
    { rule: { ...rule, toolComponent: "checks" } },
    { rule: { ...rule, index: "0" } },
    { rule: { guid } },
    { rule: {} },
    { ruleId: 42 },
  ])
    await expect(read([result])).rejects.toThrow("Invalid SARIF");
  await expect(read([{ rule }], [extension, extension])).rejects.toThrow(
    "Invalid SARIF",
  );
  const duplicate = { ...extension, rules: [{ id: "other" }] };
  const disambiguated = await read(
    [{ rule: { index: 0, toolComponent: { ...toolComponent, index: 1 } } }],
    [extension, duplicate],
  );
  expect([...disambiguated!.supplied.values()][0]?.runs[0]?.[0]?.ruleId).toBe(
    "other",
  );
});

test("a link from another run preserves result positions without exposing suppressed alerts", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-leads-");
  const file = join(tmp.path, "linked.sarif");
  const tool = { driver: { name: "example" } };
  await writeJson(file, {
    version: "2.1.0",
    runs: [
      {
        tool,
        results: [
          {
            suppressions: [{ kind: "external" }],
            message: { text: "suppressed" },
          },
          { ruleId: "active", message: { text: "Active" } },
        ],
      },
      {
        tool,
        results: [
          { message: { text: "See [other run](sarif:/runs/0/results/1)" } },
        ],
      },
    ],
  });
  const leads = (await prepareScanLeads({ leadSources: [file] }, tmp.path))!;
  const [report] = leads.supplied.values();
  expect(leads.preview.leadSources[0]!.alerts).toBe(2);
  const staged = JSON.parse(report!.content.toString());
  expect(staged.runs[0].results[1].ruleId).toBe("active");
  expect(report!.content.toString()).not.toContain("suppressed");
  expect(report!.runs[0]![0]).toBeUndefined();
  expect(report!.runs[0]![1]).toMatchObject({ ruleId: "active", result: 1 });
});

test("lead reviewer can correct invalid submissions and cite original filtered and unnamed alerts", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-leads-");
  const repository = join(tmp.path, "repo");
  await mkdir(repository);
  const file = join(tmp.path, "input.sarif");
  const ruleId = "CVE-2099-1234";
  const markup = "![alert](https://example.invalid/image)";
  const tool = { driver: { name: "example", rules: [{ id: ruleId }] } };
  const message = { text: "Unsafe archive extraction" };
  await writeJson(file, {
    version: "2.1.0",
    runs: [
      { tool },
      {
        tool,
        results: [
          { kind: "pass" },
          { message, ruleIndex: 0 },
          { message },
          { message, ruleId: markup },
          { message, ruleId: ":" },
        ],
      },
    ],
  });
  const leads = (await prepareScanLeads(
    { leadSources: [file], leadWorkers: 2 },
    repository,
  ))!;
  const [report] = leads.supplied.values();
  const finding = await exampleLeadFinding();
  const first = { report: "report.sarif", run: 1, result: 0, ruleId, finding };
  const rows = await reviewLeads({
    reports: new Map([[first.report, report!]]),
    workers: leads.recipe.leadWorkers,
    repository,
    includePaths: [],
    excludePaths: [],
    warn(message) {
      throw new Error(message);
    },
    signal: new AbortController().signal,
    context: "",
    async run(prompt, overrides) {
      // The coordinator counts toward the maximum.
      expect(prompt).toContain("Delegate 1 ");
      const call = toolServer(overrides)!;
      const submit = (...findings: unknown[]) =>
        call("submit_lead_findings", { findings });
      for (const row of [
        { ...first, run: 0 },
        { ...first, result: 1 },
        { ...first, ruleId: "invented" },
        { ...first, finding: { ...finding, codeEvidence: [] } },
        {
          ...first,
          finding: { ...finding, validation: { disposition: "deferred" } },
        },
        { ...first, finding: { ...finding, identity: undefined } },
        {
          ...first,
          finding: { ...finding, identity: { anchor: "not a slug" } },
        },
        { ...first, finding: { ...finding, findingId: "forged" } },
        { ...first, finding: { ...finding, provenance: { source: "forged" } } },
        { ...first, finding: { ...finding, ruleId: ruleId.toLowerCase() } },
        {
          ...first,
          finding: {
            ...finding,
            locations: [{ path: "../other", startLine: 1 }],
          },
        },
      ])
        await expect(submit(row)).rejects.toThrow();
      await expect(
        submit(first, {
          ...first,
          result: 1,
          ruleId: null,
          finding: { ...finding, validation: { disposition: "report" } },
        }),
      ).rejects.toThrow(
        'findings[1].finding.validation.disposition must be "reportable"',
      );
      expect(
        await submit(
          {
            ...first,
            finding: { ...finding, summary: `Different ID ${ruleId}5` },
          },
          {
            ...first,
            result: 1,
            ruleId: null,
            finding: { ...finding, validation: { disposition: "reportable" } },
          },
          {
            ...first,
            result: 2,
            ruleId: markup,
            finding: { ...finding, summary: `Unsafe extraction per ${markup}` },
          },
          {
            ...first,
            result: 3,
            ruleId: ":",
            finding: { ...finding, summary: "Caller: host:8080" },
          },
        ),
      ).toBe(true);
    },
  });
  expect(rows[0]).toMatchObject({
    ruleId: finding["ruleId"],
    summary: `Different ID ${ruleId}5`,
    provenance: {
      source: "local_plugin",
      lead: { run: 1, result: 1, ruleId, sha256: leads.recipe.leadsSha256 },
    },
  });
  expect(rows[1]).toMatchObject({
    summary: finding["summary"],
    provenance: { lead: { run: 1, result: 2, ruleId: null } },
  });
  expect(rows[2]).toMatchObject({
    summary: "Unsafe extraction per report.sarif runs[1].results[3]",
    provenance: { lead: { run: 1, result: 3, ruleId: markup } },
  });
  expect(rows[3]).toMatchObject({
    summary: "Caller: host:8080",
    provenance: { lead: { ruleId: ":" } },
  });
});

test.each([false, true])(
  "dependency submissions need an in-scope caller and affected source (external=%s)",
  async (external) => {
    await using tmp = await scopedTemporaryDirectory("codex-security-leads-");
    const repository = join(tmp.path, "repo");
    const root = external ? join(tmp.path, "packages") : repository;
    const prefix = external ? "__dependency_sources__/1/" : "";
    const source = prefix + "node_modules/archive/index.js";
    const fixed = prefix + "other/node_modules/archive/index.js";
    const example = await exampleLeadFinding();
    const caller = {
      ...example.codeEvidence[0]!,
      path: "app.js",
      startLine: 1,
    };
    const implementation = { ...caller, id: "decoder", path: source };
    for (const path of [source, fixed, caller.path, "other.js"]) {
      const file = path.startsWith(prefix)
        ? join(root, path.slice(prefix.length))
        : join(repository, path);
      await mkdir(dirname(file), { recursive: true });
      await writeFile(file, caller.code + "\r\n");
    }
    const ruleId = "CVE-2099-1234";
    const report = "report.sarif";
    const alert = {
      result: 0,
      ruleId,
      package: "npm:archive",
      versions: ["1.0.0"],
    };
    const copy = {
      ecosystem: "npm" as const,
      name: "archive",
      version: "1.0.0",
      locations: [prefix + "node_modules/archive/package.json"],
      ...(external && { lockfiles: ["package-lock.json"] }),
      source,
    };
    const warnings: string[] = [];
    const rows = await reviewLeads({
      reports: new Map([
        [
          report,
          {
            hasScores: false,
            runs: [[alert]],
            copies: [[copy]],
          },
        ],
        ["supplied.sarif", { sha256: "a".repeat(64), runs: [[alert]] }],
      ]),
      workers: 1,
      repository,
      dependencySources: external ? [root] : [],
      includePaths: [caller.path],
      excludePaths: [],
      warn: (message) => warnings.push(message),
      signal: new AbortController().signal,
      context: "",
      async run(_, overrides) {
        const call = toolServer(overrides)!;
        const submit = (path: string, dependency: object, input = report) => {
          const site = { ...caller, path };
          const finding = {
            ...example,
            locations: [{ path, startLine: 1 }],
            codeEvidence: [site, dependency],
          };
          return call("submit_lead_findings", {
            findings: [{ report: input, run: 0, result: 0, ruleId, finding }],
          });
        };
        await expect(submit("missing.js", implementation)).rejects.toThrow(
          "missing.js",
        );
        await expect(submit("other.js", implementation)).rejects.toThrow(
          "caller",
        );
        if (external) {
          await expect(submit(fixed, implementation)).rejects.toThrow(
            "locations",
          );
          await expect(
            submit(caller.path, implementation, "supplied.sarif"),
          ).rejects.toThrow("matched dependency");
        }
        await expect(
          submit(caller.path, { ...implementation, path: fixed }),
        ).rejects.toThrow(external ? "matched release" : "implementation");
        await expect(
          submit(caller.path, { ...implementation, endLine: 2 }),
        ).rejects.toThrow("lines");
        expect(await submit(caller.path, implementation)).toBe(true);
        throw new Error("lost connection");
      },
    });
    expect(warnings[0]).toContain("lost connection");
    expect(rows[0]?.provenance?.["lead"]).toMatchObject({
      ruleId,
      versions: ["1.0.0"],
      implementations: [{ version: "1.0.0", path: source }],
    });
  },
);
