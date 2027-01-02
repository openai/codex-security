import { expect, test } from "bun:test";
import { hash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { prepareScanLeads } from "../src/scan-leads.js";
import { reviewLeads } from "../src/lead-review.js";
import { indexLeadReports } from "../src/lead-reports.js";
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

test("OSV-Scanner exposes aliases on the resolved SARIF rule", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-leads-");
  const file = join(tmp.path, "input.sarif");
  const id = "PYSEC-2099-1";
  const cve = "CVE-2099-1234";
  const message = { text: "Affected release" };
  const rules = [{ id, deprecatedIds: [id, cve] }];
  const other = {
    tool: { driver: { name: "scanner" } },
    results: [{ ruleId: cve, message }],
  };
  async function resolve(name: string) {
    const run = {
      tool: { driver: { name, rules } },
      results: [{ ruleIndex: 0, message }],
    };
    await writeJson(file, { version: "2.1.0", runs: [run, other] });
    const scan = (await prepareScanLeads({ leadSources: [file] }, tmp.path))!;
    const [report] = scan.supplied.keys();
    const ref = { report: report!, run: 0, result: 0, ruleId: id };
    return indexLeadReports(scan.supplied).resolveChain([
      ref,
      { ...ref, run: 1, ruleId: cve },
    ]);
  }
  await expect(resolve("osv-scanner")).rejects.toThrow("same advisory");
  // Other tools can rename rules that flag many independent sites.
  expect(await resolve("scanner")).toHaveLength(2);
});

test("a Flawfinder report that links to the CWE taxonomy supplies its inline results", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-leads-");
  const file = join(tmp.path, "flawfinder.sarif");
  const cwe = { name: "CWE", guid: "ffc64c90-42b6-44ce-8beb-f6b7dae649e5" };
  const taxonomies = [
    { location: { uri: "https://example.com/CWE.sarif" }, guid: cwe.guid },
  ];
  const target = { id: "CWE-78", toolComponent: cwe };
  const rules = [
    { id: "FF1044", relationships: [{ target, kinds: ["relevant"] }] },
  ];
  const read = async (externalPropertyFileReferences: object) => {
    await writeJson(file, {
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: { name: "Flawfinder", rules, supportedTaxonomies: [cwe] },
          },
          results: [{ ruleId: "FF1044", message: { text: "Check system()." } }],
          externalPropertyFileReferences,
        },
      ],
    });
    return prepareScanLeads({ leadSources: [file] }, tmp.path);
  };
  const leads = (await read({ taxonomies }))!;
  const [report] = leads.supplied.values();
  expect(leads.preview.leadSources[0]!.alerts).toBe(1);
  expect(report!.runs[0]![0]).toMatchObject({ ruleId: "FF1044", result: 0 });

  const results = [{ location: { uri: "results.sarif" } }];
  await expect(read({ taxonomies, results })).rejects.toThrow("self-contained");
});

test("a report saved by Windows PowerShell reaches the reviewer as UTF-8", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-leads-");
  const file = join(tmp.path, "alerts.sarif");
  const tool = { driver: { name: "example" } };
  const results = [{ ruleId: "active", message: { text: "café" } }];
  const input = JSON.stringify({ version: "2.1.0", runs: [{ tool, results }] });
  const little = Buffer.from("\uFEFF" + input, "utf16le");
  for (const bytes of [little, Buffer.from(little).swap16()]) {
    await writeFile(file, bytes);
    const leads = await prepareScanLeads({ leadSources: [file] }, tmp.path);
    const digest = hash("sha256", bytes);
    expect(leads!.recipe.leadsSha256).toBe(digest);
    expect(leads!.supplied.get(digest)!.content).toEqual(Buffer.from(input));
  }
  await writeFile(file, little.subarray(0, -1));
  await expect(
    prepareScanLeads({ leadSources: [file] }, tmp.path),
  ).rejects.toThrow("Invalid SARIF 2.1.0 leads file");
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

function standalone(repository: string, workers = 1) {
  return {
    kind: "standalone" as const,
    workers,
    repository,
    includePaths: [],
    excludePaths: [],
    signal: new AbortController().signal,
    context: "",
    warn(message: string) {
      throw new Error(message);
    },
  };
}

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
  const reference = { report: "report.sarif", run: 1, result: 0, ruleId };
  const first = { ...reference, finding };
  const chainDescription =
    "Extracting the archive replaces the file read by the next handler.";
  const next = { ...reference, result: 1, ruleId: null };
  const rows = await reviewLeads({
    inputs: indexLeadReports(new Map([[first.report, report!]])),
    ...standalone(repository, leads.recipe.leadWorkers),
    async run(prompt, overrides) {
      // The coordinator counts toward the maximum.
      expect(prompt).toContain("Delegate 1 ");
      const call = toolServer(overrides)!;
      const submit = (...findings: unknown[]) =>
        call("submit_lead_findings", { findings });
      for (const citation of [
        { run: 0 },
        { result: 1 },
        { ruleId: "invented" },
        { chain: [reference], chainDescription },
        { chain: [{ ...next, ruleId: "invented" }], chainDescription },
      ])
        await expect(submit({ ...first, ...citation })).rejects.toThrow();
      for (const invalid of [
        { codeEvidence: [] },
        { validation: { disposition: "deferred" } },
        { identity: undefined },
        { identity: { anchor: "not a slug" } },
        { identity: { anchor: "valid", extra: "not permitted" } },
        { findingId: "forged" },
        { provenance: { source: "forged" } },
        { ruleId: ruleId.toLowerCase() },
        { locations: [{ path: "../other", startLine: 1 }] },
      ])
        await expect(
          submit({ ...first, finding: { ...finding, ...invalid } }),
        ).rejects.toThrow();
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
            chain: [next],
            chainDescription,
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
      ).toMatchObject({ accepted: 4 });
    },
  });
  expect(rows[0]).toMatchObject({
    ruleId: finding["ruleId"],
    summary: `Different ID ${ruleId}5`,
    provenance: {
      source: "local_plugin",
      lead: {
        run: 1,
        result: 1,
        ruleId,
        sha256: leads.recipe.leadsSha256,
        chain: [{ ...next, result: 2, sha256: leads.recipe.leadsSha256 }],
        chainDescription,
        cveIds: [ruleId],
      },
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

test("standalone chains need source evidence for every located SARIF step", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-leads-");
  const finding = await exampleLeadFinding();
  const write = finding.codeEvidence[0]!;
  const read = {
    ...write,
    id: "read",
    path: "src/load.py",
    code: "config = load(destination)",
    label: "Configuration read",
    explanation: "The handler trusts the replaced file.",
  };
  const results = [write, read].map(({ id, path, startLine }, result) => ({
    result,
    ruleId: id,
    context: { sites: [{ path, startLine }] },
  }));
  const report = "report.sarif";
  const first = { report, run: 0, result: 0, ruleId: write.id };
  const chain = {
    ...first,
    chain: [{ ...first, result: 1, ruleId: read.id }],
    chainDescription: "Archive extraction replaces the file the handler loads.",
  };
  const inputs = indexLeadReports(
    new Map([[report, { sha256: "a".repeat(64), runs: [results] }]]),
  );
  await reviewLeads({
    inputs,
    ...standalone(tmp.path),
    async run(_prompt, overrides) {
      const call = toolServer(overrides)!;
      const submit = (...codeEvidence: (typeof write)[]) =>
        call("submit_lead_findings", {
          findings: [
            { ...first, finding },
            { ...chain, finding: { ...finding, codeEvidence } },
          ],
        });
      await expect(submit(write)).rejects.toThrow(read.path);
      await expect(submit(read)).rejects.toThrow(write.path);
      await mkdir(join(tmp.path, "src"));
      const save = ({ path, code, startLine }: typeof write) => {
        const text = "\n".repeat(startLine - 1) + code + "\n";
        return writeFile(join(tmp.path, path), text);
      };
      await save(write);
      await expect(submit(write, read)).rejects.toThrow(
        /findings\[1\].*load\.py/u,
      );
      await save({ ...read, startLine: read.startLine - 1 });
      await expect(submit(write, read)).rejects.toThrow(read.path);
      await save(read);
      await submit(write, read);
    },
  });
});

test.each([false, true])(
  "dependency submissions need an in-scope caller and every affected source (external=%s)",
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
    const signer = {
      ...caller,
      id: "signer",
      path: prefix + "node_modules/signer/verify.js",
    };
    for (const path of [source, signer.path, fixed, caller.path, "other.js"]) {
      const file = path.startsWith(prefix)
        ? join(root, path.slice(prefix.length))
        : join(repository, path);
      await mkdir(dirname(file), { recursive: true });
      await writeFile(file, caller.code + "\r\n");
    }
    const ruleId = "CVE-2099-1234";
    const report = "report.sarif";
    const alias = { result: 0, ruleId: "GHSA-example" };
    const chainDescription =
      "An uploaded archive replaces the verification key. The signer then accepts the attacker's package.";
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
    const second = {
      result: 1,
      ruleId: "CVE-2099-5678",
      package: "npm:signer",
      versions: ["2.0.0"],
    };
    const signerCopy = {
      ...copy,
      name: "signer",
      version: "2.0.0",
      locations: [prefix + "node_modules/signer/package.json"],
      source: signer.path,
    };
    const matched = [
      { ...alert, match: { copies: [copy], ids: [ruleId, alias.ruleId] } },
      { ...second, match: { copies: [signerCopy], ids: [second.ruleId] } },
    ];
    const warnings: string[] = [];
    const rows = await reviewLeads({
      inputs: indexLeadReports(
        new Map([
          [report, { hasScores: false, runs: [matched] }],
          ["unmatched.sarif", { hasScores: false, runs: [[alert]] }],
          ["supplied.sarif", { sha256: "a".repeat(64), runs: [[alias]] }],
        ]),
      ),
      kind: "review",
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
        const first = { report, run: 0, result: 0, ruleId };
        const supplied = { report: "supplied.sarif", run: 0, ...alias };
        const submit = (path: string, evidence: object[], citation = first) => {
          const site = { ...caller, path: path.replace(/^\.\//, "") };
          const finding = {
            ...example,
            locations: [{ path, startLine: 1 }],
            codeEvidence: [site, ...evidence],
          };
          return call("submit_lead_findings", {
            findings: [{ ...citation, finding }],
          });
        };
        await expect(submit("missing.js", [implementation])).rejects.toThrow(
          "missing.js",
        );
        await expect(submit("other.js", [implementation])).rejects.toThrow(
          "caller",
        );
        await expect(
          submit(caller.path, [implementation], {
            ...first,
            report: "unmatched.sarif",
          }),
        ).rejects.toThrow("no matched releases");
        if (external) {
          for (const path of [fixed, "./" + fixed])
            await expect(submit(path, [implementation])).rejects.toThrow(
              "locations",
            );
          await expect(
            submit(caller.path, [implementation], supplied),
          ).rejects.toThrow("matched dependency");
        }
        await expect(
          submit(caller.path, [{ ...implementation, path: fixed }]),
        ).rejects.toThrow(external ? "matched release" : "implementation");
        await expect(
          submit(caller.path, [{ ...implementation, endLine: 2 }]),
        ).rejects.toThrow("lines");
        const chained = {
          ...first,
          chain: [
            { report, run: 0, result: second.result, ruleId: second.ruleId },
          ],
        };
        await expect(
          submit(caller.path, [implementation, signer], chained),
        ).rejects.toThrow("chainDescription");
        const explained = { ...chained, chainDescription };
        const duplicate = { ...explained, chain: [supplied] };
        await expect(
          submit(caller.path, [implementation], duplicate),
        ).rejects.toThrow("same advisory");
        for (const onlyOne of [implementation, signer])
          await expect(
            submit(caller.path, [onlyOne], explained),
          ).rejects.toThrow("implementation");
        await submit(
          external ? "./" + caller.path : caller.path,
          [implementation, signer],
          explained,
        );
        throw new Error("lost connection");
      },
    });
    expect(warnings[0]).toContain("lost connection");
    expect(rows[0]?.provenance?.["lead"]).toEqual({
      ...alert,
      versions: ["1.0.0"],
      report,
      run: 0,
      advisoryIds: [ruleId, "GHSA-EXAMPLE"],
      advisoryAliasGroups: [[ruleId, "GHSA-EXAMPLE"]],
      implementations: [{ version: "1.0.0", path: source }],
      cveIds: [ruleId, second.ruleId],
      chainDescription,
      chain: [
        {
          ...second,
          versions: ["2.0.0"],
          advisoryIds: [second.ruleId],
          report,
          run: 0,
          implementations: [{ version: "2.0.0", path: signer.path }],
        },
      ],
    });
  },
);
