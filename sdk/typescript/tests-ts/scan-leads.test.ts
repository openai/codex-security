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
import type { LeadCatalog } from "../src/index.js";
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

const hint = {
  id: "parser",
  origin: "security review",
  summary: "Check the decoder used by upload handlers.",
  paths: ["api/upload.ts"],
};
const source = {
  package: "npm:@example/codec",
  version: "1.0.0",
  path: "lib/index.js",
  content: "export const marker = 17;\n",
};

async function fixture(value: unknown) {
  const root = await temporaryDirectory();
  const file = join(root, "catalog.json");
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

test("deduplicates source bytes and preserves lead origins and package versions", async () => {
  const dep = { ...hint, package: source.package, origin: "advisory" };
  const { repo, file, output, rows } = await fixture({
    version: 1,
    leads: [hint, dep, dep, { ...dep, origin: "runtime capture" }],
    sources: [source, source, { ...source, version: "2.0.0" }],
  } satisfies LeadCatalog);
  const catalog = await readScanLeads(file, repo);
  expect(catalog.summary).toEqual({
    sha256: createHash("sha256")
      .update(await readFile(file))
      .digest("hex"),
    packages: 1,
    leads: 3,
    sources: 2,
  });
  await writeFile(file, "{}");
  await catalog.stage(output, new AbortController().signal);
  const [app, pkg] = await rows("index.jsonl");
  expect(app.package).toBeNull();
  expect(await rows(app.leads)).toEqual([hint]);
  expect(pkg.package).toBe(source.package);
  expect(await rows(pkg.leads)).toEqual([
    dep,
    { ...dep, origin: "runtime capture" },
  ]);
  expect(pkg.sources).toMatchObject([
    { version: "1.0.0" },
    { version: "2.0.0" },
  ]);
  const first = await rows(pkg.sources[0].manifest);
  const second = await rows(pkg.sources[1].manifest);
  expect(first).toEqual([
    { path: source.path, blob: expect.stringMatching(/^text\/\d+$/) },
  ]);
  expect(await readdir(join(output, "text"))).toHaveLength(1);
  expect(second).toEqual(first);
  expect(await readFile(join(output, first[0].blob), "utf8")).toBe(
    source.content,
  );
  expect(await readdir(repo)).toEqual([]);
});

test("rejects conflicting implementations and paths that escape their source tree", async () => {
  const { repo, file } = await fixture({
    version: 1,
    leads: [],
    sources: [source, { ...source, content: "different" }],
  });
  await expect(readScanLeads(file, repo)).rejects.toThrow("Conflicting source");
  for (const path of ["../file", "C:/file", "dir\\..\\file", "/file"]) {
    await writeFile(
      file,
      JSON.stringify({ version: 1, leads: [{ ...hint, paths: [path] }] }),
    );
    await expect(readScanLeads(file, repo)).rejects.toThrow(
      "Invalid lead catalog",
    );
  }
});

test("lists a path as changed only when two releases supply different contents", async () => {
  const { repo, file, output, rows } = await fixture({
    version: 1,
    sources: [
      source,
      { ...source, version: "1.1.0" },
      { ...source, version: "2.0.0", content: "export const marker = 18;\n" },
      { ...source, path: "only-in-this-sample.js" },
      { ...source, path: "unchanged.js" },
      { ...source, path: "unchanged.js", version: "2.0.0" },
      { ...source, package: "npm:other" },
    ],
  } satisfies LeadCatalog);
  const catalog = await readScanLeads(file, repo);
  await catalog.stage(output, new AbortController().signal);
  const [pkg, other] = await rows("index.jsonl");
  expect(other.changes).toBeUndefined();
  const change = JSON.parse(await readFile(join(output, pkg.changes), "utf8"));
  expect(change.path).toBe(source.path);
  expect(change.copies).toMatchObject([
    { versions: ["1.0.0", "1.1.0"] },
    { versions: ["2.0.0"] },
  ]);
  const contents = await Promise.all(
    change.copies.map(({ blob }: { blob: string }) =>
      readFile(join(output, blob), "utf8"),
    ),
  );
  expect(contents).toEqual([source.content, "export const marker = 18;\n"]);
});

test("a repository-controlled directory link cannot select an external catalog", async () => {
  const { repo, output } = await fixture({ version: 1 });
  await writeFile(join(output, "input.json"), JSON.stringify({ version: 1 }));
  const alias = join(repo, "inputs");
  await symlink(output, alias, "junction");
  await expect(readScanLeads(join(alias, "input.json"), repo)).rejects.toThrow(
    "outside the selected repository",
  );
});

test("preserves OSV platform and version conditions and skips withdrawn records", async () => {
  const pkg = {
    ecosystem: "Go",
    name: "example.org/parser",
    purl: "pkg:golang/example.org/parser",
  };
  const affected = [
    {
      package: pkg,
      versions: ["1.0.0"],
      database_specific: {
        last_known_affected_version_range: "<= 1.0.0",
      },
      ecosystem_specific: {
        imports: [
          {
            path: "example.org/parser/handler",
            symbols: ["Decode"],
            goos: ["windows"],
          },
        ],
      },
    },
    {
      package: pkg,
      ranges: [
        {
          type: "SEMVER",
          events: [{ introduced: "2.0.1" }, { fixed: "2.0.4" }],
          database_specific: { release_channel: "stable" },
        },
      ],
    },
  ];
  const advisory = {
    id: "GO-2099-1111",
    aliases: ["CVE-2099-1234"],
    affected,
    details: "A crafted document can skip a check.",
  };
  const { file, repo, output } = await fixture({
    version: 1,
    osv: [advisory, { ...advisory, id: "obsolete", withdrawn: "2099-01-01" }],
  } satisfies LeadCatalog);
  const catalog = await readScanLeads(file, repo);
  await catalog.stage(output, new AbortController().signal);
  const read = async (name: string) =>
    JSON.parse(await readFile(join(output, name), "utf8"));
  const index = await read("index.jsonl");
  expect(index.package).toBe("Go:example.org/parser");
  const lead = await read(index.leads);
  expect(lead).toMatchObject({
    id: advisory.id,
    origin: "OSV",
    aliases: advisory.aliases,
    symbols: ["Decode"],
  });
  expect(await readFile(join(output, index.terms), "utf8")).toBe("Decode\n");
  expect(await read(lead.detail)).toEqual({
    affected,
    details: advisory.details,
  });
});

test("stores literal search terms under the normalized PyPI name", async () => {
  const packageName = "PyPI:test-api";
  const { file, output, repo } = await fixture({
    version: 1,
    leads: [
      {
        ...hint,
        package: "PyPI:Test_API",
        symbols: ["Engine::decode", "ns.$check", "--danger", "a\nb", "*"],
      },
    ],
    osv: [
      {
        id: "EXAMPLE",
        affected: [{ package: { ecosystem: "PyPI", name: "Test.API" } }],
        details:
          "Check `pkg.decode()`, ``FileHandler``, `check_size`, `POST` and `$(touch bad)`.",
      },
    ],
    sources: [{ ...source, package: packageName }],
  } satisfies LeadCatalog);
  const catalog = await readScanLeads(file, repo);
  await catalog.stage(output, new AbortController().signal);
  const index = JSON.parse(await readFile(join(output, "index.jsonl"), "utf8"));
  expect(index.package).toBe(packageName);
  expect(await readFile(join(output, index.terms), "utf8")).toBe(
    "$check\nFileHandler\ncheck_size\ndecode\n",
  );
});

test("without selected evidence Leads uses the Standard prompt and stages no catalog", async () => {
  const { repo, root, file, output } = await fixture({
    version: 1,
    matchDependencies: true,
    sources: [source],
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

  await writeFile(
    join(repo, "package-lock.json"),
    JSON.stringify({
      lockfileVersion: 3,
      packages: { "node_modules/@example/codec": { version: source.version } },
    }),
  );
  const guided = await launch("leads", file);
  expect(guided.staged).toBe(true);
  expect(guided.prompt).toContain("security-scan/references/leads.md");
  expect(guided.prompt).toContain(
    "Standard scan workflow with the supplied catalog",
  );
});

test("Leads requires the selected workflow and an explicit plugin capability before inference", async () => {
  const { repo, root, file, output } = await fixture({
    version: 1,
    leads: [hint],
  });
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
  const { repo, root, file, output } = await fixture({
    version: 1,
    leads: [hint],
  });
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
