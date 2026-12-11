import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import type {
  DependencyAlert,
  DependencyScope,
} from "../src/dependency-leads.js";
import { prepareScanLeads } from "../src/scan-leads.js";
import { TestClient } from "./support/api-client.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures("dependencies-");
afterEach(cleanup);

async function fixture(manifests: Record<string, string>) {
  const root = await temporaryDirectory();
  const repo = join(root, "source");
  const state = join(root, "state");
  await mkdir(state);
  for (const [file, text] of Object.entries(manifests)) {
    const path = join(repo, file);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, text);
  }
  const db = join(state, "advisories.jsonl");
  async function stage(
    records: unknown[],
    scope: DependencyScope = { paths: [], excludePaths: [] },
  ) {
    await writeFile(
      db,
      records.map((record) => JSON.stringify(record)).join("\n"),
    );
    const input = (await prepareScanLeads(
      { leadSources: ["dependencies"] },
      repo,
      state,
      scope,
    ))!;
    await input.stage(root, new AbortController().signal);
    const report = JSON.parse(
      await readFile(join(root, "report.sarif"), "utf8"),
    );
    return {
      preview: input.preview.leadSources[0],
      results: report.runs[0].results as DependencyAlert[],
    };
  }
  return { repo, state, db, stage };
}

function advisory(ecosystem: string, name: string, versions = ["1.2.0"]) {
  return {
    id: name,
    database_specific: { severity: "HIGH" },
    affected: [{ package: { ecosystem, name }, versions }],
  };
}

test("only the dependencies input reads local advisories", async () => {
  const { repo, state, db } = await fixture({
    "requirements.txt": "test-dep==1.2.0\n",
  });
  await using client = TestClient.withDependencies({
    environment: { CODEX_SECURITY_STATE_DIR: state },
  });
  const options = { leadSources: ["dependencies"] };
  await expect(client.preflight(repo, options)).rejects.toThrow(
    "local advisory cache",
  );
  await writeFile(db, JSON.stringify(advisory("PyPI", "Test_Dep")));
  expect((await client.preflight(repo, options)).leadSources).toMatchObject([
    { alerts: 1, dependencies: { versions: 1 } },
  ]);
  await writeFile(db, "\ninvalid\n");
  expect((await client.preflight(repo)).leadSources).toBeUndefined();
  await expect(client.preflight(repo, options)).rejects.toThrow("line 2");
  const curated = join(state, "review.sarif");
  await writeFile(curated, JSON.stringify({ version: "2.1.0", runs: [] }));
  expect(
    (await client.preflight(repo, { leadSources: [curated] })).leadSources,
  ).toMatchObject([{ alerts: 0 }]);
});

test("selects affected operations and skips withdrawn, lower severity and replaced dependencies", async () => {
  const { stage } = await fixture({
    "go.mod":
      "require (\n example.org/codec v1.2.0\n example.org/other v1.2.0\n)\nreplace example.org/other => ../fork\n",
    "api/go.mod": "require example.org/codec v2.0.0\n",
  });
  const pkg = { ecosystem: "Go", name: "example.org/codec" };
  const entry = {
    package: pkg,
    ranges: [
      { type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "2.0.0" }] },
    ],
    ecosystem_specific: {
      imports: [
        { path: pkg.name, symbols: ["Server.Decode"], goos: ["linux"] },
      ],
    },
  };
  const selected = {
    id: "EXAMPLE",
    aliases: ["CVE-2099-1234"],
    details: "The input must cross a frame boundary.",
    affected: [
      entry,
      {
        package: pkg,
        versions: ["v3.0.0"],
        ecosystem_specific: {
          imports: [{ path: pkg.name, symbols: ["Encode"] }],
        },
      },
    ],
  };
  const { preview, results } = await stage([
    selected,
    { ...selected, id: "withdrawn", withdrawn: "2024-01-01" },
    { ...selected, id: "low", database_specific: { severity: "MODERATE" } },
    advisory("Go", "example.org/other", ["v1.2.0"]),
  ]);
  expect(preview).toMatchObject({
    alerts: 1,
    dependencies: { versions: 2, unresolved: 0 },
  });
  const [result] = results;
  expect(result?.ruleId).toBe(selected.aliases[0]);
  expect(result?.properties.package).toBe("Go:example.org/codec");
  expect(result?.properties.advisories).toEqual([
    {
      id: selected.id,
      aliases: selected.aliases,
      details: selected.details,
      affected: [
        {
          severity: "UNRATED",
          matches: [{ version: "v1.2.0", manifests: ["go.mod"] }],
          symbols: ["Server.Decode"],
        },
      ],
    },
  ]);
});

test("reads supported manifests only in scope, ignoring links and skipping unparseable files", async () => {
  const { repo, stage } = await fixture({
    "api/uv.lock": [
      '[[package]]\nname="app"\nsource={editable="."}\ndependencies=[{name="framework"}]',
      '[[package]]\nname="framework"\nversion="2.0"\nsource={registry="https://example.org/"}\ndependencies=[{name="test_dep"}]',
      '[[package]]\nname="test_dep"\nversion="1.2"\nsource={registry="https://example.org/"}',
    ].join("\n"),
    "api/pnpm-lock.yaml": "packages:\n  '@scope/test@1.2.0': {}\n",
    "api/package-lock.json": JSON.stringify({
      packages: {
        "node_modules/alias": { name: "codec", version: "1.2.0" },
        "node_modules/dev-only": { version: "1.2.0", dev: true },
      },
    }),
    "api/pom.xml":
      "<project><properties><v>1.2.0</v></properties><dependencies><dependency><groupId>example</groupId><artifactId>core</artifactId><version>${v}</version></dependency></dependencies></project>",
    "api/gradle.lockfile": "example:core:1.2.0=runtimeClasspath\n",
    "api/Cargo.lock":
      '[[package]]\nname="demo"\nversion="1.2.0"\nsource="registry+https://github.com/rust-lang/crates.io-index"\n',
    "api/bad/package-lock.json": "{",
    "api/skip/requirements.txt": "excluded==1.2.0\n",
    "outside/requirements.txt": "outside==1.2.0\n",
  });
  await symlink(join(repo, "outside"), join(repo, "api", "link"), "junction");
  const records = [
    advisory("npm", "@scope/test"),
    advisory("PyPI", "test-dep"),
    advisory("npm", "codec"),
    advisory("npm", "dev-only"),
    advisory("Maven", "example:core"),
    advisory("crates.io", "demo"),
    advisory("PyPI", "excluded"),
    advisory("PyPI", "outside"),
  ];
  const { preview, results } = await stage(records, {
    paths: ["api"],
    excludePaths: ["api/skip"],
  });
  expect(preview).toMatchObject({
    alerts: 5,
    dependencies: { manifests: 7, versions: 6, unparsed: 1 },
  });
  const rows = results.map((result) => result.properties);
  expect(rows.find((row) => row.package === "PyPI:test-dep")?.via).toEqual({
    manifest: "api/uv.lock",
    importer: "framework",
  });
  expect(rows.map((row) => row.package).sort()).toEqual([
    "Maven:example:core",
    "PyPI:test-dep",
    "crates.io:demo",
    "npm:@scope/test",
    "npm:codec",
  ]);
});
