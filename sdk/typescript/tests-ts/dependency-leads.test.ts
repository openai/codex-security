import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { readScanLeads } from "../src/scan-leads.js";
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
  return { root, repo, state, db: join(state, "advisories.jsonl") };
}

function advisory(ecosystem: string, name: string, versions = ["1.2.0"]) {
  return {
    id: name,
    database_specific: { severity: "HIGH" },
    affected: [{ package: { ecosystem, name }, versions }],
  };
}

test("only Leads uses the local advisory cache, and an explicit SARIF report wins", async () => {
  const { repo, state, db } = await fixture({
    "requirements.txt": "test-dep==1.2.0\n",
  });
  const record = advisory("PyPI", "Test_Dep");
  await using client = TestClient.withDependencies({
    environment: { CODEX_SECURITY_STATE_DIR: state },
  });
  expect(
    (await client.preflight(repo, { mode: "leads" })).leadCatalog,
  ).toBeUndefined();
  await writeFile(db, JSON.stringify(record));
  const result = await client.preflight(repo, { mode: "leads" });
  expect(result.leadsFile).toBeUndefined();
  await expect(
    client.preflight(repo, { mode: "leads", leadsFile: db }),
  ).rejects.toThrow("Invalid SARIF 2.1.0");
  expect(result.leadCatalog).toMatchObject({
    leads: 1,
    dependencies: { versions: 1 },
  });
  await writeFile(db, "invalid\n");
  expect((await client.preflight(repo)).leadCatalog).toBeUndefined();
  await expect(client.preflight(repo, { mode: "leads" })).rejects.toThrow(
    "line 1",
  );
  const curated = join(state, "review.sarif");
  await writeFile(
    curated,
    JSON.stringify({
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "Example" } },
          results: [{ message: { text: "Check upload." } }],
        },
      ],
    }),
  );
  expect(
    (await client.preflight(repo, { mode: "leads", leadsFile: curated }))
      .leadCatalog?.leads,
  ).toBe(1);
});

test("selects affected operations and skips withdrawn, lower severity and replaced dependencies", async () => {
  const { repo, db, root } = await fixture({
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
  await writeFile(
    db,
    [
      selected,
      { ...selected, id: "withdrawn", withdrawn: "2024-01-01" },
      { ...selected, id: "low", database_specific: { severity: "MODERATE" } },
      advisory("Go", "example.org/other", ["v1.2.0"]),
    ]
      .map((r) => JSON.stringify(r))
      .join("\n"),
  );
  const data = await readScanLeads({ database: db }, repo);
  expect(data.summary).toMatchObject({
    leads: 1,
    sources: 0,
    dependencies: { versions: 2, unresolved: 0 },
  });
  await data.stage(root, new AbortController().signal);
  const row = JSON.parse(await readFile(join(root, "index.jsonl"), "utf8"));
  const lead = JSON.parse(await readFile(join(root, row.leads), "utf8"));
  expect(lead).toMatchObject({
    id: selected.id,
    origin: "OSV",
    aliases: selected.aliases,
    symbols: ["Server.Decode"],
  });
  expect(lead.selected).toEqual([
    {
      severity: "UNRATED",
      matches: [{ version: "v1.2.0", manifests: ["go.mod"] }],
    },
  ]);
  expect(await readFile(join(root, row.terms), "utf8")).toBe("Decode\n");
  const detail = JSON.parse(await readFile(join(root, lead.detail), "utf8"));
  expect(detail).toMatchObject({
    affected: [entry],
    details: selected.details,
  });
});

test("reads supported manifests only in scope, ignoring links and skipping unparseable files", async () => {
  const { repo, db, root } = await fixture({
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
  await writeFile(db, records.map((r) => JSON.stringify(r)).join("\n"));
  const index = await readScanLeads({ database: db }, repo, {
    paths: ["api"],
    excludePaths: ["api/skip"],
  });
  expect(index.summary).toMatchObject({
    leads: 5,
    dependencies: { manifests: 7, versions: 6, unparsed: 1 },
  });
  await index.stage(root, new AbortController().signal);
  const rows = (await readFile(join(root, "index.jsonl"), "utf8"))
    .split("\n")
    .map((line) => JSON.parse(line));
  expect(rows[0]).toMatchObject({
    package: "PyPI:test-dep",
    via: { manifest: "api/uv.lock", importer: "framework" },
  });
  expect(rows.map((row) => row.package).sort()).toEqual([
    "Maven:example:core",
    "PyPI:test-dep",
    "crates.io:demo",
    "npm:@scope/test",
    "npm:codec",
  ]);
});
