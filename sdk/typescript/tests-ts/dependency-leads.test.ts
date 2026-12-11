import { mkdir, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { expect, mock, test } from "bun:test";
import { zipSync } from "fflate";
import { main } from "../src/cli.js";
import {
  dependencyInventory,
  dependencyAlerts,
} from "../src/dependency-leads.js";
import { dependencies } from "./cli-fixtures.js";
import { TestClient } from "./support/api-client.js";
import { createCliTest } from "./support/cli-run.js";
import { rejecting, throwing } from "./support/errors.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

function archive(...records: unknown[]) {
  const files = Object.fromEntries(
    records.map((record, i) => [
      i + ".json",
      Buffer.from(JSON.stringify(record)),
    ]),
  );
  return new Response(Buffer.from(zipSync(files)));
}

function advisory(ecosystem: string, name: string, versions = ["1.2.0"]) {
  return {
    id: name,
    database_specific: { severity: "HIGH" },
    affected: [{ package: { ecosystem, name }, versions }],
  };
}

test("keeps only affected Go versions and symbols, skipping withdrawn, moderate and replaced dependencies", async () => {
  await using temp = await scopedTemporaryDirectory("go-leads-");
  const repo = temp.path;
  await writeFile(
    join(repo, "go.mod"),
    "require (\n example.org/codec v1.2.0\n example.org/other v1.2.0\n)\nreplace example.org/other => ../fork\n",
  );
  await mkdir(join(repo, "api"));
  await writeFile(
    join(repo, "api/go.mod"),
    "require example.org/codec v2.0.0\n",
  );
  const pkg = { ecosystem: "Go", name: "example.org/codec" };
  const entry = (symbol: string) => ({
    package: pkg,
    ecosystem_specific: { imports: [{ path: pkg.name, symbols: [symbol] }] },
  });
  const selected = {
    id: "EXAMPLE",
    aliases: ["CVE-2099-1234"],
    details: "The input must cross a frame boundary.",
    affected: [
      {
        ...entry("Server.Decode"),
        ranges: [
          {
            type: "SEMVER",
            events: [{ introduced: "1.0.0" }, { fixed: "2.0.0" }],
          },
        ],
      },
      { ...entry("Encode"), versions: ["v3.0.0"] },
    ],
  };
  const request = async () =>
    archive(
      selected,
      { ...selected, id: "withdrawn", withdrawn: "2024-01-01" },
      { ...selected, id: "low", database_specific: { severity: "MODERATE" } },
      advisory("Go", "example.org/other", ["v1.2.0"]),
    );
  const inventory = await dependencyInventory(repo, {
    paths: [],
    excludePaths: [],
  });
  const alerts = await dependencyAlerts(
    inventory,
    new AbortController().signal,
    request,
  );
  expect(inventory.summary).toMatchObject({ versions: 2 });
  expect(alerts).toHaveLength(1);
  const { ruleId, properties } = alerts[0]!;
  expect(ruleId).toBe(selected.aliases[0]!);
  expect(properties.package).toBe("Go:example.org/codec");
  expect(properties.advisories).toEqual([
    {
      ...selected,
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
  await using temp = await scopedTemporaryDirectory("manifest-leads-");
  const repo = temp.path;
  const manifests = {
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
  };
  for (const [file, text] of Object.entries(manifests)) {
    const path = join(repo, file);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, text);
  }
  await symlink(join(repo, "outside"), join(repo, "api", "link"), "junction");
  const request = async () =>
    archive(
      advisory("npm", "@scope/test"),
      advisory("PyPI", "test-dep"),
      advisory("npm", "codec"),
      advisory("npm", "dev-only"),
      advisory("Maven", "example:core"),
      advisory("crates.io", "demo"),
      advisory("PyPI", "excluded"),
      advisory("PyPI", "outside"),
    );
  const inventory = await dependencyInventory(repo, {
    paths: ["api"],
    excludePaths: ["api/skip"],
  });
  const alerts = await dependencyAlerts(
    inventory,
    new AbortController().signal,
    request,
  );
  expect(inventory.summary).toMatchObject({
    manifests: 7,
    versions: 6,
    unparsed: 1,
  });
  const rows = alerts.map((result) => result.properties);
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

test("an OSV failure stops the scan before runtime setup, even after another ecosystem matched", async () => {
  await using root = await scopedTemporaryDirectory("leads-osv-");
  const repo = join(root.path, "repo");
  await mkdir(repo);
  await writeFile(join(repo, "go.mod"), "require example.org/codec v1.2.0\n");
  await writeFile(join(repo, "requirements.txt"), "private-package==1.2.0\n");
  const environment = { CODEX_SECURITY_STATE_DIR: join(root.path, "state") };
  const prepareRuntime = mock(rejecting("OSV failed before runtime setup"));
  for (const fail of [
    throwing("Network unavailable"),
    () => new Response(null, { status: 403 }),
    () => new Response(null, { status: 503 }),
    () => new Response("bad ZIP"),
    () => archive(),
    () => archive({}),
  ]) {
    const { runCli, stderr } = createCliTest(main);
    const status = await runCli(["scan", repo, "--leads=dependencies"], {
      ...dependencies({ environment, currentDirectory: root.path }),
      createSecurity: (config) =>
        new TestClient(config, {
          environment,
          prepareRuntime,
          requestLeadData: async (url) =>
            url.endsWith("/Go/all.zip")
              ? archive(advisory("Go", "example.org/codec", ["v1.2.0"]))
              : fail(),
        }),
    });
    expect(status).toBe(2);
    expect(stderr.text()).toContain("OSV advisories for PyPI");
    expect(stderr.text()).toContain("--leads ./advisories.sarif");
    expect(stderr.text()).not.toMatch(/credentials|API key/);
  }
  expect(prepareRuntime).not.toHaveBeenCalled();
});
