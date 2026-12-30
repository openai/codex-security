import { expect, test } from "bun:test";
import { zipSync } from "fflate";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { main } from "../src/cli.js";
import { installedPackages } from "../src/installed-packages.js";
import { MAX_ZIP_ENTRY_SIZE } from "../src/runtime.js";
import { dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { throwing } from "./support/errors.js";
import { writeJson } from "./support/json.js";
import { osvArchive } from "./support/lead-tools.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("dependency help lists the alerts subcommand", async () => {
  const { runCli, stdout, stderr } = createCliTest(main);
  expect(
    await runCli(["dependency", "--help"], dependencies()),
    stderr.text(),
  ).toBe(0);
  expect(stdout.text()).toContain("alerts");
});

test("dependency alerts exports locked releases without inference or source grants", async () => {
  await using tmp = await scopedTemporaryDirectory("dependency-alerts-");
  const repository = join(tmp.path, "repo");
  await mkdir(join(repository, "sub project"), { recursive: true });
  await writeJson(join(repository, "sub project", "package-lock.json"), {
    packages: { "node_modules/decoder": { version: "1.0.0" } },
  });
  await writeFile(
    join(repository, "sub project", "pnpm-lock.yaml"),
    `packages:
  decoder@1.0.0: {resolution: {integrity: sha512-test}}
  decoder@1.0.0: {resolution: {integrity: sha512-test}, dev: true}`,
  );
  const deps = dependencies({ currentDirectory: tmp.path });
  deps.createSecurity = throwing("Unexpected inference");
  deps.requestLeadData = async (url) => {
    expect(url).toBe(
      "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
    );
    return osvArchive({
      id: "GHSA-example",
      aliases: ["CVE-2099-1000"],
      affected: [
        { package: { name: "decoder", ecosystem: "npm" }, versions: ["1.0.0"] },
      ],
    });
  };
  const { runCli, stdout, stderr } = createCliTest(main);
  expect(
    await runCli(["dependency", "alerts", "repo"], deps),
    stderr.text(),
  ).toBe(0);
  expect(stderr.text()).toContain(
    "sub project/pnpm-lock.yaml: 1 duplicate pnpm package ID",
  );
  const report = JSON.parse(stdout.text());
  expect(report.version).toBe("2.1.0");
  expect(report.runs[0]).not.toHaveProperty("invocations");
  const [alert] = report.runs[0].results;
  expect(alert.ruleId).toBe("CVE-2099-1000");
  expect(alert.locations[0].physicalLocation.artifactLocation.uri).toBe(
    "sub%20project/package-lock.json",
  );
  expect(alert.properties.advisories[0].affected[0].matches).toEqual([
    {
      version: "1.0.0",
      locations: [],
      lockfiles: [
        "sub project/package-lock.json",
        "sub project/pnpm-lock.yaml",
      ],
    },
  ]);
});

test("pnpm alerts identify relative tarballs without a public npm source, even across lockfiles", async () => {
  await using tmp = await scopedTemporaryDirectory("pnpm-alerts-");
  await mkdir(join(tmp.path, "app"));
  await writeFile(
    join(tmp.path, "pnpm-lock.yaml"),
    `packages:
  codec@1.0.0: {resolution: {tarball: https://registry.npmjs.org/codec/-/codec-1.0.0.tgz}}
`,
  );
  await writeFile(
    join(tmp.path, "app", "pnpm-lock.yaml"),
    `packages:
  codec@1.0.0: {resolution: {tarball: codec/download/codec-1.0.0.tgz}}
  registry.npmjs.org/codec/1.0.0: {resolution: {registry: https://registry.npmjs.org, tarball: codec/-/codec-1.0.0.tgz}}
  registry.npmjs.org/codec/2.0.0: {resolution: {tarball: codec/-/codec-2.0.0.tgz}}
  # Repeated entries for the same ID can supply the registry and tarball separately.
  codec@3.0.0: {resolution: {registry: https://REGISTRY.NPMJS.ORG:443}}
  codec@3.0.0: {resolution: {tarball: codec/-/codec-3.0.0.tgz}}
  registry.npmjs.org/codec/4.0.0: {resolution: {registry: https://registry.npmjs.org/, tarball: codec/-/codec-4.0.0.tgz}}
  example.org/codec/5.0.0: {resolution: {registry: https://registry.npmjs.org/, tarball: codec/download/codec-5.0.0.tgz}}
  codec@6.0.0: {resolution: {registry: https://registry.npmjs.org/mirror/, tarball: codec/-/codec-6.0.0.tgz}}
  registry.npmjs.org/codec/7.0.0: {resolution: {registry: https://example.org, tarball: codec/-/codec-7.0.0.tgz}}
`,
  );
  const advisory = (id: string, versions: string[]) => ({
    id,
    summary: "Unsafe decoding",
    affected: [{ package: { name: "codec", ecosystem: "npm" }, versions }],
  });
  const mixed = ["1.0.0", "2.0.0", "3.0.0", "5.0.0", "6.0.0", "7.0.0"];
  const deps = dependencies({ currentDirectory: tmp.path });
  deps.requestLeadData = async () =>
    osvArchive(
      advisory("GHSA-mixed", mixed),
      advisory("GHSA-known", ["3.0.0", "4.0.0"]),
    );
  const { runCli, stdout, stderr } = createCliTest(main);
  expect(await runCli(["dependency", "alerts"], deps), stderr.text()).toBe(0);
  const { results } = JSON.parse(stdout.text()).runs[0];
  expect(results).toHaveLength(2);
  const result = (id: string) => {
    const alert = results.find(
      ({ ruleId }: { ruleId: string }) => ruleId === id,
    );
    const matches: { version: string; lockfiles: string[] }[] =
      alert.properties.advisories[0].affected[0].matches;
    return {
      text: alert.message.text,
      versions: matches.map(({ version }) => version).sort(),
      matches,
    };
  };
  const known = result("GHSA-known");
  expect(known.text).toBe("Unsafe decoding");
  expect(known.versions).toEqual(["3.0.0", "4.0.0"]);
  const { text, versions, matches } = result("GHSA-mixed");
  expect(text).toContain("Unsafe decoding");
  expect(text).toContain("public npm registry");
  expect(stdout.text()).not.toContain("example.org");
  expect(text).toContain("1.0.0");
  expect(text).toContain("2.0.0");
  expect(text).not.toContain("3.0.0");
  expect(text).toContain("5.0.0");
  expect(text).toContain("6.0.0");
  expect(text).toContain("7.0.0");
  expect(text).toMatch(/verify/i);
  expect(versions).toEqual(mixed);
  expect(
    matches.find(({ version }) => version === "1.0.0")?.lockfiles.sort(),
  ).toEqual(["app/pnpm-lock.yaml", "pnpm-lock.yaml"]);
});

test("dependency alerts skips only the Git copy of a vendored crate", async () => {
  await using tmp = await scopedTemporaryDirectory("cargo-alerts-");
  const dir = join(tmp.path, "vendor", "codec");
  await mkdir(dir, { recursive: true });
  const release = 'name = "codec"\nversion = "1.2.0"\n';
  await writeFile(join(dir, "Cargo.toml"), "[package]\n" + release);
  await writeJson(join(dir, ".cargo-checksum.json"), {
    files: {},
    package: null,
  });
  const deps = dependencies({ currentDirectory: tmp.path });
  deps.requestLeadData = throwing("Unexpected OSV request for a Git crate");
  const { runCli, stdout, stderr } = createCliTest(main);
  expect(await runCli(["dependency", "alerts"], deps)).toBe(0);
  expect(JSON.parse(stdout.text()).runs[0].results).toEqual([]);
  expect(stderr.text()).toContain("codec@1.2.0");
  expect(stderr.text()).toContain("vendor/codec/Cargo.toml");
  expect(stderr.text()).toContain("not checked against crates.io advisories");
  await expect(
    installedPackages({
      repository: tmp.path,
      excludePaths: [],
      signal: new AbortController().signal,
    }),
  ).rejects.toThrow("codec@1.2.0");

  await writeFile(
    join(tmp.path, "Cargo.lock"),
    "[[package]]\n" + release + 'source = "sparse+https://index.crates.io/"\n',
  );
  deps.requestLeadData = async () =>
    osvArchive({
      id: "GHSA-example",
      affected: [
        {
          package: { name: "codec", ecosystem: "crates.io" },
          versions: ["1.2.0"],
        },
      ],
    });
  const mixed = createCliTest(main);
  expect(await mixed.runCli(["dependency", "alerts"], deps)).toBe(0);
  const [alert] = JSON.parse(mixed.stdout.text()).runs[0].results;
  expect(alert.properties.advisories[0].affected[0].matches).toEqual([
    { version: "1.2.0", locations: [], lockfiles: ["Cargo.lock"] },
  ]);
});

test("dependency alerts names uv releases it skipped until they are installed", async () => {
  await using tmp = await scopedTemporaryDirectory("uv-mirror-");
  const pin = (name: string, source: string, version = "1.0") =>
    `[[package]]\nname = "${name}"\nversion = "${version}"\nsource = { ${source} }\n`;
  const mirror = 'registry = "https://user:secret@mirror.example/simple"';
  const pypi = 'registry = "https://pypi.org/simple"';
  const app = pin("app", 'editable = "."') + pin("codec", mirror);
  // The nested project gets "shared" from PyPI. The app uses a mirror.
  const locks = {
    api: app + pin("shared", mirror),
    "api/worker":
      pin("codec", 'registry = "broken:secret"', "1.0.0") +
      pin("shared", pypi, "1.0.0"),
  };
  for (const [directory, text] of Object.entries(locks)) {
    await mkdir(join(tmp.path, directory));
    await writeFile(join(tmp.path, directory, "uv.lock"), text);
  }
  const deps = dependencies({ currentDirectory: tmp.path });
  deps.requestLeadData = async () =>
    osvArchive({
      id: "GHSA-example",
      affected: [
        { package: { name: "codec", ecosystem: "PyPI" }, versions: ["1.0"] },
      ],
    });
  async function alerts() {
    const { runCli, stdout, stderr } = createCliTest(main);
    expect(await runCli(["dependency", "alerts"], deps)).toBe(0);
    const { results } = JSON.parse(stdout.text()).runs[0];
    return { results, stderr: stderr.text() };
  }
  const strict = () =>
    installedPackages({
      repository: tmp.path,
      excludePaths: [],
      signal: new AbortController().signal,
    });
  await expect(strict()).rejects.toThrow("Skipped 2 Python releases");
  const skipped = await alerts();
  expect(skipped.results).toEqual([]);
  expect(skipped.stderr).not.toContain("secret");
  expect(skipped.stderr).toContain(
    "Skipped 2 Python releases in api/uv.lock, api/worker/uv.lock because the index (mirror.example, unknown) is not PyPI.",
  );

  async function install(dir: string, name: string, version = "1.0.0") {
    const pkg = join(tmp.path, dir, ".venv", name + "-1.0.dist-info");
    await mkdir(pkg, { recursive: true });
    await writeFile(
      join(pkg, "METADATA"),
      `Name: ${name}\nVersion: ${version}\n`,
    );
  }
  // A project with only public pins is still a separate installation.
  await mkdir(join(tmp.path, "api/public"));
  await writeFile(
    join(tmp.path, "api/public/uv.lock"),
    pin("codec", pypi, "1.0.0"),
  );
  await install("api/public", "codec");
  await install("api/worker", "codec");
  await install("api", "shared");
  await install("api", "codec", "1.0.0+vendor");
  await expect(strict()).rejects.toThrow(
    "Skipped 1 Python release in api/uv.lock because",
  );
  await install("api", "codec");
  expect(await strict()).toHaveLength(2);
  const found = await alerts();
  expect(found.results).toHaveLength(1);
  expect(found.stderr).not.toContain("Skipped");
});

test("an unresolved Go workspace replacement warns in alerts and fails strict inventory", async () => {
  await using tmp = await scopedTemporaryDirectory("go-workspace-");
  await mkdir(join(tmp.path, "api"));
  const mod = join(tmp.path, "api", "go.mod");
  await writeFile(
    mod,
    "module example.org/api\ngo 1.22\nrequire example.org/lib v1.0.0\nrequire shared v0.0.0\n",
  );
  await writeFile(
    join(tmp.path, "go.work"),
    "go 1.22\nuse ./api\nreplace shared => example.org/fork v1.2.0\n",
  );
  const deps = dependencies({ currentDirectory: tmp.path });
  deps.requestLeadData = async () =>
    osvArchive({
      id: "GHSA-example",
      affected: [
        {
          package: { name: "example.org/lib", ecosystem: "Go" },
          versions: ["v1.0.0"],
        },
      ],
    });
  const { runCli, stdout, stderr } = createCliTest(main);
  expect(await runCli(["dependency", "alerts"], deps), stderr.text()).toBe(0);
  expect(JSON.parse(stdout.text()).runs[0].results).toHaveLength(1);
  expect(stderr.text()).toMatch(/api\/go\.mod: .*go\.work/u);
  const strict = () =>
    installedPackages({
      repository: tmp.path,
      excludePaths: [],
      signal: new AbortController().signal,
    });
  await expect(strict()).rejects.toThrow(/api\/go\.mod: .*go\.work/u);
  await writeFile(mod, "require shared latest\n");
  await expect(strict()).rejects.toThrow("Could not parse");
});

test("dependency alerts emits an empty SARIF run offline for an empty repository", async () => {
  await using tmp = await scopedTemporaryDirectory("no-dependencies-");
  const deps = dependencies({ currentDirectory: tmp.path });
  deps.requestLeadData = throwing("Unexpected OSV request");
  const { runCli, stdout, stderr } = createCliTest(main);
  expect(await runCli(["dependency", "alerts"], deps), stderr.text()).toBe(0);
  expect(JSON.parse(stdout.text()).runs[0].results).toEqual([]);
});

test("dependency alerts reports a skipped oversized Maven library in SARIF and on stderr", async () => {
  await using tmp = await scopedTemporaryDirectory("maven-limit-");
  const archive = Buffer.from(
    zipSync({ "APP-INF/lib/codec.jar": zipSync({}) }),
  );
  // Declare an oversized entry in the central directory without allocating it.
  const entry = archive.indexOf("PK\x01\x02");
  archive.writeUInt32LE(MAX_ZIP_ENTRY_SIZE + 1, entry + 24);
  await writeFile(join(tmp.path, "app.ear"), archive);

  const deps = dependencies({ currentDirectory: tmp.path });
  deps.requestLeadData = throwing("Unexpected OSV request");
  const { runCli, stdout, stderr } = createCliTest(main);
  expect(await runCli(["dependency", "alerts"], deps), stderr.text()).toBe(0);
  const { results, invocations } = JSON.parse(stdout.text()).runs[0];
  expect(results).toEqual([]);
  expect(invocations).toEqual([
    {
      executionSuccessful: true,
      toolExecutionNotifications: [
        {
          level: "warning",
          message: { text: expect.stringContaining("app.ear") },
        },
      ],
    },
  ]);
  expect(stderr.text()).toContain(
    invocations[0].toolExecutionNotifications[0].message.text,
  );
});

test("dependency alerts summarizes unsupported lockfiles without changing SARIF", async () => {
  await using tmp = await scopedTemporaryDirectory("unsupported-lockfiles-");
  for (const lockfile of [
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "poetry.lock",
    "Pipfile.lock",
    "pdm.lock",
    "pylock.toml",
    "gradle.lockfile",
    "Gemfile.lock",
    "composer.lock",
    "packages.lock.json",
  ])
    await writeFile(join(tmp.path, lockfile), "");
  const deps = dependencies({ currentDirectory: tmp.path });
  deps.requestLeadData = throwing("Unexpected OSV request");
  const { runCli, stdout, stderr } = createCliTest(main);
  expect(await runCli(["dependency", "alerts"], deps), stderr.text()).toBe(0);
  expect(JSON.parse(stdout.text()).runs[0].results).toEqual([]);
  expect(stderr.text()).toContain(
    "11 unsupported dependency lockfiles: Gemfile.lock, Pipfile.lock, bun.lock.",
  );
  expect(stderr.text()).toContain(
    "Versions listed only there were not checked",
  );
});

test("dependency alerts reports an OSV outage instead of an empty report", async () => {
  await using tmp = await scopedTemporaryDirectory("installed-dependency-");
  const installed = join(tmp.path, "node_modules", "decoder");
  await mkdir(installed, { recursive: true });
  await writeJson(join(installed, "package.json"), {
    name: "decoder",
    version: "1.0.0",
  });
  const deps = dependencies({ currentDirectory: tmp.path });
  deps.requestLeadData = async () => new Response(null, { status: 503 });
  const { runCli, stdout, stderr } = createCliTest(main);
  expect(await runCli(["dependency", "alerts"], deps)).toBe(2);
  expect(stdout.text()).toBe("");
  expect(stderr.text()).toContain("OSV advisories for npm (HTTP 503)");
});
