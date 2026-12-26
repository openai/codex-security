import { expect, test } from "bun:test";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { main } from "../src/cli.js";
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

test("dependency alerts emits an empty SARIF run offline for an empty repository", async () => {
  await using tmp = await scopedTemporaryDirectory("no-dependencies-");
  const deps = dependencies({ currentDirectory: tmp.path });
  deps.requestLeadData = throwing("Unexpected OSV request");
  const { runCli, stdout, stderr } = createCliTest(main);
  expect(await runCli(["dependency", "alerts"], deps), stderr.text()).toBe(0);
  expect(JSON.parse(stdout.text()).runs[0].results).toEqual([]);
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
