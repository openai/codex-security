import { expect, test } from "bun:test";
import { mkdir, readdir, rename, symlink } from "node:fs/promises";
import { join } from "node:path";
import { matchDependencies, type PackagePin } from "../src/dependency-leads.js";
import { resolveDependencies } from "../src/dependency-tools.js";
import { readJson, writeJson } from "./support/json.js";
import { osvArchive, toolServer } from "./support/lead-tools.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("keeps eligible OSV ranges and symbols for the affected version only", async () => {
  const pin: PackagePin = {
    ecosystem: "Go",
    name: "example.org/codec",
    version: "v1.2.0",
  };
  const advisory = {
    id: "GO-2099-1234",
    aliases: ["CVE-2099-1234"],
    affected: [
      {
        package: pin,
        ecosystem_specific: {
          imports: [{ path: pin.name, symbols: ["Server.Decode"] }],
        },
        ranges: [
          {
            type: "SEMVER",
            events: [{ introduced: "1.0.0" }, { fixed: "2.0.0" }],
          },
        ],
      },
    ],
  };
  const { matches, alerts } = await matchDependencies(
    [pin, { ...pin, version: "v2.0.0" }],
    new AbortController().signal,
    async () =>
      osvArchive(
        advisory,
        { ...advisory, id: "withdrawn", withdrawn: "2024-01-01" },
        { ...advisory, id: "low", database_specific: { severity: "MODERATE" } },
      ),
  );

  expect(matches).toEqual([pin]);
  const source = "vendor/example.org/codec/codec.go";
  const results = alerts(new Map([[pin, source]]));
  expect(results).toHaveLength(1);
  expect(results[0]!.ruleId).toBe("CVE-2099-1234");
  expect(results[0]!.properties.advisories).toEqual([
    {
      ...advisory,
      affected: [
        {
          severity: "UNRATED",
          matches: [{ version: pin.version, source }],
          symbols: ["Server.Decode"],
        },
      ],
    },
  ]);
});

test("deduplicates pins and groups aliases only for the same resolved versions", async () => {
  const old: PackagePin = {
    ecosystem: "PyPI",
    name: "Test_Dep",
    version: "1.0",
  };
  const next = { ...old, version: "2.0" };
  const advisory = (id: string, versions: string[]) => ({
    id,
    aliases: ["CVE-2099-1234"],
    database_specific: { severity: "HIGH" },
    affected: [{ package: { ecosystem: "PyPI", name: "test-dep" }, versions }],
  });
  const requests: string[] = [];
  const { matches, alerts } = await matchDependencies(
    [old, { ...old, name: "test-dep" }, next],
    new AbortController().signal,
    async (url) => {
      requests.push(url);
      return osvArchive(
        advisory("PYSEC-1", ["1.0", "2.0"]),
        { ...advisory("GHSA-1", ["1.0"]), summary: "Requires legacy mode" },
        advisory("PYSEC-2", ["2.0"]),
      );
    },
  );

  expect(requests).toEqual([
    "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
  ]);
  expect(matches).toEqual([old, next]);
  const sources = new Map([[old, "vendor/test_dep/main.py"]]);
  const resolved = alerts(sources);
  expect(resolved).toHaveLength(1);
  expect(resolved[0]!.properties).toMatchObject({
    package: "PyPI:test-dep",
    advisories: [
      { id: "PYSEC-1" },
      { id: "GHSA-1", summary: "Requires legacy mode" },
    ],
  });
  sources.set(next, "vendor/v2/test_dep/main.py");
  expect(alerts(sources)).toHaveLength(3);
});

test("an inventory directory swap cannot redirect the OSV output", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-pins-");
  const scanDir = join(tmp.path, "work");
  const repository = join(tmp.path, "repo");
  await mkdir(scanDir);
  await mkdir(repository);

  const moved = join(scanDir, "moved");
  let directory: string;
  await resolveDependencies({
    scanDir,
    repository,
    paths: [],
    excludePaths: [],
    signal: new AbortController().signal,
    onSources() {},
    async run(_, overrides) {
      directory = join(scanDir, (await readdir(scanDir))[0]!);
      await writeJson(join(directory, "packages.json"), [
        { ecosystem: "npm", name: "example", version: "1.0.0" },
      ]);
      expect(await toolServer(overrides)!("match_dependencies")).toBe(true);
      const output = join(directory, "matches.json");
      expect(await readJson(output)).toEqual([]);
    },
    async request() {
      const response = osvArchive({ id: "TEST-1", affected: [] });
      try {
        await rename(directory, moved);
      } catch (error) {
        // Windows can block the swap while matches.json is open.
        if (process.platform !== "win32") throw error;
        expect(error).toMatchObject({ code: "EPERM", syscall: "rename" });
        return response;
      }
      await symlink(repository, directory, "junction");
      directory = moved;
      return response;
    },
  });
  expect(await readdir(repository)).toEqual([]);
});
