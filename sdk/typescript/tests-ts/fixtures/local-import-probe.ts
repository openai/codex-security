import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { mkdir, realpath, writeFile } from "node:fs/promises";
import { join, parse } from "node:path";
import type { ExternalFindings } from "../../src/external-findings.js";
import {
  listLocalExternalFindings,
  prepareNormalizedLocalImport,
  type LocalExternalImportDependencies,
  type NormalizedLocalImportOptions,
} from "../../src/external-findings-local.js";

const name = process.argv[2] as keyof ImportProbes;
const payload = JSON.parse(process.argv[3]!);
const {
  input,
  source,
}: {
  input: ExternalFindings;
  source: Omit<NormalizedLocalImportOptions, "repository">;
} = payload;

function prepare(repository: string, deps?: LocalExternalImportDependencies) {
  return prepareNormalizedLocalImport(input, { repository, ...source }, deps);
}

const counts = { created: 2, updated: 0, unchanged: 0 };

async function assertProtectedState(repository: string, state: string) {
  let helperCalls = 0;
  const dependencies = {
    environment: { ...process.env, CODEX_SECURITY_STATE_DIR: state },
    runWorkbench: async () => {
      helperCalls++;
      return { findings: [], counts: { created: 0, updated: 0, unchanged: 0 } };
    },
  };
  const outside = /must be outside the protected scan root/;
  await assert.rejects(async () => {
    const prepared = await prepare(repository, dependencies);
    await prepared.import();
  }, outside);
  await assert.rejects(
    listLocalExternalFindings({ repository }, dependencies),
    outside,
  );
  assert.equal(helperCalls, 0, state);
  assert.equal(existsSync(state), false, state);
}

async function windowsPointers(root: string) {
  const drive = parse(root).root.slice(0, 2);
  const git = (args: string[]) =>
    execFileSync("git", args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  const createStore = (path: string) => {
    git(["init", "--quiet", "--bare", path]);
    // These stores back worktrees, so Git changes to the discovered checkout.
    git(["config", "--file", join(path, "config"), "core.bare", "false"]);
  };
  const cases = [];
  {
    const checkout = join(root, "drive-relative-checkout");
    const selected = join(checkout, "src");
    const common = join(root, "drive-relative-common.git");
    await mkdir(selected, { recursive: true });
    createStore(common);
    await writeFile(
      join(checkout, ".git"),
      "gitdir: " + drive + "..\\..\\drive-relative-common.git\n",
    );
    cases.push({ selected, common, protectedRoots: [common] });
  }
  {
    const checkout = join(root, "commondir-checkout");
    const selected = join(checkout, "src");
    const metadata = join(root, "linked-metadata");
    const discoveryCommon = join(checkout, "common.git");
    const configuredCommon = join(root, "common.git");
    await mkdir(selected, { recursive: true });
    await mkdir(metadata);
    createStore(discoveryCommon);
    createStore(configuredCommon);
    await writeFile(join(checkout, ".git"), "gitdir: " + metadata + "\n");
    await writeFile(join(metadata, "HEAD"), "ref: refs/heads/main\n");
    await writeFile(join(metadata, "commondir"), drive + "..\\common.git\n");
    cases.push({
      selected,
      common: configuredCommon,
      protectedRoots: [discoveryCommon, configuredCommon],
    });
  }
  let protectedRootCount = 0;
  for (const { selected, common, protectedRoots } of cases) {
    assert.notEqual(await realpath(process.cwd()), await realpath(selected));
    // Check Git's final metadata resolution before relying on the fixture.
    const actual = git([
      "-C",
      selected,
      "rev-parse",
      "--path-format=absolute",
      "--git-common-dir",
    ]);
    assert.equal(await realpath(actual), await realpath(common));
    for (const protectedRoot of protectedRoots) {
      await assertProtectedState(
        selected,
        join(protectedRoot, "runtime-state"),
      );
      protectedRootCount++;
    }
  }
  assert.equal(protectedRootCount, 3);
}

const probes = {
  async changeCaller(probe: {
    repository: string;
    unsafeState: string;
    stateDirectory: string;
    nextDirectory: string;
  }) {
    const { repository, unsafeState, stateDirectory, nextDirectory } = probe;
    const prepared = await prepare(repository);
    const environment = {
      ...process.env,
      CODEX_SECURITY_STATE_DIR: unsafeState,
    };
    const unsafe = await prepare(repository, { environment });
    environment.CODEX_SECURITY_STATE_DIR = stateDirectory;
    process.chdir(nextDirectory);
    await assert.rejects(unsafe.import(), /outside/);
    const result = await prepared.import();
    assert.equal(result.repository, repository);
    assert.deepEqual(result.counts, counts);
  },
  async callerMetadata(probe: {
    repository: string;
    callerDirectory: string;
    metadataRoots: string[];
    pointerPaths: string[];
    gitMarker: string;
    nodeMarker: string;
  }) {
    const { repository, callerDirectory, metadataRoots, pointerPaths } = probe;
    const originalCaller = process.cwd();
    const pointers = () =>
      pointerPaths.map((path) => readFileSync(path, "utf8"));
    const before = pointers();
    for (const metadataRoot of metadataRoots) {
      const state = join(metadataRoot, "security-state");
      const environment = { ...process.env, CODEX_SECURITY_STATE_DIR: state };
      process.chdir(originalCaller);
      const prepared = await prepare(repository, { environment });
      assert.equal(existsSync(state), false);
      process.chdir(callerDirectory);
      await assert.rejects(prepare(repository, { environment }), /outside/);
      await assert.rejects(
        listLocalExternalFindings({ repository }, { environment }),
        /outside/,
      );
      await assert.rejects(prepared.import(), /outside/);
      assert.equal(existsSync(state), false);
    }
    // The metadata shims must be excluded for both Git discovery and Node launch.
    const prepared = await prepare(repository, {
      sourceRepositories: [{ url: "https://github.com/example/project" }],
    });
    const result = await prepared.import();
    assert.deepEqual(result.counts, counts);
    assert.equal(existsSync(probe.gitMarker), false);
    assert.equal(existsSync(probe.nodeMarker), false);
    assert.deepEqual(pointers(), before);
  },
  async matchRemotes(probe: { repository: string; names: string[] }) {
    const prepareName = (name: string) =>
      prepareNormalizedLocalImport(
        { read: 0, findings: [], excluded: [] },
        { repository: probe.repository, ...source },
        { sourceRepositories: [{ url: `https://github.com/example/${name}` }] },
      );
    for (const name of probe.names) await prepareName(name);
    await assert.rejects(
      prepareName("other"),
      /does not match a configured remote/,
    );
  },
  async posixPointers(cases: { repository: string; state: string }[]) {
    assert.equal(cases.length, 4);
    for (const { repository, state } of cases)
      await assertProtectedState(repository, state);
  },
  windowsPointers,
};
export type ImportProbes = typeof probes;
await probes[name](payload.args);
console.log(name);
