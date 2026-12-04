import { ok, strictEqual } from "node:assert/strict";
import * as fs from "node:fs/promises";
import { dirname, join } from "node:path";
import { setImmediate } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { spyOn } from "bun:test";
import type { ExternalFindings } from "../../src/external-findings.js";
import { prepareLocalExternalImport } from "../../src/external-findings-import.js";
import {
  listLocalExternalFindings,
  prepareNormalizedLocalImport,
  type LocalExternalImportDependencies,
} from "../../src/external-findings-local.js";
import { resolveTrustedExecutable } from "../../src/trusted-executable.js";

const repository = process.argv[2]!;
const state = process.argv[3]!;
const plugin = fileURLToPath(new URL("../../_bundled_plugin", import.meta.url));
const controller = new AbortController();
const { signal } = controller;

type Lookup = readonly [
  method: "lstat" | "realpath" | "stat" | "readFile",
  path: string,
  ...paths: string[],
];
const resolutionPaths = {
  repository: ["realpath", repository],
  "prepare-state": ["realpath", state],
  "read-state": ["realpath", state],
  "prepare-metadata": ["lstat", join(repository, "HEAD")],
  "prepare-snyk-remotes": ["lstat", join(repository, ".git", "remotes")],
} as const;

function roots(directory: string): Lookup {
  return ["lstat", directory, join(directory, ".git")];
}

async function executable(name: string) {
  const tool = await resolveTrustedExecutable(name, process.env, [repository]);
  ok(tool, `Expected a trusted ${name} executable`);
  return tool.executable;
}

const setupPaths = {
  "selected-roots": () => roots(repository),
  "caller-roots": async () => roots(await fs.realpath(process.cwd())),
  "plugin-manifest": () => [
    "lstat",
    join(plugin, ".codex-plugin", "plugin.json"),
  ],
  "plugin-path": () => ["realpath", plugin],
  "git-executable": async () => [
    "stat",
    await fs.realpath(await executable("git")),
  ],
  "workbench-path": async () => ["realpath", dirname(await executable("node"))],
} satisfies Record<string, () => Lookup | Promise<Lookup>>;

export type PendingImport =
  | { file: string }
  | { resolution: keyof typeof resolutionPaths; input: ExternalFindings }
  | {
      setup: keyof typeof setupPaths;
      input: ExternalFindings;
      operation: "prepare" | "read" | "import";
    };

async function cancelDuring(
  [method, ...paths]: Lookup,
  start: () => Promise<unknown>,
  release?: Error | Buffer,
) {
  const original = fs[method];
  const gates = await Promise.all(
    paths.map(async (path) => ({
      path,
      value: release ?? (await original(path)),
      entered: Promise.withResolvers<void>(),
      pending: Promise.withResolvers<unknown>(),
    })),
  );
  const lookup = (path: unknown, ...args: unknown[]) => {
    // Normalization also probes byte paths. Only hold the exact string paths.
    const gate = gates.find((gate) => gate.path === path);
    if (!gate) return Reflect.apply(original, fs, [path, ...args]);
    gate.entered.resolve();
    return gate.pending.promise;
  };
  const reason = new Error("Synthetic import cancellation");
  let outcome: unknown;
  using _lookup = spyOn(fs, method).mockImplementation(
    lookup as typeof original,
  );
  const settled = start().catch((error) => {
    outcome = error;
  });
  await Promise.all(gates.map((gate) => gate.entered.promise));
  controller.abort(reason);
  await setImmediate();
  try {
    strictEqual(outcome, reason);
  } finally {
    for (const { pending, value } of gates.splice(0)) {
      if (value instanceof Error) pending.reject(value);
      else pending.resolve(value);
    }
    await settled;
  }
  await setImmediate();
  strictEqual(outcome, reason);
}

const probe: PendingImport = JSON.parse(process.argv[4]!);
if ("file" in probe) {
  const options = {
    repository,
    provider: "wiz",
    sourceKey: "example-project/main",
  } as const;
  await cancelDuring(
    ["readFile", probe.file],
    () => prepareLocalExternalImport(probe.file, options, { signal }),
    Buffer.from("[]"),
  );
} else {
  const sources = [{ url: "https://github.com/example/project" }];
  const dependencies: LocalExternalImportDependencies = { signal };
  const options = {
    repository,
    provider: "snyk",
    sourceKey: "synthetic-project",
  } as const;
  const prepare = () =>
    prepareNormalizedLocalImport(probe.input, options, dependencies);
  const read = () => listLocalExternalFindings({ repository }, dependencies);
  if ("setup" in probe) {
    let calls = 0;
    const lookup = await setupPaths[probe.setup]();
    let release: Error | undefined;
    dependencies.sourceRepositories =
      probe.setup === "git-executable" ? sources : [];
    if (probe.setup === "workbench-path") {
      const directory = lookup[1];
      dependencies.environment = {
        ...Object.fromEntries(
          Object.entries(process.env).filter(
            ([name]) => name.toUpperCase() !== "PATH",
          ),
        ),
        PATH: directory,
      };
      await fs.realpath(directory);
      release = Object.assign(new Error("Synthetic PATH lookup failure"), {
        code: "EIO",
      });
    } else {
      dependencies.runWorkbench = async () => {
        calls++;
        return {
          findings: [],
          counts: { created: 0, updated: 0, unchanged: 0 },
        };
      };
    }
    const prepared = probe.operation === "import" ? await prepare() : undefined;
    const start = prepared
      ? () => prepared.import()
      : probe.operation === "prepare"
        ? prepare
        : read;
    await cancelDuring(lookup, start, release);
    strictEqual(calls, 0);
  } else {
    const failure = new Error("Synthetic filesystem failure");
    const preparing = probe.resolution.startsWith("prepare-");
    if (preparing) dependencies.sourceRepositories = sources;
    await cancelDuring(
      resolutionPaths[probe.resolution],
      preparing ? prepare : read,
      failure,
    );
  }
}
console.log("CANCELLED");
