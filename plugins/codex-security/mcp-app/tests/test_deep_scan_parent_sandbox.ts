import assert from "node:assert/strict";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { mkdir, realpath, symlink, writeFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { testDirectories } from "./support/temporary-directories.ts";
import { executor } from "./support/deep-scan-executor-module.ts";
import {
  resolveDeepWorkerScratchAccess as scratch,
  resolveDeepWorkerParentSandbox as inherit,
} from "./support/parent-sandbox.ts";

function extra(permissionProfile: unknown) {
  return { _meta: { "codex/sandbox-state-meta": { permissionProfile } } };
}

function restricted(entries: unknown, options: Record<string, unknown> = {}) {
  return extra({
    type: "managed",
    file_system: { type: "restricted", entries, ...options },
  });
}

function special(kind: string, access = "read") {
  return { access, path: { type: "special", value: { kind } } };
}

function literal(path: string, access = "deny") {
  return { access, path: { type: "path", path } };
}

function glob(pattern: string, access = "deny") {
  return { access, path: { type: "glob_pattern", pattern } };
}

const root = special("root");
test("only exact named read grants carry the plugin and source roots into the worker", () => {
  const plugin = resolve("bundled plugin [fixture]");
  const source = resolve("private source [fixture]");
  const denied = join(source, "config.toml");
  for (const access of ["read", "write"]) {
    const parent = restricted([
      root,
      literal(plugin, access),
      literal(source, access),
      literal(dirname(source), "read"),
      literal(resolve("other-plugin"), "read"),
      literal(denied),
    ]);
    assert.deepEqual(inherit(parent, plugin, source), {
      filesystemDenies: [],
      literalFilesystemDenies: [denied],
      ...(access === "read"
        ? { pluginReadRoot: plugin, sourceReadRoot: source }
        : {
            filesystemWriteRules: [
              { path: plugin, access },
              { path: source, access },
              { path: dirname(source), access: "read" },
              { path: resolve("other-plugin"), access: "read" },
            ],
          }),
    });
  }
});

test("writable parent filesystem grants do not become worker grants", () => {
  for (const parent of [
    extra({
      type: "managed",
      network: "enabled",
      file_system: { type: "unrestricted" },
    }),
    restricted([
      root,
      special("project_roots", "write"),
      special("tmpdir", "write"),
    ]),
  ])
    assert.deepEqual(
      executor.workerPermissionProfile(inherit(parent)).filesystem,
      { ":root": "read" },
    );
});

test("literal and glob denials with identical text survive together", () => {
  const parent = restricted(
    [
      root,
      glob("/repo/[ab]"),
      literal("/repo/[ab]"),
      glob("/repo-b/**/*.pem", "none"),
      {
        access: "none",
        path: { type: "generated_default_path", path: "/repo/*.env" },
      },
      literal("/repo/?.env"),
    ],
    { glob_scan_max_depth: 3 },
  );
  assert.deepEqual(inherit(parent), {
    filesystemDenies: ["/repo/[ab]", "/repo-b/**/*.pem"],
    literalFilesystemDenies: ["/repo/[ab]", "/repo/*.env", "/repo/?.env"],
    globScanMaxDepth: 3,
  });
});

test("forwarded metadata retains the same denial and rejects conflicts", () => {
  const direct = restricted([root, literal("/repo/.env")]);
  for (const request of [
    { requestInfo: direct },
    { ...direct, requestInfo: structuredClone(direct) },
  ]) {
    assert.deepEqual(inherit(request), {
      filesystemDenies: [],
      literalFilesystemDenies: ["/repo/.env"],
    });
  }
  assert.throws(
    () => inherit({ ...direct, requestInfo: restricted([root]) }),
    /conflicting sandbox metadata/,
  );
});

test("unsupported parent restrictions fail before a worker can start", () => {
  for (const parent of [
    {},
    extra(null),
    extra({ type: "external", file_system: { type: "unrestricted" } }),
    extra({ type: "disabled", file_system: { type: "unrestricted" } }),
    extra({ type: "managed", file_system: null }),
    extra({
      type: "managed",
      file_system: { type: "unknown", entries: [root] },
    }),
    restricted("not-an-array"),
    restricted([literal("/limited", "read")]),
    restricted([
      {
        access: "read",
        path: { type: "special", value: { kind: "root", subpath: "limited" } },
      },
    ]),
    restricted([root, special("tmpdir", "deny")]),
    restricted([root, special("unknown")]),
    restricted([root, glob("**/*.env")]),
    restricted([root, glob("/repo/*.env", "write")]),
    restricted([root, glob("/repo/*.env", "read")]),
    restricted([
      root,
      { ...literal("/private"), missing_path_behavior: "skip" },
    ]),
    restricted([root, literal("relative/private")]),
    restricted([root, literal("", "read")]),
    restricted([root], { glob_scan_max_depth: 0 }),
    restricted([root], { glob_scan_max_depth: 2, globScanMaxDepth: 3 }),
  ]) {
    assert.throws(
      () => inherit(parent),
      { name: "DeepScanNonRetryableError" },
      JSON.stringify(parent),
    );
  }
  assert.throws(
    () => inherit(restricted([root, glob("codex-project-roots://**/*.pem")])),
    {
      name: "DeepScanNonRetryableError",
      message: /symbolic project-roots denial metadata/,
    },
  );
});

test("clips parent grants to a literal directory and retains narrower permissions", async (t) => {
  const base = await testDirectories(t).create("worker[1]-");
  const target = join(base, "source");
  const leaf = join(base, "scratch]");
  const secret = join(leaf, "secret");
  const readonly = join(leaf, "cache");
  const pattern = join(leaf, "**", "*.key");
  const write = literal(base, "write");
  const parent = inherit(
    restricted([
      root,
      write,
      literal(readonly, "read"),
      literal(secret),
      glob(pattern),
    ]),
  );
  const grant = await scratch(parent, leaf, target);
  assert.deepEqual(grant, { writePath: leaf, readOnlyPaths: [readonly] });
  assert.deepEqual(
    executor.workerPermissionProfile(parent, undefined, grant).filesystem,
    {
      ":root": "read",
      [leaf]: { ".": "write" },
      [readonly]: { ".": "read" },
      [secret]: { ".": "deny" },
      [pattern]: "deny",
    },
  );
  for (const entries of [
    [],
    [write, literal(leaf)],
    [write, literal(leaf, "read")],
    [write, special("tmpdir")],
    [write, special("project_roots")],
    [special("tmpdir", "write")],
    [special("root", "write")],
  ])
    assert.equal(
      await scratch(inherit(restricted([root, ...entries])), leaf, target),
      undefined,
    );
  for (const candidate of [target, base, join(target, "nested")])
    assert.equal(await scratch(parent, candidate, target), undefined);
  const volume = restricted([special("root", "write")]);
  const state = volume._meta["codex/sandbox-state-meta"];
  const fromVolume = (sandboxCwd: string) =>
    inherit({
      _meta: { "codex/sandbox-state-meta": { ...state, sandboxCwd } },
    });
  assert.equal(
    (await scratch(fromVolume(pathToFileURL(base).href), leaf, target))
      ?.writePath,
    leaf,
  );
  if (process.platform === "win32") {
    assert.equal(
      await scratch(
        fromVolume(base.toLowerCase().startsWith("c:") ? "D:\\" : "C:\\"),
        leaf,
        target,
      ),
      undefined,
    );
    assert.equal(
      await scratch(
        inherit(
          restricted([
            root,
            literal(base.toUpperCase(), "write"),
            literal(leaf.toLowerCase(), "read"),
          ]),
        ),
        leaf,
        target,
      ),
      undefined,
    );
  } else {
    const tmp = inherit(restricted([root, special("slash_tmp", "write")]));
    // The executor resolves the temporary root before choosing a scratch leaf.
    const candidate = join(await realpath("/tmp"), "worker-scratch");
    assert.equal((await scratch(tmp, candidate, target))?.writePath, candidate);
  }
});

test("worker scratch respects metadata, gitdir pointers and alias carveouts", async (t) => {
  const base = await testDirectories(t).create("worker-metadata-");
  const target = join(base, "source");
  const grant = join(base, "writable");
  const alias = join(base, "alias");
  const git = join(grant, "gitdir");
  const leaf = join(grant, "worker");
  await mkdir(git, { recursive: true });
  await mkdir(leaf);
  await mkdir(target);
  await symlink(grant, alias, "junction");
  await writeFile(join(grant, ".git"), "gitdir: ./gitdir\n");
  const write = literal(alias, "write");
  const parent = (...rules: unknown[]) =>
    inherit(restricted([root, write, ...rules]));
  for (const name of [".git", ".agents", ".codex", "gitdir"])
    assert.equal(
      await scratch(parent(), join(grant, name, "scratch"), target),
      undefined,
    );
  assert.ok(
    await scratch(parent(literal(git, "write")), join(git, "scratch"), target),
  );
  const link = join(leaf, "private");
  await symlink(target, link, "junction");
  assert.deepEqual(
    await scratch(
      parent(literal(join(alias, "worker", "private"), "read")),
      leaf,
      target,
    ),
    { writePath: leaf, readOnlyPaths: [link] },
  );
  await symlink(leaf, join(grant, ".codex"), "junction");
  assert.equal(await scratch(parent(), leaf, target), undefined);
});
