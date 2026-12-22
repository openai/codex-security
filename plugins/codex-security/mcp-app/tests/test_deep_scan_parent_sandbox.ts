import assert from "node:assert/strict";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";

const { resolveDeepWorkerParentSandbox: inherit } = await importSource(
  "src/deep-scan/parent-sandbox.ts",
);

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
        : {}),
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
    assert.deepEqual(inherit(parent), { filesystemDenies: [] });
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
