import assert from "node:assert/strict";
import childProcess, { execFile } from "node:child_process";
import { open, rm, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import test, { after } from "node:test";
import { promisify } from "node:util";
import { createDependencyTracer } from "../src/dependency-trace/trace.ts";
import { traceResponse } from "../src/dependency-trace/response.ts";
import {
  localProvider as createProvider,
  openTraceCheckout,
} from "../src/dependency-trace/provider.ts";
import type { TraceScope } from "../src/dependency-trace/types.ts";
import { resolveTrustedExecutable } from "../src/trusted-executable.ts";
import { importSource, syncBuiltinMocks } from "./import-module.ts";
import { writeSources } from "./support/dependency-trace.ts";
import { replaceEnvironment } from "./support/environment.ts";
import { available } from "./support/native-trace-rules.ts";
import { testDirectories } from "./support/temporary-directories.ts";

const { createDiscoveryScope } = await importSource(
  "src/dependency-trace/discovery-scope.ts",
);
const rg = await available("rg");
const signal = new AbortController().signal;

function localProvider(root: string) {
  const provider = createProvider(root);
  after(provider.close);
  return provider;
}

test("discovery distinguishes text leads from files with structural analyzers", async (t) => {
  if (!rg) return t.skip("rg required");
  const root = await testDirectories(t).create("trace-discovery-");
  const recipe = "FROM debian:stable\nRUN apt-get install -y ffmpeg\n";
  const containers = {
    ".ci.Dockerfile": recipe,
    Dockerfile: recipe,
    "ci.Containerfile": recipe,
    "deploy/Containerfile.ci": recipe,
    "deploy/Dockerfile.prod": recipe,
    "prod.Dockerfile": recipe,
  };
  const manifests = [
    ".github/requirements/lint.txt",
    "dart/pubspec.lock",
    "dart/pubspec.yaml",
    "dotnet/.tools.csproj",
    "dotnet/App.csproj",
    "dotnet/Directory.Build.props",
    "dotnet/Directory.Packages.props",
    "dotnet/Lib.fsproj",
    "dotnet/Old.vbproj",
    "dotnet/packages.config",
    "dotnet/packages.lock.json",
    "elixir/mix.exs",
    "elixir/mix.lock",
    "gradle/libs.versions.toml",
    "php/composer.json",
    "php/composer.lock",
    "python/.requirements.txt",
    "python/dev-requirements.txt",
    "python/pdm.lock",
    "python/pylock.toml",
    "python/requirements/base.txt",
    "python/requirements/extras/video.txt",
    "ruby/example.gemspec",
    "swift/Package.resolved",
    "swift/Package.swift",
  ];
  await writeSources(root, {
    ...containers,
    ...Object.fromEntries(manifests.map((file) => [file, '"ffmpeg"\n'])),
    "dotnet/App.csproj.user": "ffmpeg\n",
    "docs/guide.md": "image_lib decode ffmpeg\n",
    "docs/notes.txt": "image_lib ffmpeg\n",
    "python/requirements/README.md": "ffmpeg\n",
    "batch/consumer.js": "decoder.decode(input);\n",
    "preview/consumer.js": "decoder.decode(input);\n",
    "batch/package.json": '{"dependencies":{"image_lib":"1"}}\n',
    "preview/package.json": '{"dependencies":{"image_lib":"1"}}\n',
  });
  const provider = localProvider(root);
  async function check(scope: TraceScope, next: string[], matches = next) {
    const result = await provider.run(scope, signal);
    assert.equal(result.complete, true, result.reason ?? "incomplete search");
    assert.deepEqual(result.next.map(({ path }) => path).sort(), next);
    assert.deepEqual(
      result.textMatches?.map(({ source }) => source).sort(),
      matches,
    );
  }
  const search: TraceScope = {
    kind: "search",
    path: ".",
    package: "image_lib",
    symbol: "decode",
  };
  await check(search, ["batch/consumer.js", "preview/consumer.js"]);
  await check({ ...search, symbol: undefined }, [
    "batch/package.json",
    "preview/package.json",
  ]);
  await check(
    { kind: "manifests", package: "ffmpeg", path: "." },
    ["Dockerfile"],
    [...Object.keys(containers), ...manifests].sort(),
  );
});

test("requirements directories are relative to the checkout, even for nested scopes", async (t) => {
  if (!rg) return t.skip("rg required");
  const root = join(
    await testDirectories(t).create("trace-nested-"),
    "requirements",
  );
  const manifest = "app/requirements/extras/base.txt";
  await writeSources(root, {
    [manifest]: "image_lib==1\n",
    "app/requirements/extras/other.txt": "different\n",
    "app/requirements-old/notes.txt": "image_lib\n",
    "notes.txt": "image_lib\n",
  });
  const provider = localProvider(root);
  for (const path of [".", "app/requirements/extras"]) {
    const result = await provider.run(
      { kind: "manifests", package: "image_lib", path },
      signal,
    );
    assert.equal(result.complete, true, result.reason);
    assert.deepEqual(result.textMatches, [
      { source: manifest, text: "image_lib" },
    ]);
    assert.deepEqual(result.next, []);
  }
});

test("unreadable text files affect coverage only for eligible manifests", async (t) => {
  if (!rg || process.geteuid?.() === 0)
    return t.skip("requires ripgrep and an unprivileged user");
  const root = await testDirectories(t).create("trace-unreadable-");
  await writeSources(root, {
    "package.json": '{"dependencies":{"image_lib":"1"}}\n',
    "requirements/base.txt": "image_lib==1\n",
  });
  async function withUnreadable(name: string, run: () => Promise<void>) {
    const path = join(root, name);
    const windows = process.platform === "win32";
    await writeFile(path, "image_lib\n", windows ? {} : { mode: 0o000 });
    // Windows ignores POSIX mode bits. libuv's UV_FS_O_EXLOCK denies other opens.
    const lock = windows ? await open(path, 0x10000000) : undefined;
    try {
      await run();
    } finally {
      await lock?.close();
      await rm(path);
    }
  }
  const provider = localProvider(root);
  async function check(kind: "search" | "manifests", unreadable?: string) {
    const result = await provider.run(
      { kind, package: "image_lib", path: "." },
      signal,
    );
    assert.equal(result.complete, !unreadable, result.reason);
    if (unreadable)
      assert.ok(result.reason?.includes(unreadable), result.reason);
    assert.deepEqual(result.textMatches?.map(({ source }) => source).sort(), [
      "package.json",
      "requirements/base.txt",
    ]);
    assert.deepEqual(
      result.next.map(({ path }) => path),
      ["package.json"],
    );
  }
  await withUnreadable("notes.txt", async () => {
    await check("search");
    await check("manifests");
  });
  for (const name of ["dev-requirements.txt", "requirements/extra.txt"])
    await withUnreadable(name, () => check("manifests", name));
});

test("tracked requirements.txt survives a deadline during the first structural lookup", async (t) => {
  if (!rg || !(await available("git"))) return t.skip("rg and git required");
  const root = await testDirectories(t).create("trace-tracked-");
  await writeSources(root, {
    ".gitignore": "/requirements.txt\n",
    "requirements.txt": "sample==1",
    "package.json": '{"dependencies":{"sample":"1"}}',
    "requirements/base.txt": "other==1",
  });
  const git = (...args: string[]) =>
    promisify(execFile)("git", ["-C", root, ...args]);
  await git("init", "-q");
  await git("add", "-f", "requirements.txt");
  const checkout = openTraceCheckout(root);
  const tracer = createDependencyTracer(root, createProvider(checkout), 1);
  t.after(() => tracer.close());
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const openFile = checkout.readRoot.openFile.bind(checkout.readRoot);
  t.mock.method(checkout.readRoot, "openFile", (name: string) => {
    if (name === "package.json") t.mock.timers.tick(5000);
    return openFile(name);
  });
  const result = traceResponse(
    await tracer.trace({
      package: "sample",
      max_hops: 1,
      time_budget_ms: 5000,
    }),
  );
  assert.deepEqual(result.coverage.limits, ["time budget"]);
  assert.deepEqual(result.textMatches.map(({ source }) => source).sort(), [
    "package.json",
    "requirements.txt",
  ]);
});

test("Git discovery includes the worktree copy of force-tracked ignored files", async (t) => {
  if (!rg || !(await available("git"))) return t.skip("rg and git required");
  const dirs = testDirectories(t);
  const root = await dirs.create("trace-git-");
  const external = await dirs.create("outside-git-");
  const git = (...args: string[]) =>
    promisify(execFile)("git", ["-C", root, ...args]);
  await git("init", "-q");

  await writeSources(root, {
    ".gitignore": "vendor/\n",
    "vendor/.ci.Dockerfile": "before",
    "vendor/.requirements.txt": "before",
    "vendor/Requirements.txt": "before",
    "vendor/lib.py": "before",
    "vendor/package.json": "before",
    "vendor/requirements/base.txt": "before",
    "vendor/old/untrusted.py": "before",
    "vendor/old/requirements.txt": "before",
  });
  await git("add", "-f", "vendor");
  await writeSources(root, {
    "vendor/.ci.Dockerfile": "image_lib",
    "vendor/.requirements.txt": "image_lib",
    "vendor/Requirements.txt": "image_lib",
    "vendor/lib.py": "image_lib",
    "vendor/package.json": "image_lib",
    "vendor/requirements/base.txt": "image_lib",
    "vendor/requirements/untracked.txt": "image_lib",
    "vendor/dev-requirements.txt": "image_lib",
    "vendor/ignored.py": "image_lib",
    "vendor/catalog-info.yaml": "kind: Component\n",
    "new.txt": "image_lib",
  });
  await writeFile(join(external, "untrusted.py"), "image_lib");
  await writeFile(join(external, "requirements.txt"), "image_lib");
  await rm(join(root, "vendor", "old"), { force: true, recursive: true });
  await symlink(
    external,
    join(root, "vendor", "old"),
    process.platform === "win32" ? "junction" : "dir",
  );
  const provider = localProvider(root);
  const lookup = async (path: string, kind: "search" | "manifests") => {
    const result = await provider.run(
      { kind, package: "image_lib", path },
      signal,
    );
    assert.equal(result.complete, true, result.reason ?? "incomplete");
    const manifests = [
      "vendor/.ci.Dockerfile",
      "vendor/.requirements.txt",
      ...(["darwin", "win32"].includes(process.platform)
        ? ["vendor/Requirements.txt"]
        : []),
      "vendor/package.json",
      "vendor/requirements/base.txt",
    ];
    assert.deepEqual(
      result.textMatches?.map(({ source }) => source).sort(),
      kind === "search" ? ["vendor/lib.py", ...manifests].sort() : manifests,
    );
    return result.next.map(({ kind, path }) => [kind, path]).sort();
  };
  const file = ["file", "vendor/package.json"];
  assert.deepEqual(await lookup(".", "search"), [file]);
  assert.deepEqual(await lookup("vendor", "search"), [file]);
  assert.deepEqual(await lookup("vendor", "manifests"), [file]);
  await git("add", "-f", "vendor/catalog-info.yaml");
  assert.deepEqual(await lookup("vendor", "manifests"), [
    ["catalog", "vendor/catalog-info.yaml"],
    file,
  ]);
});

test("bundled ripgrep cannot bypass an ignored directory when Git is unavailable", async (t) => {
  if (!rg || !(await available("git"))) return t.skip("rg and git required");
  const root = await testDirectories(t).create("trace-bundled-git-");
  const tool = await resolveTrustedExecutable("rg", process.env, root);
  assert.ok(tool);
  await promisify(execFile)("git", ["-C", root, "init", "-q"]);
  await writeSources(root, {
    ".gitignore": "vendor/\n",
    "vendor/package.json": '{"dependencies":{"image_lib":"1"}}',
    "vendor/requirements/base.txt": "image_lib==1",
    "requirements/base.txt": "image_lib==2",
  });
  t.after(replaceEnvironment({ PATH: "" }));
  const bundledTools = t.mock.fn(() => dirname(tool.executable));
  const provider = createProvider(openTraceCheckout(root, bundledTools));
  t.after(provider.close);
  const scope = { kind: "search", package: "image_lib" } as const;
  const scoped = await provider.run({ ...scope, path: "vendor" }, signal);
  assert.equal(scoped.complete, false);
  assert.match(scoped.reason ?? "", /Git unavailable/);
  assert.deepEqual(scoped.textMatches ?? [], []);
  assert.deepEqual(scoped.next, []);

  // An explicit file request does not ask discovery to walk the directory.
  const exact = await provider.run(
    { kind: "file", package: scope.package, path: "vendor/package.json" },
    signal,
  );
  assert.equal(exact.complete, true, exact.reason);
  assert.deepEqual(
    exact.evidence.map(({ step }) => step.relation),
    ["depends_on"],
  );
  assert.equal(bundledTools.mock.callCount(), 0);

  const all = await provider.run({ ...scope, path: "." }, signal);
  assert.equal(all.complete, false);
  assert.match(all.reason ?? "", /Git unavailable/);
  assert.deepEqual(all.textMatches, [
    { source: "requirements/base.txt", text: "image_lib" },
  ]);
  assert.deepEqual(all.next, []);
});

test("a failed git check-ignore stops scoped discovery", async (t) => {
  if (!rg || !(await available("git"))) return t.skip("rg and git required");
  const root = await testDirectories(t).create("trace-broken-git-");
  await writeSources(root, {
    ".git": "gitdir: missing\n",
    "app/package.json": '{"dependencies":{"image_lib":"1"}}',
  });
  const result = await localProvider(root).run(
    { kind: "manifests", package: "image_lib", path: "app" },
    signal,
  );
  assert.equal(result.complete, false);
  assert.deepEqual(result.textMatches ?? [], []);
  assert.deepEqual(result.next, []);
});

test("a requirements read error preserves matches in the same and later batches", async (t) => {
  if (!rg) return t.skip("rg required");
  const root = await testDirectories(t).create("trace-requirements-");
  const files = Array.from({ length: 17 }, (_, i) => `requirements/${i}.txt`);
  await writeSources(
    root,
    Object.fromEntries(files.map((name) => [name, "image_lib"])),
  );
  const checkout = openTraceCheckout(root);
  const provider = createProvider(checkout);
  t.after(provider.close);
  const openFile = checkout.readRoot.openFile.bind(checkout.readRoot);
  let failed: string | undefined;
  t.mock.method(checkout.readRoot, "openFile", (name: string) => {
    const handle = openFile(name);
    if (handle && !failed) {
      failed = name;
      t.mock.method(handle, "read", () => {
        throw new Error("Input/output error");
      });
    }
    return handle;
  });
  const result = await provider.run(
    { kind: "manifests", package: "image_lib", path: "." },
    signal,
  );
  assert.equal(result.complete, false);
  assert.match(result.reason ?? "", /Input\/output error/);
  assert.deepEqual(
    result.textMatches?.map(({ source }) => source).sort(),
    files.filter((name) => name !== failed).sort(),
  );
});

test("split requirements use bounded reads and a constant number of searches", async (t) => {
  if (!rg) return t.skip("rg required");
  const root = await testDirectories(t).create("trace-many-");
  const files = Array.from({ length: 256 }, (_, i) => `requirements/${i}.txt`);
  await writeSources(root, {
    ...Object.fromEntries(files.map((name) => [name, "other==1"])),
    "requirements/long.txt": " ".repeat(1024 * 1024 - 4) + "image_lib",
    "requirements/binary.txt": "\0image_lib",
    "requirements/utf16.txt": "",
  });
  await writeFile(
    join(root, "requirements", "utf16.txt"),
    "\ufeffimage_lib==1",
    "utf16le",
  );
  const launches = t.mock.method(childProcess, "spawn");
  syncBuiltinMocks(t);
  const tracer = createDependencyTracer(root);
  t.after(() => tracer.close());
  const result = traceResponse(
    await tracer.trace({
      package: "image_lib",
      max_hops: 0,
      time_budget_ms: 30000,
    }),
  );
  assert.equal(result.coverage.complete, true, JSON.stringify(result.coverage));
  assert.deepEqual(result.textMatches.map(({ source }) => source).sort(), [
    "requirements/long.txt",
    "requirements/utf16.txt",
  ]);
  // One search for known names and one filename listing, irrespective of count.
  assert.equal(launches.mock.callCount(), 2);
});

for (const production of [false, true]) {
  const retained = production ? "omissions" : "text matches";
  test(`a requirements deadline preserves verified ${retained} and declarations`, async (t) => {
    if (!rg) return t.skip("rg required");
    const root = await testDirectories(t).create("trace-deadline-");
    await writeSources(root, {
      "package.json": '{"dependencies":{"image_lib":"1"}}',
      "requirements.txt": "image_lib",
      "SECURITY.md": "root",
      "docs/requirements/one.txt": "image_lib",
      "docs/requirements/two.txt": "image_lib",
    });
    const checkout = openTraceCheckout(root);
    const filter = production
      ? await createDiscoveryScope(checkout.root, checkout.readRoot, [], true)
      : undefined;
    const tracer = createDependencyTracer(
      root,
      createProvider(checkout, filter),
      1,
    );
    t.after(() => tracer.close());
    let first: string | undefined;
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const openFile = checkout.readRoot.openFile.bind(checkout.readRoot);
    t.mock.method(checkout.readRoot, "openFile", (name: string) => {
      if (name.startsWith("docs/requirements/")) {
        if (first) t.mock.timers.tick(5000);
        else first = name;
      }
      return openFile(name);
    });
    const response = traceResponse(
      await tracer.trace({
        package: "image_lib",
        max_hops: 1,
        time_budget_ms: 5000,
      }),
    );
    assert.equal(response.coverage.complete, false);
    assert.deepEqual(response.coverage.limits, ["time budget"]);
    assert.deepEqual(response.coverage.searched_paths, []);
    assert.ok(first);
    assert.deepEqual(response.textMatches.map((hit) => hit.source).sort(), [
      ...(production ? [] : [first]),
      "package.json",
      "requirements.txt",
    ]);
    if (production)
      assert.deepEqual(response.coverage.discovery_omissions, [
        { path: first, excludedBy: "docs", basis: "production_default" },
      ]);
    assert.deepEqual(
      response.trace.map((entry) => entry.relation),
      ["depends_on"],
    );
  });
}
