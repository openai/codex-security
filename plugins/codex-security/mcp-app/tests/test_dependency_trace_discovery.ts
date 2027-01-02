import assert from "node:assert/strict";
import childProcess from "node:child_process";
import { copyFile, open, rm, symlink, writeFile } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import test, { after, type TestContext } from "node:test";
import { fixtureGit } from "./support/git-fixture.mjs";
import { createDependencyTracer } from "../src/dependency-trace/trace.ts";
import { traceResponse } from "../src/dependency-trace/response.ts";
import {
  localProvider as createProvider,
  openTraceCheckout,
} from "../src/dependency-trace/provider.ts";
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
const gitAndRg = rg && (await available("git"));
const signal = new AbortController().signal;

function localProvider(root: string) {
  const provider = createProvider(root);
  after(provider.close);
  return provider;
}

function manifests(
  provider: ReturnType<typeof createProvider>,
  pkg: string,
  path = ".",
) {
  return provider.run({ kind: "manifests", package: pkg, path }, signal);
}

// Advance only the trace deadline. The selected open or read still runs.
async function traceUntil(
  t: TestContext,
  root: string,
  pkg: string,
  expire: (name: string) => "open" | "read" | undefined,
  production?: boolean,
) {
  const checkout = openTraceCheckout(root);
  const scope =
    production === undefined
      ? undefined
      : await createDiscoveryScope(
          checkout.root,
          checkout.readRoot,
          [],
          production,
        );
  const tracer = createDependencyTracer(
    root,
    createProvider(checkout, scope),
    1,
  );
  t.after(() => tracer.close());
  const budget = 5000;
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const openFile = checkout.readRoot.openFile.bind(checkout.readRoot);
  t.mock.method(checkout.readRoot, "openFile", (name: string) => {
    const when = expire(name);
    if (when === "open") t.mock.timers.tick(budget);
    const handle = openFile(name);
    if (when === "read" && handle) {
      const read = handle.read.bind(handle);
      t.mock.method(handle, "read", (buffer: Buffer) => {
        const chunk = read(buffer);
        t.mock.timers.tick(budget);
        return chunk;
      });
    }
    return handle;
  });
  const result = traceResponse(
    await tracer.trace({ package: pkg, max_hops: 1, time_budget_ms: budget }),
  );
  assert.deepEqual(result.coverage.limits, ["time budget"]);
  assert.equal(result.coverage.complete, false);
  return result;
}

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
    const result = await manifests(provider, "image_lib", path);
    assert.equal(result.complete, true, result.reason);
    assert.deepEqual(result.textMatches, [
      { source: manifest, text: "image_lib" },
    ]);
    assert.deepEqual(result.next, []);
  }
});

test("an ignored scope inside requirements returns only tracked files in that scope", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const root = await testDirectories(t).create("trace-ignored-split-");
  const path = "app/requirements/extras";
  const tracked = `${path}/redis.txt`;
  const sibling = "app/requirements/base.txt";
  fixtureGit(root, ["init", "-q"]);
  await writeSources(root, {
    ".gitignore": "app/requirements/\n",
    [tracked]: "other==1\n",
    [sibling]: "redis==1\n",
    [`${path}/local.txt`]: "redis==2\n",
  });
  fixtureGit(root, ["add", "-f", tracked, sibling]);
  await writeFile(join(root, tracked), "redis==3\n");

  const result = await manifests(localProvider(root), "redis", path);
  assert.equal(result.complete, true, result.reason);
  assert.deepEqual(result.textMatches, [{ source: tracked, text: "redis" }]);
  assert.deepEqual(result.next, []);
});

test("Git's case rules apply to both passes in parent and nested searches", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const root = await testDirectories(t).create("trace-ignore-case-");
  const dir = "app/requirements";
  const tracked = [
    `${dir}/base-x.txt`,
    `${dir}/pinned requirements.txt`,
    `${dir}/tracked/package.json`,
  ];
  const ignored = [
    `${dir}/base.txt`,
    // An index pathspec would match the tracked base-x.txt.
    `${dir}/base-[xy].txt`,
    `${dir}/dev-requirements.txt`,
    `${dir}/package.json`,
    `${dir}/local.py`,
  ];
  fixtureGit(root, ["init", "-q"]);
  fixtureGit(root, ["config", "core.ignorecase", "true"]);
  await writeSources(root, {
    ".gitignore": "REQUIREMENTS/\n",
    ...Object.fromEntries(tracked.map((name) => [name, "other"])),
  });
  fixtureGit(root, ["add", "-f", "--", ...tracked]);
  await writeSources(root, {
    ...Object.fromEntries(
      [...tracked, ...ignored].map((name) => [name, "redis"]),
    ),
    "app/visible-requirements.txt": "redis",
  });
  const checkout = openTraceCheckout(root);
  const provider = createProvider(checkout);
  t.after(provider.close);
  const opened = t.mock.method(checkout.readRoot, "openFile");
  for (const path of [".", "app", dir]) {
    const result = await provider.run(
      { kind: "search", package: "redis", path },
      signal,
    );
    assert.equal(result.complete, true, result.reason);
    assert.deepEqual(
      result.textMatches?.map(({ source }) => source).sort(),
      path === dir
        ? tracked
        : [...tracked, "app/visible-requirements.txt"].sort(),
    );
    assert.deepEqual(
      result.next.map(({ path }) => path),
      [tracked[2]],
    );
  }
  for (const call of opened.mock.calls)
    assert.ok(!ignored.includes(call.arguments[0]), call.arguments[0]);
});

function registerSubmodule(root: string, name: string) {
  fixtureGit(join(root, name), [
    "-c",
    "commit.gpgSign=false",
    "commit",
    "-qm",
    "Dependency",
  ]);
  // Use a real gitlink without cloning or transport.
  fixtureGit(root, ["submodule", "add", "-q", "./local-repo", name]);
}

function initSubmodule(root: string, name: string) {
  const sub = join(root, name);
  fixtureGit(sub, ["init", "-q"]);
  fixtureGit(sub, ["add", "-f", "."]);
  registerSubmodule(root, name);
  fixtureGit(root, ["submodule", "absorbgitdirs", "--", name]);
}

async function submoduleFixture(t: TestContext) {
  const root = await testDirectories(t).create("trace-submodule-");
  const name = "components/sub [1]";
  const sub = join(root, name);
  await writeSources(root, {
    ".gitignore": "Cargo.lock\nrequirements/\n",
    "requirements.txt": "codec",
    "Cargo.lock": "codec",
    [`${name}/Cargo.lock`]: "other",
    [`${name}/.gitignore`]: "private/\n",
    [`${name}/private/requirements/base.txt`]: "other",
    [`${name}/private/package.json`]: "other",
    [`${name}/private/catalog-info.yaml`]: "kind: Component",
  });
  fixtureGit(root, ["init", "-q"]);
  initSubmodule(root, name);
  await writeSources(sub, {
    "Cargo.lock": "codec",
    "requirements/visible.txt": "codec",
    "private/requirements/base.txt": "codec",
    "private/requirements/local.txt": "codec",
    "private/package.json": '{"dependencies":{"codec":"1"}}',
    "private/dev-requirements.txt": "codec",
  });
  return { root, name, sub };
}

test("an embedded checkout and a submodule with separate metadata own their manifests", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const root = await testDirectories(t).create("trace-embedded-");
  fixtureGit(root, ["init", "-q"]);
  await writeSources(root, {
    ".gitignore": "Cargo.lock\n",
    "Cargo.lock": "codec",
    "embedded/docs/README.md": "parent",
  });
  fixtureGit(root, ["add", "embedded/docs/README.md"]);
  const names = ["embedded", "separate", "untracked"];
  for (const name of names) {
    const sub = join(root, name);
    await writeSources(sub, {
      "Cargo.lock": "codec",
      ".gitignore": "requirements/\n",
      "requirements/base.txt": "codec",
      "requirements/local.txt": "codec",
    });
    fixtureGit(sub, [
      "init",
      "-q",
      ...(name === "separate"
        ? ["--separate-git-dir", join(root, ".metadata")]
        : []),
    ]);
    fixtureGit(sub, ["add", "-f", "Cargo.lock", "requirements/base.txt"]);
    if (name === "separate") {
      registerSubmodule(root, name);
      const ambiguous = await manifests(localProvider(root), "codec", name);
      assert.equal(ambiguous.complete, false);
      assert.match(ambiguous.reason ?? "", /worktree/);
      assert.deepEqual(ambiguous.textMatches ?? [], []);
      fixtureGit(sub, ["config", "core.worktree", sub]);
    }
  }
  const provider = localProvider(root);
  for (const path of [".", ...names]) {
    const result = await manifests(provider, "codec", path);
    assert.equal(result.complete, true, result.reason);
    const expected = path === "." ? names : [path];
    assert.deepEqual(
      result.textMatches?.map((hit) => hit.source).sort(),
      expected.flatMap((dir) => [
        dir + "/Cargo.lock",
        dir + "/requirements/base.txt",
      ]),
    );
  }
  const scoped = await manifests(provider, "codec", "embedded/requirements");
  assert.equal(scoped.complete, true, scoped.reason);
  assert.deepEqual(scoped.textMatches, [
    { source: "embedded/requirements/base.txt", text: "codec" },
  ]);
});

test("a redirected index cannot restore ignored manifests", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const { root, name, sub } = await submoduleFixture(t);
  const donor = await testDirectories(t).create("trace-index-");
  fixtureGit(donor, ["init", "-q"]);
  await writeSources(donor, { "private/dev-requirements.txt": "other" });
  fixtureGit(donor, ["add", "."]);
  fixtureGit(sub, ["update-index", "--split-index"]);
  const valid = await manifests(localProvider(root), "codec", name);
  assert.equal(valid.complete, true, valid.reason);
  assert.ok(
    valid.textMatches?.some((hit) =>
      hit.source.endsWith("/private/package.json"),
    ),
  );

  const metadata = fixtureGit(sub, ["rev-parse", "--absolute-git-dir"]);
  const index = join(metadata, "index");
  const foreign = join(donor, ".git", "index");
  for (const split of [false, true]) {
    await rm(index);
    if (split) {
      fixtureGit(donor, ["update-index", "--split-index"]);
      const shared = fixtureGit(donor, ["rev-parse", "--shared-index-path"]);
      await copyFile(foreign, index);
      await symlink(resolve(donor, shared), join(metadata, basename(shared)));
    } else await symlink(foreign, index);
    assert.equal(fixtureGit(sub, ["ls-files"]), "private/dev-requirements.txt");
    for (const [checkout, path] of [
      [root, name],
      [sub, "."],
    ]) {
      const result = await manifests(localProvider(checkout), "codec", path);
      assert.equal(result.complete, false);
      assert.match(result.reason ?? "", /index/);
      assert.deepEqual(result.textMatches ?? [], []);
      assert.deepEqual(result.next, []);
    }
  }
});

test("sparse checkout discovery never borrows trees from an alternate", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const root = await testDirectories(t).create("trace-parent-");
  const donor = await testDirectories(t).create("trace-objects-");
  await writeSources(donor, {
    ".gitignore": "private/\n",
    "public/requirements.txt": "codec",
    "private/package.json": "other",
  });
  fixtureGit(donor, ["init", "-q"]);
  fixtureGit(donor, ["add", "-f", "."]);
  fixtureGit(donor, ["commit", "-qm", "fixture"]);
  fixtureGit(root, ["init", "-q"]);
  const sub = join(root, "child");
  fixtureGit(root, ["clone", "-q", "--shared", "--no-checkout", donor, sub]);
  fixtureGit(sub, [
    "sparse-checkout",
    "set",
    "--sparse-index",
    "--cone",
    "public",
  ]);
  fixtureGit(sub, ["checkout", "-q"]);
  fixtureGit(sub, ["config", "advice.sparseIndexExpanded", "false"]);
  assert.match(fixtureGit(sub, ["ls-files", "--sparse"]), /private\//);
  const valid = await manifests(localProvider(root), "codec", "child");
  assert.equal(valid.complete, true, valid.reason);
  assert.deepEqual(valid.textMatches, [
    { source: "child/public/requirements.txt", text: "codec" },
  ]);
  await writeSources(root, {
    "requirements.txt": "codec",
    "child/private/package.json": '{"dependencies":{"codec":"1"}}',
  });
  fixtureGit(sub, ["config", "sparse.expectFilesOutsideOfPatterns", "true"]);
  const result = await manifests(localProvider(root), "codec");
  assert.equal(result.complete, false);
  assert.deepEqual(result.textMatches, [
    { source: "requirements.txt", text: "codec" },
  ]);
});

test("the parent match survives a deadline while checking a submodule", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const { root, name } = await submoduleFixture(t);
  const response = await traceUntil(t, root, "codec", (path) =>
    path === name + "/.git" ? "open" : undefined,
  );
  assert.deepEqual(
    response.textMatches.map((hit) => hit.source),
    ["requirements.txt"],
  );
});

test("case-insensitive Git negations restore visible requirements", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const root = await testDirectories(t).create("trace-negation-");
  fixtureGit(root, ["init", "-q"]);
  fixtureGit(root, ["config", "core.ignorecase", "true"]);
  await writeSources(root, {
    ".gitignore": "*.txt\n!BASE.TXT\n!REQUIREMENTS.TXT\n",
    "requirements/base.txt": "redis",
    "requirements/local.txt": "redis",
    "requirements.txt": "redis",
  });
  const result = await manifests(localProvider(root), "redis");
  assert.equal(result.complete, true, result.reason);
  assert.deepEqual(result.textMatches?.map((hit) => hit.source).sort(), [
    "requirements.txt",
    "requirements/base.txt",
  ]);
});

test("initialized submodules use their own ignores, index and worktree for discovery", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const { root, name } = await submoduleFixture(t);
  const provider = localProvider(root);
  const launches = t.mock.method(childProcess, "spawn");
  syncBuiltinMocks(t);
  const hits = [
    "Cargo.lock",
    "private/package.json",
    "private/requirements/base.txt",
    "requirements/visible.txt",
  ].map((path) => `${name}/${path}`);
  for (const path of [".", "components", name, `${name}/private`]) {
    for (const kind of ["search", "manifests"] as const) {
      const result = await provider.run(
        { kind, path, package: "codec" },
        signal,
      );
      assert.equal(result.complete, true, result.reason);
      const expected = path === "." ? [...hits, "requirements.txt"] : hits;
      assert.deepEqual(
        result.textMatches?.map(({ source }) => source).sort(),
        expected.filter((file) => path === "." || file.startsWith(path + "/")),
      );
      assert.deepEqual(result.next.map(({ path }) => path).sort(), [
        `${name}/private/catalog-info.yaml`,
        `${name}/private/package.json`,
      ]);
    }
  }
  // Each visible search walked once for matches and once for split names.
  // The ignored private scope needed only its index. Count directory walks,
  // excluding ripgrep searches of individual tracked file descriptors.
  const walks = launches.mock.calls.filter(({ arguments: args }) =>
    args[1].includes("--hidden"),
  );
  assert.equal(walks.length, 3 * 2 * 2);
  // Even if the whole gitlink is ignored by the parent, its own index applies.
  await writeFile(join(root, ".gitignore"), "components/\nCargo.lock\n");
  const result = await provider.run(
    { kind: "search", path: ".", package: "codec" },
    signal,
  );
  assert.equal(result.complete, true, result.reason);
  assert.deepEqual(result.textMatches?.map(({ source }) => source).sort(), [
    ...hits,
    "requirements.txt",
  ]);
});

test("a conflicted parent index cannot cause a nested checkout to be searched twice", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const { root, sub, name } = await submoduleFixture(t);
  const child = join(sub, "nested");
  await writeSources(child, { "Cargo.lock": "nested-codec" });
  fixtureGit(child, ["init", "-q"]);
  const commit = fixtureGit(sub, ["rev-parse", "HEAD"]);
  fixtureGit(sub, [
    "update-index",
    "--add",
    "--cacheinfo",
    "160000",
    commit,
    "nested",
  ]);
  // Different sides of a merge can record gitlinks at overlapping paths.
  fixtureGit(root, ["update-index", "--force-remove", "--", name]);
  fixtureGit(
    root,
    ["update-index", "-z", "--index-info"],
    `160000 ${commit} 2\t${name}\0` + `160000 ${commit} 3\t${name}/nested\0`,
  );
  const launches = t.mock.method(childProcess, "spawn");
  syncBuiltinMocks(t);
  const result = await localProvider(root).run(
    { kind: "search", path: ".", package: "nested-codec" },
    signal,
  );
  assert.equal(result.complete, true, result.reason);
  assert.deepEqual(result.textMatches, [
    { source: `${name}/nested/Cargo.lock`, text: "nested-codec" },
  ]);
  assert.equal(
    launches.mock.calls.filter(
      ({ arguments: args }) =>
        args[1].includes(child) && args[1].includes("--stage"),
    ).length,
    1,
  );
});

test("a gitfile cannot borrow an ordinary sibling checkout's index", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const { root, sub, name } = await submoduleFixture(t);
  const sibling = join(root, "ordinary");
  await writeSources(sibling, { "private/dev-requirements.txt": "other" });
  fixtureGit(sibling, ["init", "-q"]);
  fixtureGit(sibling, ["add", "."]);
  await rm(join(sub, ".git"));
  await writeFile(join(sub, ".git"), `gitdir: ${join(sibling, ".git")}\n`);
  const result = await manifests(localProvider(root), "codec", name);
  assert.equal(result.complete, false);
  assert.deepEqual(result.textMatches ?? [], []);
});

test("a shared commit cannot authorize a sibling's separate or linked index", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const { root, name, sub } = await submoduleFixture(t);
  const sibling = join(root, "sibling");
  const linked = join(root, "linked");
  const manifest = "private/extra/package.json";
  // Register the same commit, then stage the ignored path only in the sibling.
  fixtureGit(root, [
    "clone",
    "--local",
    "-q",
    "--separate-git-dir",
    join(root, ".metadata"),
    sub,
    sibling,
  ]);
  fixtureGit(root, ["submodule", "add", "-q", "./local-repo", "sibling"]);
  fixtureGit(sibling, ["worktree", "add", "-q", "--detach", linked]);
  assert.equal(
    fixtureGit(root, ["rev-parse", ":" + name]),
    fixtureGit(root, ["rev-parse", ":sibling"]),
  );
  await writeSources(sub, { [manifest]: '{"dependencies":{"borrowed":"1"}}' });
  const provider = localProvider(root);
  for (const other of [sibling, linked]) {
    await writeSources(other, {
      [manifest]: '{"dependencies":{"borrowed":"2"}}',
    });
    fixtureGit(other, ["add", "-f", manifest]);
    if (other === linked) {
      const valid = await manifests(provider, "borrowed", "linked");
      assert.equal(valid.complete, true, valid.reason);
      assert.deepEqual(valid.textMatches, [
        { source: "linked/" + manifest, text: "borrowed" },
      ]);
    }
    await rm(join(sub, ".git"));
    await copyFile(join(other, ".git"), join(sub, ".git"));
    const result = await manifests(provider, "borrowed", name);
    assert.equal(result.complete, false);
    assert.deepEqual(result.textMatches ?? [], []);
    assert.deepEqual(result.next, []);
  }
});

test("a redirected submodule cannot use a sibling's index to publish ignored files", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const { root, name, sub } = await submoduleFixture(t);
  const sibling = "components/other";
  const tracked = `${sibling}/private/dev-requirements.txt`;
  await writeSources(root, {
    [`${sibling}/.gitignore`]: "private/\n",
    [tracked]: "codec",
  });
  initSubmodule(root, sibling);
  await copyFile(join(root, sibling, ".git"), join(sub, ".git"));
  assert.equal(
    resolve(fixtureGit(sub, ["rev-parse", "--show-toplevel"])),
    join(root, sibling),
  );
  const provider = localProvider(root);
  for (const path of [".", name, sibling]) {
    const result = await provider.run(
      { kind: "search", path, package: "codec" },
      signal,
    );
    assert.equal(result.complete, path === sibling, result.reason);
    const valid = path === "." ? [tracked, "requirements.txt"] : [tracked];
    assert.deepEqual(
      (result.textMatches ?? []).map(({ source }) => source).sort(),
      path === name ? [] : valid,
    );
  }
});

test("an invalid submodule checkout withholds its hits without hiding verified siblings", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const { root, sub, name } = await submoduleFixture(t);
  const outside = await testDirectories(t).create("trace-outside-");
  fixtureGit(outside, ["init", "-q"]);
  // Git for Windows hides this file. Opening a hidden file with "w" fails.
  await rm(join(sub, ".git"));
  await writeFile(join(sub, ".git"), `gitdir: ${join(outside, ".git")}\n`);
  const provider = localProvider(root);
  for (const path of [".", name]) {
    const result = await manifests(provider, "codec", path);
    assert.equal(result.complete, false);
    assert.match(result.reason ?? "", /submodule/i);
    assert.deepEqual(
      result.textMatches ?? [],
      path === "." ? [{ source: "requirements.txt", text: "codec" }] : [],
    );
    assert.deepEqual(result.next, []);
  }
  // A broken gitlink outside the selected directory cannot narrow or
  // invalidate an unrelated search.
  await writeSources(root, { "components/other/requirements.txt": "codec" });
  const result = await provider.run(
    { kind: "search", path: "components/other", package: "codec" },
    signal,
  );
  assert.equal(result.complete, true, result.reason);
  assert.deepEqual(result.textMatches, [
    { source: "components/other/requirements.txt", text: "codec" },
  ]);
});

async function withUnreadableFile(
  path: string,
  contents: string,
  run: () => Promise<void>,
) {
  const windows = process.platform === "win32";
  await writeFile(path, contents, windows ? {} : { mode: 0o000 });
  // Windows ignores POSIX mode bits. libuv's UV_FS_O_EXLOCK denies other opens.
  const lock = windows ? await open(path, 0x10000000) : undefined;
  try {
    await run();
  } finally {
    await lock?.close();
    await rm(path);
  }
}

test("a gitlink ignore warning retains verified matches in the parent and submodule", async (t) => {
  if (!gitAndRg || process.geteuid?.() === 0)
    return t.skip("requires ripgrep, git and an unprivileged user");
  const { root, sub, name } = await submoduleFixture(t);
  await writeFile(join(root, "requirements.txt"), "parent-codec");
  await writeFile(join(sub, "Cargo.lock"), "child-codec");
  const provider = localProvider(root);
  await withUnreadableFile(
    join(root, "components/.gitignore"),
    "sub*/\n",
    async () => {
      for (const [pkg, source] of [
        ["parent-codec", "requirements.txt"],
        ["child-codec", `${name}/Cargo.lock`],
      ]) {
        const result = await manifests(provider, pkg);
        assert.equal(result.complete, false);
        assert.match(result.reason ?? "", /\.gitignore/);
        assert.deepEqual(result.textMatches, [{ source, text: pkg }]);
      }
    },
  );
});

test("Git ignore read warnings leave scoped discovery incomplete and withhold unchecked hits", async (t) => {
  if (!gitAndRg || process.geteuid?.() === 0)
    return t.skip("requires ripgrep, git and an unprivileged user");
  const root = await testDirectories(t).create("trace-ignore-read-");
  const tracked = "app/requirements/base.txt";
  fixtureGit(root, ["init", "-q"]);
  await writeSources(root, {
    [tracked]: "redis",
    "app/requirements/dev-requirements.txt": "redis",
    "app/package.json": '{"dependencies":{"redis":"1"}}',
  });
  fixtureGit(root, ["add", tracked]);
  const provider = localProvider(root);
  const request = { kind: "search", package: "redis", path: "app" } as const;
  const visible = await provider.run(request, signal);
  assert.equal(visible.complete, true, visible.reason);
  assert.equal(visible.textMatches?.length, 3);
  const ignore = join(root, ".gitignore");
  await withUnreadableFile(ignore, "app/\n", async () => {
    const scoped = await provider.run(request, signal);
    assert.equal(scoped.complete, false);
    assert.match(scoped.reason ?? "", /\.gitignore/);
    assert.deepEqual(scoped.textMatches ?? [], []);
    assert.deepEqual(scoped.next, []);
    // No ripgrep candidates. The tracked-file listing alone warns about the gap.
    const empty = await provider.run(
      { ...request, path: ".", symbol: "absent" },
      signal,
    );
    assert.equal(empty.complete, false);
    assert.match(empty.reason ?? "", /\.gitignore/);
  });
  await writeFile(ignore, "app/\n");
  const restored = await provider.run(request, signal);
  assert.equal(restored.complete, true, restored.reason);
  assert.deepEqual(restored.textMatches, [{ source: tracked, text: "redis" }]);
});

test("an ignore read failure in the split pass retains verified primary matches", async (t) => {
  if (!gitAndRg || process.geteuid?.() === 0)
    return t.skip("requires ripgrep, git and an unprivileged user");
  const root = await testDirectories(t).create("trace-split-ignore-");
  fixtureGit(root, ["init", "-q"]);
  await writeSources(root, {
    "app/requirements/base.txt": "redis",
    "app/package.json": '{"dependencies":{"redis":"1"}}',
  });
  const provider = localProvider(root);
  await withUnreadableFile(
    join(root, "app/requirements/.gitignore"),
    "base.txt\n",
    async () => {
      const result = await provider.run(
        { kind: "search", package: "redis", path: "app" },
        signal,
      );
      assert.equal(result.complete, false);
      assert.match(result.reason ?? "", /\.gitignore/);
      assert.deepEqual(result.textMatches, [
        { source: "app/package.json", text: "redis" },
      ]);
      assert.deepEqual(
        result.next.map(({ path }) => path),
        ["app/package.json"],
      );
    },
  );
});

test("unreadable text files affect coverage only for eligible manifests", async (t) => {
  if (!rg || process.geteuid?.() === 0)
    return t.skip("requires ripgrep and an unprivileged user");
  const root = await testDirectories(t).create("trace-unreadable-");
  await writeSources(root, {
    "package.json": '{"dependencies":{"image_lib":"1"}}\n',
    "requirements/base.txt": "image_lib==1\n",
    "catalog-info.yaml": "kind: Component",
  });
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
      ["package.json", "catalog-info.yaml"],
    );
  }
  await withUnreadableFile(join(root, "notes.txt"), "image_lib\n", async () => {
    await check("search");
    await check("manifests");
  });
  for (const name of ["dev-requirements.txt", "requirements/extra.txt"])
    await withUnreadableFile(join(root, name), "image_lib\n", () =>
      check("manifests", name),
    );
});

test("tracked requirements.txt survives a deadline during the first structural lookup", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const root = await testDirectories(t).create("trace-tracked-");
  await writeSources(root, {
    ".gitignore": "/requirements.txt\n",
    "requirements.txt": "sample==1",
    "package.json": '{"dependencies":{"sample":"1"}}',
    "requirements/base.txt": "other==1",
  });
  fixtureGit(root, ["init", "-q"]);
  fixtureGit(root, ["add", "-f", "requirements.txt"]);
  const result = await traceUntil(t, root, "sample", (name) =>
    name === "package.json" ? "open" : undefined,
  );
  assert.deepEqual(result.textMatches.map(({ source }) => source).sort(), [
    "package.json",
    "requirements.txt",
  ]);
});

for (const production of [false, true]) {
  test(`primary deadline retains verified ${production ? "omissions" : "matches"} from tracked requirements`, async (t) => {
    if (!gitAndRg) return t.skip("rg and git required");
    const root = await testDirectories(t).create("trace-primary-");
    const prefix = production ? "docs/" : "";
    const a = prefix + "dev-requirements-a.txt";
    const b = prefix + "dev-requirements-b.txt";
    await writeSources(root, {
      ".gitignore": "dev-requirements-*.txt\n",
      "SECURITY.md": "root",
      "package.json": '{"dependencies":{"sample":"1"}}',
      [a]: "sample==1",
      [b]: "sample==2",
    });
    fixtureGit(root, ["init", "-q"]);
    fixtureGit(root, ["add", "-f", a, b]);
    const result = await traceUntil(
      t,
      root,
      "sample",
      (name) => (name === b ? "read" : undefined),
      production,
    );
    assert.deepEqual(result.coverage.searched_paths, []);
    assert.deepEqual(
      result.textMatches.map(({ source }) => source).sort(),
      production ? ["package.json"] : [a, "package.json"],
    );
    assert.deepEqual(
      result.coverage.discovery_omissions ?? [],
      production
        ? [{ path: a, excludedBy: "docs", basis: "production_default" }]
        : [],
    );
  });
}

test("bundled ripgrep cannot bypass an ignored directory when Git is unavailable", async (t) => {
  if (!gitAndRg) return t.skip("rg and git required");
  const root = await testDirectories(t).create("trace-bundled-git-");
  const tool = await resolveTrustedExecutable("rg", process.env, root);
  assert.ok(tool);
  fixtureGit(root, ["init", "-q"]);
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
  if (!gitAndRg) return t.skip("rg and git required");
  const root = await testDirectories(t).create("trace-broken-git-");
  await writeSources(root, {
    ".git": "gitdir: missing\n",
    "app/package.json": '{"dependencies":{"image_lib":"1"}}',
  });
  const result = await manifests(localProvider(root), "image_lib", "app");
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
  const result = await manifests(provider, "image_lib");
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
  // Split the package name across 64 KiB reads. Only the first has a BOM.
  const wide = "\ufeff" + " ".repeat(32 * 1024 - 5) + "image_lib==1";
  await writeFile(
    join(root, "requirements", "utf16be.txt"),
    Buffer.from(wide, "utf16le").swap16(),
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
    "requirements/utf16be.txt",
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
    let first: string | undefined;
    const response = await traceUntil(
      t,
      root,
      "image_lib",
      (name) => {
        if (!name.startsWith("docs/requirements/")) return;
        if (first) return "open";
        first = name;
      },
      production ? true : undefined,
    );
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
