import assert from "node:assert/strict";
import childProcess from "node:child_process";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import test from "node:test";
import {
  localProvider,
  openTraceCheckout,
} from "../src/dependency-trace/provider.ts";
import { resolveTrustedExecutable } from "../src/trusted-executable.ts";
import { syncBuiltinMocks } from "./import-module.ts";
import { replaceEnvironment } from "./support/environment.ts";
import { testDirectories } from "./support/temporary-directories.ts";

const windows = process.platform === "win32";
const rg = windows ? "rg.exe" : "rg";

for (const source of ["PATH", "bundle"]) {
  test(`ripgrep from ${source} runs without host or provider credentials`, async (t) => {
    const root = await testDirectories(t).create("trace-root-");
    const installed = await resolveTrustedExecutable("rg", process.env, root);
    if (!installed) return t.skip("rg required");
    const tools = dirname(installed.executable);
    const path = source === "PATH" ? tools : "";
    t.after(
      replaceEnvironment({
        PATH: path,
        HACKERONE_API_TOKEN: "synthetic-host-token",
        OPENAI_API_KEY: "synthetic-provider-key",
        TRACE_TEST_SETTING: "keep",
      }),
    );
    await mkdir(join(root, "app"));
    await writeFile(join(root, "build.yml"), "project: app");
    const provider = localProvider(openTraceCheckout(root, () => tools));
    t.after(provider.close);
    const launches = t.mock.method(childProcess, "spawn");
    syncBuiltinMocks(t);
    const result = await provider.run(
      { kind: "manifests", path: ".", package: "example" },
      new AbortController().signal,
    );
    assert.equal(result.complete, true, result.reason);
    const services = await provider.findProjectReferences("app");
    assert.deepEqual(services.references, [{ path: "build.yml", line: 1 }]);
    // Manifest search, supplemental filename listing and project references.
    assert.equal(launches.mock.callCount(), 3);
    for (const call of launches.mock.calls) {
      const env = call.arguments[2].env;
      assert.equal(env?.PATH, path);
      assert.equal(env?.TRACE_TEST_SETTING, "keep");
      assert.equal(env?.HACKERONE_API_TOKEN, undefined);
      assert.equal(env?.OPENAI_API_KEY, undefined);
    }
    assert.equal(process.env.HACKERONE_API_TOKEN, "synthetic-host-token");
  });
}

test("trace discovery prefers PATH and keeps fallback tools off the child PATH", async (t) => {
  const dirs = testDirectories(t);
  const root = await dirs.create("trace-root-");
  const tools = await dirs.create("trace-tools-");
  const installed = join(tools, rg);
  await writeFile(installed, "", { mode: 0o755 });
  const preferred = await resolveTrustedExecutable(
    "rg",
    { PATH: tools },
    root,
    () => assert.fail("No fallback needed"),
  );
  assert.equal(preferred?.executable, installed);
  const fallback = await resolveTrustedExecutable(
    "rg",
    { PATH: root },
    root,
    () => tools,
  );
  assert.equal(fallback?.executable, installed);
  assert.equal(fallback?.environment.PATH, "");
  for (const name of ["git", "opengrep"] as const)
    assert.equal(
      await resolveTrustedExecutable(name, {}, root, () =>
        assert.fail("Only ripgrep has a fallback"),
      ),
      null,
    );
});

test("trace discovery rejects bundled tools inside the checkout and links to them", async (t) => {
  const dirs = testDirectories(t);
  const root = await dirs.create("trace-root-");
  const tools = await dirs.create("trace-tools-");
  await writeFile(join(root, rg), "", { mode: 0o755 });
  const linked = join(tools, "codex-path");
  await symlink(root, linked, windows ? "junction" : "dir");
  for (const path of [root, linked, "."])
    assert.equal(
      await resolveTrustedExecutable("rg", {}, root, () => path),
      null,
    );
  if (!windows) {
    await symlink(join(root, rg), join(tools, rg));
    assert.equal(
      await resolveTrustedExecutable("rg", {}, root, () => tools),
      null,
    );
  }
});

test("a missing bundled ripgrep leaves discovery incomplete", async (t) => {
  const dirs = testDirectories(t);
  const root = await dirs.create("trace-root-");
  const tools = await dirs.create("trace-tools-");
  t.after(replaceEnvironment({ PATH: "" }));
  for (const bundledTools of [undefined, () => undefined, () => tools]) {
    const provider = localProvider(openTraceCheckout(root, bundledTools));
    try {
      const result = await provider.run(
        { kind: "manifests", path: ".", package: "example" },
        new AbortController().signal,
      );
      assert.equal(result.complete, false);
      assert.match(result.reason ?? "", /ripgrep is unavailable/);
    } finally {
      provider.close();
    }
  }
});
