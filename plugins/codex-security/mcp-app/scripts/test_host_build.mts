import { temporaryDirectory } from "../tests/support/temporary-directories.ts";
import { readJson } from "../tests/support/json.ts";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  copyFile,
  mkdir,
  readdir,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join, relative, resolve, sep } from "node:path";
import test from "node:test";

const plugin = resolve(import.meta.dirname, "../..");

function runNode(
  args: string[],
  options: import("node:child_process").ExecFileSyncOptions = {},
) {
  return execFileSync(process.execPath, args, {
    cwd: plugin,
    stdio: "inherit",
    ...options,
  });
}

test("builds and loads the standalone plugin from source", async (t) => {
  const output = await temporaryDirectory("codex-security-host-build-");
  const mcp = join(output, "mcp");
  t.after(() => rm(output, { recursive: true, force: true }));

  runNode(["mcp-app/scripts/build_mcp_app.mjs", "--output", mcp]);

  const contract = await readJson(plugin, "plugin-files.json");
  const actual = (await readdir(mcp, { recursive: true, withFileTypes: true }))
    .filter((entry) => entry.isFile())
    .map((entry) =>
      relative(output, join(entry.parentPath, entry.name)).split(sep).join("/"),
    );
  const expected = contract.shippedExact.filter((path: string) =>
    path.startsWith("mcp/"),
  );
  assert.deepEqual(actual.sort(), expected.sort());

  // Exercise the shipped verifier without an SDK checkout or model.
  const repo = join(output, "fixture");
  await mkdir(repo);
  const git = (...args: string[]) =>
    execFileSync("git", args, { cwd: repo, encoding: "utf8" }).trim();
  git("init", "-q");
  await mkdir(join(repo, "nested"));
  await writeFile(
    join(repo, "nested", "owned.ts"),
    "export const nested = true;\n",
  );
  await writeFile(join(repo, "CODEOWNERS"), "owned.ts @reviewer\n");
  await writeFile(join(repo, "owned.ts"), "export const owned = true;\n");
  await writeFile(join(repo, "other.ts"), "export const other = true;\n");
  git("add", ".");
  git(
    "-c",
    "user.name=Example",
    "-c",
    "user.email=reviewer@example.test",
    "-c",
    "commit.gpgsign=false",
    "commit",
    "-qm",
    "Fixture",
  );
  const inputs = Array.from({ length: 1000 }, (_, index) => ({
    findingId: String(index),
    occurrenceId: String(index),
    title: "Fixture",
    summary: "",
    locations: [{ path: index === 0 ? "./owned.ts" : "other.ts" }],
  }));
  // Exercise invocation through a directory alias, as with macOS temporary paths.
  let verifierDirectory = mcp;
  if (process.platform !== "win32") {
    verifierDirectory = join(output, "aliased-mcp");
    await symlink(mcp, verifierDirectory, "dir");
  }
  const verified = execFileSync(
    process.execPath,
    [
      join(verifierDirectory, "scan-owners.mjs"),
      repo,
      git("rev-parse", "HEAD"),
    ],
    { input: JSON.stringify(inputs), encoding: "utf8" },
  )
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(verified.length, inputs.length);
  assert.equal(verified[0].suggestions[0].owner.handle, "reviewer");
  assert.ok(
    verified
      .slice(1)
      .every(
        (entry, index) =>
          entry.occurrenceId === String(index + 1) &&
          entry.status === "identified" &&
          entry.suggestions[0].owner.email === "reviewer@example.test" &&
          entry.suggestions[0].evidence[0].kind === "history",
      ),
  );

  const nested = JSON.parse(
    execFileSync(
      process.execPath,
      [
        join(verifierDirectory, "scan-owners.mjs"),
        join(repo, "nested"),
        git("rev-parse", "HEAD"),
      ],
      {
        input: JSON.stringify([
          { ...inputs[0], locations: [{ path: "./owned.ts", startLine: 1 }] },
        ]),
        encoding: "utf8",
      },
    ),
  );
  assert.equal(nested.suggestions[0].owner.handle, "reviewer");
  assert.equal(
    nested.suggestions[0].evidence[0].matchedPath,
    "nested/./owned.ts",
  );
  assert.equal(nested.suggestions[1].owner.email, "reviewer@example.test");
  assert.equal(nested.suggestions[1].evidence[0].kind, "blame");

  const windows = process.platform === "win32";
  const launcher = `launch_codex_security_mcp${windows ? ".cmd" : ""}`;
  await mkdir(join(output, "scripts"));
  await copyFile(
    join(plugin, "scripts", launcher),
    join(output, "scripts", launcher),
  );
  const helperArgs = [
    "--helper",
    "resolve-security-md",
    "--repo",
    ".",
    "--list",
  ];
  const launcherOutput = execFileSync(
    windows ? (process.env.ComSpec ?? "cmd.exe") : "sh",
    windows
      ? ["/d", "/s", "/c", `scripts\\${launcher} ${helperArgs.join(" ")}`]
      : [`scripts/${launcher}`, ...helperArgs],
    {
      cwd: output,
      encoding: "utf8",
      env: { ...process.env, CODEX_MCP_NODE_PATH: process.execPath },
    },
  );
  assert.equal(launcherOutput, "[]\n");

  for (const file of contract.shippedExact.filter(
    (file: string) => !file.startsWith("mcp/"),
  )) {
    await mkdir(dirname(join(output, file)), { recursive: true });
    await copyFile(join(plugin, file), join(output, file));
  }
  const env = {
    ...process.env,
    NODE_TEST_CONTEXT: undefined,
    CODEX_SECURITY_TEST_PLUGIN_ROOT: output,
  };
  runNode(
    [
      "--experimental-strip-types",
      "--test",
      "mcp-app/tests/test_plugin_bytecode.ts",
    ],
    { env },
  );
  if (windows) {
    runNode(
      [
        "--experimental-strip-types",
        "--test",
        "--test-name-pattern=^Deep worker runtime settings at the child-process boundary$",
        "mcp-app/tests/test_deep_scan_executor.ts",
      ],
      { env },
    );
  }
});
