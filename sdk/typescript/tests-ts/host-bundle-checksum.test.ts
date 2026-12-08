import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, expect, test } from "bun:test";
import { runCommand } from "./support/shell.js";
import { createTemporaryDirectories } from "./support/temporary-directories.js";

const directories = createTemporaryDirectories();
afterEach(directories.cleanup);

test("writes a host bundle checksum that can travel with its archive", async () => {
  const directory = await directories.create("host bundle checksum ");
  const archive = join(directory, "host bundle.tar.gz");
  const preload = join(directory, "host-fixture.mjs");
  await writeFile(
    preload,
    `import childProcess from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

Object.defineProperties(process, {
  arch: { value: "x64" },
  platform: { value: "linux" },
  execPath: { value: fileURLToPath(import.meta.url) },
});
process.report.getReport = () => ({ header: { glibcVersionRuntime: "2.36" } });
childProcess.execFileSync = (command, args) => {
  if (command === "pnpm" && args[0] === "pack") {
    writeFileSync(join(args[2], "fixture.tgz"), "synthetic packed package");
  } else if (command === "tar" && args[0] === "-xzf") {
    const root = args.at(-1);
    const plugin = join(root, "_bundled_plugin", ".codex-plugin");
    mkdirSync(plugin, { recursive: true });
    writeFileSync(join(root, "package.json"), '{"version":"1.2.3"}');
    writeFileSync(join(plugin, "plugin.json"), '{"version":"1.2.4"}');
  } else if (command === "tar" && args[0] === "--hard-dereference") {
    writeFileSync(args[2], "synthetic host archive");
  } else if (command === "git") {
    return "a".repeat(40);
  } else if (command !== "pnpm" || args[0] !== "install") {
    throw new Error("Unexpected fixture command " + command + " " + args);
  }
};
syncBuiltinESMExports();
`,
  );

  const result = await runCommand("node", [
    "--import",
    preload,
    fileURLToPath(new URL("../scripts/build-host-bundle.mjs", import.meta.url)),
    archive,
  ]);
  expect(result.status, result.stderr).toBe(0);
  const sha = createHash("sha256")
    .update(await readFile(archive))
    .digest("hex");
  expect(await readFile(archive + ".sha256", "utf8")).toBe(
    `${sha}  host bundle.tar.gz\n`,
  );
});
