import { expect, test } from "bun:test";
import { mkdir, symlink } from "node:fs/promises";
import { join } from "node:path";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { nodeCommand, runCommand } from "./support/shell.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

for (const [fixture, title] of [
  [
    "bundled-scan-runtime",
    "fresh and resumed scans and imports run without Python and never execute a checkout interpreter",
  ],
  [
    "bundled-archive",
    "the bundled CLI, SDK and imports can archive and restore output without Python",
  ],
  [
    "bundled-restoration",
    "Node restores scan files without Python and rejects replaced directories",
  ],
] as const) {
  test.skipIf(process.platform !== "linux")(
    title,
    async () => {
      await using dir = await scopedTemporaryDirectory("codex-security-api-");
      const root = dir.path;
      const bin = join(root, "bin");
      for (const name of ["home", "repository", "bin"])
        await mkdir(join(root, name));
      await symlink("/usr/bin/git", join(bin, "git"));
      const program = await buildNodeModule(`tests-ts/fixtures/${fixture}.mjs`);
      const args = [program, root, PLUGIN_ROOT];
      if (fixture === "bundled-archive")
        args.push(await buildNodeModule("src/cli.ts"));
      const result = await runCommand(nodeCommand().command, args, {
        timeout: 150000,
        env: {
          HOME: root,
          CODEX_HOME: join(root, "home"),
          XDG_CACHE_HOME: root,
          CODEX_SECURITY_STATE_DIR: join(root, "state"),
          PATH: bin,
          TMPDIR: process.env["TMPDIR"],
          CI: "true",
        },
      });
      expect(result.status, result.stderr).toBe(0);
    },
    160000,
  );
}
