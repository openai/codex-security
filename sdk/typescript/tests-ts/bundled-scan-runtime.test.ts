import { expect, test } from "bun:test";
import { mkdir, mkdtemp, rm, symlink } from "node:fs/promises";
import { join } from "node:path";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { nodeCommand, runCommand } from "./support/shell.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

for (const [fixture, title] of [
  [
    "bundled-scan-runtime",
    "fresh and resumed scans and imports run without Python and never execute a checkout interpreter",
  ],
  [
    "bundled-archive",
    "the bundled CLI, SDK and imports can archive and restore output without Python",
  ],
] as const) {
  test.skipIf(process.platform !== "linux")(
    title,
    async () => {
      const fixtures = createApiTestFixtures();
      const bundle = await mkdtemp(
        join(import.meta.dir, "..", ".scan-runtime-"),
      );
      try {
        const root = await fixtures.temporaryDirectory();
        const bin = join(root, "bin");
        for (const name of ["home", "repository", "bin"])
          await mkdir(join(root, name));
        await symlink("/usr/bin/git", join(bin, "git"));
        const program = await buildNodeModule(
          join(import.meta.dir, `fixtures/${fixture}.mjs`),
          bundle,
        );
        const args = [program, root, PLUGIN_ROOT];
        if (fixture === "bundled-archive")
          args.push(
            await buildNodeModule(
              join(import.meta.dir, "../src/cli.ts"),
              bundle,
            ),
          );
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
      } finally {
        await fixtures.cleanup();
        await rm(bundle, { recursive: true, force: true });
      }
    },
    160000,
  );
}
