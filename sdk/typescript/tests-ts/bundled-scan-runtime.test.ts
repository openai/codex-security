import { expect, test } from "bun:test";
import { mkdir, mkdtemp, rm, symlink } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { nodeCommand, runCommand } from "./support/shell.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

test.skipIf(process.platform !== "linux")(
  "fresh scans and imports run without Python and never execute a checkout interpreter",
  async () => {
    const fixtures = createApiTestFixtures();
    const bundle = await mkdtemp(join(import.meta.dir, "..", ".scan-runtime-"));
    try {
      const root = await fixtures.temporaryDirectory();
      const program = await buildNodeModule(
        join(import.meta.dir, "fixtures/bundled-scan-runtime.mjs"),
        bundle,
      );
      const result = await runCommand(
        "node",
        [
          program,
          root,
          PLUGIN_ROOT,
          join(PLUGIN_ROOT, "examples/completed-scan/findings.json"),
        ],
        { timeout: 150000 },
      );
      expect(result.status, result.stderr).toBe(0);
    } finally {
      await fixtures.cleanup();
      await rm(bundle, { recursive: true, force: true });
    }
  },
  160000,
);

test.skipIf(process.platform !== "linux")(
  "the CLI mock scan needs no Python installation",
  async () => {
    const fixtures = createApiTestFixtures();
    const bundle = await mkdtemp(join(import.meta.dir, "..", ".scan-runtime-"));
    try {
      const root = await fixtures.temporaryDirectory();
      const repository = join(root, "repository"),
        bin = join(root, "bin");
      await mkdir(repository);
      await mkdir(bin);
      await symlink("/usr/bin/git", join(bin, "git"));
      const cli = await buildNodeModule(
        join(import.meta.dir, "../src/cli.ts"),
        bundle,
      );
      const program = `import {main} from ${JSON.stringify(pathToFileURL(cli).href)};process.exitCode=await main(["scan",process.argv[1],"--mock","--json"]);`;
      const result = await runCommand(
        nodeCommand().command,
        ["--input-type=module", "--eval", program, repository],
        {
          timeout: 60000,
          env: {
            HOME: root,
            CODEX_HOME: join(root, "home"),
            XDG_CACHE_HOME: root,
            CODEX_SECURITY_STATE_DIR: join(root, "state"),
            PATH: bin,
            TMPDIR: process.env["TMPDIR"],
            CI: "true",
          },
        },
      );
      expect(result.status, result.stderr).toBe(0);
      expect(JSON.parse(result.stdout).scanDir).toBeTruthy();
    } finally {
      await fixtures.cleanup();
      await rm(bundle, { recursive: true, force: true });
    }
  },
  70000,
);
