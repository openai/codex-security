import { existsSync } from "node:fs";
import { mkdir, mkdtemp, realpath, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test, mock, onTestFinished } from "bun:test";
import { main } from "../src/cli.js";
import { dependencies } from "./cli-fixtures.js";
import { captureCli } from "./support/cli-run.js";
import { useTestPython } from "./support/python.js";
import { nodeCommand, runCommand } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { seedAliasFindings } from "./support/workbench-command.js";

const python = useTestPython();

test.skipIf(process.platform === "win32")(
  "Node lists saved scans under an output root without Python or creating absent state",
  async () => {
    await using dir = await scopedTemporaryDirectory("scan-list-");
    const root = await realpath(dir.path);
    const state = join(root, "state");
    const bundle = await mkdtemp(join(import.meta.dir, "..", ".scan-list-"));
    onTestFinished(() => rm(bundle, { recursive: true, force: true }));
    const cli = await buildNodeModule(
      join(import.meta.dir, "../src/cli.ts"),
      bundle,
    );
    const node = nodeCommand().command;
    const list = (...args: string[]) =>
      runCommand(node, [cli, "scans", "list", ...args, "--json"], {
        cwd: root,
        timeout: 30_000,
        env: {
          PATH: "",
          PYTHON: join(root, "missing-python"),
          CODEX_SECURITY_STATE_DIR: state,
        },
      });

    const empty = await list("--scan-root", ".");
    expect(empty.status, empty.stderr).toBe(0);
    expect(JSON.parse(empty.stdout)).toEqual({ scans: [] });
    expect(existsSync(state)).toBe(false);

    const repository = join(root, "repo");
    const alias = join(root, "alias");
    await mkdir(repository);
    await symlink(repository, alias);
    const command = seedAliasFindings(python()!, state, repository, alias);
    await symlink(state, join(root, "outputs"));
    const saved = await list("--scan-root", "outputs/alias");
    expect(saved.status, saved.stderr).toBe(0);
    const expected = await command([
      "list-scans",
      "--scan-root",
      join(state, "alias"),
    ]);
    expect(expected["scans"]).toMatchObject([{ scanId: "alias" }]);
    expect(JSON.parse(saved.stdout)).toEqual(expected);

    const scoped = await list(repository, "--scan-root", state);
    expect(scoped.status).toBe(2);
    expect(scoped.stderr).toContain("missing-python");
  },
);

test.skipIf(process.platform !== "win32")(
  "rejects an aliased Windows scan root before querying history",
  async () => {
    const root = await realpath(
      await mkdtemp(join(tmpdir(), "codex-security-history-root-alias-")),
    );
    try {
      const scanRoot = join(root, "history");
      const ambiguous = join(root, "history.");
      await Promise.all([mkdir(scanRoot), mkdir(ambiguous)]);
      expect(await realpath(scanRoot)).not.toBe(await realpath(ambiguous));
      const onWorkbench = mock(() => {
        return { scans: [] };
      });
      const stderr = captureCli(main, "stderr");

      expect(
        await stderr.run(
          ["scans", "list", "--scan-root", ambiguous],
          dependencies({
            currentDirectory: root,
            onWorkbench,
          }),
        ),
      ).toBe(2);
      expect(onWorkbench).toHaveBeenCalledTimes(0);
      expect(stderr.text()).toContain("Windows-ambiguous components");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  },
);
