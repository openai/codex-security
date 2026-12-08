import { existsSync } from "node:fs";
import {
  mkdir,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, join, relative } from "node:path";
import { expect, test } from "bun:test";
import { main } from "../src/cli.js";
import { createCliTest } from "./support/cli-run.js";
import { dependencies, mustNotInitializeCodex } from "./cli-fixtures.js";
import { useTestPython } from "./support/python.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import {
  seedAliasFindings,
  scanRegistrationArguments,
  workbenchCommand,
} from "./support/workbench-command.js";
import { git } from "./git-fixture.js";
import { runCommand } from "./support/shell.js";

const pythonExecutable = useTestPython();
const ambientPython = useTestPython(false);

function saveAliases(
  state: string,
  repository: string,
  alias: string,
  stale = false,
) {
  const onWorkbench = seedAliasFindings(
    pythonExecutable()!,
    state,
    repository,
    alias,
    stale,
  );
  return async (command: string[], requested: string, error?: string) => {
    const cli = createCliTest(main);
    const deps = dependencies({ onWorkbench, currentDirectory: requested });
    deps.createSecurity = mustNotInitializeCodex;
    const status = await cli.runCli([...command, "--json"], deps);
    if (error) {
      expect(status).toBe(2);
      expect(cli.stderr.text()).toContain(error);
      return;
    }
    expect(status, cli.stderr.text()).toBe(0);
    return JSON.parse(cli.stdout.text());
  };
}

const scanIds = (rows: { scanId: string }[]) => rows.map((row) => row.scanId);

test("history prefers the exact saved alias and refuses it after ownership changes", async () => {
  await using dir = await scopedTemporaryDirectory("alias-history-");
  const repository = join(dir.path, "repository");
  const alias = join(dir.path, "saved");
  const unsaved = join(dir.path, "unsaved");
  await mkdir(repository);
  for (const path of [alias, unsaved])
    await symlink(
      repository,
      path,
      process.platform === "win32" ? "junction" : "dir",
    );
  const current = saveAliases(join(dir.path, "current"), repository, alias);
  const stale = saveAliases(join(dir.path, "stale"), repository, alias, true);
  for (const [run, requested, expected] of [
    [current, alias, "alias"],
    [current, unsaved, "canonical"],
    [stale, repository, "canonical"],
  ] as const) {
    const listed = await run(["findings", "list", requested], dir.path);
    expect(listed.repository).toBe(requested);
    expect(scanIds(listed.findings)).toEqual([expected]);
    const scans =
      requested === alias
        ? await run(["scans"], alias)
        : await run(["scans", "list", relative(dir.path, requested)], dir.path);
    expect(scanIds(scans.scans)).toEqual([expected]);
    const match = await run(["scans", "match", "--all"], requested);
    expect(match).toMatchObject({ scanCount: 1, repository });
  }
  const outputRoot = join(dir.path, "current", "alias");
  await mkdir(outputRoot);
  const byRoot = await current(
    ["scans", "list", "--scan-root", outputRoot],
    repository,
  );
  expect(scanIds(byRoot.scans)).toEqual(["alias"]);
  await stale(
    ["findings", "list"],
    alias,
    "Repository findings are unavailable",
  );
  expect((await stale(["scans", "list"], alias)).scans).toEqual([]);
  await stale(["scans", "match", "--all"], alias, "no longer matches");
});

test.skipIf(process.platform !== "linux")(
  "findings list distinguishes an undecodable directory name from its replacement spelling",
  async () => {
    await using temp = await scopedTemporaryDirectory(
      "finding-repository-byte-name-",
    );
    const rawPath = Buffer.concat([
      Buffer.from(join(temp.path, "repo-")),
      Buffer.from([0xff]),
    ]);
    const replacement = join(temp.path, "repo-\uFFFD");
    const requested = join(temp.path, "requested-link");
    await Promise.all([mkdir(rawPath), mkdir(replacement)]);
    await symlink(rawPath, requested);
    expect(await realpath(requested)).toBe(replacement);
    for (const [savedMatch, removed] of [
      [false, false],
      [true, false],
      [false, true],
    ] as const) {
      const savedAlias = join(temp.path, `saved-${savedMatch}-${removed}`);
      const state = join(temp.path, `state-${savedMatch}-${removed}`);
      const stored = removed ? join(replacement, "removed") : replacement;
      const selected = removed ? join(requested, "removed") : requested;
      if (removed) await mkdir(stored);
      await symlink(savedMatch ? rawPath : stored, savedAlias);
      const run = saveAliases(state, stored, savedAlias);
      if (removed) await rm(stored, { recursive: true });
      const result = await run(["findings", "list", selected], temp.path);
      expect(scanIds(result.findings)).toEqual(savedMatch ? ["alias"] : []);
    }
  },
);

test.skipIf(process.platform === "win32")(
  "scans list excludes tools in a former checkout and forwards configured Git",
  async () => {
    await using temp = await scopedTemporaryDirectory(
      "history-checkout-tools-",
    );
    const repository = join(temp.path, "repository");
    const linked = join(temp.path, "linked");
    const former = join(temp.path, "former");
    const target = join(former, "component");
    await mkdir(repository);
    await mkdir(target, { recursive: true });
    for (const checkout of [repository, former]) {
      git(checkout, "init", "-q");
      git(checkout, "commit", "--allow-empty", "-qm", "Synthetic history");
    }
    git(repository, "worktree", "add", "--quiet", "--detach", linked);
    const state = join(temp.path, "state");
    const workbench = workbenchCommand(ambientPython()!, state);
    const scanDir = join(temp.path, "scan");
    await mkdir(scanDir, { mode: 0o700 });
    const scan = await workbench(
      scanRegistrationArguments(repository, scanDir),
    );
    await workbench([
      "create-workspace",
      "--workspace-id",
      "00000000-0000-4000-8000-000000000001",
      "--target-path",
      target,
    ]);
    await rename(join(former, ".git"), join(temp.path, "old-git"));
    git(target, "init", "-q");
    const tools = join(former, "bin");
    await mkdir(tools);
    for (const tool of ["git", "python3"]) {
      await writeFile(join(tools, tool), '#!/bin/sh\n: > "$0-ran"\nexit 1\n', {
        mode: 0o700,
      });
    }
    const configured = join(temp.path, "selected-git");
    await symlink(Bun.which("git")!, join(temp.path, "git"));
    await writeFile(
      configured,
      '#!/bin/sh\n: > "$0-ran"\nexec "${0%/*}/git" "$@"\n',
      { mode: 0o700 },
    );
    const cli = new URL("../src/cli.ts", import.meta.url).href;
    for (const binding of [undefined, configured, ""]) {
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        PATH: [tools, process.env["PATH"]].join(delimiter),
        CODEX_SECURITY_STATE_DIR: state,
        CODEX_SECURITY_GIT: binding,
        XDG_CACHE_HOME: join(temp.path, "cache"),
      };
      delete env["PYTHON"];
      const result = await runCommand(
        process.execPath,
        [
          "-e",
          `const { main } = await import(${JSON.stringify(cli)}); process.exitCode = await main(["scans", "list", "--json"]);`,
        ],
        { env, cwd: linked },
      );
      expect(result.status, result.stderr).toBe(0);
      expect(scanIds(JSON.parse(result.stdout).scans)).toEqual(
        binding === "" ? [] : [String(scan["scanId"])],
      );
      expect(existsSync(join(tools, "git-ran"))).toBe(false);
      expect(existsSync(join(tools, "python3-ran"))).toBe(false);
      if (binding === configured)
        expect(existsSync(configured + "-ran")).toBe(true);
    }
  },
);
