import { nodeCommand } from "./support/shell.js";
import { windowsHelperFixture } from "./windows-helper-command.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { git } from "./git-fixture.js";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { PLUGIN_ROOT } from "./plugin-root.js";

const temporaryRoots = createTemporaryDirectoriesSync(true);
const testPosix = process.platform === "win32" ? test.skip : test;

afterEach(temporaryRoots.cleanup);

test("local diff previews keep Unicode paths, deleted files and links inside the selected repository", () => {
  const root = temporaryRoots.create("codex-security-diff-rank-");
  const repository = join(root, "repository-漢字");
  const nested = join(repository, "src", "nested");
  mkdirSync(nested, { recursive: true });
  git(repository, "init", "-q");
  git(repository, "config", "--local", "core.symlinks", "true");
  git(repository, "config", "--local", "core.autocrlf", "false");
  function commit(value: number, link: string) {
    writeFileSync(
      join(repository, "src", "変更.py"),
      `const value = ${value};\n`,
    );
    writeFileSync(join(nested, "linked.py"), `const nested = ${value};\n`);
    writeFileSync(join(repository, "src", "entry.py"), link);
    git(repository, "add", ".");
    const blob = git(repository, "hash-object", "src/entry.py");
    git(
      repository,
      "update-index",
      "--cacheinfo",
      `120000,${blob},src/entry.py`,
    );
    git(repository, "commit", "-qm", String(value));
    return git(repository, "rev-parse", "HEAD");
  }
  const deleted = join(repository, "src", "deleted.py");
  writeFileSync(deleted, "const removed = true;\n");
  const base = commit(1, "変更.py");
  rmSync(deleted);
  const head = commit(2, "nested/linked.py");
  writeFileSync(join(repository, "src", "変更.py"), "const value = 3;\n");
  const externalFixture = join(root, "synthetic-fixture");
  mkdirSync(externalFixture);
  writeFileSync(
    join(externalFixture, "linked.py"),
    "const synthetic = true;\n",
  );
  rmSync(nested, { recursive: true });
  symlinkSync(externalFixture, nested, "junction");

  const output = join(root, "rank-input.jsonl");
  function rank(mode: string) {
    const result = spawnSync(
      nodeCommand().command,
      [
        join(PLUGIN_ROOT, "mcp", "helpers.mjs"),
        "make-diff-rank-input",
        "--repo",
        repository,
        "--base",
        base,
        "--head",
        head,
        "--mode",
        mode,
        "--out",
        output,
      ],
      { encoding: "utf8" },
    );
    expect(result.status, result.stderr).toBe(0);
    return readFileSync(output, "utf8")
      .trim()
      .split("\n")
      .map((line) => {
        const { path, preview } = JSON.parse(line);
        return [path, preview];
      });
  }
  expect(rank("local-patch")).toEqual([
    ["src/deleted.py", ""],
    ["src/entry.py", "nested/linked.py"],
    ["src/nested/linked.py", ""],
    ["src/変更.py", "const value = 3;"],
  ]);
  expect(rank("revisions")).toEqual([
    ["src/deleted.py", ""],
    ["src/nested/linked.py", "const nested = 2;"],
    ["src/変更.py", "const value = 2;"],
  ]);
});

function inspectCommit(repository: string, head: string) {
  const result = spawnSync(
    nodeCommand().command,
    [
      join(PLUGIN_ROOT, "scripts", "workbench_db.mjs"),
      "inspect-setup",
      "--mode",
      "diff",
      "--scope",
      ".",
      "--target-path",
      repository,
      "--diff-target-kind",
      "commit",
      "--diff-head-revision",
      head,
    ],
    {
      encoding: "utf8",
      env: {
        ...process.env,
        CODEX_SECURITY_STATE_DIR: join(dirname(repository), "state"),
      },
    },
  );
  expect(result.status, result.stderr).toBe(0);
  return JSON.parse(result.stdout);
}

test("reads legacy-encoded commit metadata in a Unicode Git checkout", () => {
  const root = temporaryRoots.create("diff-legacy-");
  const repository = join(root, "repository-漢字");
  mkdirSync(repository);
  git(repository, "init", "-q");
  git(repository, "commit", "--allow-empty", "-qm", "変更");
  const head = git(repository, "rev-parse", "HEAD");
  const legacyMessage = join(root, "legacy-message");
  writeFileSync(legacyMessage, Buffer.from("café\n", "latin1"));
  git(
    repository,
    "-c",
    "i18n.commitEncoding=ISO-8859-1",
    "commit",
    "--allow-empty",
    "-q",
    "-F",
    legacyMessage,
  );
  const legacyHead = git(repository, "rev-parse", "HEAD");
  expect(inspectCommit(repository, legacyHead)).toMatchObject({
    target: {
      targetPath: repository,
      targetMetadata: { isWorktree: true, commitSubject: "café" },
    },
    scope: ".",
    diffTarget: {
      kind: "commit",
      baseRevision: head,
      headRevision: legacyHead,
    },
  });
});

testPosix(
  "uses only the host-selected Git executable for rank and inventory helpers",
  () => {
    const root = temporaryRoots.create("codex-security-host-git-");
    const repository = join(root, "repository");
    const shimDirectory = join(repository, "tools");
    const shim = join(shimDirectory, "git");
    const externalBin = join(root, "external-bin");
    const ripgrep = join(externalBin, "rg");
    const marker = join(root, "shim-ran");
    mkdirSync(shimDirectory, { recursive: true });
    mkdirSync(externalBin);
    git(repository, "init", "-q");
    git(repository, "config", "--local", "core.autocrlf", "false");
    writeFileSync(join(repository, "source.py"), "const value = 1;\n");
    git(repository, "add", ".");
    git(repository, "commit", "-qm", "base");
    const base = git(repository, "rev-parse", "HEAD");
    writeFileSync(join(repository, "source.py"), "const value = 2;\n");
    git(repository, "add", ".");
    git(repository, "commit", "-qm", "head");
    const head = git(repository, "rev-parse", "HEAD");
    writeFileSync(join(repository, ".gitignore"), "source.py\n");
    writeFileSync(shim, '#!/bin/sh\n: > "$GIT_SHIM_MARKER"\nexit 99\n');
    chmodSync(shim, 0o700);
    symlinkSync(shim, join(externalBin, "git"));
    writeFileSync(ripgrep, "#!/bin/sh\nexit 0\n");
    chmodSync(ripgrep, 0o700);

    const hostGit = Bun.which("git");
    expect(hostGit).not.toBeNull();
    const trustedGit = join(
      realpathSync(dirname(hostGit!)),
      basename(hostGit!),
    );
    const output = join(root, "output");
    const run = (args: string[], binding = trustedGit) =>
      spawnSync(
        nodeCommand().command,
        [
          join(PLUGIN_ROOT, "mcp", "helpers.mjs"),
          ...args,
          "--repo",
          repository,
          "--out",
          output,
        ],
        {
          encoding: "utf8",
          env: {
            ...process.env,
            PATH: `${externalBin}:${process.env["PATH"] ?? ""}`,
            GIT_SHIM_MARKER: marker,
            CODEX_SECURITY_GIT: binding,
          },
        },
      );
    const rankArguments = [
      "make-diff-rank-input",
      "--base",
      base,
      "--head",
      head,
    ];
    const unavailable = run(rankArguments, "");
    expect(unavailable.status).not.toBe(0);
    const rejected = run(rankArguments, shim);
    expect(rejected.status).not.toBe(0);
    expect(rejected.stderr).toContain("outside the protected repository");
    const rank = run(rankArguments);
    expect(rank.status, rank.stderr).toBe(0);

    for (const diff of [true, false]) {
      const inventory = run([
        "generate-in-scope-files",
        "--scope",
        ".",
        ...(diff ? ["--diff-base", base, "--diff-head", head] : []),
      ]);
      expect(inventory.status, inventory.stderr).toBe(0);
      expect(readFileSync(output, "utf8")).toBe(
        diff ? "source.py\n" : "./source.py\n",
      );
    }
    expect(existsSync(marker)).toBe(false);
  },
);

for (const mode of ["revisions", "local-patch"] as const)
  test.skipIf(process.platform !== "win32")(
    `documented Windows ${mode} ranking command preserves literal paths with resolved revisions`,
    async () => {
      const root = temporaryRoots.create("codex-security-diff-docs-");
      const repository = join(root, "repository %USERNAME% !EXPAND! 雪's");
      const discovery = join(root, "discovery %USERNAME% !EXPAND! 雪's");
      mkdirSync(repository);
      mkdirSync(discovery);
      git(repository, "init", "-q");
      const source = join(repository, "source.py");
      writeFileSync(source, "before\n");
      git(repository, "add", ".");
      git(repository, "commit", "-qm", "Fixture base");
      const base = "fixture-%USERNAME%-!EXPAND!-é's";
      git(repository, "branch", base);
      writeFileSync(source, "after\n");
      if (mode === "revisions") {
        git(repository, "add", ".");
        git(repository, "commit", "-qm", "Fixture head");
      }
      const launcher = windowsHelperFixture(root, {
        CODEX_SECURITY_GIT: Bun.which("git")!,
      });
      for (const powershell of launcher.powershells) {
        const result = await launcher.run(
          powershell,
          mode === "revisions" ? "diff-revisions" : "diff-local-patch",
          {
            "<plugin_dir>": launcher.plugin,
            "<repo_root>": repository,
            "<discovery_dir>": discovery,
            "<resolved_base_object_id>": git(
              repository,
              "rev-parse",
              "--verify",
              "--end-of-options",
              `${base}^{commit}`,
            ),
            "<resolved_head_object_id>": git(
              repository,
              "rev-parse",
              "--verify",
              "--end-of-options",
              "HEAD^{commit}",
            ),
          },
          undefined,
          root,
        );
        expect(result.status, result.diagnostics).toBe(0);
        expect(result.stdout, result.diagnostics).not.toContain(
          "expanded-plugin-used",
        );
        expect(
          JSON.parse(readFileSync(join(discovery, "rank_input.jsonl"), "utf8")),
        ).toMatchObject({ path: "source.py", preview: "after" });
      }
    },
  );

test.each(["sha1", "sha256"])(
  "a %s root commit message cannot supply a fake diff parent",
  (algorithm) => {
    const root = temporaryRoots.create("diff-parent-");
    const repository = join(root, "repository");
    mkdirSync(repository);
    git(repository, "init", "-q", "--object-format=" + algorithm);
    writeFileSync(join(repository, "README.md"), "Fixture\n");
    git(repository, "add", ".");
    git(repository, "commit", "-qm", "initial");
    const fake = git(repository, "rev-parse", "HEAD");
    git(
      repository,
      "commit",
      "--amend",
      "-qm",
      "Synthetic root\n\nparent " + fake,
    );
    const head = git(repository, "rev-parse", "HEAD");
    const empty = git(repository, "hash-object", "-t", "tree", "--stdin");
    const inspection = inspectCommit(repository, head);
    expect(inspection.diffTarget).toMatchObject({
      kind: "commit",
      baseRevision: empty,
      headRevision: head,
    });
    expect(git(repository, "diff", "--name-only", empty, head)).toBe(
      "README.md",
    );
  },
);
