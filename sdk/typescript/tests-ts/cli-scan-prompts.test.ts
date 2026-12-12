import { mkdir, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, test, mock } from "bun:test";
import { main } from "../src/cli.js";
import type { JsonObject } from "../src/config.js";
import { dependencies, savedRecipe } from "./cli-fixtures.js";
import { git } from "./git-fixture.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import {
  runCapturedCli,
  captureCli,
  createCliTest,
} from "./support/cli-run.js";

async function writePrompts(root: string) {
  await Promise.all([
    writeFile(join(root, "scan.md"), "Review authentication boundaries.\n"),
    writeFile(join(root, "validation.md"), "Run the integration fixture.\n"),
    writeFile(join(root, "follow-up.md"), "Draft confirmed fixes.\n"),
  ]);
  return [
    "--scan-prompt-file",
    "scan.md",
    "--validation-prompt-file",
    "validation.md",
    "--post-scan-prompt-file",
    "follow-up.md",
  ];
}

describe("CLI scan prompts", () => {
  test("rejects linked prompt files without rejecting selected external files", async () => {
    await using temp = await scopedTemporaryDirectory(
      "codex-security-cli-prompts-",
    );
    const root = temp.path;
    const repository = join(root, "repository");
    const repositoryAlias = join(root, "repository-alias");
    const externalDirectory = join(root, "external");
    const external = join(externalDirectory, "external-prompt.md");
    const linked = join(repository, "linked-prompt.md");
    await mkdir(repository);
    await symlink(
      repository,
      repositoryAlias,
      process.platform === "win32" ? "junction" : "dir",
    );
    const physicalRepository = await realpath(repository);
    await mkdir(externalDirectory);
    await writeFile(external, "SYNTHETIC_EXTERNAL_PROMPT\n");
    await symlink(external, linked);
    await symlink(
      externalDirectory,
      join(repository, "linked-directory"),
      process.platform === "win32" ? "junction" : "dir",
    );

    const promptFlags = [
      "--scan-prompt-file",
      "--validation-prompt-file",
      "--post-scan-prompt-file",
    ];
    const parentLink = join("linked-directory", "external-prompt.md");
    for (const [option, directory, target, input] of [
      ["--scan-prompt-file", repository, ".", "linked-prompt.md"],
      ["--validation-prompt-file", repository, ".", parentLink],
      [
        "--post-scan-prompt-file",
        root,
        repository,
        join(repository, parentLink),
      ],
      [
        "--validation-prompt-file",
        physicalRepository,
        repositoryAlias,
        parentLink,
      ],
      ["--scan-prompt-file", repositoryAlias, physicalRepository, parentLink],
    ] as const) {
      const onTurn = mock();
      const stderr = captureCli(main, "stderr");
      expect(
        await stderr.run(
          ["scan", target, option, input, "--json"],
          dependencies({
            currentDirectory: directory,
            onTurn,
          }),
        ),
      ).toBe(2);
      expect(stderr.text()).toContain("Input files must");
      expect(stderr.text()).not.toContain("SYNTHETIC_EXTERNAL_PROMPT");
      expect(onTurn).not.toHaveBeenCalled();
    }

    for (const [directory, target, input] of [
      [repository, ".", join("..", "external", "external-prompt.md")],
      [physicalRepository, repositoryAlias, external],
      [repositoryAlias, physicalRepository, external],
    ] as const) {
      let selected: unknown;
      expect(
        await runCapturedCli(
          main,
          [
            "scan",
            target,
            ...promptFlags.flatMap((flag) => [flag, input]),
            "--json",
          ],
          dependencies({
            currentDirectory: directory,
            onTurn: (_repository, value) => (selected = value),
          }),
        ),
      ).toBe(0);
      expect(selected).toMatchObject({
        scanPrompt: "SYNTHETIC_EXTERNAL_PROMPT\n",
        validationPrompt: "SYNTHETIC_EXTERNAL_PROMPT\n",
        postScanPrompt: "SYNTHETIC_EXTERNAL_PROMPT\n",
      });
    }
  });

  test("combines shared and repository-specific bulk scan prompts", async () => {
    await using temp = await scopedTemporaryDirectory(
      "codex-security-cli-prompts-",
    );
    const root = temp.path;
    const repository = join(root, "repository");
    await mkdir(repository);
    git(repository, "init", "-q");
    git(
      repository,
      "commit",
      "--no-gpg-sign",
      "--allow-empty",
      "-qm",
      "initial",
    );
    const revision = git(repository, "rev-parse", "HEAD");
    await writeFile(
      join(root, "repositories.csv"),
      `id,repository,revision,prompt\nsample,${repository},${revision},Focus on authorization.\n`,
    );
    const prompts = await writePrompts(root);
    const shared = "Review authentication boundaries.\n";
    for (const [args, scanPrompt] of [
      [["scan", repository, "--rubric", "severity.md"], shared],
      [
        ["bulk-scan", "repositories.csv", "--output-dir", "results"],
        shared + "\nFocus on authorization.",
      ],
    ] as const) {
      const onTurn = mock<(repository: string, options: unknown) => void>();
      const cli = createCliTest(main);
      expect(
        await cli.runCli(
          [...args, ...prompts, "--json"],
          dependencies({ currentDirectory: root, onTurn }),
        ),
        cli.stderr.text(),
      ).toBe(0);
      expect(onTurn.mock.lastCall?.[1]).toMatchObject({
        scanPrompt,
        validationPrompt: "Run the integration fixture.\n",
        postScanPrompt: "Draft confirmed fixes.\n",
        ...(args[0] === "scan"
          ? { rubricPath: join(root, "severity.md") }
          : {}),
      });
    }
  });

  test("requires an explicit sibling rerun and replays repaired history in the current checkout", async () => {
    await using temp = await scopedTemporaryDirectory("rerun-checkout-");
    const root = temp.path;
    const caller = join(root, "src");
    const sibling = join(root, "sibling");
    await Promise.all([mkdir(caller), mkdir(sibling)]);
    const file = join(caller, "validation.md");
    const validationPrompt = "Validate the current synthetic checkout.\n";
    await writeFile(file, validationPrompt);
    const scanId = "sibling-id";
    const listed = {
      scanId,
      targetRevision: "abc123",
      targetPath: sibling,
      inCurrentWorktree: false,
    };
    const recipe = {
      ...savedRecipe().recipe,
      repository: sibling,
      validationMode: "custom",
      maxTimeMinutes: 15,
    };
    const onTurn = mock<(repository: string, options: unknown) => void>();
    const onWorkbench = mock((args: readonly string[]): JsonObject => {
      if (args[0] === "list-scans") {
        expect(args).toContain("--prefer-worktree");
        expect(args).toContain("complete");
        return { scans: [listed] };
      }
      expect(args).toEqual(["get-scan-recipe", "--scan-id", scanId]);
      return { scanId, recipe };
    });
    const deps = dependencies({
      currentDirectory: caller,
      onWorkbench,
      onTurn,
    });
    const cli = (...args: string[]) => {
      const stderr = captureCli(main, "stderr");
      return stderr
        .run([...args, "--json"], deps)
        .then((code) => ({ code, text: stderr.text() }));
    };
    const rerun = ["scans", "rerun"];
    const prompt = ["--validation-prompt-file", "validation.md"];
    const implicit = [...rerun, ...prompt];
    const explicit = [...rerun, scanId, ...prompt];

    const rejected = await cli(...implicit);
    expect(rejected.code).toBe(2);
    expect(rejected.text).toContain(`${sibling} (revision abc123)`);
    expect(rejected.text).toContain(`codex-security scans rerun ${scanId}`);
    expect(onWorkbench).toHaveBeenCalledTimes(1);
    const runs = expect.objectContaining({
      parentScanId: scanId,
      maxTimeMinutes: 15,
      validationPrompt,
    });
    const missing = await cli(...rerun, scanId);
    expect(missing).toMatchObject({
      code: 2,
      text: expect.stringContaining("--validation-prompt-file"),
    });
    expect((await cli(...explicit)).code).toBe(0);
    expect(onTurn.mock.calls).toEqual([[sibling, runs]]);

    await rm(sibling, { recursive: true });
    listed.inCurrentWorktree = true;
    listed.targetPath = root;
    expect((await cli(...implicit)).code).toBe(0);
    expect((await cli(...explicit)).code).toBe(2);
    await writeFile(file, " \n");
    expect(await cli("scan", ".", ...prompt)).toMatchObject({
      code: 2,
      text: expect.stringContaining("The validation prompt must not be empty"),
    });
    expect(onTurn.mock.calls).toEqual([
      [sibling, runs],
      [root, runs],
    ]);
  });
});

test("nested document reads protect the entire selected checkout", async () => {
  const { readRegularInputFile } = await import("../src/prompt-files.js");
  await using temp = await scopedTemporaryDirectory("nested-prompt-");
  const root = join(temp.path, "repo");
  const nested = join(root, "sub");
  const external = join(temp.path, "external");
  await mkdir(nested, { recursive: true });
  await mkdir(join(root, ".git"));
  await mkdir(external);
  await writeFile(join(external, "report"), "outside");
  await writeFile(join(nested, "report"), "inside");
  const type = process.platform === "win32" ? "junction" : "dir";
  await symlink(external, join(root, "escape"), type);
  await symlink(nested, join(root, "safe"), type);
  const read = (dir: string) =>
    readRegularInputFile(join(dir, "report"), nested);
  await expect(read(join(root, "escape"))).rejects.toThrow("outside");
  expect(await read(join(root, "safe"))).toBe("inside");
  expect(await read(external)).toBe("outside");
});
