import { mkdir, realpath, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, test, mock } from "bun:test";

import type { JsonObject } from "../src/config.js";
import { dependencies } from "./cli-fixtures.js";
import { git } from "./git-fixture.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { expectCliExit } from "./support/cli-expect.js";

describe("CLI scan prompts", () => {
  test("loads scan, validation, and post-scan prompt files", async () => {
    await using temp = await scopedTemporaryDirectory(
      "codex-security-cli-prompts-",
    );
    const root = temp.path;
    await Promise.all([
      writeFile(join(root, "scan.md"), "Review authentication boundaries.\n"),
      writeFile(join(root, "validation.md"), "Run the integration fixture.\n"),
      writeFile(join(root, "follow-up.md"), "Draft confirmed fixes.\n"),
    ]);
    let options: unknown;
    await expectCliExit(
      0,
      [
        "scan",
        ".",
        "--scan-prompt-file",
        "scan.md",
        "--validation-prompt-file",
        "validation.md",
        "--post-scan-prompt-file",
        "follow-up.md",
        "--rubric",
        "severity.md",
        "--json",
      ],
      dependencies({
        currentDirectory: root,
        onTurn: (_repository, value) => (options = value),
      }),
    );
    expect(options).toMatchObject({
      scanPrompt: "Review authentication boundaries.\n",
      validationPrompt: "Run the integration fixture.\n",
      postScanPrompt: "Draft confirmed fixes.\n",
      rubricPath: join(root, "severity.md"),
    });
  });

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
    for (const option of promptFlags) {
      for (const [directory, target, input] of [
        [repository, ".", "linked-prompt.md"],
        [repository, ".", join("linked-directory", "external-prompt.md")],
        [
          root,
          repository,
          join(repository, "linked-directory", "external-prompt.md"),
        ],
        [
          physicalRepository,
          repositoryAlias,
          join("linked-directory", "external-prompt.md"),
        ],
        [
          repositoryAlias,
          physicalRepository,
          join("linked-directory", "external-prompt.md"),
        ],
      ] as const) {
        const onTurn = mock();
        const { stderr } = await expectCliExit(
          2,
          ["scan", target, option, input, "--json"],
          dependencies({
            currentDirectory: directory,
            onTurn,
          }),
        );
        expect(stderr).toContain("Input files must");
        expect(stderr).not.toContain("SYNTHETIC_EXTERNAL_PROMPT");
        expect(onTurn).not.toHaveBeenCalled();
      }
    }

    for (const [directory, target, input] of [
      [repository, ".", join("..", "external", "external-prompt.md")],
      [repository, ".", external],
      [physicalRepository, repositoryAlias, external],
      [repositoryAlias, physicalRepository, external],
    ] as const) {
      let selected: unknown;
      await expectCliExit(
        0,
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
      );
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
    await Promise.all([
      writeFile(
        join(root, "repositories.csv"),
        `id,repository,revision,prompt\nsample,${repository},${revision},Focus on authorization.\n`,
      ),
      writeFile(join(root, "scan.md"), "Review authentication boundaries.\n"),
      writeFile(join(root, "validation.md"), "Run the integration fixture.\n"),
      writeFile(join(root, "follow-up.md"), "Draft confirmed fixes.\n"),
    ]);
    let options: unknown;
    await expectCliExit(
      0,
      [
        "bulk-scan",
        "repositories.csv",
        "--output-dir",
        "results",
        "--scan-prompt-file",
        "scan.md",
        "--validation-prompt-file",
        "validation.md",
        "--post-scan-prompt-file",
        "follow-up.md",
        "--json",
      ],
      dependencies({
        currentDirectory: root,
        onTurn: (_repository, value) => (options = value),
      }),
    );
    expect(options).toMatchObject({
      scanPrompt:
        "Review authentication boundaries.\n\nFocus on authorization.",
      validationPrompt: "Run the integration fixture.\n",
      postScanPrompt: "Draft confirmed fixes.\n",
    });
  });

  test("does not silently drop custom validation on a saved rerun", async () => {
    await using temp = await scopedTemporaryDirectory(
      "codex-security-cli-validation-",
    );
    const root = temp.path;
    await writeFile(
      join(root, "validation.md"),
      "Validate with the fixture.\n",
    );
    const onTurn = mock<(repository: string, options: unknown) => void>();
    const deps = dependencies({
      currentDirectory: root,
      onTurn,
      onWorkbench: () => ({
        scanId: "saved",
        recipe: {
          repository: root,
          target: { kind: "repository", paths: [] },
          mode: "standard",
          config: {},
          validationMode: "custom",
        },
      }),
    });
    const { stderr: error } = await expectCliExit(
      2,
      ["scans", "rerun", "saved", "--json"],
      deps,
    );
    expect(error).toContain("--validation-prompt-file");
    expect(onTurn.mock.lastCall?.[1]).toBeUndefined();
    await expectCliExit(
      0,
      [
        "scans",
        "rerun",
        "saved",
        "--validation-prompt-file",
        "validation.md",
        "--json",
      ],
      deps,
    );
    expect(onTurn.mock.lastCall?.[1]).toMatchObject({
      validationPrompt: "Validate with the fixture.\n",
    });
    await writeFile(join(root, "validation.md"), " \n");
    await expectCliExit(
      2,
      ["scan", ".", "--validation-prompt-file", "validation.md", "--json"],
      deps,
    );
  });
});

test("history repair loads implicit rerun prompts from the current checkout", async () => {
  await using temp = await scopedTemporaryDirectory(
    "codex-security-rerun-current-",
  );
  const root = temp.path;
  const removed = join(root, "removed-checkout");
  await writeFile(
    join(root, "validation.md"),
    "Validate the current synthetic checkout.\n",
  );
  const onTurn = mock<(repository: string, options: unknown) => void>();
  const deps = dependencies({
    currentDirectory: root,
    onTurn,
    onWorkbench: (args): JsonObject =>
      args[0] === "list-scans"
        ? {
            scans: [
              { scanId: "saved", inCurrentWorktree: true, targetPath: root },
            ],
          }
        : {
            scanId: "saved",
            recipe: {
              repository: removed,
              target: { kind: "repository", paths: [] },
              mode: "standard",
              config: {},
              validationMode: "custom",
            },
          },
  });
  await expectCliExit(
    0,
    ["scans", "rerun", "--validation-prompt-file", "validation.md", "--json"],
    deps,
  );
  expect(onTurn.mock.lastCall?.[0]).toBe(root);
  expect(onTurn.mock.lastCall?.[1]).toMatchObject({
    validationPrompt: "Validate the current synthetic checkout.\n",
  });
  const runs = onTurn.mock.calls.length;
  await expectCliExit(
    2,
    [
      "scans",
      "rerun",
      "saved",
      "--validation-prompt-file",
      "validation.md",
      "--json",
    ],
    deps,
  );
  expect(onTurn.mock.calls.length).toBe(runs);
});
