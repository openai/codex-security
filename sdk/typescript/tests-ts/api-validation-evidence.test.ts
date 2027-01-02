import {
  mkdir,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { git } from "./git-fixture.js";
import { scanRegistrationArguments } from "./support/workbench-command.js";
import { dirname, join } from "node:path";
import { describe, expect, test } from "bun:test";
import { workbenchInProcess } from "./support/workbench-fixtures.js";

import { PLUGIN_ROOT } from "./plugin-root.js";
import { createValidationFixtures } from "./support/validation.js";

describe("CodexSecurity finding validation", () => {
  const {
    assessment,
    setSystemConfig,
    validationEvents,
    persistedValidationClient,
    temporaryDirectory,
  } = createValidationFixtures();

  async function registerValidationScan(
    fixture: Awaited<ReturnType<typeof persistedValidationClient>>,
    environment: NodeJS.ProcessEnv = {
      CODEX_SECURITY_STATE_DIR: fixture.stateDirectory,
    },
  ): Promise<string> {
    const scanDir = join(fixture.root, "scan");
    await mkdir(scanDir, { mode: 0o700 });
    const registration = await fixture.workbench(
      { pluginRoot: PLUGIN_ROOT, environment },
      scanRegistrationArguments(fixture.options.repositoryPath, scanDir),
    );
    return registration["scanId"] as string;
  }

  test("native guidance bypasses a saved assessment only while the guidance is present", async () => {
    const outputRoot = await temporaryDirectory();
    git(outputRoot, "init", "-q");
    const fixture = await persistedValidationClient(
      undefined,
      PLUGIN_ROOT,
      undefined,
      {
        CODEX_SECURITY_STATE_DIR: join(outputRoot, "state"),
        ProgramData: outputRoot,
      },
    );
    await using client = fixture.client;
    fixture.workbench.mockImplementation(workbenchInProcess);
    client.config.codexOverrides!["project_doc_fallback_filenames"] = [
      "REVIEW.md",
    ];
    const request = await fixture.workflowRequest();
    const saved = await client.validate(request);
    expect(saved).toMatchObject(assessment);
    expect(fixture.captured.codex?.env?.["CODEX_HOME"]).toBe(fixture.codexHome);
    const systemConfig = join(outputRoot, "OpenAI", "Codex", "config.toml");
    if (process.platform !== "win32") setSystemConfig(systemConfig);
    const instructions = "Consult the deployment policy.";
    async function expectFresh(path: string) {
      const guided = { ...assessment, report: `Review with ${path}` };
      fixture.model.mockImplementationOnce(() =>
        validationEvents(JSON.stringify(guided)),
      );
      const result = await client.validate(request);
      expect(result, path).toMatchObject(guided);
      expect(result.outputDir, path).not.toBe(saved.outputDir);
    }

    for (const path of [
      systemConfig,
      join(fixture.codexHome, "AGENTS.md"),
      join(outputRoot, "AGENTS.md"),
      join(outputRoot, ".codex", "config.toml"),
    ]) {
      await mkdir(dirname(path), { recursive: true });
      await writeFile(
        path,
        path.endsWith(".toml")
          ? 'developer_instructions = "' + instructions + '"\n'
          : instructions,
      );
      await expectFresh(path);
      await rm(path);
    }

    function addWhileFingerprinting(path: string) {
      fixture.workbench.mockImplementation(async (options, args, input) => {
        const result = await workbenchInProcess(options, args, input);
        if (
          args[0] === "finding-workflow" &&
          JSON.parse(input!).evidence === true
        ) {
          fixture.workbench.mockImplementation(workbenchInProcess);
          await writeFile(path, instructions);
        }
        return result;
      });
    }
    const fallback = join(outputRoot, "REVIEW.md");
    addWhileFingerprinting(fallback);
    await expectFresh(fallback);
    await rm(fallback);

    const unrelated = join(outputRoot, "unrelated.txt");
    addWhileFingerprinting(unrelated);
    fixture.model.mockClear();
    expect(await client.validate(request)).toEqual(saved);
    expect(await readFile(unrelated, "utf8")).toBe(instructions);
    expect(fixture.model).not.toHaveBeenCalled();
  });

  test.each([
    ["cached", "source contents", "unchanged"],
    ["cached", "recorded checkout", "unchanged"],
    ["cached", "source contents", "changed"],
    ["cached", "recorded contents", "missing"],
    ["fresh", "source contents", "unchanged"],
    ["fresh", "recorded contents", "missing"],
  ] as const)(
    "rechecks %s validation %s after reading %s evidence",
    async (phase, change, evidence) => {
      async function* events() {
        await writeFile(
          join(fixture.captured.thread!.workingDirectory!, "proof.txt"),
          "Synthetic evidence.\n",
        );
        yield* validationEvents();
      }
      const fixture = await persistedValidationClient(events);
      await using client = fixture.client;
      fixture.workbench.mockImplementation(workbenchInProcess);
      const repository = fixture.options.repositoryPath;
      const source = join(repository, "source.ts");
      await writeFile(source, "original");
      const scanId =
        change === "source contents"
          ? undefined
          : await registerValidationScan(fixture);
      const request = { ...(await fixture.workflowRequest()), scanId };
      if (phase === "cached") await client.validate(request);
      fixture.workbench.mockClear();
      fixture.workbench.mockImplementation(async (options, args, input) => {
        const payload =
          args[0] === "finding-workflow" ? JSON.parse(input!) : undefined;
        if (payload?.action !== "source" || !payload.evidence)
          return await workbenchInProcess(options, args, input);
        fixture.workbench.mockImplementation(workbenchInProcess);
        if (evidence === "changed")
          await writeFile(
            join(payload.repository, "proof.txt"),
            "Changed evidence.",
          );
        if (evidence === "missing")
          await rm(payload.repository, { recursive: true });
        const response = await workbenchInProcess(options, args, input);
        if (change === "recorded checkout") {
          await rename(repository, join(fixture.root, "original-repository"));
          await mkdir(repository);
          await writeFile(source, "original");
        } else {
          await writeFile(source, "changed");
        }
        return response;
      });
      const errors = {
        "source contents": "Repository changed during validation",
        "recorded contents": "Scan target contents changed",
        "recorded checkout": "checkout path was replaced",
      };
      await expect(client.validate(request)).rejects.toThrow(errors[change]);
      expect(fixture.model).toHaveBeenCalledTimes(1);
      const actions = fixture.workbench.mock.calls.flatMap(([, args, input]) =>
        args[0] === "finding-workflow" ? [JSON.parse(input!).action] : [],
      );
      expect(actions).not.toContain("save-review");
    },
  );

  test("validates an unchanged recorded Git target with a tool path aliased inside its repository", async () => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    await mkdir(repository);
    const hostGit = Bun.which("git");
    expect(hostGit).not.toBeNull();
    const tools = join(root, "external-tools");
    await mkdir(tools);
    const selectedGit = join(
      tools,
      process.platform === "win32" ? "git.exe" : "git",
    );
    await symlink(await realpath(hostGit!), selectedGit);
    const alias = join(repository, "tools");
    await symlink(
      tools,
      alias,
      process.platform === "win32" ? "junction" : "dir",
    );
    await writeFile(join(repository, ".gitignore"), "tools\n");
    await writeFile(
      join(repository, "source.ts"),
      "export const value = 'original';\n",
    );
    git(repository, "init", "--initial-branch=main");
    git(repository, "add", ".");
    git(repository, "commit", "-m", "Synthetic validation baseline");
    const fixture = await persistedValidationClient(
      undefined,
      PLUGIN_ROOT,
      root,
      {
        PATH: alias,
      },
    );
    await using client = fixture.client;
    const environment = {
      PATH: tools,
      CODEX_SECURITY_GIT: selectedGit,
      CODEX_SECURITY_STATE_DIR: fixture.stateDirectory,
    };
    const scanId = await registerValidationScan(fixture, environment);
    const request = { ...(await fixture.workflowRequest(environment)), scanId };
    fixture.workbench.mockClear();
    const first = await client.validate(request);
    expect(await client.validate(request)).toEqual(first);
    expect(first.disposition).toBe(assessment.disposition);
    expect(fixture.model).toHaveBeenCalledTimes(1);
    expect(fixture.workbench).toHaveBeenCalled();
    for (const [options] of fixture.workbench.mock.calls) {
      expect(options.environment?.["CODEX_SECURITY_GIT"]).toBe(selectedGit);
      expect(options.environment?.["PATH"]).toBe(tools);
    }
    expect(fixture.captured.codex?.env?.["CODEX_SECURITY_GIT"]).toBe(
      selectedGit,
    );
    expect(fixture.captured.codex?.env?.["PATH"]).toContain(tools);
  });
});
