import { writeFileSync } from "node:fs";
import {
  copyFile,
  mkdir,
  readFile,
  realpath,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, dirname, join } from "node:path";
import { strToU8, zipSync } from "fflate";
import { expect, mock, spyOn, test } from "bun:test";
import { main } from "../src/cli.js";
import { CodexSecurity } from "../src/api.js";
import { FindingWorkflow } from "../src/finding-workflow.js";
import { ScanResult } from "../src/index.js";
import * as runtime from "../src/runtime.js";
import { resolvePluginPython, runWorkbench } from "../src/runtime.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { dependencies, fakeResult } from "./cli-fixtures.js";
import { git } from "./git-fixture.js";
import { TestClient } from "./support/api-client.js";
import { createCliTest } from "./support/cli-run.js";
import { throwing } from "./support/errors.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { createPythonVenv, execNodePython } from "./support/python-probe.js";
import { copyRegisteredDraft } from "./support/workbench-fixtures.js";
import { scanRegistrationArguments } from "./support/workbench-command.js";

async function commitSource(repository: string) {
  git(repository, "init", "-q", "-b", "main");
  const source = join(repository, "source.ts");
  await writeFile(source, "export const value = 1;\n");
  git(repository, "add", ".");
  git(repository, "commit", "-qm", "base");
  return source;
}

test("rejects a different HEAD and a dirty workflow checkout before preparing the scan", async () => {
  await using dir = await scopedTemporaryDirectory("validation-preflight-");
  const repository = dir.path;
  const source = await commitSource(repository);
  const base = git(repository, "rev-parse", "HEAD");
  await writeFile(source, "export const value = 2;\n");
  git(repository, "commit", "-qam", "head");
  const head = git(repository, "rev-parse", "HEAD");
  const prepareRuntime = mock(throwing("Unexpected runtime setup"));
  async function rejects(message: string, ...options: string[]) {
    const cli = createCliTest(main);
    expect(
      await cli.runCli(
        [
          "scan",
          repository,
          "--diff",
          base,
          "--head",
          head,
          "--validate",
          "--json",
          ...options,
        ],
        {
          ...dependencies(),
          createSecurity: (config) =>
            new TestClient(config, { prepareRuntime }),
        },
      ),
    ).toBe(2);
    expect(JSON.parse(cli.stdout.text())).toMatchObject({ status: "failed" });
    expect(cli.stderr.text()).toContain(message);
    expect(prepareRuntime).not.toHaveBeenCalled();
  }
  git(repository, "checkout", "-q", "--detach", base);
  await rejects("checkout to match the requested head revision");
  git(repository, "checkout", "-q", "--detach", head);
  await writeFile(source, "local\n");
  await rejects(
    "clean repository checkout",
    "--workflow-id",
    "diff-validation",
  );
});

async function validationFixture(root: string) {
  const repository = join(root, "repository");
  const scanDir = join(root, "scan");
  await mkdir(repository);
  await mkdir(scanDir, { mode: 0o700 });
  process.env["CODEX_HOME"] = join(root, "codex");
  process.env["CODEX_SECURITY_STATE_DIR"] = join(root, "state");
  const python = await resolvePluginPython({
    environment: process.env,
    protectedRoot: repository,
  });
  const workbench = {
    python,
    pluginRoot: PLUGIN_ROOT,
    environment: process.env,
  };
  return {
    root,
    repository,
    scanDir,
    python,
    workbench,
    async register(environment = process.env) {
      const scan = await runWorkbench(
        { ...workbench, environment },
        scanRegistrationArguments(repository, scanDir),
      );
      return String(scan["scanId"]);
    },
    async validate(
      args: string[],
      expectedExit = 0,
      deps?: Parameters<typeof main>[3],
    ) {
      const cli = createCliTest(main);
      const status = await cli.runCli(
        ["scan", repository, "--validate", "--json", ...args],
        deps,
      );
      expect(status, cli.stderr.text()).toBe(expectedExit);
      const result = JSON.parse(cli.stdout.text());
      expect(result.manifest.scan.status).toBe("completed");
      return result;
    },
  };
}

// The default CLI reads the host environment to select Python, Git and the state DB.
function isolatedTest(
  name: string,
  run: (
    fixture: Awaited<ReturnType<typeof validationFixture>>,
  ) => Promise<void>,
  skip = false,
) {
  test.skipIf(skip)(name, async () => {
    if (runTestInSubprocess(import.meta.path, name)) return;
    await using dir = await scopedTemporaryDirectory("scan-validation-");
    await run(await validationFixture(dir.path));
  });
}

function emptyScan(scanId: string) {
  const result = fakeResult();
  result.manifest.scan.id = scanId;
  return result;
}
const complete = { status: "complete", findings: 0 };
function failed(message: string) {
  return {
    status: "failed",
    findings: 0,
    message: expect.stringContaining(message),
  };
}

isolatedTest(
  "rechecks the target after serializing assessments and retains the report on drift",
  async ({ repository, scanDir, register, validate }) => {
    const source = join(repository, "source.ts");
    await writeFile(source, "before\n");
    const result = new ScanResult({ ...fakeResult(["high"]), scanDir });
    result.manifest.scan.id = await register();
    spyOn(CodexSecurity.prototype, "run").mockResolvedValue(result);
    spyOn(CodexSecurity.prototype, "validate").mockResolvedValue({
      disposition: "deferred",
      get report() {
        writeFileSync(source, "changed while writing the report\n");
        return "Completed assessment";
      },
      outputDir: join(scanDir, "evidence"),
      threadId: null,
    });
    const { validation } = await validate([], 2);
    expect(validation).toMatchObject({
      status: "failed",
      findings: 1,
      message: expect.stringContaining("Scan target contents changed"),
    });
    expect(await readFile(validation.reportPath, "utf8")).toContain(
      "Completed assessment",
    );
  },
);

isolatedTest(
  "revalidates a cached empty workflow against checkout contents and HEAD",
  async ({
    root,
    repository,
    scanDir,
    python,
    register,
    validate,
    workbench,
  }) => {
    const source = await commitSource(repository);
    const scanId = await register();
    await copyRegisteredDraft(scanDir, scanId, { kind: "git_revision" });
    await writeFile(
      join(scanDir, "findings.json"),
      JSON.stringify({ findings: [] }),
    );
    await runWorkbench(workbench, ["complete-scan", "--scan-id", scanId]);
    const workflow = new FindingWorkflow(
      "cached-empty",
      process.env,
      runWorkbench,
      python,
    );
    await workflow.bind({ repositoryPath: repository, scanId, scanDir });
    await workflow.complete("scan", {
      threadId: "cached",
      turnResult: { status: "completed" },
    });

    const prepareRuntime = mock(throwing("Cached scan launched a model"));
    const deps = {
      ...dependencies({ environment: process.env, currentDirectory: root }),
      createSecurity: (config: ConstructorParameters<typeof TestClient>[0]) =>
        new TestClient(config, {
          environment: process.env,
          prepareRuntime,
          runWorkbench,
        }),
      runWorkbench: (args: readonly string[], input?: string) =>
        runWorkbench(workbench, args, input),
    };
    const args = ["--workflow-id", workflow.id, "--python", python];
    const result = await validate(args, 0, deps);
    expect(result.manifest.scan.id).toBe(scanId);
    expect(result.validation).toEqual(complete);
    expect(prepareRuntime).not.toHaveBeenCalled();
    async function rejectsReplay(message: string) {
      // Replay now checks the checkout before returning any cached result.
      const cli = createCliTest(main);
      expect(
        await cli.runCli(
          ["scan", repository, "--validate", "--json", ...args],
          deps,
        ),
      ).toBe(2);
      const failure = JSON.parse(cli.stdout.text());
      expect(failure.status).toBe("failed");
      expect(failure.manifest).toBeUndefined();
      expect(cli.stderr.text()).toContain(message);
      expect(prepareRuntime).not.toHaveBeenCalled();
    }
    await writeFile(source, "changed\n");
    await rejectsReplay("Scan target contents changed");
    git(repository, "restore", "source.ts");
    git(
      repository,
      "commit",
      "--allow-empty",
      "-qm",
      "new HEAD, identical bytes",
    );
    await rejectsReplay("Repository HEAD changed");
  },
);

async function selectedInterpreter(
  root: string,
  python: string,
  gitPath: string,
) {
  const executable = createPythonVenv(python, join(root, "python-runtime"));
  const bin = dirname(executable);
  const suffix = process.platform === "win32" ? ".exe" : "";
  const selected = join(bin, "selected-python" + suffix);
  await copyFile(executable, selected);
  await symlink(gitPath, join(bin, "git" + suffix), "file");
  return selected;
}

isolatedTest(
  "finds configured Python beside untrusted Git and honors global ignore rules",
  async ({ root, repository, python, register, validate }) => {
    const source = await commitSource(repository);
    const globalConfig = join(root, "gitconfig");
    const ignoreFile = join(root, "ignore");
    await writeFile(ignoreFile, "ignored.txt\n");
    git(
      repository,
      "config",
      "--file",
      globalConfig,
      "core.excludesFile",
      ignoreFile,
    );
    process.env["GIT_CONFIG_GLOBAL"] = globalConfig;
    const repositoryGit = join(
      repository,
      process.platform === "win32" ? "git.exe" : "git",
    );
    await writeFile(repositoryGit, "Repository-controlled Git", {
      mode: 0o700,
    });
    const selected = await selectedInterpreter(root, python, repositoryGit);
    spyOn(CodexSecurity.prototype, "run").mockResolvedValue(
      emptyScan(await register()),
    );

    process.env["PATH"] = [dirname(selected), process.env["PATH"]].join(
      delimiter,
    );
    await writeFile(
      join(repository, "ignored.txt"),
      "added after registration\n",
    );
    expect(
      (await validate(["--python", "selected-python"])).validation,
    ).toEqual(complete);
    await writeFile(source, "changed\n");
    expect(
      (await validate(["--python", selected], 2)).validation,
    ).toMatchObject(failed("Scan target contents changed"));
  },
);

isolatedTest(
  "excludes Git from a former enclosing checkout at the post-scan target check",
  async ({ root, repository, python, register, validate, workbench }) => {
    const outer = join(root, "previous");
    const saved = join(outer, "component");
    await mkdir(saved, { recursive: true });
    const hostGit = Bun.which("git")!;
    const hostPath = process.env["PATH"];
    await commitSource(outer);
    await commitSource(repository);
    await runWorkbench(workbench, [
      "create-workspace",
      "--workspace-id",
      "00000000-0000-4000-8000-000000000001",
      "--target-path",
      saved,
    ]);
    const scanId = await register();
    await rm(join(outer, ".git"), { recursive: true });
    git(saved, "init", "-q");
    const shim = join(outer, "git");
    await writeFile(shim, '#!/bin/sh\nprintf invoked > "$0.ran"\nexit 1\n', {
      mode: 0o700,
    });
    spyOn(CodexSecurity.prototype, "run").mockImplementation(async () => {
      process.env["PATH"] = [outer, hostPath].join(delimiter);
      return emptyScan(scanId);
    });
    for (const binding of [undefined, hostGit, ""]) {
      process.env["PATH"] = hostPath;
      if (binding === undefined) delete process.env["CODEX_SECURITY_GIT"];
      else process.env["CODEX_SECURITY_GIT"] = binding;
      const { validation } = await validate(
        ["--python", python],
        binding === "" ? 2 : 0,
      );
      expect(validation.status).toBe(binding === "" ? "failed" : "complete");
      expect(await Bun.file(shim + ".ran").exists()).toBe(false);
    }
  },
  process.platform === "win32",
);

for (const fallback of [false, true]) {
  isolatedTest(
    `excludes knowledge-base Git while using its selected Python (host Git available: ${fallback})`,
    async ({ root, repository, python, register, validate }) => {
      await commitSource(repository);
      const knowledge = join(root, "knowledge");
      await mkdir(knowledge);
      await writeFile(join(knowledge, "policy.md"), "Policy\n");
      const hostGit = await realpath(Bun.which("git")!);
      const selected = await selectedInterpreter(knowledge, python, hostGit);
      const scanId = await register({
        ...process.env,
        CODEX_SECURITY_GIT: fallback ? hostGit : "",
      });
      spyOn(CodexSecurity.prototype, "run").mockResolvedValue(
        emptyScan(scanId),
      );
      delete process.env["CODEX_SECURITY_GIT"];
      process.env["PATH"] = fallback
        ? [dirname(selected), process.env["PATH"]].join(delimiter)
        : dirname(selected);
      const { validation } = await validate([
        "--python",
        selected,
        "--knowledge-base",
        knowledge,
      ]);
      expect(validation).toEqual(complete);
    },
  );
}

for (const [kind, cleanupFails, workbenchFails] of [
  ["directory", true, false],
  ["zip", false, false],
  ["zip", true, true],
] as const) {
  isolatedTest(
    `uses selected ${kind} workbench and preserves its result (cleanup fails: ${cleanupFails}, check fails: ${workbenchFails})`,
    async ({ root, repository, python, validate }) => {
      const plugin = join(root, kind === "zip" ? "plugin.zip" : "plugin");
      const marker = join(root, "workbench.json");
      const script = "scripts/workbench_db.py";
      const files = {
        ".codex-plugin/plugin.json": strToU8(
          JSON.stringify({ name: "codex-security", version: "0.0.0-custom" }),
        ),
        [script]: strToU8(`import json, os, sys
from pathlib import Path
assert sys.argv[1:] == ["get-scan", "--scan-id", "custom", "--check-target"]
Path(${JSON.stringify(marker)}).write_text(json.dumps([__file__, sys.executable, os.environ["CODEX_SECURITY_STATE_DIR"]]))
${workbenchFails ? 'raise RuntimeError("Custom target check failed")' : ""}
print(json.dumps({"scan": {"targetPath": ${JSON.stringify(repository)}}}))
`),
      };
      if (kind === "zip") await writeFile(plugin, zipSync(files));
      else
        for (const [name, data] of Object.entries(files)) {
          await mkdir(dirname(join(plugin, name)), { recursive: true });
          await writeFile(join(plugin, name), data);
        }
      spyOn(CodexSecurity.prototype, "run").mockResolvedValue(
        emptyScan("custom"),
      );
      const clean = runtime.cleanupSdkDirectory;
      if (cleanupFails)
        spyOn(runtime, "cleanupSdkDirectory").mockImplementation(
          async (path) => {
            await clean(path);
            throw new Error("Plugin cleanup failed");
          },
        );
      const { validation } = await validate(
        ["--plugin-path", plugin, "--python", python],
        workbenchFails ? 2 : 0,
      );
      expect(validation).toMatchObject(
        workbenchFails ? failed("Custom target check failed") : complete,
      );
      const [observedScript, interpreter, state] = JSON.parse(
        await readFile(marker, "utf8"),
      );
      expect(state).toBe(join(root, "state"));
      expect(await realpath(interpreter)).toBe(
        await realpath(
          execNodePython(
            python,
            ["-c", "import sys; print(sys.executable)"],
            process.env,
          ).trim(),
        ),
      );
      if (kind === "directory")
        expect(await realpath(observedScript)).toBe(
          await realpath(join(plugin, script)),
        );
      else expect(await Bun.file(observedScript).exists()).toBe(false);
    },
  );
}
