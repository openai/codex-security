import { writeFileSync } from "node:fs";
import {
  mkdir,
  readFile,
  realpath,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { homedir } from "node:os";
import { delimiter, dirname, join, relative } from "node:path";
import { strToU8, zipSync } from "fflate";
import { expect, mock, spyOn, test } from "bun:test";
import { main } from "../src/cli.js";
import { CodexSecurity } from "../src/api.js";
import { FindingWorkflow, scanRequestDigest } from "../src/finding-workflow.js";
import { ScanResult } from "../src/index.js";
import * as runtime from "../src/runtime.js";
import { runWorkbench } from "../src/runtime.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { dependencies, fakeResult } from "./cli-fixtures.js";
import { git } from "./git-fixture.js";
import { TestClient } from "./support/api-client.js";
import { expectCliExit } from "./support/cli-expect.js";
import { throwing } from "./support/errors.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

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
    const cli = await expectCliExit(
      2,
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
        createSecurity: (config) => new TestClient(config, { prepareRuntime }),
      },
    );
    expect(JSON.parse(cli.stdout)).toMatchObject({ status: "failed" });
    expect(cli.stderr).toContain(message);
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

test.each([false, true])(
  "validation preserves exclusions through absolute linked targets (self-link %s)",
  async (self) => {
    await using dir = await scopedTemporaryDirectory("validation-scope-");
    const repository = join(dir.path, "work", "repository");
    const linked = join(self ? repository : dir.path, "linked");
    const src = join(repository, "src");
    await mkdir(src, { recursive: true });
    await symlink(repository, linked, "junction");
    await symlink(src, join(repository, "alias"), "junction");
    let scope;
    await expectCliExit(
      2,
      [
        "scan",
        linked,
        "--path",
        join(linked, "alias"),
        "--exclude-path",
        "alias/skip",
        "--validate",
        "--json",
      ],
      {
        ...dependencies(),
        createSecurity: (config) => {
          const client = new TestClient(config, {
            environment: { CODEX_SECURITY_STATE_DIR: join(dir.path, "state") },
          });
          client.run = async (repo, options = {}) => {
            expect(repo).toBe(await realpath(repository));
            // Existing workflow bindings use the caller's absolute target.
            expect(scanRequestDigest(config, options)).toBe(
              scanRequestDigest(config, {
                ...options,
                repositorySpelling: undefined,
                target: [join(linked, "alias")],
              }),
            );
            scope = await client.preflight(repo, options);
            throw new Error("stop after preflight");
          };
          return client;
        },
      },
    );
    expect(scope).toMatchObject({
      target: { paths: ["src"] },
      excludePaths: ["alias/skip", "src/skip"],
    });
  },
);

test.skipIf(process.platform === "win32")(
  "home-relative targets resolve links before parent traversal",
  async () => {
    await using dir = await scopedTemporaryDirectory("linked-scope-");
    const repository = join(dir.path, "repo");
    const sub = join(repository, "src", "sub");
    await mkdir(sub, { recursive: true });
    await symlink(sub, join(repository, "alias"));
    const fromHome = relative(await realpath(homedir()), repository);
    const cli = await expectCliExit(
      0,
      [
        "scan",
        repository + "/src/..",
        "--path",
        `~/${fromHome}/alias/..`,
        "--exclude-path",
        "generated",
        "--dry-run",
        "--json",
      ],
      {
        ...dependencies(),
        createSecurity: (config) =>
          new TestClient(config, {
            environment: { CODEX_SECURITY_STATE_DIR: join(dir.path, "state") },
          }),
      },
    );
    expect(JSON.parse(cli.stdout)).toMatchObject({
      target: { paths: ["src"] },
    });
  },
);

async function validationFixture(root: string) {
  const repository = join(root, "repository");
  const scanDir = join(root, "scan");
  await mkdir(repository);
  await mkdir(scanDir, { mode: 0o700 });
  process.env["CODEX_HOME"] = join(root, "codex");
  process.env["CODEX_SECURITY_STATE_DIR"] = join(root, "state");

  const workbench = {
    pluginRoot: PLUGIN_ROOT,
    environment: process.env,
  };
  return {
    root,
    repository,
    scanDir,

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
      const cli = await expectCliExit(
        expectedExit,
        ["scan", repository, "--validate", "--json", ...args],
        deps,
      );
      const result = JSON.parse(cli.stdout);
      expect(result.manifest.scan.status).toBe("completed");
      return result;
    },
  };
}

// The default CLI reads the host environment to select Git and the state DB.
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
    const args = ["--workflow-id", workflow.id];
    const result = await validate(args, 0, deps);
    expect(result.manifest.scan.id).toBe(scanId);
    expect(result.validation).toEqual(complete);
    expect(prepareRuntime).not.toHaveBeenCalled();
    async function rejectsReplay(message: string) {
      // Replay now checks the checkout before returning any cached result.
      const cli = await expectCliExit(
        2,
        ["scan", repository, "--validate", "--json", ...args],
        deps,
      );
      expect(JSON.parse(cli.stdout)).toMatchObject({ status: "failed" });
      expect(cli.stderr).toContain(message);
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

async function toolDirectory(root: string, tool: string, path: string) {
  const bin = join(root, "bin-" + tool);
  await mkdir(bin);
  const suffix = process.platform === "win32" ? ".exe" : "";
  await symlink(path, join(bin, tool + suffix), "file");
  return bin;
}

isolatedTest(
  "skips untrusted Git and honors global ignore rules with a legacy interpreter option",
  async ({ root, repository, register, validate }) => {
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
    const bin = await toolDirectory(root, "git", repositoryGit);
    spyOn(CodexSecurity.prototype, "run").mockResolvedValue(
      emptyScan(await register()),
    );

    process.env["PATH"] = [bin, process.env["PATH"]].join(delimiter);
    await writeFile(
      join(repository, "ignored.txt"),
      "added after registration\n",
    );
    expect(
      (await validate(["--python", "missing-runtime"])).validation,
    ).toEqual(complete);
    await writeFile(source, "changed\n");
    expect(
      (await validate(["--python", repositoryGit], 2)).validation,
    ).toMatchObject(failed("Scan target contents changed"));
  },
);

isolatedTest(
  "excludes Git from a former enclosing checkout at the post-scan target check",
  async ({ root, repository, register, validate, workbench }) => {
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
      const { validation } = await validate([], binding === "" ? 2 : 0);
      expect(validation.status).toBe(binding === "" ? "failed" : "complete");
      expect(await Bun.file(shim + ".ran").exists()).toBe(false);
    }
  },
  process.platform === "win32",
);

for (const fallback of [false, true]) {
  isolatedTest(
    `excludes knowledge-base Git from the validation environment (host Git available: ${fallback})`,
    async ({ root, repository, register, validate }) => {
      await commitSource(repository);
      const knowledge = join(root, "knowledge");
      await mkdir(knowledge);
      await writeFile(join(knowledge, "policy.md"), "Policy\n");
      const hostGit = await realpath(Bun.which("git")!);
      const untrusted = await toolDirectory(knowledge, "git", hostGit);
      const trusted = await toolDirectory(root, "node", Bun.which("node")!);
      const scanId = await register({
        ...process.env,
        CODEX_SECURITY_GIT: fallback ? hostGit : "",
      });
      spyOn(CodexSecurity.prototype, "run").mockResolvedValue(
        emptyScan(scanId),
      );
      delete process.env["CODEX_SECURITY_GIT"];
      process.env["PATH"] = fallback
        ? [untrusted, process.env["PATH"]].join(delimiter)
        : [untrusted, trusted].join(delimiter);
      const { validation } = await validate(["--knowledge-base", knowledge]);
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
    async ({ root, repository, validate }) => {
      const plugin = join(root, kind === "zip" ? "plugin.zip" : "plugin");
      const marker = join(root, "workbench.json");
      const script = "mcp/helpers.mjs";
      const files = {
        ".codex-plugin/plugin.json": strToU8(
          JSON.stringify({
            name: "codex-security",
            version: "0.0.0-custom",
            codexSecurity: kind === "zip" ? { workbenchCli: 1 } : undefined,
          }),
        ),
        [script]: strToU8(`import assert from "node:assert/strict";
import {readFileSync, writeFileSync} from "node:fs";
assert.equal(process.argv[2],"workbench-cli");
if (process.argv[3] === "--help") {
  assert.equal(${JSON.stringify(kind)}, "directory");
  console.log("Usage: workbench-cli < request.json");
  process.exit(0);
}
const {args, stateDirectory} = JSON.parse(readFileSync(0,"utf8"));
assert.deepEqual(args,["get-scan", "--scan-id", "custom", "--check-target"]);
writeFileSync(${JSON.stringify(marker)}, JSON.stringify([import.meta.filename,process.execPath,stateDirectory]));
${workbenchFails ? 'throw new Error("Custom target check failed")' : ""}
console.log(JSON.stringify({scan:{targetPath:${JSON.stringify(repository)}}}));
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
        ["--plugin-path", plugin],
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
        await realpath(Bun.which("node")!),
      );
      if (kind === "directory")
        expect(await realpath(observedScript)).toBe(
          await realpath(join(plugin, script)),
        );
      else expect(await Bun.file(observedScript).exists()).toBe(false);
    },
  );
}
