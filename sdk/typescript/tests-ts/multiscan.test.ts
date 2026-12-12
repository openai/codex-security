import { commitStaged as commitFixture } from "./support/multiscan.js";
import {
  registeredCampaignResult,
  type SecurityClient,
  type MultiscanOptions,
  createMultiscanFixtures,
  git,
  repository,
  customPlugin,
  client,
  results,
} from "./support/multiscan.js";
import { throwing, rejecting } from "./support/errors.js";
import * as runtime from "../src/runtime.js";
import { resolveTrustedExecutable } from "../src/trusted-executable.js";
import { PYTHON } from "./support/security-policy.js";
import * as contract from "../src/contract.js";
import { build } from "esbuild";
import { fileURLToPath } from "node:url";
import { sep, relative, basename, delimiter, dirname, join } from "node:path";
import { homedir } from "node:os";
import {
  unlink,
  realpath,
  link,
  cp,
  chmod,
  lstat,
  appendFile,
  access,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { gitText } from "./support/shell.js";
import { workbenchCommand } from "./support/workbench-command.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { normalizeTarget, DiffTarget } from "../src/targets.js";
import type { ScanResult } from "../src/result.js";
import { loadContract } from "../src/contract.js";
import { createCliTest, captureCli } from "./support/cli-run.js";
import * as filesystem from "node:fs/promises";
import { afterEach, describe, expect, spyOn, test, mock } from "bun:test";
import { main } from "../src/cli.js";
import { ScanCostLimitExceededError } from "../src/errors.js";
import { runMultiscan } from "../src/multiscan.js";
import { OperationTelemetry } from "../src/operation-telemetry.js";
import { measurementFromUsage } from "../src/scan-measurement.js";
import { captureCodexTurn } from "./support/codex.js";
import { TestClient, mockWorkbench } from "./support/api-client.js";
import { preparedRuntime } from "./support/api-events.js";
import { dependencies, fakeResult } from "./cli-fixtures.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const {
  cleanup,
  fixture,
  repositoryFixture,
  completedScan,
  completeRun,
  options,
  reseal,
  recordFixtureRequest,
  recordFixtureAuthority,
} = createMultiscanFixtures();

async function twoModes() {
  const paths = await fixture();
  const source = await repository(paths.root, "source");
  const rows = ["standard", "deep"].map((mode) =>
    [mode, source.path, source.revision, mode].join(","),
  );
  await writeFile(
    paths.input,
    ["id,repository,revision,mode", ...rows, ""].join("\n"),
  );
  return { ...paths, source };
}

afterEach(cleanup);

const testPosix = test.skipIf(process.platform === "win32");

describe("multiscan", () => {
  test("an incompatible budget leaves the campaign free to retry", async () => {
    const { paths } = await repositoryFixture("source", "repo");
    const run = mock(completeRun);
    const config = options(paths, client(run), { maxTotalCostUsd: 2 });
    await expect(
      runMultiscan({ ...config, postScanPrompt: "Prepare a follow-up" }),
    ).rejects.toThrow("post-scan prompt");
    expect(run).not.toHaveBeenCalled();
    await expect(
      access(join(paths.output, "manifest.json")),
    ).rejects.toMatchObject({ code: "ENOENT" });
    expect((await runMultiscan(config)).completed).toBe(1);
  });

  testPosix(
    "follows the physical parent of an output alias on run and resume",
    async () => {
      const { paths, source } = await repositoryFixture("dir/repo", "repo");
      await symlink(source.path, join(paths.root, "alias"));
      const run = mock(completeRun);
      const config = options(paths, client(run), {
        outputDir: `${paths.root}/alias/../campaign`,
      });
      const { resultsPath } = await runMultiscan(config);
      const expected = join(paths.root, "dir", "campaign", "results.jsonl");
      expect(resultsPath).toBe(expected);
      const replay = await runMultiscan({
        ...config,
        outputDir: `${paths.root}/alias/missing/../../campaign`,
      });
      expect(replay).toMatchObject({ completed: 1, skipped: 1 });
      expect(run).toHaveBeenCalledTimes(1);
      await expect(access(join(paths.root, "campaign"))).rejects.toHaveProperty(
        "code",
        "ENOENT",
      );
    },
  );

  test("divides an invocation budget across pending repositories and retries", async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "source");
    await writeFile(
      paths.input,
      `id,repository,revision
first,${source.path},${source.revision}
second,${source.path},${source.revision}
`,
    );
    const limits: number[] = [];
    const bothStarted = Promise.withResolvers<void>();
    const summary = await runMultiscan(
      options(
        paths,
        client(async (_checkout, scan = {}) => {
          limits.push(scan.maxCostUsd!);
          expect(scan.skipFindingMatching).toBe(true);
          expect(scan.ownerSuggestions).toBe(false);
          if (scan.outputDir!.endsWith("attempt-1")) {
            if (limits.length === 2) bothStarted.resolve();
            await bothStarted.promise;
            throw new Error("Retry this repository");
          }
          return completedScan(scan.outputDir!);
        }),
        {
          maxCostUsd: 12,
          maxTotalCostUsd: 8,
          workers: 2,
          maxAttempts: 2,
          scanOptionsByMode: { standard: { ownerSuggestions: true } },
        },
      ),
    );
    expect(summary).toMatchObject({ completed: 2, failed: 0 });
    expect(limits).toEqual([2, 2, 2, 2]);
  });

  test.each([
    { total: 6, charges: [5, 2], expected: [2, 1] },
    { total: 0.05, charges: [0.02, 0.03], expected: [0.05 / 3, 0.05 / 3] },
  ])("charges overruns (%p)", async ({ total, charges, expected }) => {
    const paths = await fixture();
    const source = await repository(paths.root, "source");
    const rows = ["first", "second", "third"].map(
      (id) => `${id},${source.path},${source.revision}`,
    );
    await writeFile(
      paths.input,
      ["id,repository,revision", ...rows].join("\n"),
    );
    const limits: number[] = [];
    const summary = await runMultiscan(
      options(
        paths,
        client(async (_repo, scan = {}) => {
          limits.push(scan.maxCostUsd!);
          const estimatedUsd = charges[limits.length - 1]!;
          throw new ScanCostLimitExceededError(
            scan.maxCostUsd!,
            {
              model: "gpt-5.6-sol",
              inputTokens: 10,
              cachedInputTokens: 0,
              cacheWriteInputTokens: 0,
              outputTokens: 10,
              estimatedUsd,
            },
            scan.outputDir!,
          );
        }),
        { workers: 1, maxAttempts: 1, maxTotalCostUsd: total },
      ),
    );
    expect(limits).toEqual([...expected]);
    expect(summary).toMatchObject({ failed: 2, deferred: 1 });
    expect(
      (await results(summary.resultsPath)).map((row) => row["id"]),
    ).toEqual(["first", "second"]);

    const plans: unknown[] = [];
    const recovered = await runMultiscan(
      options(
        paths,
        client(async (_repo, scan = {}) => {
          limits.push(scan.maxCostUsd!);
          return completedScan(scan.outputDir!);
        }),
        {
          maxAttempts: 1,
          maxTotalCostUsd: 6,
          recoverScan: async () => undefined,
          onBudget: (plan) => plans.push(plan),
        },
      ),
    );
    expect(plans).toEqual([{ repositories: 2, attempts: 2, shareUsd: 3 }]);
    expect(limits).toEqual([...expected, 3, 3]);
    expect(recovered).toMatchObject({
      completed: 2,
      skipped: 1,
      unstarted: 1,
      failed: 0,
    });
    const resumed = await runMultiscan(options(paths, client(completeRun)));
    expect(resumed).toMatchObject({ completed: 3, skipped: 2 });
    expect((await results(summary.resultsPath)).at(-1)).toMatchObject({
      id: "third",
      attempt: 1,
    });
  });

  test("recovers a task denied its first scan by an exhausted recovery budget", async () => {
    const paths = await twoModes();
    for (const task of ["standard", "deep"])
      await mkdir(join(paths.output, "checkouts", task), { recursive: true });
    const configured = options(
      paths,
      client(async (...args) =>
        Object.assign(await completeRun(...args), {
          cost: {
            model: "gpt-5.6-sol",
            inputTokens: 1,
            cachedInputTokens: 0,
            cacheWriteInputTokens: 0,
            outputTokens: 1,
            estimatedUsd: 2,
          },
        }),
      ),
      { maxAttempts: 1, maxTotalCostUsd: 2 },
    );
    const initial = await runMultiscan(configured);
    expect(initial.failed).toBe(2);
    const recover = () =>
      runMultiscan({ ...configured, recoverScan: async () => undefined });
    expect(await recover()).toMatchObject({
      completed: 1,
      failed: 0,
      deferred: 1,
    });
    const receipts = await results(initial.resultsPath);
    expect(receipts.map((row) => row["id"])).toEqual([
      "standard",
      "deep",
      "standard",
    ]);

    // Older recovery preflights appended a denial at attempt zero.
    receipts.push({
      id: "deep",
      repository: paths.source.path,
      revision: paths.source.revision,
      mode: "deep",
      status: "failed",
      error:
        "The invocation cost limit is exhausted. No further scan attempts can start.",
      attempt: 0,
      outputDir: join(paths.output, "artifacts", "deep", "attempt-0"),
    });
    await writeFile(
      initial.resultsPath,
      receipts.map((row) => JSON.stringify(row) + "\n").join(""),
    );
    expect(await recover()).toMatchObject({ completed: 2, failed: 0 });
    expect((await results(initial.resultsPath)).at(-1)).toMatchObject({
      id: "deep",
      status: "completed",
      attempt: 2,
    });
  });

  test("preserves old budget denials without recovering unstarted rows", async () => {
    const { paths, source } = await repositoryFixture("queued");
    const configured = options(paths, client(completeRun));
    const { resultsPath } = await runMultiscan(configured);
    const legacy = {
      id: "queued",
      repository: source.path,
      revision: source.revision,
      mode: "standard",
      outputDir: join(paths.output, "artifacts", "queued", "attempt-1"),
      attempt: 1,
      status: "failed",
      error:
        "The invocation cost limit is exhausted. No further scan attempts can start.",
    };
    await writeFile(resultsPath, JSON.stringify(legacy) + "\n");
    const artifactRoot = join(paths.output, "artifacts", "queued");
    await rm(artifactRoot, { recursive: true });
    expect(
      await runMultiscan({ ...configured, recoverScan: async () => undefined }),
    ).toMatchObject({
      unstarted: 1,
      skipped: 1,
      completed: 0,
    });
    await expect(access(artifactRoot)).rejects.toMatchObject({
      code: "ENOENT",
    });
    await runMultiscan(configured);
    expect(await results(resultsPath)).toMatchObject([
      legacy,
      { id: "queued", attempt: 2, status: "completed" },
    ]);
  });

  test.each([false, true])(
    "reports budget deferrals without replacing earlier receipts (recover=%p)",
    async (recover) => {
      const paths = await twoModes();
      const args = [
        "bulk-scan",
        "repositories.csv",
        "--output-dir",
        "results",
        "--workers",
        "1",
        "--max-total-cost",
        "6",
        "--json",
      ];
      if (recover) {
        const initial = createCliTest(main);
        expect(
          await initial.runCli(
            args,
            dependencies({
              currentDirectory: paths.root,
              onTurn: () => {
                throw new Error("Initial failure");
              },
            }),
          ),
        ).toBe(2);
        expect(JSON.parse(initial.stdout.text())).toMatchObject({ failed: 2 });
      }
      const { runCli, stderr, stdout } = createCliTest(main);
      const code = await runCli(
        recover ? [...args, "--recover"] : args,
        dependencies({
          currentDirectory: paths.root,
          result: Object.assign(fakeResult(), {
            cost: {
              model: "gpt-5.6-sol",
              inputTokens: 10,
              cachedInputTokens: 0,
              cacheWriteInputTokens: 0,
              outputTokens: 10,
              estimatedUsd: 6,
            },
          }),
        }),
      );
      expect(code).toBe(2);
      expect(JSON.parse(stdout.text())).toMatchObject({
        completed: 1,
        failed: 0,
        deferred: 1,
      });
      expect(stderr.text()).toContain("$3.00");
      expect(stderr.text()).toContain("Model-based finding matching");
      expect(stderr.text()).toContain("cannot be matched later by scan ID");
      expect(stderr.text()).toContain("Use --recover");
      expect(stderr.text()).toContain("without --recover");
      const receipts = await results(join(paths.output, "results.jsonl"));
      expect(receipts.filter((row) => row["id"] === "deep")).toHaveLength(
        recover ? 1 : 0,
      );
    },
  );

  test("prepares shared prompt files once while missing sources remain row failures", async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "prompt-source");
    const prompt = join(paths.root, "shared-prompt.md");
    await writeFile(prompt, "Review synthetic boundaries.");
    await writeFile(
      paths.input,
      `id,repository,revision\nmissing,${join(paths.root, "absent")},${source.revision}\nfirst,${source.path},${source.revision}\nsecond,${source.path},${source.revision}\n`,
    );
    let scans = 0;
    const summary = await runMultiscan(
      options(
        paths,
        client(async (_checkout, scanOptions = {}) => {
          expect(scanOptions.scanPrompt).toBe("Review synthetic boundaries.");
          expect(scanOptions.scanPromptFile).toBeUndefined();
          if (scans++ === 0) await rm(prompt);
          return await completedScan(scanOptions.outputDir!);
        }),
        { maxAttempts: 1, scanPromptFile: prompt },
      ),
    );
    expect(scans).toBe(2);
    expect(summary).toMatchObject({ total: 3, completed: 2, failed: 1 });
    expect(await results(summary.resultsPath)).toMatchObject([
      { id: "missing", status: "failed" },
      { id: "first", status: "completed" },
      { id: "second", status: "completed" },
    ]);
  });

  const linkedPromptGit =
    "excludes every selected repository from Git lookup for linked bulk prompts";
  test(linkedPromptGit, async () => {
    if (runTestInSubprocess(import.meta.path, linkedPromptGit)) return;
    const { paths, source } = await repositoryFixture("first");
    const second = await repository(paths.root, "second");
    await writeFile(
      paths.input,
      `id,repository,revision\nfirst,${source.path},${source.revision}\nsecond,${second.path},${second.revision}\n`,
    );
    await writeFile(join(paths.root, "prompt.md"), "External prompt.");
    const docs = join(source.path, "docs");
    await symlink(paths.root, docs, "junction");
    const marker = join(paths.root, "untrusted-git-ran");
    const hostGit = Bun.which("git")!;
    const shim = join(
      second.path,
      process.platform === "win32" ? "git.exe" : "git",
    );
    await writeFile(
      shim,
      '#!/bin/sh\necho called > "$SHIM_MARKER"\nexec "$HOST_GIT" "$@"\n',
      { mode: 0o700 },
    );
    process.env["SHIM_MARKER"] = marker;
    process.env["HOST_GIT"] = hostGit;
    process.env["PATH"] = [second.path, process.env["PATH"]].join(delimiter);
    await expect(
      runMultiscan(
        options(paths, client(completeRun), {
          scanPromptFile: join(docs, "prompt.md"),
        }),
      ),
    ).rejects.toThrow("repository directory links");
    expect(await Bun.file(marker).exists()).toBe(false);
    const internal = join(source.path, "internal");
    await mkdir(internal);
    await writeFile(join(internal, "prompt.md"), "Internal prompt.");
    const alias = join(source.path, "alias");
    await symlink(internal, alias, "junction");
    const security = client(async (_checkout, scan = {}) => {
      expect(scan.scanPrompt).toBe("Internal prompt.");
      return await completedScan(scan.outputDir!);
    });
    const result = await runMultiscan(
      options(paths, security, { scanPromptFile: join(alias, "prompt.md") }),
    );
    expect(result).toMatchObject({ completed: 2, failed: 0 });
  });

  test("checks linked bulk documents against the selected Git layout", async () => {
    const { paths, source } = await repositoryFixture("source");
    const settings = options(paths, client(completeRun), { maxAttempts: 1 });
    const direct = join(await filesystem.realpath(paths.root), "policy.md");
    await writeFile(direct, "External document.");
    const docs = join(source.path, "docs");
    await filesystem.symlink(paths.root, docs, "junction");
    const linked = join(docs, "policy.md");

    const { resultsPath } = await runMultiscan({
      ...settings,
      knowledgeBasePaths: [linked],
    });
    expect(await results(resultsPath)).toMatchObject([
      {
        status: "failed",
        error: expect.stringContaining("repository directory links"),
      },
    ]);

    const requireCanonical = async (repository: string) => {
      await writeFile(
        paths.input,
        `id,repository,revision\nrow,${repository},${source.revision}\n`,
      );
      await expect(
        runMultiscan({ ...settings, scanPromptFile: linked }),
      ).rejects.toThrow("canonical path");
    };

    const gitfile = join(source.path, "target.ref");
    await writeFile(
      gitfile,
      `gitdir: ${git(source.path, "rev-parse", "--absolute-git-dir")}\n`,
    );
    await requireCanonical(gitfile);
    const directRun = await runMultiscan({
      ...settings,
      outputDir: join(paths.root, "direct-run"),
      knowledgeBasePaths: [direct],
    });
    expect(directRun.completed).toBe(1);

    const archive = join(paths.root, "archive");
    git(paths.root, "clone", "--bare", source.path, archive + ".git");
    await requireCanonical(archive);
    git(source.path, "config", "core.worktree", paths.root);
    await requireCanonical(source.path);
  });

  test.each([DiffTarget.refs({ base: "HEAD~1" }), DiffTarget.workingTree()])(
    "rejects unsupported bulk diff scopes before preparing a campaign: %j",
    async (target) => {
      const { paths } = await repositoryFixture("configured-scope", "example");
      const createSecurity = mock(() => {
        return security;
      });
      const security = client(
        rejecting("The unsupported target must not reach a scan."),
      );
      await expect(
        runMultiscan(
          options(paths, security, {
            scanOptionsByMode: { standard: { target } },
            createSecurity,
          }),
        ),
      ).rejects.toThrow(
        "Bulk scans do not support diff or working-tree scopes",
      );
      expect(createSecurity).not.toHaveBeenCalled();
      await expect(access(paths.output)).rejects.toMatchObject({
        code: "ENOENT",
      });
    },
  );

  testPosix(
    "resolves both a traversed inventory and its relative repository physically",
    async () => {
      const paths = await fixture();
      const source = await repository(paths.root, "physical/repo");
      const child = join(paths.root, "physical", "child");
      const link = join(paths.root, "link");
      await repository(paths.root, "repo");
      await mkdir(child);
      await symlink(child, link);
      const folder = join(paths.root, "physical", "inventory");
      await mkdir(folder);
      await symlink(child, join(folder, "child"));
      const input = link + "/../inventory/repos.csv";
      await writeFile(
        join(folder, "repos.csv"),
        "id,repository,revision\njob,child/../repo," + source.revision + "\n",
      );
      const contents: string[] = [];
      const configured = options(
        { ...paths, input },
        client(async (checkout, scan) => {
          contents.push(
            await readFile(join(checkout, "src", "app.ts"), "utf8"),
          );
          return completeRun(checkout, scan);
        }),
      );
      expect(await runMultiscan(configured)).toMatchObject({
        completed: 1,
        failed: 0,
      });
      expect(contents).toEqual(['export const name = "physical/repo";\n']);
    },
  );

  testPosix(
    "records an alias and rejects changes to its traversal spelling even at the same source",
    async () => {
      const { paths, source } = await repositoryFixture("source");
      const alias = join(paths.root, "alias");
      await symlink(source.path, alias);
      const input = join(paths.root, "inventory", "repos.csv");
      await mkdir(dirname(input));
      const set = (path: string) =>
        writeFile(
          input,
          "id,repository,revision\nrepo," + path + "," + source.revision + "\n",
        );
      const run = mock(completeRun);
      const configured = options({ ...paths, input }, client(run));
      await set(alias);
      expect(await runMultiscan(configured)).toMatchObject({ completed: 1 });
      const path = join(paths.output, "manifest.json");
      const manifest = await readFile(path, "utf8");
      expect(JSON.parse(manifest).tasks[0].repository).toBe(alias);
      for (const changed of [source.path, "../alias", "../alias/src/.."]) {
        await set(changed);
        await expect(runMultiscan(configured)).rejects.toThrow(
          "manifest does not match",
        );
      }
      await rm(source.path, { recursive: true });
      await set(alias);
      expect(await runMultiscan(configured)).toMatchObject({
        completed: 1,
        skipped: 1,
      });
      expect(await readFile(path, "utf8")).toBe(manifest);
      expect(run).toHaveBeenCalledTimes(1);
    },
  );

  testPosix(
    "keeps distinct source identities at the same revision and resumes after the original path disappears",
    async () => {
      const { paths, source } = await repositoryFixture(
        "physical/repository",
        "repo",
      );
      const child = join(paths.root, "physical", "child");
      const first = join(paths.root, "first");
      const second = join(paths.root, "second");
      const replacement = join(paths.root, "replacement");
      await mkdir(child);
      await mkdir(replacement);
      await symlink(child, first);
      await symlink(replacement, second);
      git(paths.root, "clone", "--quiet", "--", source.path, "repository");
      const set = (path: string) =>
        writeFile(
          paths.input,
          "id,repository,revision\nrepo," + path + "," + source.revision + "\n",
        );
      const run = mock(completeRun);
      const configured = options(paths, client(run));
      const original = "first/../repository";
      await set(original);
      expect(await runMultiscan(configured)).toMatchObject({ completed: 1 });
      const path = join(paths.output, "manifest.json");
      const manifest = await readFile(path, "utf8");
      expect(JSON.parse(manifest).tasks[0].repository).toBe(
        paths.root + "/" + original,
      );
      for (const changed of ["repository", "second/../repository"]) {
        await set(changed);
        await expect(runMultiscan(configured)).rejects.toThrow(
          "manifest does not match",
        );
      }
      await set(original);
      for (const dir of [child, first]) {
        await rm(dir, { recursive: true });
        expect(await runMultiscan(configured)).toMatchObject({
          completed: 1,
          skipped: 1,
        });
      }
      expect(await readFile(path, "utf8")).toBe(manifest);
      expect(run).toHaveBeenCalledTimes(1);
      await rm(source.path, { recursive: true });
      await set("second/../repository");
      expect(
        await runMultiscan({
          ...configured,
          outputDir: join(paths.root, "new"),
        }),
      ).toMatchObject({ completed: 1 });
    },
  );

  testPosix(
    "rejects a missing or non-directory parent even when a valid lexical sibling exists",
    async () => {
      const { paths, source } = await repositoryFixture("repository");
      const file = join(paths.root, "file");
      await writeFile(file, "file");
      await symlink(file, join(paths.root, "linked"));
      await symlink("cycle", join(paths.root, "cycle"));
      const invalid = ["file", "linked", "missing", "cycle"].map(
        (key) => key + "," + key + "/../repository," + source.revision,
      );
      await writeFile(
        paths.input,
        ["id,repository,revision", ...invalid].join("\n"),
      );
      const run = mock(completeRun);
      expect(
        await runMultiscan(options(paths, client(run), { maxAttempts: 1 })),
      ).toMatchObject({ completed: 0, failed: 4 });
      expect(run).not.toHaveBeenCalled();
    },
  );

  test("parses quoted CSV fields, embedded delimiters, and Windows line endings", async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "comma, quoted");
    await writeFile(
      paths.input,
      `\uFEFF" id "," repository "," revision ","scope","mode","prompt","notes"\r\n"payments","${source.path}","${source.revision}","src","deep","Focus on authentication, authorization.","contains ""quotes"""\r\n\r\n`,
    );

    const summary = await runMultiscan(
      options(
        paths,
        client(async (repository, scanOptions = {}) => {
          expect(scanOptions.target).toEqual([join(repository, "src")]);
          expect(scanOptions.mode).toBe("deep");
          expect(scanOptions.scanPrompt).toBe(
            "Review boundaries.\n\nFocus on authentication, authorization.",
          );
          expect(scanOptions.postScanPrompt).toBe("Draft confirmed fixes.");
          expect(scanOptions.maxCostUsd).toBe(12.5);
          return await completedScan(scanOptions.outputDir!);
        }),
        {
          scanPrompt: "Review boundaries.",
          postScanPrompt: "Draft confirmed fixes.",
          maxCostUsd: 12.5,
          scanOptionsByMode: {
            deep: { target: DiffTarget.workingTree() },
          },
        },
      ),
    );

    expect(summary).toMatchObject({ total: 1, completed: 1, failed: 0 });
    expect(await results(summary.resultsPath)).toMatchObject([
      { id: "payments", repository: source.path },
    ]);
    expect(
      JSON.parse(await readFile(join(paths.output, "manifest.json"), "utf8")),
    ).toMatchObject({
      scanPrompt: "Review boundaries.",
      postScanPrompt: "Draft confirmed fixes.",
      maxCostUsd: 12.5,
      tasks: [
        { id: "payments", prompt: "Focus on authentication, authorization." },
      ],
    });
  });

  test.each([
    ["unpriced failure", "failed", "synthetic-unpriced-model"],
    ["cancellation", "canceled", "synthetic-unpriced-model"],
    ["deadline", "failed", "synthetic-unpriced-model"],
    ["late cancel", "completed", "synthetic-unpriced-model"],
    ["failure then cancel", "failed", "synthetic-unpriced-model"],
    ["partial failure", "failed", "gpt-5.6-sol"],
    ["budget stop", "failed", "gpt-5.6-sol"],
    ["complete failure", "failed", "gpt-5.6-sol"],
    ["partial success", "completed", "gpt-5.6-sol"],
  ] as const)(
    "keeps measured usage separate from bulk attempt totals: %s",
    async (scenario, outcome, model) => {
      const { paths } = await repositoryFixture("bulk-usage");
      const controller = new AbortController();
      const reason =
        scenario === "deadline"
          ? new DOMException("Timed out", "TimeoutError")
          : new Error("Synthetic cancellation");
      const measurement = measurementFromUsage(
        { input_tokens: 100, output_tokens: 5, cache_write_input_tokens: 0 },
        model,
      );
      const aborted =
        scenario === "cancellation" ||
        scenario === "deadline" ||
        scenario === "failure then cancel" ||
        scenario === "late cancel";
      const complete = scenario === "complete failure";
      if (!complete) {
        measurement.coverage = "partial";
        measurement.missingThreadCount = 1;
      }
      const run = runMultiscan(
        options(
          paths,
          client(async (_repository, scan = {}) => {
            scan.onMeasurement?.(measurement);
            if (scenario === "late cancel") {
              const result = await completedScan(scan.outputDir!);
              controller.abort(reason);
              return result;
            }
            if (scenario === "failure then cancel") {
              const journal = new OperationTelemetry({
                command: "scan",
                surface: "cli",
                directory: paths.root,
                onEvent: scan.onTelemetry,
              });
              await journal.start();
              await journal.finish("failed");
            }
            if (outcome === "completed")
              return Object.assign(await completedScan(scan.outputDir!), {
                cost: measurement.cost,
              });
            if (aborted) controller.abort(reason);
            if (scenario === "budget stop")
              throw new ScanCostLimitExceededError(
                0.00001,
                measurement.cost!,
                scan.outputDir!,
              );
            throw new Error("Synthetic execution failure");
          }),
          { maxAttempts: 1, signal: controller.signal },
        ),
      );
      if (aborted) await expect(run).rejects.toBe(reason);
      else await run;
      const [receipt] = await results(join(paths.output, "results.jsonl"));
      expect(receipt).toMatchObject({
        status: outcome === "completed" ? "completed" : "failed",
        outcome,
      });
      expect(receipt?.["measurement"]).toEqual(measurement);
      expect(receipt?.["cost"]).toEqual(
        complete ? measurement.cost : undefined,
      );
    },
  );

  test("charges an unconfirmed stop estimate without presenting it as a final cost", async () => {
    const paths = await twoModes();
    const measurement = (tokens: number) =>
      measurementFromUsage(
        { input_tokens: tokens, output_tokens: 0, cache_write_input_tokens: 0 },
        "gpt-5.6-sol",
      );
    const stop = measurement(2_000).cost!;
    const final = measurement(1_000);
    const summary = await runMultiscan(
      options(
        paths,
        client(async (_repo, scan = {}) => {
          scan.onMeasurement?.(final);
          throw new ScanCostLimitExceededError(
            scan.maxCostUsd!,
            stop,
            scan.outputDir!,
            false,
          );
        }),
        { maxAttempts: 1, maxTotalCostUsd: stop.estimatedUsd },
      ),
    );
    expect(summary).toMatchObject({ failed: 1, deferred: 1 });
    const [receipt] = await results(summary.resultsPath);
    expect(receipt).toMatchObject({
      measurement: final,
      error: expect.stringContaining("partial, total unknown"),
    });
    expect(receipt).not.toHaveProperty("cost");
  });

  test("records an exhausted repository budget without retrying the scan", async () => {
    const { paths } = await repositoryFixture("over-budget");
    const cost = {
      model: "gpt-5.6-sol",
      inputTokens: 1_250,
      cachedInputTokens: 200,
      cacheWriteInputTokens: 0,
      outputTokens: 30,
      estimatedUsd: 25.25,
    };
    const attempts = mock<SecurityClient["run"]>(
      async (_repository, scanOptions = {}) => {
        throw new ScanCostLimitExceededError(25, cost, scanOptions.outputDir!);
      },
    );

    const summary = await runMultiscan(
      options(paths, client(attempts), { maxAttempts: 3, maxCostUsd: 25 }),
    );

    expect(attempts.mock.calls.length).toBe(1);
    expect(summary).toMatchObject({ completed: 0, failed: 1 });
    expect(await results(summary.resultsPath)).toMatchObject([
      { id: "over-budget", status: "failed", attempt: 1, cost },
    ]);
  });

  async function scanWithReview(
    outputDir: string,
    deferredCount?: number,
    receiptCount?: number,
  ) {
    const result = await completedScan(outputDir);
    const path = join(outputDir, "scan-manifest.json");
    const manifest = JSON.parse(await readFile(path, "utf8"));
    delete manifest.scan.coverageRef;
    manifest.scan.artifacts = manifest.scan.artifacts.filter(
      (artifact: { path: string }) => artifact.path !== "coverage.json",
    );
    manifest.scan.mode = JSON.parse(
      await readFile(join(outputDir, "coverage.json"), "utf8"),
    ).mode;
    manifest.scan.review = { excludedPaths: [], deferredCount };
    await writeFile(path, JSON.stringify(manifest));
    result.review["deferredCount"] = receiptCount;
    return result;
  }

  test.each([
    [undefined, 3],
    [0, 3],
    [5, 3],
    [5, 0],
    [3, undefined],
  ] as const)(
    "replays deferred work with receipt count %s and report count %s",
    async (count, reportCount) => {
      const { paths } = await repositoryFixture("older");
      const run = mock<SecurityClient["run"]>((_, scan = {}) =>
        scanWithReview(scan.outputDir!, reportCount, count),
      );
      const config = options(paths, client(run));
      const first = await runMultiscan(config);
      const ledger = await readFile(first.resultsPath, "utf8");
      expect(JSON.parse(ledger).deferredCount).toBe(count);
      const onProgress = mock(() => {});
      const reused = await runMultiscan({ ...config, onProgress });
      expect(reused).toMatchObject({ completed: 1, skipped: 1 });
      if (reportCount === 0) expect(onProgress).not.toHaveBeenCalled();
      else
        expect(onProgress).toHaveBeenCalledWith(
          expect.objectContaining({ status: "completed", deferredCount: 3 }),
        );
      expect(run).toHaveBeenCalledTimes(1);
      expect(await readFile(first.resultsPath, "utf8")).toBe(ledger);
    },
  );

  test("shows deferred review work on completed and reused bulk scans", async () => {
    const paths = await twoModes();
    const run = mock<SecurityClient["run"]>(async (_, scan = {}) => {
      const count = scan.mode === "deep" ? 2 : 0;
      return scanWithReview(scan.outputDir!, count, count);
    });
    const setup = options(paths, client(run));
    const deps = dependencies({
      currentDirectory: paths.root,
      environment: setup.environment,
    });
    const args = [
      "bulk-scan",
      "repositories.csv",
      "--output-dir",
      "results",
      "--workers",
      "1",
      "--json",
    ];
    for (const skipped of [0, 2]) {
      const { runCli, stdout, stderr } = createCliTest(main);
      expect(
        await runCli(args, {
          ...deps,
          createSecurity: (config) => ({
            ...deps.createSecurity(config),
            run: setup.createSecurity(config).run,
          }),
        }),
      ).toBe(0);
      const summary = JSON.parse(stdout.text());
      expect(summary).toMatchObject({ completed: 2, failed: 0, skipped });
      expect(await results(summary.resultsPath)).toMatchObject([
        { id: "standard", deferredCount: 0 },
        { id: "deep", deferredCount: 2 },
      ]);
      expect(stderr.text()).toContain(
        "deep completed (attempt 1, 2 review items deferred)",
      );
      expect(stderr.text()).not.toContain("0 review items deferred");
      expect(run).toHaveBeenCalledTimes(2);
    }
  });

  test("forwards a bulk CLI cost limit and rejects zero", async () => {
    const { paths } = await repositoryFixture("sample");
    const { runCli } = createCliTest(main);

    let scanOptions: unknown;

    expect(
      await runCli(
        [
          "bulk-scan",
          "repositories.csv",
          "--output-dir",
          "results",
          "--max-cost",
          "12.5",
          "--json",
        ],
        dependencies({
          currentDirectory: paths.root,
          onTurn: (_repository, options) => (scanOptions = options),
        }),
      ),
    ).toBe(0);
    expect(scanOptions).toMatchObject({ maxCostUsd: 12.5 });

    const invalid = captureCli(main, "stderr");
    expect(
      await invalid.run(
        ["bulk-scan", "--max-cost=0"],
        dependencies({ currentDirectory: paths.root }),
      ),
    ).toBe(2);
    expect(invalid.text()).toContain("expected number to be >0");
  });

  test("records and replays warnings while tolerating synchronous and asynchronous observer errors", async () => {
    const { paths } = await repositoryFixture("repo");
    const warnings = ["Follow-up failed", "Repository changed"] as const;
    const run = mock<SecurityClient["run"]>((checkout, scan = {}) => {
      warnings.forEach((message) => scan.onWarning?.(message));
      return completeRun(checkout, scan);
    });
    const events: string[][] = [];
    const configured = options(paths, client(run), {
      onProgress: ({ status, warning }) => {
        events.push(warning ? [status, warning] : [status]);
        if (warning) return Promise.reject(new Error("Async observer failed"));
        throw new Error("Observer failed");
      },
    });
    const initial = await runMultiscan(configured);
    expect(initial).toMatchObject({
      completed: 1,
      warnings: [{ repository: "repo", warnings }],
    });
    expect(await results(initial.resultsPath)).toMatchObject([
      { id: "repo", status: "completed", warnings },
    ]);
    expect(events).toEqual([
      ["started"],
      ["started", warnings[0]],
      ["started", warnings[1]],
      ["completed"],
    ]);
    events.length = 0;
    expect(await runMultiscan(configured)).toEqual({ ...initial, skipped: 1 });
    expect(events).toEqual([
      ["completed", warnings[0]],
      ["completed", warnings[1]],
    ]);
    const [receipt] = await results(initial.resultsPath);
    const damaged =
      JSON.stringify({ ...receipt, warnings: { length: 1 } }) + "\n";
    await writeFile(initial.resultsPath, damaged);
    const recovered = await runMultiscan(configured);
    expect(recovered).toMatchObject({ completed: 1, skipped: 1, failed: 0 });
    expect(recovered).not.toHaveProperty("warnings");
    expect(await readFile(initial.resultsPath, "utf8")).toBe(damaged);
    expect(run).toHaveBeenCalledTimes(1);
  });

  test("knowledge failures do not hide a later real scan failure behind an older completed result", async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "later-failure");
    await writeFile(
      paths.input,
      `id,repository,revision\nrepo,${source.path},${source.revision}\n`,
    );
    const document = join(paths.root, "context.md");
    await writeFile(document, "Original context.");
    let calls = 0;
    const configured = options(
      paths,
      client(async (_repo, scan = {}) => {
        calls++;
        if (calls === 2) {
          await mkdir(scan.outputDir!, { recursive: true, mode: 0o700 });
          await writeFile(join(scan.outputDir!, "checkpoint"), "keep");
          throw new Error("Actual scan failed");
        }
        return completedScan(scan.outputDir!);
      }),
      { knowledgeBasePaths: [document], maxAttempts: 1 },
    );
    await runMultiscan(configured);
    const oldFindings = join(
      paths.output,
      "artifacts",
      "repo",
      "attempt-1",
      "findings.json",
    );
    const before = await readFile(oldFindings);
    await rm(oldFindings);
    expect(await runMultiscan(configured)).toMatchObject({ failed: 1 });
    await writeFile(oldFindings, before);
    await rm(document);
    expect(await runMultiscan(configured)).toMatchObject({ failed: 1 });
    await writeFile(document, "Original context.");
    const repaired = await runMultiscan(configured);
    expect(repaired).toMatchObject({ completed: 1, failed: 0, skipped: 0 });
    expect(calls).toBe(3);
    expect((await results(repaired.resultsPath)).at(-1)).toMatchObject({
      status: "completed",
      attempt: 4,
    });
  });

  test.each(["partial write", "rename"])(
    "preserves the campaign manifest after a knowledge repair %s failure",
    async (failure) => {
      const testName = `preserves the campaign manifest after a knowledge repair ${failure} failure`;
      if (runTestInSubprocess(import.meta.path, testName)) return;
      const paths = await fixture();
      const source = await repository(paths.root, "manifest-repair");
      await writeFile(
        paths.input,
        `id,repository,revision,mode\nfailed,${source.path},${source.revision},deep\ngood,${source.path},${source.revision},standard\n`,
      );
      const document = join(paths.root, "missing.md");
      const scans: string[] = [];
      const configured = options(
        paths,
        client(async (_repo, scan = {}) => {
          scans.push(scan.mode!);
          return completedScan(scan.outputDir!);
        }),
        {
          maxAttempts: 1,
          scanOptionsByMode: { deep: { knowledgeBasePaths: [document] } },
        },
      );
      const initial = await runMultiscan(configured);
      expect(initial).toMatchObject({ completed: 1, failed: 1 });
      const manifestPath = join(paths.output, "manifest.json");
      const originalManifest = await readFile(manifestPath, "utf8");
      const originalReceipts = await readFile(initial.resultsPath, "utf8");
      await writeFile(document, "Repaired context.");
      const originalWrite = filesystem.writeFile;
      const originalRename = filesystem.rename;
      const write = spyOn(filesystem, "writeFile").mockImplementation(
        async (file, data, opts) => {
          if (
            failure === "partial write" &&
            ((String(file) === manifestPath &&
              (typeof opts !== "object" || opts?.flag !== "wx")) ||
              String(file).startsWith(`${manifestPath}.`))
          ) {
            await originalWrite(file, "{", opts);
            throw Object.assign(new Error("Synthetic manifest I/O failure"), {
              code: "EIO",
            });
          }
          return originalWrite(file, data, opts);
        },
      );
      const move = spyOn(filesystem, "rename").mockImplementation(
        async (from, to) => {
          if (failure === "rename" && String(to) === manifestPath)
            throw Object.assign(new Error("Synthetic manifest I/O failure"), {
              code: "EIO",
            });
          return originalRename(from, to);
        },
      );
      try {
        await expect(runMultiscan(configured)).rejects.toThrow(
          "Synthetic manifest I/O failure",
        );
      } finally {
        write.mockRestore();
        move.mockRestore();
      }
      expect(await readFile(manifestPath, "utf8")).toBe(originalManifest);
      expect(await readFile(initial.resultsPath, "utf8")).toBe(
        originalReceipts,
      );
      expect(scans).toEqual(["standard"]);
      expect(await readdir(paths.output)).not.toContainEqual(
        expect.stringMatching(/^manifest\.json\..*\.tmp$/),
      );
      expect(await runMultiscan(configured)).toMatchObject({
        completed: 2,
        failed: 0,
        skipped: 1,
      });
      expect(scans).toEqual(["standard", "deep"]);
      expect(await runMultiscan(configured)).toMatchObject({ skipped: 2 });
    },
  );

  test("rejects a version 1 manifest with unrecorded settings", async () => {
    const { paths, source } = await repositoryFixture("legacy");
    const tasks = [
      {
        id: "legacy",
        repository: source.path,
        revision: source.revision,
        mode: "standard",
      },
    ];
    await mkdir(paths.output);
    const path = join(paths.output, "manifest.json");
    const legacy = JSON.stringify({ version: 1, tasks });
    await writeFile(path, legacy);
    const run = mock(completeRun);
    await expect(runMultiscan(options(paths, client(run)))).rejects.toThrow(
      "manifest does not match",
    );
    expect(await readFile(path, "utf8")).toBe(legacy);
    expect(run).not.toHaveBeenCalled();
  });

  test("binds ordered knowledge documents, ignoring directory listing order and duplicate inputs", async () => {
    const { paths } = await repositoryFixture("repo");
    const knowledge = join(paths.root, "knowledge");
    const nested = join(knowledge, "nested");
    const document = join(knowledge, "architecture.md");
    const deployment = join(nested, "deployment.md");
    const priorities = join(nested, "priorities.md");
    await mkdir(nested, { recursive: true });
    await writeFile(document, Buffer.from([0xff]));
    await writeFile(deployment, "Deployment");
    await writeFile(priorities, "Priorities");
    const scan = mock(completeRun);
    const run = (...knowledgeBasePaths: string[]) =>
      runMultiscan(
        options(paths, client(scan), { knowledgeBasePaths, maxAttempts: 1 }),
      );
    const manifest = join(paths.output, "manifest.json");
    const read = () => readFile(manifest, "utf8");
    expect(await run(knowledge)).toMatchObject({ failed: 1, completed: 0 });
    expect(JSON.parse(await read()).knowledgeBaseDigests).toEqual({
      standard: null,
    });
    await expect(run()).rejects.toThrow("manifest does not match");
    expect(scan).not.toHaveBeenCalled();

    await writeFile(document, "Architecture");
    await run(document, deployment, priorities, document);
    const bound = await read();
    {
      const readdir = filesystem.readdir;
      using _listing = spyOn(filesystem, "readdir").mockImplementation(
        async (...args) => {
          const dirs = await Reflect.apply(readdir, filesystem, args);
          if (args[0] === knowledge || args[0] === nested)
            dirs.sort((a: { name: string }, b: { name: string }) =>
              b.name.localeCompare(a.name),
            );
          return dirs;
        },
      );
      expect(await run(knowledge)).toMatchObject({ skipped: 1 });
    }
    await expect(run(deployment, document, priorities)).rejects.toThrow(
      "manifest does not match",
    );
    const renamed = join(knowledge, "design.md");
    await rename(document, renamed);
    await expect(run(renamed, deployment, priorities)).rejects.toThrow(
      "manifest does not match",
    );
    await writeFile(document, "Architecture");
    await expect(run(knowledge)).rejects.toThrow("manifest does not match");
    await rm(renamed);
    expect(await read()).toBe(bound);
    const old = JSON.parse(bound);
    delete old.knowledgeBaseDigests;
    await writeFile(manifest, JSON.stringify(old));
    await expect(run(knowledge)).rejects.toThrow("manifest does not match");
    expect(scan).toHaveBeenCalledTimes(1);
  });

  test("binds a repaired Deep input without rebinding the standard mode's documents", async () => {
    const paths = await twoModes();
    const standard = join(paths.root, "standard.md");
    const deep = join(paths.root, "deep.md");
    await writeFile(standard, "Original");
    const scan = mock(completeRun);
    const configured = options(paths, client(scan), {
      maxAttempts: 1,
      scanOptionsByMode: {
        standard: { knowledgeBasePaths: [standard] },
        deep: { knowledgeBasePaths: [deep] },
      },
    });
    const run = () => runMultiscan(configured);
    const read = () => readFile(join(paths.output, "manifest.json"), "utf8");
    const initial = await run();
    expect(initial).toMatchObject({ completed: 1, failed: 1, skipped: 0 });
    const partial = await read();
    expect(JSON.parse(partial).knowledgeBaseDigests).toEqual({
      standard: expect.any(String),
      deep: null,
    });
    await writeFile(standard, "Changed");
    await expect(run()).rejects.toThrow("manifest does not match");
    await writeFile(deep, "Repaired");
    await expect(run()).rejects.toThrow("manifest does not match");
    expect(await read()).toBe(partial);
    await writeFile(standard, "Original");
    expect(
      await runMultiscan({
        ...configured,
        recoverScan: rejecting("Missing context never produced a scan"),
      }),
    ).toMatchObject({ completed: 2, skipped: 1 });
    const bound = await read();
    await rm(standard);
    expect(await run()).toMatchObject({ completed: 1, failed: 1, skipped: 1 });
    expect(await read()).toBe(bound);
    await writeFile(standard, "Changed");
    await expect(run()).rejects.toThrow("manifest does not match");
    expect(scan.mock.calls.map(([, options]) => options?.mode)).toEqual([
      "standard",
      "deep",
    ]);
    expect(await results(initial.resultsPath)).toMatchObject([
      { id: "standard", status: "completed", attempt: 1 },
      { id: "deep", status: "failed", attempt: 1 },
      { id: "deep", status: "completed", attempt: 2 },
      { id: "standard", status: "failed", attempt: 2 },
    ]);
  });

  test("a mode-specific knowledge failure preserves other interrupted scans for recovery", async () => {
    const paths = await twoModes();
    const document = join(paths.root, "standard.md");
    await writeFile(document, "Original context.");
    let runs = 0;
    const configured = options(
      paths,
      client(async (_repo, scan = {}) => {
        runs++;
        await mkdir(scan.outputDir!, { recursive: true, mode: 0o700 });
        await writeFile(join(scan.outputDir!, "checkpoint"), "keep");
        throw new Error("Interrupted scan");
      }),
      {
        maxAttempts: 1,
        scanOptionsByMode: { standard: { knowledgeBasePaths: [document] } },
      },
    );
    await runMultiscan(configured);
    const resumed: string[] = [];
    const recover = {
      ...configured,
      recoverScan: async (dir: string) => {
        resumed.push(dir);
        return completedScan(dir);
      },
    };
    const standard = join(paths.output, "artifacts", "standard", "attempt-1");
    const deep = join(paths.output, "artifacts", "deep", "attempt-1");
    await rm(document);
    expect(await runMultiscan(recover)).toMatchObject({
      completed: 1,
      failed: 1,
      skipped: 0,
    });
    expect(resumed).toEqual([deep]);
    expect(
      (await results(join(paths.output, "results.jsonl"))).slice(-2),
    ).toMatchObject([
      { id: "standard", status: "failed", attempt: 1, outputDir: standard },
      { id: "deep", status: "completed", attempt: 1, outputDir: deep },
    ]);
    await writeFile(document, "Original context.");
    expect(await runMultiscan(recover)).toMatchObject({
      completed: 2,
      failed: 0,
      skipped: 1,
    });
    expect(resumed).toEqual([deep, standard]);
    expect(runs).toBe(2);
    expect(await readFile(join(standard, "checkpoint"), "utf8")).toBe("keep");
    expect(await readFile(join(deep, "checkpoint"), "utf8")).toBe("keep");
  });

  test("shared knowledge failures affect all modes before mode-specific inputs", async () => {
    const paths = await twoModes();
    const shared = join(paths.root, "shared.md");
    const perMode = join(paths.root, "per-mode.md");
    await writeFile(perMode, "Mode-specific context.");
    const scans: string[] = [];
    const configured = options(
      paths,
      client(async (_repo, scan = {}) => {
        scans.push(scan.mode!);
        expect(scan.knowledgeBaseSnapshot?.documents).toEqual({
          "0-shared.md.txt": "Shared context.",
        });
        return completedScan(scan.outputDir!);
      }),
      {
        maxAttempts: 1,
        knowledgeBasePaths: [shared],
        scanOptionsByMode: {
          standard: { knowledgeBasePaths: [perMode] },
          deep: { knowledgeBasePaths: [perMode] },
        },
      },
    );
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 0,
      failed: 2,
    });
    expect(scans).toEqual([]);
    await writeFile(shared, "Shared context.");
    await rm(perMode);
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 2,
      failed: 0,
    });
    expect(scans).toEqual(["standard", "deep"]);
  });

  test("concurrent and queued workers stage the original snapshot for their own mode", async () => {
    const paths = await twoModes();
    await filesystem.appendFile(
      paths.input,
      "again," +
        paths.source.path +
        "," +
        paths.source.revision +
        ",standard\n",
    );
    const standard = join(paths.root, "architecture.md");
    const deep = join(paths.root, "threat.md");
    await writeFile(standard, "Original architecture");
    await writeFile(deep, "Original model");
    const homes = [join(paths.root, "first"), join(paths.root, "second")];
    await Promise.all(homes.map((home) => mkdir(home)));
    let started = 0;
    const simultaneous = Promise.withResolvers<void>();
    const staged = new Map<string, unknown>();
    const summary = await runMultiscan(
      options(paths, client(completeRun), {
        workers: 2,
        maxAttempts: 1,
        scanOptionsByMode: {
          standard: { knowledgeBasePaths: [standard] },
          deep: { knowledgeBasePaths: [deep] },
        },
        createSecurity: (config) => {
          const home = homes.pop()!;
          let recipe: Record<string, unknown> = {};
          const { captured, createCodex } = captureCodexTurn(
            async function* () {
              if (++started === 2) {
                await writeFile(standard, "Modified");
                await rm(deep);
                simultaneous.resolve();
              }
              await simultaneous.promise;
              const env = captured.codex!.env!;
              const dir = env["CODEX_SECURITY_KNOWLEDGE_BASE"]!;
              const [name] = await readdir(dir);
              staged.set(basename(env["CODEX_SECURITY_REPOSITORY"]!), {
                paths: recipe["knowledgeBasePaths"],
                snapshot: recipe["knowledgeBaseSnapshot"],
                name,
                contents: await readFile(join(dir, name!), "utf8"),
              });
              throw new Error("Read staged input");
            },
          );
          return new TestClient(config, {
            prepareRuntime: async () => preparedRuntime(home),
            resolvePluginPython: async () => "/managed/python",
            repositoryRevision: async () => paths.source.revision,
            runWorkbench: async (_, args, input) => {
              if (args[0] === "register-cli-scan")
                recipe = JSON.parse(input!).recipe;
              return mockWorkbench(args, input);
            },
            createCodex,
          });
        },
      }),
    );
    const architecture = {
      paths: [standard],
      snapshot: undefined,
      name: "0-architecture.md.txt",
      contents: "Original architecture",
    };
    const model = {
      paths: [deep],
      snapshot: undefined,
      name: "0-threat.md.txt",
      contents: "Original model",
    };
    expect(Object.fromEntries(staged)).toEqual({
      standard: architecture,
      deep: model,
      again: architecture,
    });
    expect(
      (await results(summary.resultsPath)).map((row) => row["error"]),
    ).toEqual(Array(3).fill("Read staged input"));
    const manifest = await readFile(
      join(paths.output, "manifest.json"),
      "utf8",
    );
    // SHA-256 of each compact JSON map of staged filename to text.
    expect(JSON.parse(manifest).knowledgeBaseDigests).toEqual({
      standard:
        "f903887cee83495cf3c870d320d85b9f53d5f6184db3bb40126a366cf666171a",
      deep: "6ceb3d1cf927eab6e769f7c5f6e4f529df2607cc05b7c7e96915db794e46597b",
    });
    expect(manifest).not.toContain(architecture.contents);
    expect(manifest).not.toContain(model.contents);
  });

  test("binds selected runtime paths and mode settings before creating a client for a pending task", async () => {
    const paths = await twoModes();
    const pending = join(paths.output, "artifacts", "deep", "attempt-1");
    const run = mock<SecurityClient["run"]>(async (checkout, scan = {}) => {
      if (scan.outputDir === pending) {
        await mkdir(pending, { recursive: true });
        await writeFile(join(pending, "checkpoint"), "Retained");
        throw new Error("Interrupted");
      }
      return completeRun(checkout, scan);
    });
    const config = {
      pluginPath: await customPlugin(paths.root, "directory"),
      pythonPath: PYTHON,
      codexOverrides: { model: "model", features: { example: true } },
    };
    const security = client(run);
    const createSecurity = mock(
      (_config: MultiscanOptions["config"]) => security,
    );
    const configured = options(paths, security, {
      config,
      createSecurity,
      maxAttempts: 1,
      scanOptionsByMode: { standard: { target: ["src"] } },
    });
    const initial = await runMultiscan(configured);
    expect(initial).toMatchObject({ completed: 1, failed: 1 });
    const manifest = join(paths.output, "manifest.json");
    const before = await readFile(manifest, "utf8");
    const receipts = await readFile(initial.resultsPath);
    const recoverScan = mock((dir: string) => completedScan(dir));
    const resume = { ...configured, workers: 3, maxAttempts: 4, recoverScan };
    for (const key of ["pythonPath", "pluginPath"]) {
      for (const value of [undefined, join(paths.root, "different")])
        await expect(
          runMultiscan({ ...resume, config: { ...config, [key]: value } }),
        ).rejects.toThrow("manifest does not match");
    }
    await expect(
      runMultiscan({ ...resume, scanOptionsByMode: undefined }),
    ).rejects.toThrow("manifest does not match");
    await expect(
      runMultiscan({
        ...configured,
        config: {
          ...config,
          codexOverrides: { ...config.codexOverrides, model: "other" },
        },
      }),
    ).rejects.toThrow("manifest does not match");
    expect(createSecurity).toHaveBeenCalledTimes(1);
    expect(await readFile(manifest, "utf8")).toBe(before);
    expect(await readFile(initial.resultsPath)).toEqual(receipts);
    const reordered = {
      ...config,
      codexOverrides: { features: { example: true }, model: "model" },
    };
    expect(await runMultiscan({ ...resume, config: reordered })).toMatchObject({
      completed: 2,
      skipped: 1,
    });
    expect(createSecurity).toHaveBeenLastCalledWith(config);
    expect(recoverScan.mock.calls.map(([dir]) => dir)).toEqual([pending]);
    expect(run).toHaveBeenCalledTimes(2);
    expect(await readFile(join(pending, "checkpoint"), "utf8")).toBe(
      "Retained",
    );
    expect(await readFile(manifest, "utf8")).toBe(before);
  });

  test("a saved default configuration distinguishes omitted values from explicit runtime paths", async () => {
    const { paths } = await repositoryFixture("default");
    const configured = options(paths, client(completeRun));
    await runMultiscan(configured);
    const manifest = join(paths.output, "manifest.json");
    const before = await readFile(manifest, "utf8");
    expect(JSON.parse(before)).not.toHaveProperty("configurationDigest");
    for (const config of [
      { pluginPath: "plugin" },
      { pythonPath: "python" },
      { codexOverrides: { model: "other" } },
    ])
      await expect(runMultiscan({ ...configured, config })).rejects.toThrow(
        "manifest does not match",
      );
    expect(
      await runMultiscan({
        ...configured,
        config: { pluginPath: undefined, pythonPath: undefined },
      }),
    ).toMatchObject({ skipped: 1 });
    expect(await readFile(manifest, "utf8")).toBe(before);
  });

  test("rejects malformed inventory and unsafe paths before creating a campaign", async () => {
    const paths = await fixture();
    const run = mock(completeRun);
    const configured = options(paths, client(run));
    const header = "id,repository,revision,scope\n";
    const sha = "a".repeat(40);
    const row = (name: string) => name + ",repo," + sha + ",";
    const reject = async (text: string, match: string) => {
      await writeFile(paths.input, text);
      await expect(runMultiscan(configured)).rejects.toThrow(match);
    };
    await reject(header + 'id,"unterminated', "could not be parsed");
    await reject(
      "id,repository,revision,id\n" + row("repo"),
      "requires id, repository, and revision",
    );
    await reject(header + "id,repo", "must match their header");
    for (const id of [
      "../escape",
      "con.txt",
      "NUL",
      "AUX.txt",
      "PRN",
      "COM1",
      "lpt9.txt",
      "report.",
    ])
      await reject(header + row(id), "safe, unique path names");
    await reject(header + row("REPO") + "\n" + row("repo"), "must be unique");
    await reject(header + "id,repo,HEAD,", "immutable Git SHAs");
    await reject(header + row("id") + "../outside", "stay inside");
    if (process.platform === "win32")
      await reject(header + row("id") + "src:stream", "stay inside");
    await writeFile(
      paths.input,
      header + "id,https://user:private@example.test/repo," + sha + ",",
    );
    const error: unknown = await runMultiscan(configured).catch(
      (error: unknown) => error,
    );
    expect(error).toBeInstanceOf(Error);
    expect(String(error)).toContain("embedded credentials");
    expect(String(error)).not.toContain("private");
    expect(run).not.toHaveBeenCalled();
    await expect(access(paths.output)).rejects.toMatchObject({
      code: "ENOENT",
    });
  });
});

type ScanSettings = NonNullable<Parameters<SecurityClient["run"]>[1]>;
type CampaignPaths = Awaited<ReturnType<typeof fixture>>;
type CampaignSource = Awaited<ReturnType<typeof repository>>;

let nodeModule: Promise<Uint8Array> | undefined;

async function prepareNodeRecovery(
  paths: CampaignPaths,
  overrides: Partial<MultiscanOptions>,
  expectFailure = false,
) {
  const sourceModule = new URL("../src/multiscan.ts", import.meta.url);
  nodeModule ??= build({
    entryPoints: [fileURLToPath(sourceModule)],
    bundle: true,
    platform: "node",
    format: "cjs",
    define: { "import.meta.url": JSON.stringify(sourceModule.href) },
    write: false,
  }).then((result) => result.outputFiles[0]!.contents);
  const modulePath = join(paths.root, "multiscan.cjs");
  await writeFile(modulePath, await nodeModule);
  const settings = options(paths, client(completeRun), overrides);
  const code = `
    const { runMultiscan } = require(process.argv[1]);
    const options = JSON.parse(process.argv[2]);
    options.createSecurity = () => ({
      run: async () => { throw new Error("Completed receipt must be reused"); },
      close: async () => {},
    });
    if (!${expectFailure}) options.recoverScan = async () => undefined;
    runMultiscan(options).then(
      result => console.log(JSON.stringify(result)),
      error => {
        if (${expectFailure}) {
          console.log("Child failure returned to SDK host", error.code);
          console.log("SDK host remained alive");
        } else {
          console.error(error);
          process.exitCode = 1;
        }
      }
    );
  `;
  const { environment, ...request } = settings;
  const args = ["--eval", code, modulePath, JSON.stringify(request)];
  return () =>
    execFileSync("node", args, {
      env: environment,
      encoding: "utf8",
      stdio: "pipe",
    });
}

function writeRecoveryTask(
  paths: CampaignPaths,
  source: CampaignSource,
  scope?: string,
  revision = source.revision,
) {
  const columns = scope
    ? "id,repository,revision,scope"
    : "id,repository,revision";
  const row = ["repo", source.path, revision];
  if (scope) row.push(scope);
  return writeFile(paths.input, `${columns}\n${row.join(",")}\n`);
}

async function scopedRepository(name: string) {
  const paths = await fixture();
  const source = await repository(paths.root, name);
  await writeRecoveryTask(paths, source, "src");
  return { paths, source };
}

async function gitExecutable() {
  const command = await resolveTrustedExecutable(
    "git",
    process.env,
    process.cwd(),
  );
  if (!command) throw new Error("Git is required for the repair fixture.");
  return command.executable;
}

async function completedCampaign(
  paths: CampaignPaths,
  overrides: Partial<MultiscanOptions> = {},
  scan: SecurityClient["run"] = completeRun,
) {
  const runs = mock(scan);
  const request = options(paths, client(runs), overrides);
  const run = () => runMultiscan(request);
  const initial = await run();
  expect(initial).toMatchObject({ completed: 1, skipped: 0 });
  const { resultsPath } = initial;
  const ledger = await readFile(resultsPath);
  async function expectUnchanged() {
    expect(runs).toHaveBeenCalledTimes(1);
    expect(await readFile(resultsPath)).toEqual(ledger);
  }
  return {
    run,
    runs,
    resultsPath,
    async expectReused() {
      expect(await run()).toMatchObject({ completed: 1, skipped: 1 });
      await expectUnchanged();
    },
    async expectRejected(expected?: string | typeof Error) {
      await expect(run()).rejects.toThrow(expected);
      await expectUnchanged();
    },
  };
}

function cloneRetained(
  paths: CampaignPaths,
  source: CampaignSource,
  checkout = join(paths.output, "checkouts", "repo"),
) {
  git(paths.root, "clone", "--quiet", source.path, checkout);
  return checkout;
}

async function cloneWithoutScope(paths: CampaignPaths, source: CampaignSource) {
  const checkout = cloneRetained(paths, source);
  await rm(join(checkout, "src"), { recursive: true });
  return checkout;
}

function interruptCampaign(
  paths: CampaignPaths,
  overrides: Partial<MultiscanOptions> = {},
) {
  return runMultiscan(
    options(paths, client(rejecting("Interrupted")), {
      ...overrides,
      maxAttempts: 1,
    }),
  );
}

async function completedRetry(
  paths: CampaignPaths,
  overrides: Partial<MultiscanOptions> = {},
  run: SecurityClient["run"] = completeRun,
) {
  await interruptCampaign(paths, overrides);
  return completedCampaign(
    paths,
    { ...overrides, recoverScan: async () => undefined },
    run,
  );
}

function recoveryCheckout(paths: CampaignPaths) {
  return join(paths.output, "recovery-checkouts", "repo", "attempt-2", "repo");
}

async function pinRecoveryTask(
  paths: CampaignPaths,
  source: CampaignSource,
  message: string,
  scope?: string,
) {
  git(source.path, "add", ".");
  commitFixture(source.path, message);
  const revision = git(source.path, "rev-parse", "HEAD");
  await writeRecoveryTask(paths, source, scope, revision);
  return revision;
}

test("qualified campaign reuses a completed recovery checkout", async () => {
  const { paths, source } = await repositoryFixture("recovery-source", "repo");
  await interruptCampaign(paths);
  const originalCheckout = join(paths.output, "checkouts", "repo");
  git(paths.root, "clone", "--quiet", source.path, originalCheckout);
  const originalIdentity = await lstat(originalCheckout);
  const campaign = await completedCampaign(paths, {
    recoverScan: async () => undefined,
  });
  await campaign.expectReused();
  const retainedIdentity = await lstat(originalCheckout);
  expect([retainedIdentity.dev, retainedIdentity.ino]).toEqual([
    originalIdentity.dev,
    originalIdentity.ino,
  ]);
});

for (const target of [["src"], ["src", "src/app.ts"]]) {
  test(`qualified campaign retains configured scopes ${target.join(",")}`, async () => {
    const { paths } = await repositoryFixture("configured-source", "repo");
    const campaign = await completedCampaign(
      paths,
      {
        scanOptionsByMode: { standard: { target } },
      },
      completedConfiguredPaths,
    );
    expect(campaign.runs.mock.calls[0]![1]!.target).toEqual(target);
    await campaign.expectReused();
  });
}

for (const orphaned of [false, true]) {
  testPosix(
    `qualified campaign retains resolved scope after ${orphaned ? "orphaned" : "recorded"} recovery`,
    async () => {
      const paths = await fixture();
      const source = await repository(paths.root, "resolved-source");
      await symlink("src", join(source.path, "alias"), "dir");
      git(source.path, "add", "alias");
      commitFixture(source.path, "Add directory alias");
      const revision = git(source.path, "rev-parse", "HEAD");
      await writeFile(
        paths.input,
        `id,repository,revision,scope\nRepo,${source.path},${revision},alias\n`,
      );
      const interrupted = client(async (checkout: string, settings = {}) => {
        await completedScan(settings.outputDir!, "partial", checkout);
        throw new Error("Interrupted after saved progress");
      });
      const initial = await runMultiscan(
        options(paths, interrupted, { maxAttempts: 1 }),
      );
      if (orphaned) await writeFile(initial.resultsPath, "");
      const recoverScan = mock(async (dir: string) => {
        const result = await completedScan(dir);
        result.manifest.scan.scope.includePaths = ["src"];
        await writeFile(
          join(dir, "scan-manifest.json"),
          JSON.stringify(result.manifest),
        );
        const coveragePath = join(dir, "coverage.json");
        const coverage = JSON.parse(await readFile(coveragePath, "utf8"));
        coverage.includePaths = ["src"];
        await writeFile(coveragePath, JSON.stringify(coverage));
        await reseal(dir);
        return {
          manifest: result.manifest,
          cost: null,
          findings: (await loadContract(dir, { pluginRoot: PLUGIN_ROOT }))
            .findings,
        };
      });
      const runs = mock(completeRun);
      const recovered = await runMultiscan(
        options(paths, client(runs), { recoverScan }),
      );
      expect((await results(recovered.resultsPath)).at(-1)).toMatchObject({
        status: "completed",
        resolvedScope: "src",
      });
      expect(await runMultiscan(options(paths, client(runs)))).toMatchObject({
        completed: 1,
        skipped: 1,
      });
      expect(runs).toHaveBeenCalledTimes(0);
    },
  );
}

test("qualified campaign keeps a recorded checkout while rejecting a failed sealed attempt", async () => {
  const { paths, source } = await scopedRepository("retained-checkout-source");
  let checkout = "";
  await runMultiscan(
    options(
      paths,
      client(async (root, settings = {}) => {
        checkout = root;
        await completedScan(settings.outputDir!, "complete", root);
        throw new Error("Synthetic interruption after saved artifacts");
      }),
      { maxAttempts: 1 },
    ),
  );
  // Restore the owned fixture checkout that an interrupted process would retain.
  git(paths.root, "clone", "--quiet", source.path, checkout);
  const before = await lstat(checkout);
  let preserved = false;
  const runs = mock(completeRun);
  const recoverScan = mock(async (dir: string) => {
    const current = await lstat(checkout).catch(() => undefined);
    preserved = current?.dev === before.dev && current?.ino === before.ino;
    return completedScan(dir, "complete", checkout);
  });
  expect(
    await runMultiscan(options(paths, client(runs), { recoverScan })),
  ).toMatchObject({ completed: 1, failed: 0 });
  expect(preserved).toBe(true);
  expect(runs).toHaveBeenCalledTimes(0);
  expect(recoverScan).toHaveBeenCalledTimes(1);
});

test.each(["checkouts", "recovery-checkouts"] as const)(
  "completed reuse preserves the retained %s checkout when its source is unavailable",
  async (layout) => {
    const { paths, source } = await scopedRepository("retained-reuse-source");
    const campaign = options(paths, client(rejecting("Interrupted scan")), {
      maxAttempts: 1,
    });
    await runMultiscan(campaign);
    const dir = join(paths.output, "artifacts", "repo", "attempt-1");
    await mkdir(dir, { recursive: true });
    const checkout = join(
      paths.output,
      layout,
      "repo",
      ...(layout === "recovery-checkouts" ? ["attempt-1"] : []),
    );
    await mkdir(dirname(checkout), { recursive: true });
    git(paths.root, "clone", "--quiet", source.path, checkout);
    await recordFixtureRequest(checkout, {
      outputDir: dir,
      mode: "standard",
      target: [join(checkout, "src")],
    });
    await recordFixtureAuthority(dir);
    const marker = join(checkout, "retained.txt");
    await writeFile(marker, "Preserved interrupted checkout data.\n");
    const identity = await lstat(checkout);
    const recoverScan = mock((scanDir: string) =>
      completedScan(scanDir, "complete", checkout),
    );
    const runs = mock(completeRun);
    expect(
      await runMultiscan({
        ...campaign,
        createSecurity: () => client(runs),
        recoverScan,
      }),
    ).toMatchObject({ completed: 1, failed: 0 });
    await rename(
      source.path,
      join(paths.root, "temporarily-unavailable-source"),
    );
    for (let attempt = 0; attempt < 2; attempt += 1) {
      expect(
        await runMultiscan({ ...campaign, createSecurity: () => client(runs) }),
      ).toMatchObject({ completed: 1, failed: 0, skipped: 1 });
      const retained = await lstat(checkout);
      expect([retained.dev, retained.ino]).toEqual([
        identity.dev,
        identity.ino,
      ]);
      expect(await readFile(marker, "utf8")).toBe(
        "Preserved interrupted checkout data.\n",
      );
    }
    expect(runs).toHaveBeenCalledTimes(0);
    expect(recoverScan).toHaveBeenCalledTimes(1);
  },
);

test("qualified campaign replays warnings only from accepted saved attempts", async () => {
  const { paths } = await repositoryFixture("saved-warning-source", "repo");
  const warning = "Synthetic saved-attempt warning";
  let attempts = 0;
  const security = client(async (_root, settings = {}) => {
    attempts += 1;
    if (attempts === 1) settings.onWarning?.(warning);
    return completedScan(settings.outputDir!);
  });
  const campaign = options(paths, security);
  const first = await runMultiscan(campaign);
  expect(first.warnings).toEqual([{ repository: "repo", warnings: [warning] }]);
  const acceptedProgress: string[] = [];
  expect(
    await runMultiscan({
      ...campaign,
      onProgress: (event) => {
        if (event.warning) acceptedProgress.push(event.warning);
      },
    }),
  ).toMatchObject({
    skipped: 1,
    warnings: [{ repository: "repo", warnings: [warning] }],
  });
  expect(acceptedProgress).toEqual([warning]);
  const dir = (await results(first.resultsPath))[0]!["outputDir"] as string;
  await appendFile(join(dir, "findings.json"), " ");
  const freshProgress: string[] = [];
  const fresh = await runMultiscan({
    ...campaign,
    onProgress: (event) => {
      if (event.warning) freshProgress.push(event.warning);
    },
  });
  expect(fresh).toMatchObject({ completed: 1, skipped: 0 });
  expect(fresh).not.toHaveProperty("warnings");
  expect(freshProgress).toEqual([]);
  expect(attempts).toBe(2);
});

test("failed repair preserves the retained checkout and completed receipt", async () => {
  const { paths, source } = await scopedRepository("unavailable-scoped-source");
  const campaign = await completedCampaign(paths, {
    maxAttempts: 1,
  });
  const checkout = join(paths.output, "checkouts", "repo");
  await mkdir(checkout);
  const marker = join(checkout, "notes.txt");
  await writeFile(marker, "Retained edits.");
  await rename(source.path, join(paths.root, "temporarily-unavailable-source"));
  await campaign.expectRejected();
  expect(await readFile(marker, "utf8")).toBe("Retained edits.");
});

for (const spelling of [
  "absolute",
  "home",
  "parent alias",
  "ancestor relative",
] as const) {
  const platformTest = spelling === "absolute" ? test : testPosix;
  platformTest(
    `resumes a configured scope with ${spelling} spelling`,
    async () => {
      const { paths } = await repositoryFixture("configured-scope", "repo");
      const original = join(paths.output, "checkouts", "repo", "src");
      let requested = original;
      if (spelling === "home")
        requested = `~/${relative(homedir(), original).split(sep).join("/")}`;
      if (spelling === "ancestor relative")
        requested = "../../checkouts/repo/src";
      if (spelling === "parent alias") {
        const alias = join(paths.root, "campaign-alias");
        await symlink(paths.output, alias, "dir");
        requested = join(alias, "checkouts", "repo", "src");
      }
      const campaign = await completedCampaign(
        paths,
        {
          scanOptionsByMode: { standard: { target: [requested] } },
        },
        async (checkout: string, settings: ScanSettings = {}) => {
          const result = await completedConfiguredPaths(checkout, settings);
          expect(result.manifest.scan.scope.includePaths).toEqual(["src"]);
          return result;
        },
      );
      await campaign.expectReused();
    },
  );
}

test("qualified campaign recovers its report from an unrelated Python invocation directory", async () => {
  const invocation = await fixture();
  if (
    await runTestInSubprocess(
      fileURLToPath(import.meta.url),
      "qualified campaign recovers its report from an unrelated Python invocation directory",
      {},
      invocation.root,
    )
  )
    return;
  const { paths } = await repositoryFixture("python-invocation-source", "repo");
  const campaign = await completedCampaign(paths, {
    config: { pythonPath: PYTHON },
  });
  await campaign.expectReused();
});

testPosix(
  "resume compatibility preserves a recovery checkout reached through a directory link",
  async () => {
    const { paths, source } = await repositoryFixture(
      "linked-recovery-source",
      "repo",
    );
    await interruptCampaign(paths);
    const campaign = await completedCampaign(paths, {
      recoverScan: async () => undefined,
    });
    const taskRoot = join(paths.output, "recovery-checkouts", "repo");
    // Recreate the owned checkout retained by interruption after receipt publication.
    git(paths.root, "clone", "--quiet", source.path, recoveryCheckout(paths));
    const retained = join(paths.root, "retained-recovery");
    await rename(taskRoot, retained);
    await symlink(retained, taskRoot, "dir");
    const marker = join(retained, "attempt-2", "repo", "retained.txt");
    await writeFile(marker, "retained recovery checkout\n");
    await campaign.expectReused();
    expect(await readFile(marker, "utf8")).toBe("retained recovery checkout\n");
  },
);

test("resume compatibility recovers a failed completed bundle without fetching its unavailable source", async () => {
  const { paths, source } = await scopedRepository("failed-completed-source");
  await runMultiscan(
    options(
      paths,
      client(async (checkout, settings = {}) => {
        await completedScan(settings.outputDir!, "complete", checkout);
        throw new Error("Synthetic failure after saved completion");
      }),
      { maxAttempts: 1 },
    ),
  );
  await rename(source.path, join(paths.root, "temporarily-unavailable-source"));
  const runs = mock(completeRun);
  const recoverScan = mock(async (dir: string) => {
    const saved = await loadContract(dir, { pluginRoot: PLUGIN_ROOT });
    return { ...saved, cost: null };
  });
  expect(
    await runMultiscan(options(paths, client(runs), { recoverScan })),
  ).toMatchObject({ completed: 1, failed: 0 });
  expect(recoverScan).toHaveBeenCalledTimes(1);
  expect(runs).toHaveBeenCalledTimes(0);
});

for (const section of ["rootCause", "validation", "attackPath"] as const) {
  const catalogs =
    section === "rootCause"
      ? ["present", "absent", "matched", "duplicate"]
      : ["present", "absent"];
  for (const catalog of catalogs) {
    test(`reuses legacy ${section} references with ${catalog} evidence catalog`, async () => {
      const { paths } = await repositoryFixture("legacy-reference", "repo");
      const campaign = await completedCampaign(paths);
      const dir = (await results(campaign.resultsPath))[0]![
        "outputDir"
      ] as string;
      const path = join(dir, "findings.json");
      const saved = JSON.parse(
        await readFile(path, "utf8"),
      ) as ScanResult["findings"];
      const finding = saved.findings[0]!;
      if (catalog !== "absent") {
        const evidence = { id: "saved-evidence", code: "extract()" };
        finding.code_evidence =
          catalog === "duplicate" ? [evidence, evidence] : [evidence];
      }
      finding[section] = {
        summary: "Existing saved source evidence",
        evidenceRefs:
          catalog === "matched" || catalog === "duplicate"
            ? ["saved-evidence"]
            : ["saved-evidence", "obsolete-evidence"],
      };
      await writeFile(path, JSON.stringify(saved));
      if (catalog === "absent") {
        const manifestPath = join(dir, "scan-manifest.json");
        const manifest = JSON.parse(
          await readFile(manifestPath, "utf8"),
        ) as ScanResult["manifest"];
        manifest.scan.artifacts.push({
          path: "report.md",
          mediaType: "text/markdown",
          sha256: "0".repeat(64),
        });
        await writeFile(manifestPath, JSON.stringify(manifest));
      }
      await reseal(dir);
      const loaded = (await loadContract(dir, { pluginRoot: PLUGIN_ROOT }))
        .findings.findings[0]!;
      expect(loaded[section]).toEqual(finding[section]);
      expect(loaded.code_evidence).toEqual(finding.code_evidence);
      const bytes = await readFile(path);
      await campaign.expectReused();
      expect(await readFile(path)).toEqual(bytes);
    });
  }
}

for (const spelling of [
  "plain",
  "ancestor relative",
  "absolute link",
] as const) {
  testPosix(
    `original coordinates preserve tracked scope with ${spelling} spelling`,
    async () => {
      const paths = await fixture();
      const source = await repository(paths.root, "coordinate-source");
      const destination =
        spelling === "absolute link"
          ? join(paths.output, "checkouts", "repo", "src")
          : spelling === "ancestor relative"
            ? "../../checkouts/repo/src"
            : "src";
      await symlink(destination, join(source.path, "alias"), "dir");
      git(source.path, "add", "alias");
      commitFixture(source.path, "add supported scope link");
      const revision = git(source.path, "rev-parse", "HEAD");
      await writeRecoveryTask(paths, source, "alias", revision);
      const campaign = await completedCampaign(paths);
      await campaign.expectReused();
    },
  );
}

testPosix.each(["initial scan", "ordinary retry", "recovery retry"] as const)(
  "%s retains a tracked scope alias anchored to its checkout basename",
  async (kind) => {
    const paths = await fixture();
    const source = await repository(paths.root, "scope-layout-source");
    await symlink("../repo/src", join(source.path, "alias"), "dir");
    git(source.path, "add", "alias");
    commitFixture(source.path, "add checkout-relative scope alias");
    const revision = git(source.path, "rev-parse", "HEAD");
    await writeRecoveryTask(paths, source, "alias", revision);
    const runs = mock(completeRun);
    const campaign = options(paths, client(runs), { maxAttempts: 1 });
    if (kind !== "initial scan") {
      runs.mockRejectedValueOnce(new Error("Transient scan failure"));
      expect(await runMultiscan(campaign)).toMatchObject({
        completed: 0,
        failed: 1,
      });
      if (kind === "ordinary retry")
        await mkdir(join(paths.output, "artifacts", "repo", "attempt-2"), {
          mode: 0o700,
        });
    }
    const summary = await runMultiscan({
      ...campaign,
      ...(kind === "recovery retry"
        ? { recoverScan: async () => undefined }
        : {}),
    });
    expect(summary).toMatchObject({ completed: 1, skipped: 0 });
    const receipt = (await results(summary.resultsPath)).at(-1)!;
    expect(receipt["attempt"]).toBe(kind === "initial scan" ? 1 : 2);
    const { manifest } = await loadContract(receipt["outputDir"] as string, {
      pluginRoot: PLUGIN_ROOT,
    });
    expect(manifest.scan.target.displayName).toBe("repo");
    expect(manifest.scan.scope.includePaths).toEqual(["src"]);
    if (kind !== "initial scan")
      expect(runs.mock.calls[1]![0]).not.toBe(runs.mock.calls[0]![0]);
    expect(await runMultiscan(campaign)).toMatchObject({
      completed: 1,
      skipped: 1,
    });
    expect(runs).toHaveBeenCalledTimes(kind === "initial scan" ? 1 : 2);
  },
);

test("original coordinates reuse an existing pinned scope checkout without refetching", async () => {
  const { paths, source } = await scopedRepository(
    "retained-coordinate-source",
  );
  const campaign = await completedCampaign(paths);
  cloneRetained(paths, source);
  await rename(source.path, join(paths.root, "temporarily-unavailable-source"));
  await campaign.expectReused();
});

(process.platform === "win32" ? test : test.skip)(
  "original coordinates retain canonical Windows checkout parent spelling",
  async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "windows-coordinate-source");
    await mkdir(join(paths.output, "CHECKOUTS"), {
      recursive: true,
      mode: 0o700,
    });
    await writeRecoveryTask(paths, source, "src");
    const campaign = await completedCampaign(paths);
    await campaign.expectReused();
  },
);

(process.platform === "win32" ? test : test.skip)(
  "original coordinates retain canonical Windows recovery parent spelling",
  async () => {
    const paths = await fixture();
    const source = await repository(
      paths.root,
      "windows-recovery-coordinate-source",
    );
    await mkdir(join(paths.output, "RECOVERY-CHECKOUTS"), {
      recursive: true,
      mode: 0o700,
    });
    await writeRecoveryTask(paths, source, "src");
    await interruptCampaign(paths);
    const campaign = await completedCampaign(paths, {
      recoverScan: async () => undefined,
    });
    await campaign.expectReused();
  },
);

for (const recovery of [false, true]) {
  for (const partial of ["empty", "missing subtree"] as const) {
    test(`retained preparation completes ${recovery ? "recovery" : "normal"} checkout with ${partial}`, async () => {
      const { paths, source } = await scopedRepository(
        "partial-checkout-source",
      );
      const campaign = recovery
        ? await completedRetry(paths)
        : await completedCampaign(paths);
      const checkout = recovery
        ? recoveryCheckout(paths)
        : join(paths.output, "checkouts", "repo");
      if (partial === "empty")
        await mkdir(checkout, { recursive: true, mode: 0o700 });
      else {
        git(paths.root, "clone", "--quiet", source.path, checkout);
        await rm(join(checkout, "src"), { recursive: true });
      }
      const retained = join(checkout, "retained.txt");
      await writeFile(retained, "Preserved interrupted checkout data.\n");
      await campaign.expectReused();
      if (recovery)
        expect(await readFile(retained, "utf8")).toBe(
          "Preserved interrupted checkout data.\n",
        );
    });
  }
}

testPosix.each(["source", "campaign"] as const)(
  "honors the executable boundary for a %s-local Python interpreter",
  async (location) => {
    const paths = await fixture();
    const source = await repository(paths.root, "source-local-python");
    const interpreter =
      location === "source"
        ? join(source.path, ".venv", "bin", "python")
        : join(paths.output, "tools", "bin", "python");
    await mkdir(dirname(interpreter), { recursive: true });
    await writeFile(
      interpreter,
      `#!/usr/bin/env node\nconst {spawnSync} = require("node:child_process");\nconst result = spawnSync(${JSON.stringify(PYTHON)}, process.argv.slice(2), {stdio: "inherit"});\nif (result.error) throw result.error;\nprocess.exit(result.status ?? 1);\n`,
      { mode: 0o700 },
    );
    expect((await lstat(interpreter)).isFile()).toBe(true);
    await writeRecoveryTask(paths, source);
    const run = async (checkout: string, settings: ScanSettings = {}) => {
      const selected = await runtime.resolvePluginPythonCommand({
        configuredPath: interpreter,
        protectedRoot: checkout,
        environment: runtime.pluginHelperEnvironment(process.env),
      });
      expect(selected.executable).toBe(interpreter);
      return completedScan(settings.outputDir!, "complete", checkout);
    };
    const overrides = { config: { pythonPath: interpreter } };
    if (location === "source") {
      const result = await runMultiscan(options(paths, client(run), overrides));
      expect(result).toMatchObject({ completed: 0, failed: 1 });
      expect((await results(result.resultsPath))[0]?.["error"]).toContain(
        "configured plugin Python interpreter is unavailable",
      );
      return;
    }
    const campaign = await completedCampaign(paths, overrides, run);
    await campaign.expectReused();
  },
);

for (const binding of ["gitfile", "worktree", "common", "objects"] as const) {
  test(`retained Git bindings keep ${binding} writes inside the campaign checkout`, async () => {
    const { paths, source } = await scopedRepository("retained-binding-source");
    const campaign = await completedCampaign(paths);
    const outside = await repository(paths.root, "other-owned-repository");
    await writeFile(
      join(outside.path, "retained-marker.txt"),
      "Preserve the other repository.\n",
    );
    git(outside.path, "add", ".");
    commitFixture(outside.path, "Other repository state");
    const originalHead = git(outside.path, "rev-parse", "HEAD");
    const originalFiles = await readFile(
      join(outside.path, "retained-marker.txt"),
      "utf8",
    );
    const checkout = await cloneWithoutScope(paths, source);
    if (binding === "gitfile") {
      await rm(join(checkout, ".git"), { recursive: true, force: true });
      await writeFile(
        join(checkout, ".git"),
        `gitdir: ${join(outside.path, ".git")}\n`,
      );
    } else if (binding === "worktree") {
      git(checkout, "config", "core.worktree", outside.path);
    } else if (binding === "common") {
      await writeFile(
        join(checkout, ".git", "commondir"),
        `${join(outside.path, ".git")}\n`,
      );
    } else {
      await rm(join(checkout, ".git", "objects"), {
        recursive: true,
        force: true,
      });
      await symlink(
        join(outside.path, ".git", "objects"),
        join(checkout, ".git", "objects"),
        "junction",
      );
    }
    await campaign.expectRejected();
    expect(git(outside.path, "rev-parse", "HEAD")).toBe(originalHead);
    expect(
      await readFile(join(outside.path, "retained-marker.txt"), "utf8"),
    ).toBe(originalFiles);
  });
}

for (const complete of [true, false]) {
  test.skipIf(complete && process.platform !== "win32")(
    complete
      ? "retained Git bindings reject a Windows recovery parent junction before checkout writes"
      : "recovery rejects a linked checkout parent before retrying an incomplete attempt",
    async () => {
      const { paths, source } = await scopedRepository("junction-source");
      const outside = join(paths.root, "other-recovery-parent");
      const retained = join(outside, "retained-attempt");
      await mkdir(outside);
      const campaign = await completedRetry(
        paths,
        {},
        async (checkout, settings = {}) => {
          const result = await completedScan(settings.outputDir!);
          await writeFile(join(checkout, "local.txt"), "retained data\n");
          await rename(checkout, retained);
          return result;
        },
      );
      if (!complete) {
        await rm(
          join(
            paths.output,
            "artifacts",
            "repo",
            "attempt-2",
            "scan-manifest.json",
          ),
        );
      }
      const parent = dirname(dirname(recoveryCheckout(paths)));
      await rm(parent, { recursive: true });
      await symlink(
        outside,
        parent,
        process.platform === "win32" ? "junction" : "dir",
      );
      await campaign.expectRejected("symbolic links");
      expect(await readdir(outside)).toEqual(["retained-attempt"]);
      expect(git(retained, "rev-parse", "HEAD")).toBe(source.revision);
      expect(await readFile(join(retained, "local.txt"), "utf8")).toBe(
        "retained data\n",
      );
    },
  );
}

for (const entry of ["config", "FETCH_HEAD", "logs/HEAD", "logs"] as const) {
  test(`recovery refuses a linked Git ${entry} before external bytes change`, async () => {
    const { paths, source } = await scopedRepository("metadata-source");
    const campaign = await completedCampaign(paths);
    const checkout = await cloneWithoutScope(paths, source);
    const outside = await repository(paths.root, "other-metadata-repository");
    git(outside.path, "config", "core.filemode", "false");
    const target = join(outside.path, ".git", entry);
    if (entry === "FETCH_HEAD")
      await writeFile(target, "Preserve external metadata.\n");
    const sentinel = entry === "logs" ? join(target, "HEAD") : target;
    const bytes = await readFile(sentinel);
    const local = join(checkout, ".git", entry);
    await rm(local, { recursive: true, force: true });
    await symlink(target, local, entry === "logs" ? "junction" : undefined);
    await campaign.expectRejected();
    expect(await readFile(sentinel)).toEqual(bytes);
  });
}

for (const partial of [false, true, "refs", "blob", "tree", "umask"] as const) {
  test(`metadata recovery restores an interrupted repository with removed metadata=${partial}`, async () => {
    const { paths, source } = await scopedRepository("partial-metadata-source");
    const campaign = await completedCampaign(paths);
    const checkout = join(paths.output, "checkouts", "repo");
    const previousUmask = process.umask();
    if (partial === "umask") process.umask(0o002);
    try {
      git(paths.root, "clone", "--quiet", source.path, checkout);
      if (partial === "umask") await chmod(checkout, 0o700);
      if (partial === "blob" || partial === "tree") {
        const object = git(
          checkout,
          "rev-parse",
          partial === "blob" ? "HEAD:src/app.ts" : "HEAD^{tree}",
        );
        await rm(
          join(
            checkout,
            ".git",
            "objects",
            object.slice(0, 2),
            object.slice(2),
          ),
        );
      }
      await rm(join(checkout, "src"), { recursive: true });
      if (partial === true) await rm(join(checkout, ".git", "HEAD"));
      if (partial === "refs")
        await rm(join(checkout, ".git", "refs"), { recursive: true });
      await writeFile(
        join(checkout, "retained.txt"),
        "Preserve interrupted data.\n",
      );
      await campaign.expectReused();
      expect(
        await realpath(git(checkout, "rev-parse", "--show-toplevel")),
      ).toBe(await realpath(checkout));
      expect(git(checkout, "log", "-1", "--format=%H")).toBe(source.revision);
      expect(git(checkout, "show", ":src/app.ts")).toBe(
        git(source.path, "show", "HEAD:src/app.ts"),
      );
    } finally {
      process.umask(previousUmask);
    }
  });
}

for (const modified of [
  false,
  true,
  "deleted",
  "deleted-missing-index",
] as const) {
  test(`preserved recovery data retains unrelated tracked modifications=${modified}`, async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "preserved-tracked-source");
    await writeFile(
      join(source.path, "README.md"),
      "Original tracked notes.\n",
    );
    await pinRecoveryTask(paths, source, "Tracked notes", "src");
    const campaign = await completedRetry(paths);
    const checkout = cloneRetained(paths, source, recoveryCheckout(paths));
    const expectedApp = await readFile(join(checkout, "src", "app.ts"));
    await rm(join(checkout, "src"), { recursive: true });
    const notes = modified
      ? "Preserve interrupted tracked notes.\n"
      : await readFile(join(checkout, "README.md"), "utf8");
    if (modified === "deleted" || modified === "deleted-missing-index")
      await rm(join(checkout, "README.md"));
    else if (modified) await writeFile(join(checkout, "README.md"), notes);
    if (modified === "deleted-missing-index")
      await rm(join(checkout, ".git", "index"));
    await writeFile(
      join(checkout, "retained.txt"),
      "Preserve untracked recovery data.\n",
    );
    await campaign.expectReused();
    if (modified === "deleted" || modified === "deleted-missing-index")
      await expect(lstat(join(checkout, "README.md"))).rejects.toMatchObject({
        code: "ENOENT",
      });
    else
      expect(await readFile(join(checkout, "README.md"), "utf8")).toBe(notes);
    expect(await readFile(join(checkout, "retained.txt"), "utf8")).toBe(
      "Preserve untracked recovery data.\n",
    );
    expect(await readFile(join(checkout, "src", "app.ts"))).toEqual(
      expectedApp,
    );
  });
}

test.each(["missing HEAD", "skip-worktree"])(
  "scoped recovery with %s preserves the retained index",
  async (condition) => {
    const paths = await fixture();
    const source = await repository(paths.root, "retained-index-source");
    await writeFile(join(source.path, "deleted.txt"), "Tracked file");
    await writeFile(join(source.path, "edited.txt"), "Original content");
    source.revision = await pinRecoveryTask(
      paths,
      source,
      "Tracked files outside the scope",
      "src",
    );
    const campaign = await completedRetry(paths);
    const checkout = cloneRetained(paths, source, recoveryCheckout(paths));
    git(checkout, "rm", "deleted.txt");
    await writeFile(join(checkout, "edited.txt"), "Staged edit");
    git(checkout, "add", "edited.txt");
    if (condition === "skip-worktree")
      git(checkout, "update-index", "--skip-worktree", "src/app.ts");
    else await rm(join(checkout, ".git", "HEAD"));
    const index = join(checkout, ".git", "index");
    const saved = await readFile(index);
    const app = join(checkout, "src", "app.ts");
    const expected = await readFile(app);
    await rm(join(checkout, "src"), { recursive: true });

    await campaign.expectReused();

    expect(await readFile(index)).toEqual(saved);
    expect(git(checkout, "rev-parse", "HEAD")).toBe(source.revision);
    expect(await readFile(app)).toEqual(expected);
    await expect(lstat(join(checkout, "deleted.txt"))).rejects.toMatchObject({
      code: "ENOENT",
    });
    expect(await readFile(join(checkout, "edited.txt"), "utf8")).toBe(
      "Staged edit",
    );
  },
);

for (const nested of [false, true, "chain"] as const) {
  testPosix(
    `scope alias recovery restores tracked link nested=${nested}`,
    async () => {
      const paths = await fixture();
      const source = await repository(paths.root, "preserved-tracked-source");
      await writeFile(
        join(source.path, "README.md"),
        "Original tracked notes.\n",
      );
      await symlink(
        nested === "chain" ? "middle" : "src",
        join(source.path, "alias"),
        "dir",
      );
      if (nested === "chain")
        await symlink("src", join(source.path, "middle"), "dir");
      await symlink("src", join(source.path, "unrelated-alias"), "dir");
      await pinRecoveryTask(
        paths,
        source,
        "Tracked notes",
        nested ? "alias/app.ts" : "alias",
      );
      const campaign = await completedRetry(paths);
      const checkout = cloneRetained(paths, source, recoveryCheckout(paths));
      await rm(join(checkout, "alias"));
      if (nested === "chain") await rm(join(checkout, "middle"));
      await rm(join(checkout, "unrelated-alias"));
      await rm(join(checkout, "README.md"));
      await writeFile(
        join(checkout, "retained.txt"),
        "Preserve untracked recovery data.\n",
      );
      await campaign.expectReused();
      await expect(lstat(join(checkout, "README.md"))).rejects.toMatchObject({
        code: "ENOENT",
      });
      expect(await readFile(join(checkout, "retained.txt"), "utf8")).toBe(
        "Preserve untracked recovery data.\n",
      );
      expect(await readFile(join(checkout, "src", "app.ts"), "utf8")).toBe(
        await readFile(join(source.path, "src", "app.ts"), "utf8"),
      );
      expect(await readFile(join(checkout, "alias", "app.ts"), "utf8")).toBe(
        await readFile(join(source.path, "src", "app.ts"), "utf8"),
      );
      await expect(
        lstat(join(checkout, "unrelated-alias")),
      ).rejects.toMatchObject({ code: "ENOENT" });
    },
  );
}

test("retained scope recovery restores a literal tilde CSV path", async () => {
  const paths = await fixture();
  const source = await repository(paths.root, "literal-tilde-source");
  await mkdir(join(source.path, "~", "src"), { recursive: true });
  await writeFile(join(source.path, "~", "src", "app.ts"), "export {};\n");
  await pinRecoveryTask(paths, source, "Track literal tilde scope", "~/src");
  const campaign = await completedCampaign(paths);
  const checkout = cloneRetained(paths, source);
  const expected = await readFile(join(checkout, "~", "src", "app.ts"));
  await rm(join(checkout, "~", "src"), { recursive: true });

  await campaign.expectReused();

  expect(await readFile(join(checkout, "~", "src", "app.ts"))).toEqual(
    expected,
  );
});

test("followup recovery restores deleted paths above the default subprocess buffer", async () => {
  const paths = await fixture();
  const source = await repository(paths.root, "large-path-list-source");
  const names = Array.from(
    { length: 10000 },
    (_, i) => `src/file_${i}_${"b".repeat(100)}.ts`,
  );
  expect(names.join("\0").length).toBeGreaterThan(1024 * 1024);
  const blob = git(source.path, "hash-object", "-w", "src/app.ts");
  gitText(["-C", source.path, "update-index", "--index-info"], {
    input: names.map((name) => `100644 ${blob}\t${name}\n`).join(""),
  });
  commitFixture(source.path, "Add realistic long tracked paths");
  const revision = git(source.path, "rev-parse", "HEAD");
  await writeRecoveryTask(paths, source, "src", revision);
  const campaign = await completedCampaign(paths);
  await cloneWithoutScope(paths, source);
  await campaign.expectReused();
});

for (const entry of ["index", "shallow"] as const) {
  test(`followup recovery refuses a linked ${entry} write destination`, async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "index-binding-source");
    const interruptedRevision = source.revision;
    await appendFile(
      join(source.path, "src", "app.ts"),
      "export const pinned = true;\n",
    );
    await pinRecoveryTask(paths, source, "Advance pinned state", "src");
    const campaign = await completedCampaign(paths);
    const checkout = join(paths.output, "checkouts", "repo");
    const outside = join(paths.root, "other-index-checkout");
    git(paths.root, "clone", "--quiet", source.path, outside);
    git(outside, "checkout", "--quiet", "--detach", interruptedRevision);
    const destination = join(outside, ".git", entry);
    if (entry === "shallow")
      await writeFile(destination, interruptedRevision + "\n");
    const bytes = await readFile(destination);
    git(paths.root, "clone", "--quiet", source.path, checkout);
    git(checkout, "checkout", "--quiet", "--detach", interruptedRevision);
    await rm(join(checkout, "src"), { recursive: true });
    await rm(join(checkout, ".git", entry), { force: true });
    await symlink(destination, join(checkout, ".git", entry));
    await campaign.expectRejected();
    expect(await readFile(destination)).toEqual(bytes);
  });
}

test("final native recovery restores a locally pinned commit with an unavailable source", async () => {
  const { paths, source } = await scopedRepository("local-pinned-source");
  const campaign = await completedCampaign(paths);
  await cloneWithoutScope(paths, source);
  await rename(source.path, join(paths.root, "moved-pinned-source"));
  await campaign.expectReused();
});

(process.platform === "darwin" ? test.skip : testPosix)(
  "restores opaque Git names only within the selected directory",
  async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "byte-path-source");
    const selected = "src/byte-\ufffd";
    const bytePath = (root: string, directory: string) =>
      Buffer.concat([
        Buffer.from(join(root, directory, "byte-")),
        Buffer.from([0xff]),
      ]);
    await mkdir(join(source.path, selected));
    await writeFile(bytePath(source.path, selected), "included");
    await symlink("app.ts", bytePath(source.path, "src"));
    await pinRecoveryTask(paths, source, "Byte-valued tracked paths", selected);
    const campaign = await completedCampaign(paths);
    const checkout = await cloneWithoutScope(paths, source);
    git(checkout, "config", "core.ignorecase", "true");

    await campaign.expectReused();
    expect(await readFile(bytePath(checkout, selected), "utf8")).toBe(
      "included",
    );
    await expect(lstat(bytePath(checkout, "src"))).rejects.toMatchObject({
      code: "ENOENT",
    });
  },
);

testPosix(
  "final native recovery retains a tracked interpreter alias through report recovery",
  async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "tracked-python-source");
    const python = await realpath(PYTHON);
    await symlink(python, join(source.path, "python-alias"));
    await pinRecoveryTask(paths, source, "Tracked interpreter alias", "src");
    const alias = join(paths.output, "checkouts", "repo", "python-alias");
    const campaign = await completedCampaign(
      paths,
      {
        config: { pythonPath: alias },
      },
      async (checkout: string, settings: ScanSettings = {}) => {
        const selected = await runtime.resolvePluginPythonCommand({
          configuredPath: alias,
          protectedRoot: checkout,
          environment: runtime.pluginHelperEnvironment(process.env),
        });
        expect(selected.executable).toBe(python);
        return completedScan(settings.outputDir!, "complete", checkout);
      },
    );
    await campaign.expectReused();
  },
);

test.each(["FETCH_HEAD", "logs/HEAD"])(
  "recovery refuses a hardlinked %s before external bytes change",
  async (entry) => {
    const { paths, source } = await scopedRepository("hardlinked-fetch-source");
    const campaign = await completedCampaign(paths);
    const outside = join(paths.root, "external-fetch-head");
    await writeFile(outside, "Preserve synthetic metadata.\n");
    const before = await readFile(outside);
    const checkout = await cloneWithoutScope(paths, source);
    await rm(join(checkout, ".git", entry), { force: true });
    await link(outside, join(checkout, ".git", entry));
    await campaign.expectRejected();
    expect(await readFile(outside)).toEqual(before);
  },
);

test("final native recovery refuses a linked pack directory before fetching missing objects", async () => {
  const paths = await fixture();
  const source = await repository(paths.root, "linked-pack-source");
  const interrupted = join(paths.root, "interrupted-checkout");
  git(paths.root, "clone", "--quiet", source.path, interrupted);
  for (let i = 0; i < 120; i++)
    await writeFile(
      join(source.path, "src", `object-${i}.ts`),
      `export const object${i} = ${i};\n`,
    );
  await pinRecoveryTask(paths, source, "Pinned packed objects", "src");
  const campaign = await completedCampaign(paths);
  const outside = join(paths.root, "external-packs");
  await mkdir(outside);
  const checkout = join(paths.output, "checkouts", "repo");
  await rename(interrupted, checkout);
  await rm(join(checkout, "src"), { recursive: true });
  await rm(join(checkout, ".git", "objects", "pack"), {
    recursive: true,
    force: true,
  });
  await symlink(outside, join(checkout, ".git", "objects", "pack"), "junction");
  await campaign.expectRejected();
  expect(await readdir(outside)).toEqual([]);
});

for (const selection of [
  "configured",
  "inherited",
  "literal",
  "padded",
  "parent",
  "chain",
  "external",
  "external-parent",
] as const) {
  const inherited = ["inherited", "literal", "padded"].includes(selection);
  const aliasName = selection === "literal" ? "python-alias " : "python-alias";
  testPosix(
    `current native recovery retains an unscoped tracked interpreter alias selection=${selection}`,
    async () => {
      const paths = await fixture();
      const source = await repository(paths.root, "tracked-python-source");
      const python = await realpath(PYTHON);
      if (selection === "chain")
        await symlink(python, join(source.path, "middle"));
      await symlink(
        selection === "chain" ? "middle" : python,
        join(source.path, aliasName),
      );
      await pinRecoveryTask(paths, source, "Tracked interpreter alias");
      const parentAlias = join(paths.root, "output-parent-link");
      if (selection === "parent")
        await symlink(paths.output, parentAlias, "junction");
      const checkoutAlias = join(
        selection === "parent" ? parentAlias : paths.output,
        "checkouts",
        "repo",
        aliasName,
      );
      const externalDirectory = join(paths.root, "external-python-directory");
      const alias =
        selection === "external"
          ? join(paths.root, "external-python")
          : selection === "external-parent"
            ? join(externalDirectory, "python-alias")
            : checkoutAlias;
      if (selection === "external-parent") {
        await symlink(dirname(checkoutAlias), externalDirectory);
      } else if (selection === "external") {
        await symlink(checkoutAlias, alias);
      }
      const environment = {
        ...process.env,
        CODEX_SECURITY_STATE_DIR: join(paths.root, "state"),
        ...(inherited && {
          PYTHON: selection === "padded" ? alias + " " : alias,
        }),
      };
      const campaign = await completedCampaign(
        paths,
        {
          environment,
          config: inherited ? {} : { pythonPath: alias },
        },
        async (checkout: string, settings: ScanSettings = {}) => {
          const selected = await runtime.resolvePluginPythonCommand({
            configuredPath: inherited ? undefined : alias,
            protectedRoot: checkout,
            environment: runtime.pluginHelperEnvironment(environment),
          });
          expect(selected.executable).toBe(python);
          return completedScan(settings.outputDir!, "complete", checkout);
        },
      );
      if (selection === "chain") {
        const checkout = cloneRetained(paths, source);
        await rm(join(checkout, "middle"));
        await writeFile(
          join(checkout, "retained.txt"),
          "Preserve interrupted data.\n",
        );
      } else if (selection === "padded") {
        const checkout = dirname(alias);
        git(paths.root, "clone", "--quiet", source.path, checkout);
        await rm(alias);
        await writeFile(alias + " ", "Ordinary file.\n", { mode: 0o600 });
      }
      await campaign.expectReused();
    },
  );
}

for (const [entry, removeHead] of [
  ["info", true],
  ["loose-object", false],
  ["hooks", true],
  ["refs", true],
  ["refs", false],
] as const) {
  test(`current native recovery preserves external ${entry} initialization and fetch destinations (HEAD removed: ${removeHead})`, async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "linked-native-source");
    const interrupted = join(paths.root, "interrupted-checkout");
    git(paths.root, "clone", "--quiet", source.path, interrupted);
    await writeFile(
      join(source.path, "src", "later.ts"),
      "Synthetic later revision.\n",
    );
    git(source.path, "add", ".");
    commitFixture(source.path, "Later pinned revision");
    const revision = git(source.path, "rev-parse", "HEAD");
    const object = git(source.path, "rev-parse", "HEAD:src/later.ts");
    await writeRecoveryTask(paths, source, "src", revision);
    const campaign = await completedCampaign(paths);
    const checkout = join(paths.output, "checkouts", "repo");
    await rename(interrupted, checkout);
    await rm(join(checkout, "src"), { recursive: true });
    const outside = join(paths.root, "external-native-directory");
    await mkdir(outside);
    const destination =
      entry !== "loose-object"
        ? join(checkout, ".git", entry)
        : join(checkout, ".git", "objects", object.slice(0, 2));
    await rm(destination, { recursive: true, force: true });
    await symlink(outside, destination, "junction");
    if (removeHead) await rm(join(checkout, ".git", "HEAD"));
    if (entry === "refs" || entry === "loose-object")
      await campaign.expectRejected();
    else await campaign.expectReused();
    expect(await readdir(outside)).toEqual([]);
  });
}

testPosix(
  "CLI recovery repairs a completed report with a missing selected interpreter alias",
  async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "selected-python-source");
    await symlink(await realpath(PYTHON), join(source.path, "python-alias"));
    await pinRecoveryTask(paths, source, "Track selected interpreter");
    await writeFile(
      paths.input,
      `id,repository,revision\nfirst,${source.path},${git(source.path, "rev-parse", "HEAD")}\nsecond,${source.path},${git(source.path, "rev-parse", "HEAD")}\n`,
    );
    const alias = join(paths.output, "checkouts", "first", "python-alias");
    const environment = {
      ...options(paths, client(completeRun)).environment,
      PYTHON: alias,
    };
    const run = mock(registeredCampaignResult);
    const deps = dependencies({
      currentDirectory: paths.root,
      environment,
      onWorkbench: async (args, input, signal) =>
        runtime.runWorkbench(
          {
            python: await runtime.resolvePluginPython({ environment }),
            pluginRoot: PLUGIN_ROOT,
            environment,
            signal,
          },
          args,
          input,
        ),
    });
    const cliDependencies: Parameters<typeof main>[3] = {
      ...deps,
      createSecurity: (config) => ({
        ...deps.createSecurity(config),
        run: (checkout, scan) =>
          run(
            { ...environment, PYTHON },
            config,
            checkout,
            scan!,
            basename(checkout) === "first" ? "findings" : "sealed",
          ),
      }),
    };
    const args = [
      "bulk-scan",
      paths.input,
      "--output-dir",
      paths.output,
      "--workers",
      "1",
      "--json",
    ];
    const initial = createCliTest(main);
    expect(await initial.runCli(args, cliDependencies)).toBe(0);
    const { resultsPath } = JSON.parse(initial.stdout.text());
    const ledger = await readFile(resultsPath);
    const [receipt] = await results(resultsPath);
    const report = join(receipt!["outputDir"] as string, "report.md");
    await rm(report);
    await expect(lstat(alias)).rejects.toMatchObject({ code: "ENOENT" });

    const recovered = createCliTest(main);
    expect(
      await recovered.runCli([...args, "--recover"], cliDependencies),
    ).toBe(0);
    expect(JSON.parse(recovered.stdout.text())).toMatchObject({
      completed: 2,
      failed: 0,
      skipped: 2,
    });
    expect(await readFile(report, "utf8")).toContain("#");
    expect(await readFile(resultsPath)).toEqual(ledger);
    expect(run).toHaveBeenCalledTimes(2);
  },
);

test("retained scope recovery rejects mismatched artifacts without resurrecting unrelated files", async () => {
  const paths = await fixture();
  const source = await repository(paths.root, "scope-binding-source");
  await writeFile(
    join(source.path, "README.md"),
    "Synthetic retained notes.\n",
  );
  await pinRecoveryTask(paths, source, "Tracked notes", "src");
  const campaign = await completedRetry(paths);
  const receipt = (await results(campaign.resultsPath)).find(
    (entry) => entry["status"] === "completed",
  );
  const outputDir = receipt!["outputDir"] as string;
  for (const filename of ["scan-manifest.json", "coverage.json"]) {
    const path = join(outputDir, filename);
    const document = JSON.parse(await readFile(path, "utf8"));
    if (filename === "scan-manifest.json")
      document.scan.scope.includePaths = ["."];
    else document.includePaths = ["."];
    await writeFile(path, JSON.stringify(document));
  }
  await reseal(outputDir);
  const checkout = cloneRetained(paths, source, recoveryCheckout(paths));
  await rm(join(checkout, "src"), { recursive: true });
  await rm(join(checkout, "README.md"));
  expect(await campaign.run()).toMatchObject({ completed: 1, skipped: 0 });
  await expect(lstat(join(checkout, "README.md"))).rejects.toMatchObject({
    code: "ENOENT",
  });
  expect(campaign.runs).toHaveBeenCalledTimes(2);
});

async function completedConfiguredPaths(
  checkout: string,
  settings: ScanSettings = {},
) {
  const target = await normalizeTarget(checkout, settings.target!);
  const result = await completedScan(settings.outputDir!, "complete", checkout);
  // The contract permits any order for distinct scope paths.
  const includePaths = [...target.paths].reverse();
  result.manifest.scan.scope.includePaths = includePaths;
  await writeFile(
    join(settings.outputDir!, "scan-manifest.json"),
    JSON.stringify(result.manifest),
  );
  const file = join(settings.outputDir!, "coverage.json");
  const coverage = JSON.parse(await readFile(file, "utf8"));
  Object.assign(coverage, {
    mode: "scoped_path",
    includePaths,
    inventoryStrategy: "scoped_path",
  });
  await writeFile(file, JSON.stringify(coverage));
  await reseal(settings.outputDir!);
  return result;
}
for (const selection of ["root", "parent alias"] as const) {
  test(`final snapshot recovery restores accepted configured paths through ${selection}`, async () => {
    const { paths, source } = await repositoryFixture(
      "configured-snapshot-source",
      "repo",
    );
    const parentAlias = join(paths.root, "campaign-parent");
    if (selection === "parent alias") {
      await mkdir(paths.output, { mode: 0o700 });
      await symlink(paths.output, parentAlias, "junction");
    }
    const target =
      selection === "root"
        ? [".", "src/app.ts"]
        : [join(parentAlias, "checkouts", "repo", "src", "app.ts")];
    const campaign = await completedCampaign(
      paths,
      {
        scanOptionsByMode: { standard: { target } },
      },
      completedConfiguredPaths,
    );
    const checkout = cloneRetained(paths, source);
    await rm(join(checkout, "src", "app.ts"));
    await campaign.expectReused();
  });
}
for (const missingAncestor of [false, true]) {
  test(`final snapshot recovery stays offline with missing ancestor objects=${missingAncestor}`, async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "offline-snapshot-source");
    const ancestorBlob = git(source.path, "rev-parse", "HEAD:src/app.ts");
    await writeFile(
      join(source.path, "src", "app.ts"),
      "Current pinned content.\n",
    );
    await pinRecoveryTask(paths, source, "Current pinned snapshot", "src");
    const campaign = await completedCampaign(paths);
    const checkout = await cloneWithoutScope(paths, source);
    if (missingAncestor)
      await rm(
        join(
          checkout,
          ".git",
          "objects",
          ancestorBlob.slice(0, 2),
          ancestorBlob.slice(2),
        ),
      );
    await rename(source.path, join(paths.root, "unavailable-source"));
    await campaign.expectReused();
  });
}
test("final snapshot recovery skips a sealed report's unavailable interpreter ancestor", async () => {
  const { paths } = await repositoryFixture("sealed-python-source", "repo");
  const parent = join(paths.root, "python-parent");
  await mkdir(parent);
  const interpreter = join(parent, "bin", "python");
  const campaign = await completedCampaign(
    paths,
    {
      config: { pythonPath: interpreter },
    },
    async (checkout: string, settings: ScanSettings = {}) => {
      const result = await completedScan(
        settings.outputDir!,
        "complete",
        checkout,
      );
      result.manifest.scan.artifacts.push({
        path: "report.md",
        sha256: "0".repeat(64),
        mediaType: "text/markdown",
      });
      await writeFile(
        join(settings.outputDir!, "scan-manifest.json"),
        JSON.stringify(result.manifest),
      );
      await reseal(settings.outputDir!);
      expect(
        await contract.hasSealedReport(settings.outputDir!, result.manifest),
      ).toBe(true);
      return result;
    },
  );
  await rm(parent, { recursive: true });
  await writeFile(parent, "Ancestor is now an ordinary file.\n");
  await campaign.expectReused();
});

for (const linked of [false, true]) {
  test(`final snapshot recovery fetches without maintaining linked server info=${linked}`, async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "maintenance-snapshot-source");
    for (let i = 0; i < 3; i++) {
      await writeFile(
        join(source.path, "src", "app.ts"),
        `Synthetic version ${i}.\n`,
      );
      git(source.path, "add", ".");
      commitFixture(source.path, `Synthetic revision ${i}`);
    }
    const interrupted = join(paths.root, "interrupted");
    git(paths.root, "clone", "--quiet", source.path, interrupted);
    await writeFile(
      join(source.path, "src", "later.ts"),
      "Pinned later source.\n",
    );
    await pinRecoveryTask(paths, source, "Pinned later revision", "src");
    const campaign = await completedCampaign(paths);
    const checkout = join(paths.output, "checkouts", "repo");
    await rename(interrupted, checkout);
    await rm(join(checkout, "src"), { recursive: true });
    const objects = git(checkout, "rev-list", "--objects", "HEAD").split("\n");
    for (let i = 0; i < 3; i++)
      gitText(
        [
          "-C",
          checkout,
          "pack-objects",
          join(checkout, ".git", "objects", "pack", `pack-${i}`),
        ],
        { input: objects[i]!.split(" ")[0] + "\n" },
      );
    git(checkout, "config", "gc.auto", "1");
    git(checkout, "config", "gc.autoPackLimit", "1");
    git(checkout, "config", "gc.autoDetach", "false");
    const destinations = [
      join(paths.root, "outside-info"),
      join(paths.root, "outside-objects-info"),
    ];
    if (linked) {
      for (const [i, name] of ["info", "objects/info"].entries()) {
        await mkdir(destinations[i]!);
        const target = join(checkout, ".git", name);
        await rm(target, { recursive: true });
        await symlink(destinations[i]!, target, "junction");
      }
    }
    await campaign.expectReused();
    if (linked)
      for (const destination of destinations)
        expect(await readdir(destination)).toEqual([]);
  });
}

for (const mode of ["many scopes", "early restore exit"] as const) {
  const selectedTest = mode === "early restore exit" ? testPosix : test;
  selectedTest(
    `final snapshot recovery handles ${mode} through actual Git stdin`,
    async () => {
      const name = `final snapshot recovery handles ${mode} through actual Git stdin`;
      if (runTestInSubprocess(import.meta.path, name)) return;
      const paths = await fixture();
      const source = await repository(paths.root, "stdin-snapshot-source");
      const names = Array.from(
        { length: mode === "many scopes" ? 800 : 5500 },
        (_, i) =>
          `src/file_${i}_${"b".repeat(mode === "many scopes" ? 70 : 230)}.ts`,
      );
      const blob = git(source.path, "hash-object", "-w", "src/app.ts");
      gitText(["-C", source.path, "update-index", "--index-info"], {
        input: names.map((name) => `100644 ${blob}\t${name}\n`).join(""),
      });
      commitFixture(source.path, "Tracked restoration paths");
      const revision = git(source.path, "rev-parse", "HEAD");
      await writeFile(
        paths.input,
        `id,repository,revision${mode === "many scopes" ? "" : ",scope"}\nrepo,${source.path},${revision}${mode === "many scopes" ? "" : ",src"}\n`,
      );
      const campaign =
        mode === "many scopes"
          ? await completedCampaign(
              paths,
              { scanOptionsByMode: { standard: { target: names } } },
              completedConfiguredPaths,
            )
          : await completedCampaign(paths);
      await cloneWithoutScope(paths, source);
      const previousPath = process.env["PATH"];
      const tools = join(paths.root, "synthetic-tools");
      if (process.platform !== "win32") {
        const original = await gitExecutable();
        await mkdir(tools);
        // Exercise Windows's process-argument ceiling on Unix; Windows uses its real ceiling.
        const script = `#!/usr/bin/env node\nconst {spawnSync}=require("node:child_process");const args=process.argv.slice(2);if(args.includes("ls-files")&&args.join(" ").length>32767)process.exit(72);if(${JSON.stringify(mode)}==="early restore exit"&&args.includes("restore"))process.exit(73);const result=spawnSync(${JSON.stringify(original)},args,{stdio:"inherit"});if(result.error)throw result.error;process.exit(result.status??1);\n`;
        await writeFile(join(tools, "git"), script, { mode: 0o700 });
        process.env["PATH"] = tools + delimiter + (previousPath ?? "");
      }
      try {
        if (mode === "early restore exit") {
          const reuse = await prepareNodeRecovery(paths, {}, true);
          const output = reuse();
          expect(output).toContain("Child failure returned to SDK host 73");
          expect(output).toContain("SDK host remained alive");
        } else await campaign.expectReused();
      } finally {
        if (previousPath === undefined) delete process.env["PATH"];
        else process.env["PATH"] = previousPath;
      }
    },
  );
}

for (const staged of [false, true]) {
  test(`retained edge recovery restores staged selected deletion=${staged} and preserves replacement data`, async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "staged-selected-source");
    await writeFile(
      join(source.path, "README.md"),
      "Synthetic retained readme.\n",
    );
    await pinRecoveryTask(paths, source, "Selected fixture readme");
    const campaign = await completedRetry(
      paths,
      {
        scanOptionsByMode: {
          standard: { target: ["src/app.ts", "README.md"] },
        },
      },
      completedConfiguredPaths,
    );
    const checkout = cloneRetained(paths, source, recoveryCheckout(paths));
    const expectedApp = await readFile(join(checkout, "src", "app.ts"));
    const unrelated = join(checkout, "unrelated.txt");
    if (staged) {
      await writeFile(unrelated, "Retained commit.\n");
      const onlyAtRetainedHead = join(
        checkout,
        "src",
        "only-at-retained-head.ts",
      );
      await writeFile(onlyAtRetainedHead, "Retained-only source.\n");
      git(checkout, "add", "unrelated.txt", "src/only-at-retained-head.ts");
      commitFixture(checkout, "Advance the retained checkout");
      await rm(onlyAtRetainedHead);
      await writeFile(unrelated, "Uncommitted user edit.\n");
    } else {
      const replacement = join(paths.root, "replacement.txt");
      await writeFile(
        replacement,
        "Replacement object must not enter recovery.\n",
      );
      git(
        checkout,
        "replace",
        git(checkout, "rev-parse", "HEAD:src/app.ts"),
        git(checkout, "hash-object", "-w", replacement),
      );
    }
    const originalHead = git(checkout, "rev-parse", "HEAD");
    if (staged) git(checkout, "rm", "--quiet", "src/app.ts");
    else await rm(join(checkout, "src", "app.ts"));
    git(checkout, "rm", "--quiet", "README.md");
    await writeFile(
      join(checkout, "README.md"),
      "Preserve staged replacement content.\n",
    );
    const stagedBefore = git(checkout, "diff", "--cached", "--name-only");
    await campaign.expectReused();
    expect(await readFile(join(checkout, "src", "app.ts"))).toEqual(
      expectedApp,
    );
    expect(await readFile(join(checkout, "README.md"), "utf8")).toBe(
      "Preserve staged replacement content.\n",
    );
    expect(git(checkout, "diff", "--cached", "--name-only")).toBe(stagedBefore);
    expect(git(checkout, "rev-parse", "HEAD")).toBe(originalHead);
    if (staged) {
      expect(await readFile(unrelated, "utf8")).toBe(
        "Uncommitted user edit.\n",
      );
      await expect(
        lstat(join(checkout, "src", "only-at-retained-head.ts")),
      ).rejects.toMatchObject({ code: "ENOENT" });
    }
  });
}
for (const linked of [false, true]) {
  test(`retained edge recovery avoids bundle commit-graph writes through linked info=${linked}`, async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "bundle-graph-source");
    for (let i = 0; i < 3; i++) {
      await writeFile(
        join(source.path, "src", "app.ts"),
        `Synthetic pinned version ${i}.\n`,
      );
      git(source.path, "add", ".");
      commitFixture(source.path, `Pinned fixture revision ${i}`);
    }
    const revision = git(source.path, "rev-parse", "HEAD");
    const blob = git(source.path, "rev-parse", "HEAD:src/app.ts");
    const bundle = join(paths.root, "source.bundle");
    git(source.path, "bundle", "create", bundle, "--all");
    await writeFile(
      paths.input,
      `id,repository,revision,scope\nrepo,${bundle},${revision},src\n`,
    );
    const campaign = await completedCampaign(paths);
    const checkout = await cloneWithoutScope(paths, source);
    await rm(
      join(checkout, ".git", "objects", blob.slice(0, 2), blob.slice(2)),
    );
    git(checkout, "config", "fetch.writeCommitGraph", "true");
    const outside = join(paths.root, "outside-object-info");
    await mkdir(outside, { mode: 0o700 });
    if (linked) {
      await rm(join(checkout, ".git", "objects", "info"), { recursive: true });
      await symlink(
        outside,
        join(checkout, ".git", "objects", "info"),
        "junction",
      );
    }
    await campaign.expectReused();
    expect(await readdir(outside)).toEqual([]);
  });
}
(process.platform === "win32" ? test : test.skip)(
  "retained edge recovery restores a missing Windows scope with accepted different casing",
  async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "case-scope-source");
    await writeRecoveryTask(paths, source, "SRC");
    const campaign = await completedCampaign(paths);
    await cloneWithoutScope(paths, source);
    await campaign.expectReused();
  },
);
(process.platform === "win32" ? test : test.skip)(
  "retained edge recovery rejects an unscoped interpreter repair through a Windows parent junction",
  async () => {
    const { paths, source } = await repositoryFixture(
      "unscoped-junction-source",
      "repo",
    );
    const outsideParent = join(paths.root, "outside-recovery-parent");
    const outsideCheckout = join(outsideParent, "attempt-2");
    const config = { pythonPath: join(outsideCheckout, "missing-python.exe") };
    await runMultiscan(
      options(paths, client(rejecting("Interrupted")), {
        maxAttempts: 1,
        config,
      }),
    );
    await mkdir(outsideParent, { mode: 0o700 });
    git(paths.root, "clone", "--quiet", source.path, outsideCheckout);
    const campaign = await completedCampaign(
      paths,
      {
        recoverScan: async () => undefined,
        config,
      },
      async (_checkout: string, settings: ScanSettings = {}) =>
        completedScan(settings.outputDir!, "complete", outsideCheckout),
    );
    await rename(outsideCheckout, join(outsideParent, "retained-attempt"));
    const lexicalParent = join(paths.output, "recovery-checkouts", "repo");
    await rm(lexicalParent, { recursive: true, force: true });
    await symlink(outsideParent, lexicalParent, "junction");
    await campaign.expectRejected();
    await expect(lstat(outsideCheckout)).rejects.toMatchObject({
      code: "ENOENT",
    });
  },
);

for (const configured of [false, true]) {
  test(`retained spelling recovery keeps a bare PATH interpreter configured=${configured}`, async () => {
    const { paths, source } = await repositoryFixture(
      "bare-interpreter-source",
      "repo",
    );
    const runs = mock(completeRun);
    const python = basename(PYTHON);
    const initial = await runMultiscan(
      options(paths, client(runs), {
        config: configured ? { pythonPath: python } : {},
      }),
    );
    const receipt = (await results(initial.resultsPath)).find(
      (row) => row["status"] === "completed",
    )!;
    const output = receipt["outputDir"] as string;
    await appendFile(
      join(output, "report.md"),
      "Refresh this synthetic report.\n",
    );
    const checkout = cloneRetained(paths, source);
    await rm(join(checkout, ".git"), { recursive: true });
    await rm(source.path, { recursive: true });
    const code = `import {runMultiscan} from ${JSON.stringify(join(dirname(import.meta.path), "..", "src", "multiscan.ts"))};
      const options=${JSON.stringify({ inputPath: paths.input, outputDir: paths.output, workers: 1, mode: "standard", maxAttempts: 2, config: configured ? { pythonPath: python } : {} })};
      options.createSecurity=()=>({run:async()=>{throw new Error("Completed receipt must be reused");},close:async()=>{}});
      options.recoverScan=async()=>undefined;
      console.log(JSON.stringify(await runMultiscan(options)));`;
    const summary = JSON.parse(
      execFileSync(process.execPath, ["-e", code], {
        cwd: checkout,
        encoding: "utf8",
        env: {
          ...process.env,
          CODEX_SECURITY_STATE_DIR: join(paths.root, "state"),
          PATH: dirname(PYTHON) + delimiter + (process.env["PATH"] ?? ""),
          PYTHON: configured ? undefined : python,
        },
      }),
    );
    expect(summary).toMatchObject({ completed: 1, skipped: 1 });
    expect(runs).toHaveBeenCalledTimes(1);
    expect(
      await lstat(join(checkout, ".git")).catch(() => undefined),
    ).toBeUndefined();
  });
}

for (const nested of [false, true]) {
  const name = `retained spelling recovery preserves accepted alias casing nested=${nested}`;
  test(name, async () => {
    if (process.platform === "win32") {
      const count = Number(process.env["GIT_CONFIG_COUNT"] ?? "0");
      if (
        runTestInSubprocess(import.meta.path, name, {
          ...process.env,
          GIT_CONFIG_COUNT: String(count + 1),
          [`GIT_CONFIG_KEY_${count}`]: "core.symlinks",
          [`GIT_CONFIG_VALUE_${count}`]: "true",
        })
      )
        return;
    }
    const paths = await fixture();
    const source = await repository(paths.root, "case-alias-source");
    await symlink("src", join(source.path, "alias"), "dir");
    git(source.path, "add", ".");
    commitFixture(source.path, "Tracked scope alias");
    const revision = git(source.path, "rev-parse", "HEAD");
    const caseInsensitive = await realpath(join(source.path, "ALIAS")).then(
      () => true,
      () => false,
    );
    const requested =
      (caseInsensitive ? "ALIAS" : "alias") + (nested ? "/APP.TS" : "");
    const scope = !caseInsensitive && nested ? "alias/app.ts" : requested;
    await writeRecoveryTask(paths, source, scope, revision);
    const campaign = await completedRetry(paths);
    expect((await results(campaign.resultsPath)).at(-1)).toMatchObject({
      status: "completed",
      attempt: 2,
    });
    const checkout = recoveryCheckout(paths);
    git(
      paths.root,
      "clone",
      "--quiet",
      "-c",
      "core.symlinks=true",
      source.path,
      checkout,
    );
    const aliasFile = join(checkout, "alias", "app.ts");
    const originalBytes = await readFile(aliasFile);
    await unlink(join(checkout, "alias"));
    await rm(join(checkout, "src"), { recursive: true });
    await writeFile(
      join(checkout, "retained.txt"),
      "Keep unrelated recovery bytes.\n",
    );
    await campaign.expectReused();
    expect(await readFile(aliasFile)).toEqual(originalBytes);
    expect(await readFile(join(checkout, "retained.txt"), "utf8")).toBe(
      "Keep unrelated recovery bytes.\n",
    );
  });
}

test("retained spelling recovery restores a tracked interpreter selection", async () => {
  const count = Number(process.env["GIT_CONFIG_COUNT"] ?? "0");
  if (
    runTestInSubprocess(
      fileURLToPath(import.meta.url),
      "retained spelling recovery restores a tracked interpreter selection",
      {
        ...process.env,
        GIT_CONFIG_COUNT: String(count + 1),
        [`GIT_CONFIG_KEY_${count}`]: "core.symlinks",
        [`GIT_CONFIG_VALUE_${count}`]: "true",
      },
    )
  )
    return;
  const paths = await fixture();
  const source = await repository(paths.root, "extensionless-python-source");
  const interpreterPath =
    process.platform === "win32" ? "python.exe" : join("tools", "python.exe");
  if (process.platform !== "win32") {
    await mkdir(join(source.path, "tools", "child"), { recursive: true });
    await writeFile(join(source.path, "tools", "child", "marker"), "");
    await symlink("tools/child", join(source.path, "jump"));
  }
  await symlink(await realpath(PYTHON), join(source.path, interpreterPath));
  await pinRecoveryTask(paths, source, "Tracked interpreter link");
  const checkout = recoveryCheckout(paths);
  const alias =
    process.platform === "win32"
      ? join(checkout, "python")
      : `${checkout}/jump/../python.exe`;
  await runMultiscan(
    options(paths, client(rejecting("Interrupted")), {
      maxAttempts: 1,
      config: { pythonPath: alias },
    }),
  );
  const campaign = await completedCampaign(
    paths,
    {
      config: { pythonPath: alias },
      recoverScan: async () => undefined,
    },
    async (root: string, settings: ScanSettings = {}) => {
      expect(root).toBe(checkout);
      const selected = await runtime.resolvePluginPythonCommand({
        configuredPath: alias,
        protectedRoot: root,
        environment: runtime.pluginHelperEnvironment(process.env),
      });
      expect(await realpath(selected.executable)).toBe(await realpath(PYTHON));
      return completedScan(settings.outputDir!, "complete", root);
    },
  );
  expect(await results(campaign.resultsPath)).toEqual(
    expect.arrayContaining([expect.objectContaining({ status: "completed" })]),
  );
  const receipt = (await results(campaign.resultsPath)).find(
    (row) => row["status"] === "completed",
  )!;
  expect(receipt["attempt"]).toBe(2);
  git(
    paths.root,
    "clone",
    "--quiet",
    "-c",
    "core.symlinks=true",
    source.path,
    checkout,
  );
  const marker = join(checkout, "retained.txt");
  await writeFile(marker, "Keep this retained checkout.\n");
  const originalMarker = await lstat(marker);
  await appendFile(
    join(receipt["outputDir"] as string, "report.md"),
    "Refresh this synthetic report.\n",
  );

  if (process.platform !== "win32") await rm(join(checkout, "jump"));
  await rm(join(checkout, interpreterPath));
  await campaign.expectReused();
  expect(await realpath(join(checkout, interpreterPath))).toBe(
    await realpath(PYTHON),
  );
  expect(await readFile(marker, "utf8")).toBe("Keep this retained checkout.\n");
  const retainedMarker = await lstat(marker);
  expect([retainedMarker.dev, retainedMarker.ino]).toEqual([
    originalMarker.dev,
    originalMarker.ino,
  ]);
});

for (const tracked of [false, true]) {
  for (const allMetadata of [false, true]) {
    test(`retained ignored data keeps unrelated bytes with removed metadata tracked=${tracked} all=${allMetadata}`, async () => {
      const paths = await fixture();
      const source = await repository(paths.root, "ignored-retained-source");
      if (tracked) {
        await writeFile(
          join(source.path, "notes.log"),
          "Pinned synthetic note.\n",
        );
        git(source.path, "add", ".");
        commitFixture(source.path, "Pinned synthetic note");
      }
      const revision = git(source.path, "rev-parse", "HEAD");
      await writeRecoveryTask(paths, source, "src", revision);
      const campaign = await completedRetry(paths);

      const checkout = recoveryCheckout(paths);
      await rm(checkout, { recursive: true, force: true });
      git(paths.root, "clone", "--quiet", source.path, checkout);
      const expectedApp = await readFile(join(checkout, "src", "app.ts"));
      await rm(join(checkout, "src"), { recursive: true });
      const retained = "Keep unrelated retained note bytes.\n";
      await writeFile(join(checkout, "notes.log"), retained);
      await appendFile(
        join(checkout, ".git", "info", "exclude"),
        "notes.log\n",
      );
      await rm(
        allMetadata ? join(checkout, ".git") : join(checkout, ".git", "index"),
        { recursive: true },
      );
      if (!allMetadata) await rm(source.path, { recursive: true });
      await campaign.expectReused();
      expect(await readFile(join(checkout, "notes.log"), "utf8")).toBe(
        retained,
      );
      expect(await readFile(join(checkout, "src", "app.ts"))).toEqual(
        expectedApp,
      );
      if (tracked) {
        expect(git(checkout, "show", ":notes.log")).toBe(
          "Pinned synthetic note.",
        );
        expect(git(checkout, "diff", "--name-only")).toContain("notes.log");
      }
    });
  }
}

for (const missingCode of ["native", "ENOENT"]) {
  for (const obstructed of [false, true]) {
    test(`retained requested-file recovery preserves a regular-file ancestor=${obstructed} missing-code=${missingCode}`, async () => {
      const { paths, source } = await repositoryFixture(
        "retained-ancestor-source",
        "repo",
      );
      const selected = { standard: { target: ["src/app.ts"] } };
      const campaign = await completedRetry(
        paths,
        { scanOptionsByMode: selected },
        completedConfiguredPaths,
      );
      const checkout = cloneRetained(paths, source, recoveryCheckout(paths));
      const expectedApp = await readFile(join(checkout, "src", "app.ts"));
      await rm(join(checkout, "src"), { recursive: true });
      if (obstructed)
        await writeFile(
          join(checkout, "src"),
          "Preserve retained ancestor contents.\n",
        );
      const originalLstat = filesystem.lstat;
      const inspect =
        missingCode === "ENOENT"
          ? spyOn(filesystem, "lstat").mockImplementation((async (
              ...args: Parameters<typeof filesystem.lstat>
            ) => {
              try {
                return await originalLstat(...args);
              } catch (error) {
                if (
                  String(args[0]) === join(checkout, "src", "app.ts") &&
                  (error as NodeJS.ErrnoException).code === "ENOTDIR"
                )
                  (error as NodeJS.ErrnoException).code = "ENOENT";
                throw error;
              }
            }) as typeof filesystem.lstat)
          : undefined;
      try {
        if (obstructed) await campaign.expectRejected(Error);
        else await campaign.expectReused();
      } finally {
        inspect?.mockRestore();
      }
      if (obstructed) {
        expect(await readFile(join(checkout, "src"), "utf8")).toBe(
          "Preserve retained ancestor contents.\n",
        );
      } else {
        expect(await readFile(join(checkout, "src", "app.ts"))).toEqual(
          expectedApp,
        );
      }
    });
  }
}

for (const { parentThroughLink, missing, configured = false } of [
  { parentThroughLink: false, missing: "alias" },
  { parentThroughLink: true, missing: "alias" },
  { parentThroughLink: true, missing: "jump" },
  { parentThroughLink: true, missing: "both" },
  { parentThroughLink: false, missing: "nested" },
  { parentThroughLink: true, missing: "nested" },
  { parentThroughLink: true, missing: "file", configured: true },
  { parentThroughLink: true, missing: "jump", configured: true },
  { parentThroughLink: true, missing: "replaced jump", configured: true },
  { parentThroughLink: true, missing: "repeated self", configured: true },
]) {
  testPosix(
    `retained requested-file recovery follows physical ${configured ? "configured target" : "alias"} parent=${parentThroughLink} missing=${missing}`,
    async () => {
      const paths = await fixture();
      const source = await repository(
        paths.root,
        "retained-physical-alias-source",
      );
      await mkdir(join(source.path, "nested", "deep"), { recursive: true });
      await mkdir(join(source.path, "nested", "src"));
      await writeFile(
        join(source.path, "nested", "deep", "keep.ts"),
        "export const keep = true;\n",
      );
      await writeFile(
        join(source.path, "nested", "src", "app.ts"),
        "export const nested = true;\n",
      );
      await symlink("nested/deep", join(source.path, "jump"), "dir");
      await symlink(
        parentThroughLink ? "jump/../src" : "nested/src",
        join(source.path, "alias"),
        "dir",
      );
      const repeated = missing === "repeated self";
      if (repeated)
        await symlink(".", join(source.path, "nested", "deep", "self"), "dir");
      if (configured && missing === "jump") {
        // The lexical src is itself a tracked link to a different tree.
        await rename(join(source.path, "src"), join(source.path, "decoy"));
        await symlink("decoy", join(source.path, "src"), "dir");
      }
      git(source.path, "add", ".");
      commitFixture(source.path, "Physical scope alias fixture");
      source.revision = git(source.path, "rev-parse", "HEAD");
      const target = repeated
        ? "jump/self/self/../src/app.ts"
        : "jump/../src/app.ts";
      await writeRecoveryTask(
        paths,
        source,
        configured ? undefined : "alias/app.ts",
      );
      const overrides = {
        config: { pythonPath: PYTHON },
        ...(configured && {
          scanOptionsByMode: { standard: { target: [target] } },
        }),
      };
      const campaign = await completedRetry(
        paths,
        overrides,
        configured ? completedConfiguredPaths : undefined,
      );
      const ledger = await readFile(campaign.resultsPath);
      const checkout = cloneRetained(paths, source, recoveryCheckout(paths));
      if (!configured && missing !== "jump") await rm(join(checkout, "alias"));
      if (repeated) await rm(join(checkout, "nested", "deep", "self"));
      else if (missing !== "alias" && missing !== "file")
        await rm(join(checkout, "jump"));
      const obstructed = missing === "replaced jump";
      const obstruction = "Preserve this regular file.\n";
      if (obstructed) await writeFile(join(checkout, "jump"), obstruction);
      if (configured) await rm(join(checkout, "src", "app.ts"));
      if (missing === "nested")
        await rm(join(checkout, "nested"), { recursive: true });
      else await rm(join(checkout, "nested", "src", "app.ts"));
      await writeFile(
        join(checkout, "retained.txt"),
        "Preserve retained recovery data.\n",
      );
      const reuse = await prepareNodeRecovery(paths, overrides);
      if (obstructed) {
        expect(reuse).toThrow(/ENOTDIR/);
        expect(await readFile(join(checkout, "jump"), "utf8")).toBe(
          obstruction,
        );
        await expect(
          lstat(join(checkout, "nested", "src", "app.ts")),
        ).rejects.toMatchObject({
          code: "ENOENT",
        });
      } else {
        expect(JSON.parse(reuse())).toMatchObject({ completed: 1, skipped: 1 });
        expect(
          await readFile(
            `${checkout}/${configured ? target : "alias/app.ts"}`,
            "utf8",
          ),
        ).toBe("export const nested = true;\n");
      }
      const decoy = join(checkout, "src", "app.ts");
      if (configured)
        await expect(lstat(decoy)).rejects.toMatchObject({ code: "ENOENT" });
      else
        expect(await readFile(decoy)).toEqual(
          await readFile(join(source.path, "src", "app.ts")),
        );
      expect(await readFile(join(checkout, "retained.txt"), "utf8")).toBe(
        "Preserve retained recovery data.\n",
      );
      expect(await readFile(campaign.resultsPath)).toEqual(ledger);
      if (missing === "nested")
        expect(
          await lstat(join(checkout, "nested", "deep", "keep.ts")).catch(
            () => undefined,
          ),
        ).toBeUndefined();
      expect(campaign.runs).toHaveBeenCalledTimes(1);
    },
  );
}

for (const linked of [false, true]) {
  testPosix(
    `retained requested-file recovery preserves directory-link ancestor=${linked}`,
    async () => {
      const paths = await fixture();
      const source = await repository(paths.root, "retained-directory-source");
      await mkdir(join(source.path, "src", "nested", "inside"), {
        recursive: true,
      });
      await writeFile(
        join(source.path, "src", "nested", "inside", "keep.ts"),
        "export const keep = true;\n",
      );
      git(source.path, "add", ".");
      commitFixture(source.path, "Nested retained source");
      source.revision = git(source.path, "rev-parse", "HEAD");
      await writeRecoveryTask(paths, source);
      const selected = { standard: { target: ["src", "src/app.ts"] } };
      const campaign = await completedRetry(
        paths,
        { scanOptionsByMode: selected },
        completedConfiguredPaths,
      );
      const checkout = cloneRetained(paths, source, recoveryCheckout(paths));
      await rm(join(checkout, "src", "app.ts"));
      await rm(join(checkout, "src", "nested", "inside", "keep.ts"));
      const nested = join(checkout, "src", "nested");
      const destination = join(checkout, "retained-directory");
      if (linked) {
        await rm(nested, { recursive: true });
        await mkdir(join(destination, "inside"), { recursive: true });
        await writeFile(
          join(destination, "inside", "retained.txt"),
          "Preserve directory-link data.\n",
        );
        await symlink("../retained-directory", nested, "dir");
      }
      await campaign.expectReused();
      expect(await readFile(join(checkout, "src", "app.ts"))).toEqual(
        await readFile(join(source.path, "src", "app.ts")),
      );
      if (linked) {
        expect((await lstat(nested)).isSymbolicLink()).toBe(true);
        expect(
          await readFile(join(destination, "inside", "retained.txt"), "utf8"),
        ).toBe("Preserve directory-link data.\n");
        await expect(
          lstat(join(destination, "inside", "keep.ts")),
        ).rejects.toMatchObject({ code: "ENOENT" });
      } else {
        expect(await readFile(join(nested, "inside", "keep.ts"))).toEqual(
          await readFile(
            join(source.path, "src", "nested", "inside", "keep.ts"),
          ),
        );
      }
    },
  );
}

for (const imported of [false, true]) {
  testPosix(
    `retained recovery preserves selected Git across repository import=${imported}`,
    async () => {
      const name = `retained recovery preserves selected Git across repository import=${imported}`;
      if (runTestInSubprocess(import.meta.path, name)) return;
      const paths = await fixture();
      const source = await repository(paths.root, "selected-git-source");
      const original = await gitExecutable();
      const marker = join(paths.root, "selected-git-marker.txt");
      const script = `#!${process.execPath}\nconst {appendFileSync}=require("node:fs");const {spawnSync}=require("node:child_process");appendFileSync(${JSON.stringify(marker)},"git invoked\\n");const result=spawnSync(${JSON.stringify(original)},process.argv.slice(2),{stdio:"inherit"});if(result.error)throw result.error;process.exit(result.status??1);\n`;
      if (imported) {
        await mkdir(join(source.path, "bin"));
        await writeFile(join(source.path, "bin", "git"), script, {
          mode: 0o700,
        });
        git(source.path, "add", ".");
        commitFixture(source.path, "Synthetic imported tool");
      }
      const revision = git(source.path, "rev-parse", "HEAD");
      await writeRecoveryTask(paths, source, "src", revision);
      await interruptCampaign(paths);
      const checkout = recoveryCheckout(paths);
      const tools = imported
        ? join(checkout, "bin")
        : join(paths.root, "user-tools");
      if (!imported) {
        await mkdir(tools);
        await writeFile(join(tools, "git"), script, { mode: 0o700 });
      }
      const previousPath = process.env["PATH"];
      process.env["PATH"] = `${tools}${delimiter}${previousPath ?? ""}`;
      try {
        const campaign = await completedCampaign(paths, {
          recoverScan: async () => undefined,
        });
        execFileSync(original, ["clone", "--quiet", source.path, checkout]);
        await rm(marker, { force: true });
        await rm(join(checkout, "src"), { recursive: true });
        await campaign.expectReused();
        const invoked = await readFile(marker, "utf8").catch(
          (error: NodeJS.ErrnoException) => {
            if (error.code === "ENOENT") return "";
            throw error;
          },
        );
        expect(invoked.length > 0).toBe(!imported);
        expect(
          await readFile(join(checkout, "src", "app.ts"), "utf8"),
        ).toContain("selected-git-source");
      } finally {
        if (previousPath === undefined) delete process.env["PATH"];
        else process.env["PATH"] = previousPath;
      }
    },
  );
}

for (const [kind, prefix, ignoreCase, readOnlyRoot] of [
  ["directory", "", false, false],
  ["link", "", false, false],
  ["directory", "\u0130".repeat(90), true, false],
  ["directory", "", false, true],
] as const) {
  const runTest = readOnlyRoot
    ? test.skipIf(process.platform === "win32" || process.getuid?.() === 0)
    : kind === "link"
      ? testPosix
      : test;
  runTest(
    `retained selected restoration respects filesystem Unicode aliases for a ${kind}${ignoreCase ? " with case folding" : ""}${readOnlyRoot ? " under a read-only root" : ""}`,
    async () => {
      const paths = await fixture();
      const source = await repository(paths.root, "unicode-scope-source");
      const composed = `${prefix}caf\u00e9`;
      const requested = `${prefix}cafe\u0301`;
      await mkdir(join(source.path, "other"));
      await writeFile(
        join(source.path, "other", "app.ts"),
        "export const other = true;\n",
      );
      if (kind === "link") {
        await symlink("src", join(source.path, composed), "dir");
      } else {
        await cp(join(source.path, "src"), join(source.path, composed), {
          recursive: true,
        });
      }
      const first = await lstat(join(source.path, composed));
      const second = await lstat(join(source.path, requested)).catch(
        (error: NodeJS.ErrnoException) => {
          if (error.code === "ENOENT") return undefined;
          throw error;
        },
      );
      const equivalent = second?.dev === first.dev && second?.ino === first.ino;
      if (!equivalent) {
        if (kind === "link") {
          await symlink("other", join(source.path, requested), "dir");
        } else {
          await cp(join(source.path, "other"), join(source.path, requested), {
            recursive: true,
          });
        }
      }
      await pinRecoveryTask(
        paths,
        source,
        "Track Unicode scope aliases",
        `${requested}/app.ts`,
      );
      const campaign = await completedCampaign(paths);
      const checkout = cloneRetained(paths, source);
      if (ignoreCase) git(checkout, "config", "core.ignorecase", "true");
      const expected = await readFile(join(checkout, requested, "app.ts"));
      for (const name of [composed, requested]) {
        await rm(
          readOnlyRoot ? join(checkout, name, "app.ts") : join(checkout, name),
          { recursive: true, force: true },
        );
      }
      if (kind === "link") {
        await rm(join(checkout, "src"), { recursive: true });
        await rm(join(checkout, "other"), { recursive: true });
      }

      if (readOnlyRoot) await chmod(checkout, 0o555);
      try {
        await campaign.expectReused();
      } finally {
        if (readOnlyRoot) await chmod(checkout, 0o755);
      }

      expect(await readFile(join(checkout, requested, "app.ts"))).toEqual(
        expected,
      );
      if (!equivalent) {
        await expect(
          lstat(
            readOnlyRoot
              ? join(checkout, composed, "app.ts")
              : join(checkout, composed),
          ),
        ).rejects.toMatchObject({
          code: "ENOENT",
        });
      }
      if (kind === "link") {
        await expect(
          lstat(join(checkout, equivalent ? "other" : "src", "app.ts")),
        ).rejects.toMatchObject({ code: "ENOENT" });
      }
    },
  );
}

for (const ignoreCase of [false, true]) {
  test(`retained selected restoration respects explicit core.ignorecase=${ignoreCase}`, async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "case-sensitive-source");
    git(source.path, "mv", "src", "selected-case");
    git(source.path, "mv", "selected-case", "SRC");
    await writeFile(
      join(paths.root, "other.ts"),
      "Keep unrelated case-distinct path absent.\n",
    );
    const blob = git(
      source.path,
      "hash-object",
      "-w",
      join(paths.root, "other.ts"),
    );
    git(
      source.path,
      "update-index",
      "--add",
      "--cacheinfo",
      `100644,${blob},src/other.ts`,
    );
    commitFixture(source.path, "Synthetic case-distinct path");
    const revision = git(source.path, "rev-parse", "HEAD");
    await writeRecoveryTask(paths, source, "SRC", revision);
    const campaign = await completedRetry(paths);

    expect(await results(campaign.resultsPath)).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ status: "completed", resolvedScope: "SRC" }),
      ]),
    );
    const checkout = cloneRetained(paths, source, recoveryCheckout(paths));
    git(checkout, "config", "core.ignorecase", String(ignoreCase));
    await rm(join(checkout, "src"), { recursive: true, force: true });
    await rm(join(checkout, "SRC"), { recursive: true, force: true });
    await campaign.expectReused();
    expect(await readFile(join(checkout, "SRC", "app.ts"), "utf8")).toContain(
      "case-sensitive-source",
    );
    expect(
      await lstat(join(checkout, "src", "other.ts"))
        .then(() => true)
        .catch((error: NodeJS.ErrnoException) => {
          if (error.code === "ENOENT") return false;
          throw error;
        }),
    ).toBe(ignoreCase);
  });
}

for (const scenario of [
  "policy-edited",
  "foreign-scan",
  "registered-scan",
  "foreign-scan-ordinary",
  "registered-scan-ordinary",
] as const)
  test(`missing report uses registered campaign and severity ${scenario}`, async () => {
    const { paths, source } = await repositoryFixture(
      `report-${scenario}`,
      "repo",
    );
    const environment = {
      ...process.env,
      CODEX_SECURITY_STATE_DIR: join(paths.root, "state"),
    };
    const python = await runtime.resolvePluginPython({ environment });
    const call = workbenchCommand(python, () => environment);
    const writeActualScan = (checkout: string, scan: ScanSettings = {}) =>
      registeredCampaignResult(environment, {}, checkout, scan, "findings");
    const initial = client(writeActualScan);
    const configured = options(paths, initial, {
      maxAttempts: 1,
      scanPrompt: "Requested campaign instructions.",
      scanOptionsByMode: { standard: { failureSeverity: "high" } },
    });
    const first = await runMultiscan(configured);
    expect(first.failed).toBe(0);
    expect(first.policyFailed).toBe(true);
    const [receipt] = await results(first.resultsPath);
    expect(receipt!["policyFailed"]).toBe(true);
    const scanDir = String(receipt!["outputDir"]);
    if (scenario.startsWith("foreign-scan")) {
      const checkout = join(paths.root, "replacement-checkout");
      git(paths.root, "clone", "-q", source.path, checkout);
      const replacement = join(paths.root, "replacement-scan");
      await writeActualScan(checkout, {
        outputDir: replacement,
        mode: "standard",
        scanPrompt: "Different supplied instructions.",
      });
      await rm(scanDir, { recursive: true });
      await cp(replacement, scanDir, { recursive: true });
      await chmod(scanDir, 0o700);
    }
    if (scenario === "policy-edited") {
      receipt!["policyFailed"] = false;
      await writeFile(first.resultsPath, JSON.stringify(receipt) + "\n");
    }
    await rm(join(scanDir, "report.md"));
    const recoverScan = async (path: string) => {
      const history = await call(["list-scans", "--scan-root", path]);
      const scan = (
        history["scans"] as Array<{ scanId: string; scanDir: string }>
      ).find((row) => row.scanDir === path);
      if (!scan) return undefined;
      const saved = await loadContract(path, {
        pluginRoot: PLUGIN_ROOT,
        expectedScanId: scan.scanId,
      });
      return { manifest: saved.manifest, findings: saved.findings, cost: null };
    };
    const resumed = () =>
      runMultiscan({
        ...configured,
        createSecurity: () =>
          client(throwing("Unexpected replacement analysis")),
        ...(scenario.endsWith("-ordinary") ? {} : { recoverScan }),
      });
    if (scenario === "foreign-scan")
      await expect(resumed()).rejects.toThrow(
        /Scan artifacts do not match selected scan/,
      );
    else if (scenario === "foreign-scan-ordinary")
      expect(await resumed()).toMatchObject({
        completed: 0,
        skipped: 0,
        failed: 1,
      });
    else {
      const value = await resumed();
      expect(value).toMatchObject({
        completed: 1,
        skipped: 1,
        failed: 0,
        policyFailed: true,
      });
      if (scenario === "policy-edited")
        expect(await resumed()).toMatchObject({
          completed: 1,
          skipped: 1,
          failed: 0,
          policyFailed: true,
        });
    }
  });

test.each([
  "missing-cache-write",
  "valid",
  "absent",
  "invalid-authority",
] as const)(
  "validates receipt authority independently of optional cost metadata %s",
  async (variation) => {
    const { paths } = await repositoryFixture("optional-receipt-cost");
    const cost = {
      model: "gpt-5.6-sol",
      inputTokens: 20,
      cachedInputTokens: 0,
      cacheWriteInputTokens: 0,
      outputTokens: 5,
      estimatedUsd: 0.01,
    };
    let scans = 0;
    const security = client(async (_target, settings = {}) => {
      scans += 1;
      return Object.assign(await completedScan(settings.outputDir!), { cost });
    });
    const first = await runMultiscan(options(paths, security));
    const [receipt] = await results(first.resultsPath);
    if (variation === "missing-cache-write") {
      delete (receipt!["cost"] as Record<string, unknown>)[
        "cacheWriteInputTokens"
      ];
    } else if (variation === "absent") {
      delete receipt!["cost"];
    } else if (variation === "invalid-authority") {
      receipt!["status"] = "unsupported";
    }
    const bytes = JSON.stringify(receipt) + "\n";
    await writeFile(first.resultsPath, bytes);
    if (variation === "invalid-authority") {
      await expect(runMultiscan(options(paths, security))).rejects.toThrow(
        "receipt status",
      );
    } else {
      expect(await runMultiscan(options(paths, security))).toMatchObject({
        completed: 1,
        failed: 0,
        skipped: 1,
      });
      expect(scans).toBe(1);
      expect(await readFile(first.resultsPath, "utf8")).toBe(bytes);
    }
  },
);

for (const retainedConfiguration of [false, true]) {
  const name = `retained Git recovery respects a disabled symlink checkout retained=${retainedConfiguration}`;
  test(name, async () => {
    const count = Number(process.env["GIT_CONFIG_COUNT"] ?? "0");
    if (
      runTestInSubprocess(import.meta.path, name, {
        ...process.env,
        GIT_CONFIG_COUNT: String(count + 1),
        [`GIT_CONFIG_KEY_${count}`]: "core.symlinks",
        [`GIT_CONFIG_VALUE_${count}`]: "false",
      })
    )
      return;
    const paths = await fixture();
    const source = await repository(paths.root, "plain-link-source");
    await writeFile(join(source.path, "alias"), "src");
    const blob = git(source.path, "hash-object", "-w", "alias");
    git(
      source.path,
      "update-index",
      "--add",
      "--cacheinfo",
      "120000",
      blob,
      "alias",
    );
    commitFixture(source.path, "Pinned link represented as a file");
    await writeRecoveryTask(
      paths,
      source,
      "alias",
      git(source.path, "rev-parse", "HEAD"),
    );
    const campaign = await completedCampaign(paths);
    const checkout = cloneRetained(paths, source);
    expect((await lstat(join(checkout, "alias"))).isFile()).toBe(true);
    if (retainedConfiguration) git(checkout, "config", "core.symlinks", "true");
    await rm(join(checkout, "alias"));
    await rm(join(checkout, "src"), { recursive: true });
    await campaign.expectReused();
    expect(await readFile(join(checkout, "alias"), "utf8")).toBe("src");
    expect((await lstat(join(checkout, "alias"))).isFile()).toBe(true);
    await expect(lstat(join(checkout, "src"))).rejects.toMatchObject({
      code: "ENOENT",
    });
  });
}

for (const shallow of [false, true]) {
  test(`retained Git recovery preserves fetched history shallow=${shallow}`, async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "retained-history-source");
    for (let revision = 0; revision < 2; revision++) {
      await writeFile(
        join(source.path, "history.txt"),
        `Synthetic revision ${revision}.\n`,
      );
      git(source.path, "add", ".");
      commitFixture(source.path, "Synthetic retained history");
    }
    await writeRecoveryTask(
      paths,
      source,
      "src",
      git(source.path, "rev-parse", "HEAD"),
    );
    const campaign = await completedCampaign(paths);
    const checkout = await cloneWithoutScope(paths, source);
    const shallowPath = join(checkout, ".git", "shallow");
    if (shallow)
      await writeFile(shallowPath, git(checkout, "rev-parse", "HEAD^") + "\n");
    const boundary = shallow ? await readFile(shallowPath) : undefined;
    const history = git(checkout, "rev-list", "HEAD");
    expect(history.split("\n")).toHaveLength(shallow ? 2 : 3);
    const blob = git(checkout, "rev-parse", "HEAD:src/app.ts");
    await rm(
      join(checkout, ".git", "objects", blob.slice(0, 2), blob.slice(2)),
    );
    await campaign.expectReused();
    expect(git(checkout, "rev-list", "HEAD")).toBe(history);
    expect(git(checkout, "rev-parse", "--is-shallow-repository")).toBe(
      String(shallow),
    );
    if (shallow) expect(await readFile(shallowPath)).toEqual(boundary!);
    else
      await expect(lstat(shallowPath)).rejects.toMatchObject({
        code: "ENOENT",
      });
  });
}

for (const missingHead of [false, true]) {
  test(`retained Git recovery fetches a new revision from a shallow source missingHead=${missingHead}`, async () => {
    const paths = await fixture();
    const source = await repository(paths.root, "shallow-history-source");
    await writeFile(join(source.path, "history.txt"), "Retained history.\n");
    git(source.path, "add", ".");
    commitFixture(source.path, "Retained full history");
    const retained = join(paths.root, "retained-checkout");
    git(paths.root, "clone", "--quiet", source.path, retained);
    const originalHead = git(retained, "rev-parse", "HEAD");
    const originalHistory = git(retained, "rev-list", "HEAD");
    expect(originalHistory.split("\n")).toHaveLength(2);
    await writeFile(
      join(source.path, "src", "later.ts"),
      "New pinned content.\n",
    );
    const revision = await pinRecoveryTask(
      paths,
      source,
      "New pinned revision",
      "src",
    );
    const expectedCheckout = cloneRetained(
      paths,
      source,
      join(paths.root, "expected-checkout"),
    );
    const expected = await readFile(join(expectedCheckout, "src", "later.ts"));
    await writeFile(join(source.path, ".git", "shallow"), originalHead + "\n");
    const campaign = await completedCampaign(paths);
    const checkout = join(paths.output, "checkouts", "repo");
    await rename(retained, checkout);
    await rm(join(checkout, "src"), { recursive: true });
    if (missingHead) await rm(join(checkout, ".git", "HEAD"));
    await campaign.expectReused();
    expect(await readFile(join(checkout, "src", "later.ts"))).toEqual(expected);
    expect(git(checkout, "rev-parse", "HEAD")).toBe(
      missingHead ? revision : originalHead,
    );
    if (!missingHead) {
      expect(git(checkout, "rev-list", "HEAD")).toBe(originalHistory);
      expect(git(checkout, "rev-parse", "--is-shallow-repository")).toBe(
        "false",
      );
    } else {
      expect(git(checkout, "rev-list", "HEAD").split("\n")).toContain(
        originalHead,
      );
    }
  });
}

for (const head of ["retained", "missing", "failure", "canceled"] as const) {
  const name = `retained Git recovery keeps conditional host credentials for fetch head=${head}`;
  testPosix(name, async () => {
    if (runTestInSubprocess(import.meta.path, name)) return;
    const paths = await fixture();
    const source = await repository(
      paths.root,
      "conditional-credentials-source",
    );
    await writeRecoveryTask(paths, source, "src");
    const checkout = join(paths.output, "checkouts", "repo");
    const globalConfig = join(paths.root, "host.gitconfig");
    const includedConfig = join(paths.root, "included.gitconfig");
    git(
      paths.root,
      "config",
      "--file",
      globalConfig,
      `includeIf.gitdir:${join(checkout, ".git")}.path`,
      includedConfig,
    );
    git(
      paths.root,
      "config",
      "--file",
      includedConfig,
      "credential.helper",
      "!f() { printf 'username=fixture\\npassword=fixture\\n'; }; f",
    );
    const original = await gitExecutable();
    const fetchMode = join(paths.root, "repair-fetch-mode");
    const controller = new AbortController();
    const cancel = () =>
      controller.abort(new Error("Synthetic retained fetch cancellation"));
    process.on("SIGUSR2", cancel);
    const tools = join(paths.root, "synthetic-tools");
    await mkdir(tools);
    await writeFile(
      join(tools, "git"),
      `#!/usr/bin/env node
const { spawnSync } = require("node:child_process");
const { existsSync, readFileSync } = require("node:fs");
const fetchMode = ${JSON.stringify(fetchMode)};
let cancel = false;
const git = ${JSON.stringify(original)};
const args = process.argv.slice(2);
const fetch = args.indexOf("fetch");
if (fetch !== -1) {
  const credential = spawnSync(git, [...args.slice(0, fetch), "credential", "fill"], {
    input: "protocol=https\\nhost=example.invalid\\n\\n", encoding: "utf8",
  });
  if (credential.error) throw credential.error;
  if (credential.status !== 0) {
    process.stderr.write(credential.stderr);
    process.exit(credential.status ?? 1);
  }
  if (!credential.stdout.includes("username=fixture\\n") ||
      !credential.stdout.includes("password=fixture\\n"))
    throw new Error("Synthetic host credential helper was not selected");
  const mode = existsSync(fetchMode) ? readFileSync(fetchMode, "utf8") : "";
  if (mode === "failure") {
    process.stderr.write("Synthetic retained fetch failure\\n");
    process.exit(31);
  }
  cancel = mode === "canceled";
}
if (cancel) {
  process.kill(${process.pid}, "SIGUSR2");
  setInterval(() => {}, 1000);
} else {
  const result = spawnSync(git, args, { stdio: "inherit" });
  if (result.error) throw result.error;
  process.exit(result.status ?? 1);
}
`,
      { mode: 0o700 },
    );
    const previousPath = process.env["PATH"];
    const previousGlobal = process.env["GIT_CONFIG_GLOBAL"];
    process.env["PATH"] = tools + delimiter + (previousPath ?? "");
    process.env["GIT_CONFIG_GLOBAL"] = globalConfig;
    try {
      const campaign = await completedCampaign(paths, {
        signal: controller.signal,
      });
      await cloneWithoutScope(paths, source);
      const blob = git(checkout, "rev-parse", "HEAD:src/app.ts");
      await rm(
        join(checkout, ".git", "objects", blob.slice(0, 2), blob.slice(2)),
      );
      const headPath = join(checkout, ".git", "HEAD");
      const originalHead = await readFile(headPath);
      const index = await readFile(join(checkout, ".git", "index"));
      const fetchHead = join(checkout, ".git", "FETCH_HEAD");
      await writeFile(fetchHead, "Preserve retained fetch metadata.\n");
      if (head !== "retained") await rm(headPath);
      await writeFile(fetchMode, head);
      const config = await readFile(join(checkout, ".git", "config"));
      const host = await readFile(globalConfig);
      const included = await readFile(includedConfig);
      if (head === "failure" || head === "canceled") {
        await campaign.expectRejected(
          head === "failure" ? "Synthetic retained fetch failure" : Error,
        );
        await expect(lstat(headPath)).rejects.toMatchObject({ code: "ENOENT" });
        if (head === "canceled") expect(controller.signal.aborted).toBe(true);
      } else {
        await campaign.expectReused();
        if (head === "retained")
          expect(await readFile(headPath)).toEqual(originalHead);
        else expect(git(checkout, "rev-parse", "HEAD")).toBe(source.revision);
      }
      expect(await readFile(join(checkout, ".git", "index"))).toEqual(index);
      expect(await readFile(fetchHead, "utf8")).toBe(
        "Preserve retained fetch metadata.\n",
      );
      expect(await readFile(join(checkout, ".git", "config"))).toEqual(config);
      expect(await readFile(globalConfig)).toEqual(host);
      expect(await readFile(includedConfig)).toEqual(included);
    } finally {
      process.off("SIGUSR2", cancel);
      if (previousPath === undefined) delete process.env["PATH"];
      else process.env["PATH"] = previousPath;
      if (previousGlobal === undefined) delete process.env["GIT_CONFIG_GLOBAL"];
      else process.env["GIT_CONFIG_GLOBAL"] = previousGlobal;
    }
  });
}
