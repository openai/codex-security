import { PLUGIN_ROOT } from "./plugin-root.js";
import { normalizeTarget, DiffTarget } from "../src/targets.js";
import type { ScanResult } from "../src/result.js";
import { loadContract } from "../src/contract.js";
import {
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
import { createCliTest, captureCli } from "./support/cli-run.js";
import * as filesystem from "node:fs/promises";
import { basename, delimiter, dirname, join } from "node:path";
import { afterEach, describe, expect, spyOn, test, mock } from "bun:test";
import { workflowDigest } from "../src/finding-workflow.js";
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
import { rejecting } from "./support/errors.js";
import {
  type SecurityClient,
  type MultiscanOptions,
  createMultiscanFixtures,
  git,
  repository,
  customPlugin,
  client,
  results,
} from "./support/multiscan.js";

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
      `\uFEFF" id "," repository "," revision ","scope","mode","prompt","notes"\r\n"payments","${source.path}","${source.revision}","src","deep","Review café, keep \uFFFD.","contains ""quotes"""\r\n\r\n`,
    );

    const summary = await runMultiscan(
      options(
        paths,
        client(async (repository, scanOptions = {}) => {
          expect(scanOptions.target).toEqual([join(repository, "src")]);
          expect(scanOptions.mode).toBe("deep");
          expect(scanOptions.scanPrompt).toBe(
            "Review boundaries.\n\nReview café, keep \uFFFD.",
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
      tasks: [{ id: "payments", prompt: "Review café, keep \uFFFD." }],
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
    const oldReport = join(
      paths.output,
      "artifacts",
      "repo",
      "attempt-1",
      "report.md",
    );
    await rm(oldReport);
    expect(await runMultiscan(configured)).toMatchObject({ failed: 1 });
    await writeFile(oldReport, "{}\n");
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
    const unbound = await read();
    const invalid = JSON.parse(unbound);
    invalid.knowledgeBaseDigests.standard = 42;
    await writeFile(manifest, JSON.stringify(invalid));
    await expect(run(knowledge)).rejects.toThrow("manifest does not match");
    await writeFile(manifest, unbound);
    expect(scan).not.toHaveBeenCalled();

    await writeFile(document, "Architecture");
    const ledger = join(paths.output, "results.jsonl");
    const original = await readFile(ledger);
    await filesystem.appendFile(
      ledger,
      '{"id":"repo","attempt":1,"status":"pending"}\n',
    );
    await expect(run(knowledge)).rejects.toThrow(ledger + ":2:");
    expect(JSON.parse(await read()).knowledgeBaseDigests.standard).toBeNull();
    await writeFile(ledger, original);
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
    expect(
      (await results(summary.resultsPath)).map((row) => row["error"]),
    ).toEqual(Array(3).fill("Read staged input"));
    expect(Object.fromEntries(staged)).toEqual({
      standard: architecture,
      deep: model,
      again: architecture,
    });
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

  test("binds the plugin and mode settings before creating a client for a pending task", async () => {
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
      pythonPath: join(paths.root, "selected"),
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
    for (const pluginPath of [undefined, join(paths.root, "different")])
      await expect(
        runMultiscan({ ...resume, config: { ...config, pluginPath } }),
      ).rejects.toThrow("manifest does not match");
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
      pluginPath: config.pluginPath,
      codexOverrides: { features: { example: true }, model: "model" },
    };
    expect(await runMultiscan({ ...resume, config: reordered })).toMatchObject({
      completed: 2,
      skipped: 1,
    });
    expect(createSecurity).toHaveBeenLastCalledWith(reordered);
    expect(recoverScan.mock.calls.map(([dir]) => dir)).toEqual([pending]);
    expect(run).toHaveBeenCalledTimes(2);
    expect(await readFile(join(pending, "checkpoint"), "utf8")).toBe(
      "Retained",
    );
    expect(await readFile(manifest, "utf8")).toBe(before);
  });

  test("ignores the retired interpreter when resuming a default configuration", async () => {
    const { paths } = await repositoryFixture("default");
    const configured = options(paths, client(completeRun));
    await runMultiscan(configured);
    const manifest = join(paths.output, "manifest.json");
    const before = await readFile(manifest, "utf8");
    expect(JSON.parse(before)).not.toHaveProperty("configurationDigest");
    for (const config of [
      { pluginPath: "plugin" },
      { codexOverrides: { model: "other" } },
    ])
      await expect(runMultiscan({ ...configured, config })).rejects.toThrow(
        "manifest does not match",
      );
    expect(
      await runMultiscan({
        ...configured,
        config: { pluginPath: undefined, pythonPath: "ignored" },
      }),
    ).toMatchObject({ skipped: 1 });
    expect(await readFile(manifest, "utf8")).toBe(before);
  });

  test("upgrades legacy interpreter bindings only after verifying the full configuration", async () => {
    const { paths } = await repositoryFixture("legacy");
    const codexOverrides = { model: "selected" };
    const configured = options(paths, client(completeRun), {
      config: { codexOverrides },
    });
    await runMultiscan(configured);
    const manifest = join(paths.output, "manifest.json");
    const current = await readFile(manifest, "utf8");
    const pythonPath = "/previous/interpreter";
    const legacy = JSON.stringify({
      ...JSON.parse(current),
      configurationDigest: workflowDigest({
        codex: codexOverrides,
        pythonPath,
      }),
    });
    await writeFile(manifest, legacy);
    for (const config of [
      { codexOverrides, pythonPath: "another" },
      { codexOverrides: { model: "different" }, pythonPath },
    ]) {
      await expect(runMultiscan({ ...configured, config })).rejects.toThrow(
        "manifest does not match",
      );
      expect(await readFile(manifest, "utf8")).toBe(legacy);
    }
    expect(
      await runMultiscan({
        ...configured,
        config: { codexOverrides, pythonPath },
      }),
    ).toMatchObject({ skipped: 1 });
    expect(await readFile(manifest, "utf8")).toBe(current);
    expect(await runMultiscan(configured)).toMatchObject({ skipped: 1 });
  });

  test("rejects malformed inventory and unsafe paths before creating a campaign", async () => {
    const paths = await fixture();
    const run = mock(completeRun);
    const configured = options(paths, client(run));
    const header = "id,repository,revision,scope\n";
    const sha = "a".repeat(40);
    const row = (name: string) => name + ",repo," + sha + ",";
    const reject = async (text: string | Buffer, match: string) => {
      await writeFile(paths.input, text);
      await expect(runMultiscan(configured)).rejects.toThrow(match);
    };
    await reject(Buffer.from(header + row("id") + "café", "latin1"), "UTF-8");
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

function commitFixture(repo: string, message: string) {
  git(
    repo,
    "-c",
    "user.name=Fixture",
    "-c",
    "user.email=fixture@example.test",
    "commit",
    "-qm",
    message,
  );
}

function savedCampaign(
  paths: CampaignPaths,
  overrides: Partial<MultiscanOptions> = {},
) {
  const runs = mock(completeRun);
  return { runs, campaign: options(paths, client(runs), overrides) };
}

function interruptCampaign(paths: CampaignPaths) {
  return runMultiscan(
    options(paths, client(rejecting("Interrupted")), { maxAttempts: 1 }),
  );
}

async function expectScanned(campaign: MultiscanOptions) {
  const summary = await runMultiscan(campaign);
  expect(summary).toMatchObject({ completed: 1, skipped: 0 });
  return summary;
}

async function expectReused(campaign: MultiscanOptions) {
  expect(await runMultiscan(campaign)).toMatchObject({
    completed: 1,
    skipped: 1,
  });
}

test("qualified campaign reuses a completed recovery checkout", async () => {
  const { paths, source } = await repositoryFixture("recovery-source", "repo");
  await interruptCampaign(paths);
  const originalCheckout = join(paths.output, "checkouts", "repo");
  git(paths.root, "clone", "--quiet", source.path, originalCheckout);
  const originalIdentity = await lstat(originalCheckout);
  const { runs, campaign } = savedCampaign(paths, {
    recoverScan: async () => undefined,
  });
  await expectScanned(campaign);
  await expectReused(campaign);
  expect(runs).toHaveBeenCalledTimes(1);
  const retainedIdentity = await lstat(originalCheckout);
  expect([retainedIdentity.dev, retainedIdentity.ino]).toEqual([
    originalIdentity.dev,
    originalIdentity.ino,
  ]);
});

for (const target of [["src"], ["src", "src/app.ts"]]) {
  test(`qualified campaign retains configured scopes ${target.join(",")}`, async () => {
    const { paths } = await repositoryFixture("configured-source", "repo");
    const runs = mock(completedConfiguredPaths);
    const campaign = options(paths, client(runs), {
      scanOptionsByMode: { standard: { target } },
    });
    await runMultiscan(campaign);
    expect(runs.mock.calls[0]![1]!.target).toEqual(target);
    await expectReused(campaign);
    expect(runs).toHaveBeenCalledTimes(1);
  });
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

for (const section of ["rootCause", "validation", "attackPath"] as const) {
  const catalogs =
    section === "rootCause"
      ? ["present", "absent", "matched", "duplicate"]
      : ["present", "absent"];
  for (const catalog of catalogs) {
    test(`reuses legacy ${section} references with ${catalog} evidence catalog`, async () => {
      const { paths } = await repositoryFixture("legacy-reference", "repo");
      const { runs, campaign } = savedCampaign(paths);
      const first = await expectScanned(campaign);
      const dir = (await results(first.resultsPath))[0]!["outputDir"] as string;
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
      await expectReused(campaign);
      expect(runs).toHaveBeenCalledTimes(1);
      expect(await readFile(path)).toEqual(bytes);
    });
  }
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
    const { runs, campaign } = savedCampaign(paths, { maxAttempts: 1 });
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
    const summary = await expectScanned({
      ...campaign,
      ...(kind === "recovery retry"
        ? { recoverScan: async () => undefined }
        : {}),
    });
    const receipt = (await results(summary.resultsPath)).at(-1)!;
    expect(receipt["attempt"]).toBe(kind === "initial scan" ? 1 : 2);
    const { manifest } = await loadContract(receipt["outputDir"] as string, {
      pluginRoot: PLUGIN_ROOT,
    });
    expect(manifest.scan.target.displayName).toBe("repo");
    expect(manifest.scan.scope.includePaths).toEqual(["src"]);
    if (kind !== "initial scan")
      expect(runs.mock.calls[1]![0]).not.toBe(runs.mock.calls[0]![0]);
    await expectReused(campaign);
    expect(runs).toHaveBeenCalledTimes(kind === "initial scan" ? 1 : 2);
  },
);

test("original coordinates reuse an existing pinned scope checkout without refetching", async () => {
  const { paths, source } = await scopedRepository(
    "retained-coordinate-source",
  );
  const { runs, campaign } = savedCampaign(paths);
  await expectScanned(campaign);
  const checkout = join(paths.output, "checkouts", "repo");
  git(paths.root, "clone", "--quiet", source.path, checkout);
  await rename(source.path, join(paths.root, "temporarily-unavailable-source"));
  await expectReused(campaign);
  expect(runs).toHaveBeenCalledTimes(1);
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
