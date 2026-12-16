import { afterEach, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { MAX_CODEX_INPUT_CHARACTERS } from "../src/codex-prompt.js";
import type { RemediationExecutionRequest } from "../src/index.js";
import { git, initGitFixture } from "./git-fixture.js";
import {
  fixedCommand,
  fixedReport,
  PatchScript,
  prepareIgnoredSymlink,
} from "./support/multi-pass.js";
import { runHostCli } from "./support/host-cli.mjs";
import {
  remediationInput,
  remediationReceipt,
} from "./support/hosted-remediation.mjs";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const fixtures = createApiTestFixtures("hosted patch ");
afterEach(fixtures.cleanup);

async function fixture({
  withSubmodule,
  ...options
}: {
  withSubmodule?: boolean;
  candidates?: number;
  allowNoPatch?: boolean;
} = {}) {
  const root = await fixtures.temporaryDirectory();
  const repository = join(root, "repo");
  initGitFixture(repository, { value: "base\n" });
  if (withSubmodule) {
    const nested = join(repository, "dependency");
    await mkdir(nested);
    initGitFixture(nested, { guard: "safe\n" });
    await writeFile(
      join(repository, ".gitmodules"),
      '[submodule "dependency"]\n\tpath = dependency\n\turl = ./dependency.git\n',
    );
    git(repository, "-c", "advice.addEmbeddedRepo=false", "add", ".");
    git(repository, "commit", "-qm", "Add local dependency");
  }
  const revision = git(repository, "rev-parse", "HEAD");
  const params = {
    ...remediationInput({ repository, revision }),
    mode: "multi-pass",
    ...options,
    maxRounds: 1,
  };
  const run = (respond: Parameters<typeof runHostCli>[3]) =>
    runHostCli(
      process.execPath,
      [join(import.meta.dirname, "../src/cli.ts"), "patch", "--host"],
      { method: "run", id: "patch", params },
      respond,
      {
        env: { ...process.env, CODEX_SECURITY_STATE_DIR: join(root, "state") },
      },
    );
  return { repository, params, run };
}

async function replyWithPatch(
  script: PatchScript,
  request: RemediationExecutionRequest,
  send: (frame: object) => void,
) {
  const { requestId, prompt } = request;
  const response = await script.run(
    { ...request.multiPass!, prompt },
    (event) =>
      send({ method: "execution.progress", params: { requestId, event } }),
  );
  send({
    id: requestId,
    result: remediationReceipt(request, {
      finalResponse: JSON.stringify(response),
    }),
  });
}

test("hosted patch resumes at the judge and requires command events for every staged tree", async () => {
  const { repository, params, run } = await fixture({ candidates: 2 });
  const checkouts = new Set<string>();
  const reviews: RemediationExecutionRequest[] = [];
  const script = new PatchScript();
  for (const retry of [false, true]) {
    script.omitOneTree = !retry;
    const { messages, code, stderr } = await run(async (frame, send) => {
      if (frame.method !== "execution.run") return;
      const request: RemediationExecutionRequest = frame.params;
      const { workspace, role } = request.multiPass!;
      expect(request.prompt).toContain(params.instructions!);
      expect(request.prompt).toContain(params.validationInstructions!);
      expect(request.sandbox).toBe(
        role === "solver" ? "workspace-write" : "read-only",
      );
      expect(request.model).toBe(params.model);
      expect(request.repository).toBe(repository);
      checkouts.add(workspace);
      const reply = (req: RemediationExecutionRequest) =>
        replyWithPatch(script, req, send);
      if (role === "solver" || role === "judge") return reply(request);
      // Hold all six reviewers in flight and return their receipts out of order.
      reviews.push(request);
      if (reviews.length === 6) {
        expect(new Set(reviews.map((r) => r.multiPass!.directory)).size).toBe(
          6,
        );
        for (const review of reviews.reverse()) await reply(review);
      }
    });
    const terminal = messages.at(-1);
    expect(terminal.error, stderr).toBeUndefined();
    const result = terminal.result;
    expect(code).toBe(retry ? 0 : 1);
    expect(result.executions).toHaveLength(retry ? 1 : 9);
    expect(messages).toContainEqual(
      expect.objectContaining({
        method: "remediation.progress",
        params: expect.objectContaining({
          event: expect.objectContaining({
            role: "judge",
            requestId: result.executions.at(-1).requestId,
          }),
        }),
      }),
    );
    if (!retry) {
      expect(result.error.message).toContain("did not verify");
      expect(git(repository, "status", "--porcelain")).toBe("");
    } else {
      expect(result.multiPass.status).toBe("accepted");
      expect(result.multiPass.evidence[0].attempts).toHaveLength(2);
      expect(result.multiPass.evidence[0].aggregator_container_calls).toBe(2);
      const diff = result.multiPass.candidate.output.patch;
      expect(diff).toContain("+fix ");
      expect(git(repository, "diff", "--full-index")).toBe(diff.trim());
      expect(git(repository, "diff", "--cached")).toBe("");
    }
    for (const path of checkouts) expect(existsSync(path)).toBe(false);
  }
});

test.each(["cancel", "failed", "acceptance_unknown"] as const)(
  "hosted %s cancels outstanding roles and retains every receipt",
  async (action) => {
    const { repository, run } = await fixture({ candidates: 2 });
    const active = new Map<string, RemediationExecutionRequest>();
    const { messages, code } = await run((frame, send) => {
      if (frame.method === "execution.run") {
        active.set(frame.id, frame.params);
        if (active.size === 2) {
          if (action === "cancel") {
            send({ method: "cancel", params: { id: "patch" } });
            send({ method: "cancel", params: { id: "patch" } });
          } else {
            send({
              id: frame.id,
              result: remediationReceipt(frame.params, { status: action }),
            });
            active.delete(frame.id);
          }
        }
      }
      if (frame.method === "execution.cancel") {
        const id = frame.params.requestId;
        send({
          id,
          result: remediationReceipt(active.get(id)!, { status: "canceled" }),
        });
        active.delete(id);
      }
    });
    expect(code).toBe(1);
    expect(active.size).toBe(0);
    const { result } = messages.at(-1);
    expect(result.status).toBe(action === "cancel" ? "canceled" : action);
    expect(result.executions).toHaveLength(2);
    expect(await readFile(join(repository, "value"), "utf8")).toBe("base\n");
  },
);

test("hosted judgments check the base independently of unanimous solver reports", async () => {
  const { params, repository, run } = await fixture({
    candidates: 2,
    allowNoPatch: true,
  });
  const script = new PatchScript();
  params.finding.context =
    "a".repeat(MAX_CODEX_INPUT_CHARACTERS) + " end of evidence";
  const { messages, code } = await run(
    ({ id, method, params: request }, send) => {
      if (method !== "execution.run") return;
      expect(request.prompt).toContain(" end of evidence");
      if (request.multiPass.role === "judge")
        return replyWithPatch(script, request, send);
      expect(request.multiPass.role).toBe("solver");
      send({
        method: "execution.progress",
        params: {
          requestId: id,
          event: fixedCommand(request.multiPass.directory),
        },
      });
      send({
        id,
        result: remediationReceipt(request, {
          finalResponse: JSON.stringify(fixedReport),
        }),
      });
    },
  );
  expect(code).toBe(0);
  const { result } = messages.at(-1);
  expect(result.executions).toHaveLength(3);
  expect(result.multiPass.status).toBe("already_fixed");
  expect(result.multiPass.evidence[0]).toMatchObject({
    no_patch_needed: true,
    aggregator_container_calls: 1,
    selected_patch_id: null,
  });
  expect(result.multiPass.report.checks).toHaveLength(2);
  for (const attempt of result.multiPass.evidence[0].attempts) {
    expect(attempt.already_fixed.verifiedCalls).toBe(1);
    expect(attempt.patch_id).toBeUndefined();
  }
  expect(git(repository, "status", "--porcelain")).toBe("");
});

test("hosted patching checks initialized submodules without invoking their filters", async () => {
  const { repository, run } = await fixture({ withSubmodule: true });
  const nested = join(repository, "dependency");
  await mkdir(join(nested, ".git", "info"), { recursive: true });
  await writeFile(
    join(nested, ".git", "info", "attributes"),
    "guard filter=fixture\n",
  );
  git(
    nested,
    "config",
    "filter.fixture.clean",
    "echo ran >> .git/filter-ran && cat",
  );
  await writeFile(join(nested, "guard"), "changed\n");
  const dirty = await run(() => {});
  expect(dirty.code).toBe(2);
  expect(dirty.messages[0].error.message).toContain("clean checkout");
  await writeFile(join(nested, "guard"), "safe\n");
  const script = new PatchScript();
  const { code, messages } = await run(async ({ method, params }, send) => {
    if (method === "execution.run") await replyWithPatch(script, params, send);
  });
  expect(existsSync(join(nested, ".git", "filter-ran"))).toBe(false);
  expect(messages.at(-1).result?.multiPass?.status).toBe("accepted");
  expect(code).toBe(0);
});

test("an ignored host symlink cannot redirect the accepted patch", async () => {
  const { repository, params, run } = await fixture();
  const script = new PatchScript();
  const outside = await fixtures.temporaryDirectory();
  await prepareIgnoredSymlink(repository, outside, script);
  params.revision = git(repository, "rev-parse", "HEAD");
  const { code, messages } = await run(async ({ method, params }, send) => {
    if (method === "execution.run") await replyWithPatch(script, params, send);
  });
  expect(existsSync(join(outside, "new.txt"))).toBe(false);
  expect(await readFile(join(repository, ".gitignore"), "utf8")).toBe(
    "generated\n",
  );
  expect(await readFile(join(repository, "value"), "utf8")).toBe("base\n");
  expect(code).toBe(1);
  expect(messages.at(-1).result.error.message).toContain("symbolic link");
});

test("hosted checks and application never invoke checkout Git filters", async () => {
  const { repository, run } = await fixture();
  const marker = join(repository, ".git", "filter-ran");
  await mkdir(join(repository, ".git", "info"), { recursive: true });
  await writeFile(
    join(repository, ".git", "info", "attributes"),
    "value filter=fixture\n",
  );
  for (const direction of ["clean", "smudge"])
    git(
      repository,
      "config",
      "filter.fixture." + direction,
      "echo ran >> .git/filter-ran && cat",
    );
  // Force a content check even when the file's size is unchanged.
  await writeFile(join(repository, "value"), "base\n");
  const originalIndex = await readFile(join(repository, ".git", "index"));
  const script = new PatchScript();
  const { code, messages } = await run(async ({ method, params }, send) => {
    if (method === "execution.run") await replyWithPatch(script, params, send);
  });
  expect(existsSync(marker)).toBe(false);
  expect(code).toBe(0);
  expect(messages.at(-1).result.multiPass.status).toBe("accepted");
  expect(await readFile(join(repository, "value"), "utf8")).toMatch(/^fix /);
  expect(await readFile(join(repository, ".git", "index"))).toEqual(
    originalIndex,
  );
});

test("hosted patching rejects staged edits even if the worktree matches HEAD", async () => {
  const { repository, run } = await fixture();
  await writeFile(join(repository, "value"), "staged\n");
  git(repository, "add", "value");
  await writeFile(join(repository, "value"), "base\n");
  const { messages, code } = await run(() => {});
  expect(code).toBe(2);
  expect(messages[0].error.message).toContain("clean checkout");
  expect(git(repository, "show", ":value")).toBe("staged");
});

test("an accepted patch cannot overwrite a host checkout that moved during judging", async () => {
  const { repository, run } = await fixture();
  const script = new PatchScript();
  const { messages, code } = await run(
    async ({ method, params: request }, send) => {
      if (method !== "execution.run") return;
      if (request.multiPass.role === "judge") {
        await writeFile(join(repository, "value"), "changed by host");
        git(repository, "commit", "-qam", "other revision");
      }
      await replyWithPatch(script, request, send);
    },
  );
  expect(code).toBe(1);
  expect(messages.at(-1).result).toMatchObject({
    status: "failed",
    error: { reason: "revision_changed" },
  });
  expect(git(repository, "status", "--porcelain")).toBe("");
  expect(await readFile(join(repository, "value"), "utf8")).toBe(
    "changed by host",
  );
});

test("a dirty host checkout fails before dispatch", async () => {
  const { repository, run } = await fixture();
  await writeFile(join(repository, "value"), "local edit");
  const { messages, code } = await run(() => {});
  expect(code).toBe(2);
  expect(messages).toHaveLength(1);
  expect(messages[0].error.message).toContain("clean checkout");
  expect(await readFile(join(repository, "value"), "utf8")).toBe("local edit");
});
