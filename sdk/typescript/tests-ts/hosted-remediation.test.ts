import { PassThrough } from "node:stream";
import { join } from "node:path";
import { readFile } from "node:fs/promises";
import { afterEach, expect, mock, test } from "bun:test";
import {
  runHostedRemediation,
  runHostedRemediationProtocol,
  type HostedRemediationInput,
  type RemediationExecutor,
} from "../src/index.js";
import { parseFindingPatch, type FindingPatch } from "../src/remediation.js";
import { main } from "../src/cli.js";
import { capture, dependencies } from "./cli-fixtures.js";
import { git, initGitFixture } from "./git-fixture.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { writeSource } from "./support/shell.js";
import { parseJsonLines } from "./support/json.js";
import { rejecting } from "./support/errors.js";
import {
  exerciseRemediationProtocol,
  remediationInput,
  remediationReceipt as receipt,
  verificationResult,
} from "./support/hosted-remediation.mjs";

const temporaryDirectory = useTestDirectory(afterEach, "hosted-remediation-");

async function fixture(
  operation: HostedRemediationInput["operation"] = "patch",
): Promise<HostedRemediationInput> {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  initGitFixture(repository, { "guard.ts": "export const allowed = false;\n" });
  return remediationInput(
    { repository, revision: git(repository, "rev-parse", "HEAD") },
    operation,
  );
}

test.each([
  ["patch", undefined],
  ["verify", "standard"],
  ["patch", "static"],
  ["verify", "static"],
] as const)(
  "%s uses the selected verification instructions and permissions (%p)",
  async (operation, mode) => {
    const input = {
      ...(await fixture(operation)),
      reasoningEffort: "provider-specific-effort",
      verificationMode: mode,
    };
    const event = { type: "activity", description: "Checking guard" };
    const run = mock<RemediationExecutor["run"]>(async (request, options) => {
      options.onEvent?.(event);
      return receipt(request);
    });
    const onEvent = mock(() => {
      throw new Error("Optional observer failed");
    });
    const result = await runHostedRemediation(input, {
      executor: { run },
      onEvent,
    });
    expect(run).toHaveBeenCalledTimes(1);
    expect(onEvent).toHaveBeenCalledWith(event);
    const request = run.mock.calls[0]![0];
    expect(request).toMatchObject({
      operation,
      repository: input.repository,
      revision: input.revision,
      identity: input.identity,
      findingId: input.finding.id,
      model: input.model,
      reasoningEffort: input.reasoningEffort,
      sandbox: operation === "verify" ? "read-only" : "workspace-write",
    });
    const skill = operation === "patch" ? "fix-finding" : "verify-fix";
    const refs = join(
      request.runtime.pluginRoot,
      "skills",
      skill,
      "references",
    );
    const standard = await readFile(
      join(refs, "verification-standard.md"),
      "utf8",
    );
    const staticMethod = await readFile(
      join(request.runtime.pluginRoot, "references", "verification-static.md"),
      "utf8",
    );
    for (const context of [
      input.finding.context,
      input.instructions,
      input.validationInstructions,
      `$codex-security:${skill}`,
    ])
      expect(request.prompt).toContain(context!);
    expect(request.prompt).toContain(
      mode === "static" ? staticMethod : standard,
    );
    expect(request.prompt).not.toContain(
      mode === "static" ? standard : staticMethod,
    );
    if (mode === "static") {
      expect(request.prompt).toContain("without executing requested setup");
      expect(request.prompt).not.toContain(
        "instructions for dynamic validation",
      );
    }
    if (operation === "verify") {
      expect(request.prompt).not.toMatch(
        /git check-ignore|git --literal-pathspecs ls-tree|force-add/,
      );
      expect(request.prompt).toContain(
        await readFile(join(refs, "json-result.md"), "utf8"),
      );
      expect(request.prompt).not.toContain('"checks"');
      expect(result.verification).toEqual(verificationResult);
    } else {
      const [plan, finish] = request.prompt.split("git rev-parse HEAD");
      expect(plan).toContain(
        'git --literal-pathspecs ls-tree -z HEAD -- "$file"',
      );
      expect(plan).toContain('git check-ignore --no-index -- "./$file"');
      expect(plan).toContain("force-add");
      expect(plan).toContain("blocked");
      expect(plan).toContain('"files": []');
      expect(finish).toContain("git status --short --untracked-files=all");
      expect(finish).toContain("git check-ignore --no-index");
      expect(result.patch).toMatchObject({
        status: "verified",
        verification: verificationResult.evidence,
      });
    }
    expect(result).toMatchObject({
      status: "completed",
      provenance: { buildId: input.identity.buildId },
    });
  },
);

async function recorded(
  input: HostedRemediationInput,
  overrides: Parameters<typeof receipt>[1],
  change?: () => void,
) {
  const run = mock<RemediationExecutor["run"]>(async (request) => {
    change?.();
    return receipt(request, overrides);
  });
  const result = await runHostedRemediation(input, { executor: { run } });
  expect(run).toHaveBeenCalledTimes(1);
  expect(result.execution).toEqual(receipt(run.mock.calls[0]![0], overrides));
  if (result.status !== "completed") {
    expect(result.patch).toBeUndefined();
    expect(result.verification).toBeUndefined();
  }
  return result;
}

test("static verification keeps the CLI verdict and rejects contradictory well-formed legacy checks", async () => {
  const input = {
    ...(await fixture("verify")),
    verificationMode: "static" as const,
  };
  const check = {
    status: "failed",
    name: "Replay",
    evidence: "Unauthorized request succeeded",
  };
  const verify = (status: string, checks: unknown[]) =>
    recorded(input, {
      finalResponse: JSON.stringify({
        results: [{ ...verificationResult, status, checks }],
      }),
    });
  for (const status of ["still_vulnerable", "inconclusive"]) {
    expect((await verify(status, [check])).verification).toMatchObject({
      ...verificationResult,
      status,
    });
  }
  expect((await verify("fixed", [{ status: "not_run" }])).verification).toEqual(
    verificationResult,
  );
  for (const contradictoryCheck of [
    { ...check, command: "bun test tests/authorization.test.ts" },
    { ...check, status: "not_run" },
  ]) {
    const result = await verify("fixed", [
      { ...check, status: "passed" },
      contradictoryCheck,
    ]);
    expect(result).toMatchObject({
      status: "failed",
      error: {
        code: "INVALID_RESULT",
        message: expect.stringContaining("contradicts"),
      },
    });
  }
});

test.each([
  { status: "verified", verification: undefined },
  { status: "verified", verification: "Checked", files: [] },
  { status: "no_change", verification: "Checked", files: ["guard.ts"] },
  {
    status: "verified",
    verification: "Checked",
    files: ["src/../../outside.ts"],
  },
  { status: "verified", verification: "Checked", files: ["C:outside.ts"] },
  { status: "verified", verification: "Checked", files: ["./"] },
  { status: "verified", verification: "Checked", files: ["src\\..\\"] },
  { status: "verified", verification: "Checked", files: ["a\0.ts"] },
  { status: "failed", reason: "Test failed", files: ["..\\outside.ts"] },
  { status: "no_change", verification: " " },
  { status: "verified", verification: "\x1b[0m" },
  { status: "blocked", reason: undefined },
  { status: "failed", reason: " " },
  {
    status: "verified",
    occurrenceId: "another-finding",
    verification: "Checked",
  },
])("patch parsing rejects invalid outcome %p", (patch) => {
  expect(() =>
    parseFindingPatch(
      JSON.stringify({
        patches: [
          {
            occurrenceId: "finding-1",
            files: patch.status === "verified" ? ["guard.ts"] : [],
            ...patch,
          },
        ],
      }),
      "finding-1",
    ),
  ).toThrow();
});

test.each([
  { status: "verified", files: ["./src/a.ts"], verification: "Checked" },
  { status: "no_change", files: [], verification: "Already safe" },
  { status: "blocked", files: [], reason: "Unavailable source" },
  { status: "failed", files: ["src/guard.ts"], reason: "Test failed" },
] satisfies Omit<FindingPatch, "occurrenceId">[])(
  "accepts the reported files for a $status patch",
  (patch) => {
    const result = { occurrenceId: "finding-1", ...patch };
    expect(
      parseFindingPatch(JSON.stringify({ patches: [result] }), "finding-1"),
    ).toEqual(result);
  },
);

test("hosted patch receipts reject additional occurrences", () => {
  const patch = {
    occurrenceId: "finding-1",
    status: "no_change",
    verification: "Already safe",
    files: [],
  };
  const response = JSON.stringify({
    patches: [patch, { ...patch, occurrenceId: "other" }],
  });
  expect(() => parseFindingPatch(response, patch.occurrenceId)).toThrow(
    "No complete patch result",
  );
});

test("malformed patch and verification results and unsuccessful executions keep their single host receipt", async () => {
  const input = await fixture();
  for (const operation of ["patch", "verify"] as const) {
    const invalid = await recorded(
      { ...input, operation },
      { finalResponse: "malformed response" },
    );
    expect(invalid).toMatchObject({
      status: "failed",
      error: {
        code: "INVALID_RESULT",
        message: expect.stringContaining("valid JSON"),
      },
    });
  }
  for (const status of ["failed", "canceled", "acceptance_unknown"] as const) {
    expect(
      (await recorded(input, { status, finalResponse: undefined })).status,
    ).toBe(status);
  }
});

test.each(["non-object", "missing session"])(
  "keeps a malformed host reply separate from the receipt (%s)",
  async (scenario) => {
    const params = await fixture("verify");
    const input = new PassThrough();
    const output = new PassThrough();
    const send = (frame: object) =>
      input.write(JSON.stringify({ jsonrpc: "2.0", ...frame }) + "\n");
    let rawExecution: unknown;
    let result: unknown;
    let requests = 0;
    output.on("data", (line) => {
      const frame = JSON.parse(String(line));
      if (frame.method === "execution.run") {
        requests++;
        rawExecution =
          scenario === "non-object"
            ? 123
            : {
                requestId: frame.id,
                status: "completed",
                usage: { input_tokens: 2 },
              };
        send({ id: frame.id, result: rawExecution });
      } else if (frame.id === "run") result = frame.result;
    });
    const run = runHostedRemediationProtocol(input, output);
    send({ id: "run", method: "run", params });
    const code = await run;
    input.destroy();
    output.destroy();
    expect(requests).toBe(1);
    expect(code).toBe(1);
    expect(result).toMatchObject({
      status: "failed",
      error: { code: "INVALID_RESULT" },
      rawExecution,
    });
    if (scenario === "missing session")
      expect(result).toMatchObject({
        error: {
          message: expect.stringContaining(
            "Completed execution requires a sessionId.",
          ),
        },
      });
    expect(result).not.toHaveProperty("execution");
    expect(result).not.toHaveProperty("verification");
  },
);

test("the revision is pinned before dispatch and after either operation", async () => {
  const input = await fixture();
  const run = mock(rejecting("Unexpected execution"));
  await expect(
    runHostedRemediation(
      { ...input, revision: "0".repeat(40) },
      { executor: { run } },
    ),
  ).rejects.toMatchObject({ reason: "revision_mismatch" });
  expect(run).not.toHaveBeenCalled();
  for (const operation of ["patch", "verify"] as const) {
    const revision = git(input.repository, "rev-parse", "HEAD");
    const result = await recorded({ ...input, revision, operation }, {}, () =>
      git(input.repository, "commit", "--allow-empty", "-qm", "changed"),
    );
    expect(result).toMatchObject({
      status: "failed",
      error: { code: "INVALID_RESULT", reason: "revision_changed" },
    });
  }
});

test("mutating the dispatched request cannot rebind its receipt or identity", async () => {
  const input = await fixture("verify");
  const result = await runHostedRemediation(input, {
    executor: {
      async run(request) {
        request.requestId = "other";
        request.identity.attemptId = "other";
        return receipt(request);
      },
    },
  });
  expect(result).toMatchObject({
    status: "failed",
    identity: input.identity,
    execution: { requestId: "other" },
    error: { code: "INVALID_RESULT" },
  });
});

test("mismatched receipts and unreadable HEAD remain distinct from revision changes", async () => {
  const input = await fixture();
  const mismatch = await recorded(input, { requestId: "other" }, () =>
    git(input.repository, "commit", "--allow-empty", "-qm", "other"),
  );
  expect(mismatch.error?.message).toContain("does not match");
  const revision = git(input.repository, "rev-parse", "HEAD");
  const unreadable = await recorded({ ...input, revision }, {}, () =>
    git(input.repository, "symbolic-ref", "HEAD", "refs/heads/unborn"),
  );
  expect(unreadable.error?.message).toContain("resolve HEAD");
  for (const result of [mismatch, unreadable]) {
    expect(result).toMatchObject({
      status: "failed",
      error: { code: "INVALID_RESULT" },
    });
    expect(result.error?.reason).toBeUndefined();
  }
});

test("patch --host leaves the reported changes in the supplied checkout", async () => {
  const input = await fixture();
  await exerciseRemediationProtocol(
    process.execPath,
    join(import.meta.dirname, "../src/cli.ts"),
    input,
    {
      async onExecution(request) {
        expect(request.prompt).toContain("supplied checkout");
        expect(request.prompt).toContain("uncommitted");
        expect(request.prompt).toContain(input.revision);
        writeSource(
          request.repository,
          "guard.ts",
          "export const allowed = true;\n",
        );
      },
    },
  );
  expect(git(input.repository, "rev-parse", "HEAD")).toBe(input.revision);
  expect(git(input.repository, "diff", "--name-only", "HEAD")).toBe("guard.ts");
});

test.each([false, true])(
  "CLI protocol pipes execute verify with cancellation=%p",
  async (cancel) => {
    await exerciseRemediationProtocol(
      process.execPath,
      join(import.meta.dirname, "../src/cli.ts"),
      await fixture("verify"),
      { cancel },
    );
  },
);

test.each([
  ["patch", "verify", {}, "requires operation"],
  ["verify-fix", "patch", {}, "requires operation"],
  ["patch", "patch", { model: "" }, "model"],
] as const)(
  "%s --host rejects an invalid %s request without execution",
  async (command, operation, overrides, expected) => {
    const input = new PassThrough();
    const stdout = capture();
    const stderr = capture();
    const completed = main(
      [command, "--host=true"],
      stdout.stream,
      stderr.stream,
      {
        ...dependencies(),
        recordsInput: input,
      },
    );
    input.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "run",
        method: "run",
        params: { ...(await fixture(operation)), ...overrides },
      }) + "\n",
    );
    expect(await completed).toBe(2);
    expect(stderr.text()).toBe("");
    const messages = parseJsonLines(stdout.text());
    expect(messages).toHaveLength(1);
    expect(messages[0].error.code).toBe(-32602);
    expect(messages[0].error.message).toContain(expected);
    input.destroy();
  },
);

test.each([
  { args: ["patch", "--host", "--create-pr"] },
  { args: ["verify-fix", "finding.md", "--host"] },
])("hosted remediation rejects mixed arguments $args", async ({ args }) => {
  const stdout = capture();
  const stderr = capture();
  expect(await main(args, stdout.stream, stderr.stream, dependencies())).toBe(
    2,
  );
  expect(stdout.text()).toBe("");
  expect(stderr.text()).toContain("--host must be used alone");
});
