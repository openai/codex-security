import { expectCliExit } from "./support/cli-expect.js";
import { addSubmodule } from "./support/multi-pass.js";
import { runHostCli } from "./support/host-cli.mjs";
import { execFileSync } from "node:child_process";
import { createInterface } from "node:readline";
import { hash } from "node:crypto";
import { PassThrough, Writable } from "node:stream";
import {
  appendFile,
  readFile,
  realpath,
  stat,
  symlink,
  unlink,
} from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { buildNodeModule } from "./support/test-subprocess.js";
import { delimiter, dirname, isAbsolute, join } from "node:path";
import { afterEach, expect, mock, spyOn, test } from "bun:test";
import hostedContract from "../schemas/hosted-scan-v2.fixture.json" with { type: "json" };
import {
  normalizeHostedScope,
  normalizeHostedPaths,
  HostedScanInputSchema,
  type HostedScanInput,
  type ScanExecutionRequest,
} from "../src/hosted-scan.js";
import { runHostedScanProtocol } from "../src/hosted-scan-protocol.js";
import { runHostProtocol } from "../src/host-protocol.js";
import { CodexSecurity, runHostedScan } from "../src/index.js";
import * as config from "../src/config.js";
import {
  readOperationTelemetry,
  summarizeOperationTelemetry,
} from "../src/operation-telemetry.js";
import * as hostedScan from "../src/hosted-scan.js";
import * as ownerSuggestions from "../src/suggest-owners.js";
import {
  ScanExecutionError,
  ScanExecutionEventSchema,
  ScanExecutionResultSchema,
  type ScanExecutionEvent,
  type ScanExecutionResult,
  type ScanExecutor,
} from "../src/scan-executor.js";
import type { ScanManifest } from "../src/models.js";
import { main } from "../src/cli.js";
import { capture, dependencies } from "./cli-fixtures.js";
import {
  runWorkbench,
  SDK_NODE_SEARCH_PATH,
  sdkNodeSearchPath,
} from "../src/runtime.js";
import { readSavedScanLifecycle } from "../src/saved-scan-bootstrap.js";
import { git, initGitFixture, otherOwnerGit } from "./git-fixture.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import {
  useTestDirectory,
  removeTemporaryDirectory,
} from "./support/temporary-directories.js";
import { parseJsonLines, readJson, writeJson } from "./support/json.js";
import { rejecting } from "./support/errors.js";
import { nodeCommand, runCommand, writeSource } from "./support/shell.js";
import { startMcpClient } from "../../../plugins/codex-security/mcp-app/tests/support/mcp-client.js";

const { severityRubric } = hostedContract.run.params;
const temporaryDirectory = useTestDirectory(afterEach, "hosted-scan-");

test("a canceled owner stage preserves the sealed base scan", async () => {
  const controller = new AbortController();
  using _suggestion = spyOn(
    ownerSuggestions,
    "suggestOwnersInternal",
  ).mockImplementation(async () => {
    controller.abort();
    throw new Error("Owner stage failed");
  });
  const input = await fixture();
  const result = await runHostedScan(
    { ...input, ownerSuggestions: true },
    { executor: draftExecutor(), signal: controller.signal },
  );
  expect(result).toMatchObject({
    status: "completed",
    ownerSuggestionsError: "Owner stage failed",
  });
  expect(result.artifacts.map((a) => a.path)).not.toContain(
    "owner-suggestions.json",
  );
  expect(
    await readJson(join(input.outputDirectory, "scan-manifest.json")),
  ).toHaveProperty("scan.status", "completed");
});

async function fixture(
  additionalFiles: readonly string[] = [],
): Promise<HostedScanInput> {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const names = [
    "service-a/index.ts",
    "service-b/index.ts",
    "service-c/index.ts",
    ...additionalFiles,
  ];
  initGitFixture(
    repository,
    Object.fromEntries(
      names.map((name) => [name, "export const value = 1;\n"]),
    ),
  );
  return {
    version: 2,
    repository,
    revision: git(repository, "rev-parse", "HEAD"),
    scope: { paths: ["service-a"] },
    outputDirectory: join(root, "run", "attempt", "output"),
    stateDirectory: join(root, "run", "attempt", "state"),
    model: "gpt-5.6-sol",
    reasoningEffort: "high",
    identity: {
      runId: "run-1",
      attemptId: "attempt-1",
      buildId: "fixture-build",
    },
  };
}

async function writeDraft(
  request: ScanExecutionRequest,
  receiptRefs: string[] = [],
  disposition = "no_issue_found",
) {
  const directory = request.runtime.outputDirectory;
  const mode =
    request.baseRevision !== undefined
      ? "branch_diff"
      : request.scope.paths[0] === "."
        ? "repository"
        : "scoped_path";
  const reviewState = {
    inventoryStrategy: mode,
    surfaces: [
      {
        id: "fixture",
        label: "Synthetic scope fixture",
        disposition,
        receiptRefs,
        notes: "Synthetic test only.",
      },
    ],
    explicitExclusions: [],
    deferred: [],
  };
  const documents = {
    "scan-manifest.json": {
      scan: {
        mode,
        reviewState,
        target: { kind: mode === "branch_diff" ? "git_diff" : "git_revision" },
        scope: {
          summary: "Synthetic scope fixture",
          runtimeStatus: "not_run",
          limitations: [],
        },
      },
    },
    "findings.json": { findings: [] },
  };
  for (const [name, document] of Object.entries(documents))
    await writeJson(join(directory, name), document);
}

function receipt(
  request: Pick<ScanExecutionRequest, "requestId">,
  overrides: Partial<ScanExecutionResult> = {},
): ScanExecutionResult {
  return {
    requestId: request.requestId,
    status: "completed",
    sessionId: "host-session",
    ...overrides,
  };
}

function draftExecutor(
  afterDraft?: (
    ...args: Parameters<ScanExecutor["run"]>
  ) => void | Promise<void>,
) {
  return {
    run: mock<ScanExecutor["run"]>(async (request, options) => {
      await writeDraft(request);
      await afterDraft?.(request, options);
      return receipt(request);
    }),
  };
}

test.skipIf(process.platform !== "linux")(
  "the bundled Node host can seal and reopen a fresh scan without Python",
  async () => {
    const input = await fixture();
    const home = await temporaryDirectory();
    await symlink("/usr/bin/git", join(home, "git"));
    const entry = await buildNodeModule("src/hosted-scan-protocol.ts");
    const program = `import { runHostedScanProtocol } from ${JSON.stringify(pathToFileURL(entry).href)};
process.exitCode = await runHostedScanProtocol(process.stdin, process.stdout);`;
    const env = { HOME: home, PATH: home, TMPDIR: process.env["TMPDIR"] };
    const node = nodeCommand().command;
    const { messages, code, stderr } = await runHostCli(
      node,
      ["--input-type=module", "--eval", program],
      { id: "run", method: "run", params: input },
      async (message, send) => {
        if (message.method !== "execution.run") return;
        expect(message.params.runtime.environment.PYTHON).toBeUndefined();
        await writeDraft(message.params);
        send({ id: message.id, result: receipt(message.params) });
      },
      { env },
    );
    expect(code, stderr || JSON.stringify(messages.at(-1))).toBe(0);
    const { status, scanId } = messages.at(-1).result;
    expect(status).toBe("completed");
    const lookup = await buildNodeModule("src/saved-scan-bootstrap.ts");
    const reopen = `import { savedScanWorkbench } from ${JSON.stringify(pathToFileURL(lookup).href)};
const [pluginRoot, currentDirectory, scanId] = process.argv.slice(1);
const run = await savedScanWorkbench(scanId, { environment: process.env, pluginRoot, currentDirectory });
console.log((await run(["get-scan", "--scan-id", scanId])).scan.scanId);`;
    const saved = await runCommand(
      node,
      [
        "--input-type=module",
        "--eval",
        reopen,
        PLUGIN_ROOT,
        input.repository,
        scanId,
      ],
      {
        env: { ...env, CODEX_SECURITY_STATE_DIR: input.stateDirectory },
        timeout: 30000,
      },
    );
    expect(saved.status, saved.stderr).toBe(0);
    expect(saved.stdout.trim()).toBe(scanId);
  },
  90000,
);

function noExecution() {
  return { run: mock(rejecting("must not execute")) };
}

const cleanupFailureMessage = "Synthetic hosted cleanup failed";

function abortOnFailedLifecycle(controller: AbortController) {
  const run = CodexSecurity.prototype.run;
  return spyOn(CodexSecurity.prototype, "run").mockImplementation(function (
    this: CodexSecurity,
    repository,
    options,
  ) {
    return run.call(this, repository, {
      ...options,
      onLifecycle(scan) {
        // Simulate a hosted wrapper that never receives the terminal lifecycle.
        if (scan.status === "failed") controller.abort();
      },
    });
  });
}

function failHostedCleanup() {
  const close = CodexSecurity.prototype.close;
  return spyOn(CodexSecurity.prototype, "close").mockImplementation(
    async function (this: CodexSecurity) {
      await close.call(this);
      throw new Error(cleanupFailureMessage);
    },
  );
}

function send(stream: Pick<Writable, "write">, message: object) {
  stream.write(JSON.stringify({ jsonrpc: "2.0", ...message }) + "\n");
}

async function protocolError(params: unknown, diff?: string) {
  const input = new PassThrough();
  const output = capture();
  const completed = runHostedScanProtocol(
    input,
    output.stream,
    undefined,
    diff,
  );
  send(input, { id: "run", method: "run", params });
  expect(await completed).toBe(2);
  const messages = parseJsonLines(output.text());
  expect(messages).toHaveLength(1);
  input.destroy();
  return messages[0].error;
}

function blockedOutput(method?: string) {
  const writing = Promise.withResolvers<void>();
  let release!: () => void;
  const write = mock((chunk, _encoding, callback) => {
    if (method && JSON.parse(chunk.toString()).method !== method)
      return callback();
    release = callback;
    writing.resolve();
  });
  return {
    output: new Writable({ write }),
    write,
    writing: writing.promise,
    release: () => release(),
  };
}

test.each([
  "/tmp",
  "",
  "nul\0path",
  "invalid\ud800.ts",
  "../src",
  "src/../other",
  ...(process.platform === "win32" ? ["C:/src", "C:src", "a\\..\\b"] : []),
])("rejects unsupported scope %p", (path) =>
  expect(() => normalizeHostedScope(path)).toThrow(),
);

const sealedScopes = [
  {
    name: "normalized file and directory selection",
    paths: [
      "./service-b/",
      "service-b",
      "service-a",
      "service-a/index.ts",
      "app/[slug]/page.tsx",
      "reports/a,b.ts",
      "~",
    ],
    normalized: [
      "app/[slug]/page.tsx",
      "reports/a,b.ts",
      "service-a",
      "service-a/index.ts",
      "service-b",
      "~",
    ],
    files: ["app/[slug]/page.tsx", "reports/a,b.ts", "~"],
    reported: [
      String.raw`app/\[slug\]/page.tsx`,
      '`"reports/a,b.ts"`',
      "service-a",
      "service-a/index.ts",
      "service-b",
      "~",
    ],
  },
  ...(process.platform === "win32"
    ? []
    : [
        {
          name: "significant spaces and POSIX filename characters",
          paths: [" ", " service ", "literal/*?.ts", "service  space"],
          normalized: undefined,
          files: [
            " /index.ts",
            " service /index.ts",
            "service/index.ts",
            "literal/*?.ts",
            "service  space/index.ts",
            "service space/index.ts",
          ],
          reported: [
            '`" "`',
            '`" service "`',
            String.raw`literal/\*?.ts`,
            '`"service  space"`',
          ],
        },
      ]),
];

test.each(sealedScopes)(
  "hosted $name scope is retained in sealed artifacts and hashes",
  async ({ paths, normalized = paths, files, reported }) => {
    const input = await fixture(files);
    input.scope = { paths };
    const executor = draftExecutor();
    const startThread = mock(() => {
      throw new Error("Unexpected owner turn");
    });
    const result = await runHostedScan(
      { ...input, ownerSuggestions: true },
      { executor, ownerCodex: { startThread } },
    );
    expect(startThread).not.toHaveBeenCalled();
    expect(result.status, JSON.stringify(result)).toBe("completed");
    expect(executor.run).toHaveBeenCalledTimes(1);
    expect(executor.run.mock.calls[0]![0]).toMatchObject({
      scope: { paths: normalized },
      identity: input.identity,
      model: input.model,
      reasoningEffort: input.reasoningEffort,
      runtime: { environment: { CODEX_SECURITY_SURFACE: "sdk" } },
    });
    expect(result.scope.paths).toEqual(normalized);
    const manifest = await readJson<ScanManifest>(
      join(result.outputDirectory, "scan-manifest.json"),
    );
    expect(manifest.scan.target.revision).toBe(input.revision);
    expect(manifest.scan.artifacts.length).toBeGreaterThan(0);
    expect(manifest.scan).toMatchObject({
      scope: { includePaths: normalized },
      mode: "scoped_path",
    });
    const report = await readFile(
      join(result.outputDirectory, "report.md"),
      "utf8",
    );
    expect(report).toContain(reported.join(", "));
    expect(report).not.toContain("service-c");
    for (const artifact of result.artifacts) {
      const data = await readFile(join(result.outputDirectory, artifact.path));
      expect(artifact.sha256).toBe(hash("sha256", data));
      expect(artifact.bytes).toBe(data.byteLength);
    }
    const artifactPaths = result.artifacts.map((artifact) => artifact.path);
    expect(artifactPaths).toEqual(
      expect.arrayContaining([
        "scan-manifest.json",
        "owner-suggestions.json",
        "findings.json",
        "report.md",
        ...Object.keys(manifest.scan["preservedSources"] ?? {}),
      ]),
    );
    for (const artifact of manifest.scan.artifacts)
      expect(artifactPaths).toContain(artifact.path);
  },
);

test.skipIf(process.platform !== "linux").each([
  ["private", "completed"],
  ["private", "acceptance_unknown"],
  ["output", "completed"],
  ["lost", "completed"],
] as const)(
  "hosted scope generation with %s scratch preserves the %s receipt",
  async (storage, status) => {
    const input = await fixture(["service-a/nested/route [x].ts"]);
    const outputCopy = join(input.outputDirectory, "scoped-source-input.jsonl");
    let inventory = "";
    const run: ScanExecutor["run"] = async (request) => {
      const commands = request.prompt.split("\n");
      const [primary, recovery] = commands.filter((line) =>
        line.includes("--helper make-hosted-repo-scope-input "),
      );
      const environment = { ...request.runtime.environment };
      if (storage === "output")
        environment["CODEX_SECURITY_STATE_DIR"] =
          request.runtime.outputDirectory;
      const shell = (command: string) =>
        execFileSync("/bin/sh", ["-c", command], {
          cwd: request.runtime.outputDirectory,
          env: environment,
          encoding: "utf8",
        });
      const generate = (command: string) =>
        shell(command).match(/^Wrote 2 scoped paths to (.+)$/mu)![1]!;
      inventory = generate(primary!);
      if (storage !== "output") {
        expect(await realpath(dirname(inventory))).toBe(
          await realpath(request.runtime.stateDirectory),
        );
      }
      if (storage === "lost") {
        await unlink(inventory);
        inventory = generate(recovery!);
      }
      if (storage !== "private") expect(inventory).toBe(outputCopy);
      if (status === "completed") {
        await writeDraft(request);
        shell(
          commands.find((line) => line.includes("--helper bind-repo-scopes "))!,
        );
      }
      return receipt(request, { status });
    };
    const result = await runHostedScan(input, { executor: { run } });
    expect(result.status, JSON.stringify(result)).toBe(status);
    expect(result.execution?.sessionId).toBe("host-session");
    expect(parseJsonLines(await readFile(inventory, "utf8"))).toEqual([
      { path: "service-a/index.ts" },
      { path: "service-a/nested/route [x].ts" },
    ]);
    if (storage === "private")
      await expect(stat(outputCopy)).rejects.toMatchObject({ code: "ENOENT" });
  },
);

test("hosted execution preserves inspected runtime tool paths", async () => {
  const input = await fixture(["tools/placeholder.ts"]);
  const repositoryTools = await realpath(join(input.repository, "tools"));
  const linkedTools = join(await temporaryDirectory(), "linked-tools");
  const trustedTools = await realpath(dirname(process.execPath));
  await symlink(
    repositoryTools,
    linkedTools,
    process.platform === "win32" ? "junction" : "dir",
  );
  const executableAliases: string[] = [];
  for (const name of process.platform === "win32"
    ? ["node.exe"]
    : ["dirname", "node"]) {
    const directory = await temporaryDirectory();
    await symlink(
      join(repositoryTools, "placeholder.ts"),
      join(directory, name),
      "file",
    );
    executableAliases.push(await realpath(directory));
  }
  const previousPath = process.env["PATH"];
  const executor = draftExecutor();
  try {
    process.env["PATH"] = [
      repositoryTools,
      linkedTools,
      ...executableAliases,
      trustedTools,
      previousPath ?? "",
    ].join(delimiter);
    const result = await runHostedScan(input, { executor });
    expect(result.status).toBe("completed");
    expect(executor.run).toHaveBeenCalledTimes(1);
    const environment = executor.run.mock.calls[0]![0].runtime.environment;
    const paths = environment["PATH"]!.split(delimiter);
    expect(paths).not.toContain(repositoryTools);
    expect(paths).not.toContain(linkedTools);
    for (const directory of executableAliases)
      expect(paths).not.toContain(directory);
    expect(paths).toContain(trustedTools);
    expect(environment[SDK_NODE_SEARCH_PATH]).toBe(
      process.platform === "win32"
        ? undefined
        : await sdkNodeSearchPath([input.repository]),
    );
    expect(isAbsolute(environment["CODEX_SECURITY_GIT"] ?? "")).toBe(true);
    expect(environment["CODEX_SECURITY_PYTHON_COMMAND"]).toBeUndefined();
  } finally {
    if (previousPath === undefined) delete process.env["PATH"];
    else process.env["PATH"] = previousPath;
  }
});

test("cancellation before or during checkout verification precedes invalid targets, after input validation", async () => {
  const params = await fixture();
  const executor = noExecution();
  const reason = new ScanExecutionError(
    receipt({ requestId: "prior" }, { status: "acceptance_unknown" }),
  );
  const signal = AbortSignal.abort(reason);
  for (const [path, during] of [
    ["missing", true],
    ["service-a/index.ts", false],
  ] as const) {
    const input = { ...params, repository: join(params.repository, path) };
    const controller = new AbortController();
    const pending = runHostedScan(input, {
      executor,
      signal: during ? controller.signal : signal,
    });
    if (during) queueMicrotask(() => controller.abort(reason));
    expect(await pending).toMatchObject({
      status: "canceled",
      error: expect.stringContaining(reason.message),
    });
    await expect(runHostedScan(input, { executor })).rejects.toMatchObject({
      name: "InvalidTargetError",
    });
  }
  const timeout = new DOMException("Checkout deadline expired", "TimeoutError");
  expect(
    await runHostedScan(params, {
      executor,
      signal: AbortSignal.abort(timeout),
    }),
  ).toMatchObject({
    status: "failed",
    error: expect.stringContaining(timeout.message),
  });
  await expect(
    runHostedScan({ ...params, revision: "invalid" }, { executor, signal }),
  ).rejects.toMatchObject({ name: "ZodError" });
  await expect(
    runHostedScan(
      { ...params, scope: { paths: ["../outside"] } },
      { executor, signal },
    ),
  ).rejects.toMatchObject({ reason: "scope_syntax" });
  expect(executor.run).not.toHaveBeenCalled();
  for (const directory of [params.outputDirectory, params.stateDirectory])
    await expect(stat(directory)).rejects.toMatchObject({ code: "ENOENT" });
});

test("remote uncertainty is terminal with no local fallback or resubmission", async () => {
  const executor = { run: mock(rejecting("Remote acceptance unknown")) };
  const result = await runHostedScan(await fixture(), { executor });
  expect(executor.run).toHaveBeenCalledTimes(1);
  expect(result.status).toBe("acceptance_unknown");
  expect(result).toHaveProperty("error", "Remote acceptance unknown");
});

test("the protocol rejects the entire selection with a typed reason before execution", async () => {
  const syntax = ["C:part.ts", "tab\tname.ts", "line\nname.ts"];
  const posix = process.platform !== "win32";
  const input = await fixture(posix ? syntax : []);
  const external = await temporaryDirectory();
  await appendFile(join(external, "index.ts"), "external");
  for (const [name, target] of [
    ["service-a/escape", external],
    ["alias", join(input.repository, "service-a")],
    ["root-alias", input.repository],
  ] as const)
    await symlink(
      target,
      join(input.repository, name),
      posix ? "dir" : "junction",
    );
  expect(
    await protocolError({
      ...input,
      revision: "0".repeat(40),
      scope: { paths: ["missing"] },
    }),
  ).toMatchObject({ code: -32602, data: { reason: "revision_mismatch" } });
  const selectionError = (path: string) =>
    protocolError({ ...input, scope: { paths: ["service-b", path] } });
  const links = ["service-a/escape", "service-a/escape/index.ts"];
  const linkErrors = () => Promise.all(links.map(selectionError));
  const existing = await linkErrors();
  await removeTemporaryDirectory(external);
  expect(await linkErrors()).toEqual(existing);
  for (const [index, error] of existing.entries()) {
    expect(error).toMatchObject({
      code: -32602,
      data: { reason: "scope_alias" },
    });
    expect(error.message).toContain(links[index]!);
    expect(error.message).not.toContain(external);
  }
  for (const [reason, paths] of [
    ["scope_syntax", [...syntax, "../escape"]],
    ["scope_alias", ["alias", "root-alias"]],
    ["scope_missing", ["service-a/index.ts/child"]],
    ["scope_missing", posix ? ["missing", " ", " service-a "] : ["missing"]],
  ] as const) {
    for (const path of paths)
      expect(await selectionError(path)).toMatchObject({
        code: -32602,
        data: { reason },
      });
  }
  // Naming the parent must not admit a child outside the frozen revision.
  const local = "service-a/local.ts";
  await appendFile(join(input.repository, local), "untracked");
  expect(
    await protocolError({ ...input, scope: { paths: ["service-a", local] } }),
  ).toMatchObject({ code: -32602, data: { reason: "scope_missing" } });
  expect((await protocolError({ ...input, scope: { paths: [] } })).code).toBe(
    -32602,
  );
});

test.each(["missing", "invalid"] as const)(
  "a completed model turn with %s artifacts fails the scan",
  async (artifacts) => {
    const usage = { input_tokens: 123, output_tokens: 7 };
    const controller = new AbortController();
    using _cancel = abortOnFailedLifecycle(controller);
    const result = await runHostedScan(await fixture(), {
      signal: controller.signal,
      executor: {
        async run(request) {
          if (artifacts === "invalid") {
            await writeDraft(request);
            writeSource(
              request.runtime.outputDirectory,
              "findings.json",
              "{invalid JSON",
            );
          }
          return receipt(request, { usage });
        },
      },
    });
    expect(controller.signal.aborted).toBe(true);
    expect(result).toMatchObject({
      status: "failed",
      error: expect.not.stringContaining("scan was interrupted"),
    });
    expect(result.artifacts).toEqual([]);
    expect(result.execution).toMatchObject({
      status: "completed",
      sessionId: "host-session",
      usage,
    });
  },
);

test.each([
  "scan-manifest.json",
  "findings.json",
  "artifacts/evidence.txt",
  "checkpoint",
])(
  "changed bytes in %s cannot produce a completed hosted receipt",
  async (artifact) => {
    let path: string = artifact;
    const controller = new AbortController();
    const original = CodexSecurity.prototype.run;
    using _swap = spyOn(CodexSecurity.prototype, "run").mockImplementation(
      async function (this: CodexSecurity, ...args) {
        const validated = await original.apply(this, args);
        if (artifact === "checkpoint") {
          path = Object.keys(
            validated.manifest.scan["preservedSources"] ?? {},
          ).find((name) => name.startsWith("checkpoints/"))!;
          const file = join(validated.scanDir, path);
          const draft = await readJson<Record<string, unknown>>(file);
          await writeJson(file, {
            ...draft,
            scanId: "22222222-2222-4222-8222-222222222222",
          });
        } else await appendFile(join(validated.scanDir, path), "\n");
        // The first seal mismatch should surface before a later file is read.
        if (path === "artifacts/evidence.txt")
          await unlink(join(validated.scanDir, "report.md"));
        if (path === "findings.json") controller.abort();
        return validated;
      },
    );
    const result = await runHostedScan(await fixture(), {
      signal: controller.signal,
      executor: {
        async run(request) {
          const evidence = "artifacts/evidence.txt";
          writeSource(
            request.runtime.outputDirectory,
            evidence,
            "scan evidence".repeat(8192),
          );
          await writeDraft(request, [evidence]);
          return receipt(request);
        },
      },
    });
    expect(result.status).toBe("failed");
    expect(result.artifacts).toEqual([]);
    expect(result).toHaveProperty(
      "error",
      `The sealed file ${path} changed before the hosted receipt was created.`,
    );
  },
);

async function hostedDraftTool(
  { scanId, runtime }: ScanExecutionRequest,
  overrides: Record<string, string> = {},
) {
  const client = await startMcpClient(
    {
      command: nodeCommand().command,
      args: [join(runtime.pluginRoot, "mcp", "server.mjs"), "--stdio"],
      env: { ...process.env, ...runtime.environment, ...overrides } as Record<
        string,
        string
      >,
    },
    "hosted-draft-test",
  );
  return {
    [Symbol.asyncDispose]: () => client.close(),
    read(threadId: string) {
      return client.callTool({
        name: "read_codex_security_artifact",
        _meta: { "openai/threadId": threadId },
        arguments: {
          scanId,
          storage: "persistent",
          path: "artifacts/evidence.txt",
        },
      });
    },
    draft(
      threadId?: string,
      {
        parentThreadId,
        complete,
        ...tasks
      }: {
        parentThreadId?: string;
        complete?: boolean;
        deferred?: { id: string; reason: string }[];
        resolvedDeferred?: { id: string; reason: string }[];
      } = {},
    ) {
      return client.callTool({
        name: "record_codex_security_scan_draft",
        _meta: {
          "openai/threadId": threadId,
          "x-codex-turn-metadata": { parent_thread_id: parentThreadId },
        },
        arguments: {
          scanId,
          complete,
          findings: [],
          reviewState: {
            surfaces: [
              {
                label: "Synthetic scope fixture",
                disposition: "no_issue_found",
              },
            ],
            explicitExclusions: [],
            deferred: [],
            ...tasks,
          },
        },
      });
    },
  };
}

test.each([false, true])(
  "hosted drafts bind the executor thread before it returns its session (prebound=%p)",
  async (prebound) => {
    const input = await fixture();
    const owner = "executor-thread";
    let reply!: ScanExecutionResult;
    const result = await runHostedScan(input, {
      executor: {
        async run(request) {
          if (prebound) {
            const { pluginRoot, environment } = request.runtime;
            await runWorkbench({ pluginRoot, environment }, [
              "set-scan-thread",
              "--scan-id",
              request.scanId,
              "--thread-id",
              owner,
            ]);
          } else {
            await using unrelated = await hostedDraftTool(request, {
              CODEX_SECURITY_SCAN_ID: "other-scan",
            });
            expect(await unrelated.draft("other-thread")).toMatchObject({
              isError: true,
            });
          }
          await using tool = await hostedDraftTool(request);
          if (!prebound) {
            expect(
              await tool.draft("subagent", { parentThreadId: owner }),
            ).toMatchObject({ isError: true });
            expect(await tool.read("reader-thread")).toMatchObject({
              isError: true,
              content: [
                {
                  type: "text",
                  text: expect.stringContaining(
                    "awaiting its owning Codex thread",
                  ),
                },
              ],
            });
          }
          expect(await tool.draft()).toMatchObject({ isError: true });
          if (prebound)
            expect(await tool.draft("other-thread")).toMatchObject({
              isError: true,
            });
          const saved = await tool.draft(owner, {
            parentThreadId: prebound ? "supervisor" : undefined,
          });
          expect(saved, JSON.stringify(saved)).toMatchObject({
            structuredContent: { status: "draft_written" },
          });
          expect(await tool.draft("other-thread")).toMatchObject({
            isError: true,
          });
          reply = receipt(request);
          return reply;
        },
      },
    });
    expect(result.status, JSON.stringify(result)).toBe("completed");
    reply.sessionId = "changed";
    expect(result.execution?.sessionId).toBe("host-session");
    expect(result.artifacts.map(({ path }) => path)).toContain("report.md");
    expect((await hostedHistory(input, result.scanId!))["scan"]).toMatchObject({
      scanId: result.scanId,
      continuationThreadId: owner,
    });
    // Receipts hash the MCP checkpoint bytes, even when the source digest is canonicalized.
    const { scan } = await readJson<{
      scan: { preservedSources: Record<string, string> };
    }>(join(input.outputDirectory, "scan-manifest.json"));
    let differs = false;
    for (const [path, canonical] of Object.entries(scan.preservedSources)) {
      if (!path.startsWith("checkpoints/")) continue;
      const data = await readFile(join(input.outputDirectory, path));
      const sha256 = hash("sha256", data);
      expect(result.artifacts).toContainEqual({
        path,
        sha256,
        bytes: data.length,
      });
      differs ||= sha256 !== canonical;
    }
    expect(differs).toBe(true);
  },
);

test.each([".", "service-a"])(
  "a hosted scan of %s finishes reopened work in the original turn",
  async (path) => {
    const input = await fixture();
    input.scope = { paths: [path] };
    const run = mock<ScanExecutor["run"]>(async (request) => {
      await using tool = await hostedDraftTool(request);
      const owner = "executor-thread";
      const id = "late-review";
      expect(await tool.draft(owner, { complete: false })).toMatchObject({
        structuredContent: { complete: false },
      });
      expect(await tool.draft(owner, { complete: true })).toMatchObject({
        structuredContent: { complete: true },
      });
      // Repeating progress without new work leaves the final draft intact.
      expect(await tool.draft(owner, { complete: false })).toMatchObject({
        structuredContent: { complete: true },
      });
      expect(
        await tool.draft(owner, {
          complete: false,
          deferred: [{ id, reason: "Check an additional caller." }],
        }),
      ).toMatchObject({
        structuredContent: { complete: false, deferredCount: 1 },
      });
      expect(
        await tool.draft(owner, {
          complete: true,
          resolvedDeferred: [{ id, reason: "Reviewed the caller." }],
        }),
      ).toMatchObject({
        structuredContent: { complete: true, deferredCount: 0 },
      });
      return receipt(request);
    });
    const result = await runHostedScan(input, { executor: { run } });
    expect(run).toHaveBeenCalledTimes(1);
    expect(result.status, JSON.stringify(result)).toBe("completed");
    expect(result.artifacts.filter((a) => a.path === "report.md")).toHaveLength(
      1,
    );
  },
);

test.each([false, true])(
  "a blocked hosted review publishes nothing (previous final=%p)",
  async (previousFinal) => {
    const run = mock<ScanExecutor["run"]>(async (request) => {
      await using tool = await hostedDraftTool(request);
      const owner = "executor-thread";
      if (previousFinal)
        expect(await tool.draft(owner, { complete: true })).toMatchObject({
          structuredContent: { complete: true },
        });
      expect(
        await tool.draft(owner, {
          complete: false,
          deferred: [{ id: "blocked", reason: "Source unavailable." }],
        }),
      ).toMatchObject({ structuredContent: { complete: false } });
      return receipt(request);
    });
    const result = await runHostedScan(await fixture(), { executor: { run } });
    expect(run).toHaveBeenCalledTimes(1);
    expect(result).toMatchObject({
      status: "failed",
      execution: { status: "completed" },
      error: expect.stringContaining("latest saved scan draft is incomplete"),
      artifacts: [],
    });
  },
);

test("hosted exclusions are normalized, sealed, and checked before dispatch", async () => {
  // A case-insensitive checkout must not expand the host's frozen scope.
  const input = await fixture(["service-a/Generated.ts"]);
  const missing = Array.from(
    { length: 500 },
    (_, i) => `missing${i.toString().padStart(6, "0")}`,
  );
  const expected = ["missing", ...missing, "service-a/generated.ts"];
  const executor = draftExecutor((request) => {
    expect(
      request.runtime.environment["CODEX_SECURITY_LITERAL_EXCLUSIONS"],
    ).toBe("1");
    expect(request.scope.excludePaths).toEqual(expected);
    expect(
      JSON.parse(request.runtime.environment["CODEX_SECURITY_EXCLUDE_PATHS"]!),
    ).toEqual(expected);
    expect(request.prompt).toContain("service-a/generated.ts");
  });
  const result = await runHostedScan(
    {
      ...input,
      scope: {
        paths: ["service-a"],
        excludePaths: [
          "service-a/generated.ts",
          ...missing,
          "missing",
          "./missing",
        ],
      },
    },
    { executor },
  );
  expect(result.status, JSON.stringify(result)).toBe("completed");
  expect(result.scope.excludePaths).toEqual(expected);
  const manifest = await readJson<ScanManifest>(
    join(result.outputDirectory, "scan-manifest.json"),
  );
  expect(result.scope.excludePaths).toEqual(manifest.scan.scope.excludePaths);
  const rejected = noExecution();
  await expect(
    runHostedScan(
      {
        ...input,
        scope: { paths: ["service-a"], excludePaths: ["../outside"] },
      },
      { executor: rejected },
    ),
  ).rejects.toMatchObject({ reason: "scope_syntax" });
  expect(rejected.run).not.toHaveBeenCalled();
});

test("hosted scans seal a prepared worktree and retain follow-up diagnostics", async () => {
  const input = await fixture();
  await appendFile(join(input.repository, "yarn.lock"), "# setup\n");
  const result = await runHostedScan(input, {
    executor: {
      async run(request) {
        await writeDraft(request, [], "needs_follow_up");
        return receipt(request);
      },
    },
  });
  expect(result.status, JSON.stringify(result)).toBe("completed");
  const { scan } = await readJson<ScanManifest>(
    join(result.outputDirectory, "scan-manifest.json"),
  );
  expect(scan.target).toMatchObject({
    kind: "git_worktree",
    revision: input.revision,
    snapshotDigest: expect.any(String),
  });
  const paths = result.artifacts.map(({ path }) => path);
  expect(paths).not.toContain("coverage.json");
  const checkpoint = paths.find((path) => path.startsWith("checkpoints/"));
  expect(checkpoint).toBeDefined();
  expect(
    await readJson(join(result.outputDirectory, checkpoint!)),
  ).toMatchObject({
    scanId: result.scanId,
    reviewState: { surfaces: [{ disposition: "needs_follow_up" }] },
  });
});

test.each(["repository", "prepared path", "diff"])(
  "a tracked edit at unchanged HEAD blocks only a committed diff (%s)",
  async (checkout) => {
    const input = await fixture();
    if (checkout === "prepared path")
      await appendFile(join(input.repository, "service-a/index.ts"), "setup");
    else delete input.scope;
    if (checkout === "diff") {
      input.baseRevision = input.revision;
      git(input.repository, "commit", "--allow-empty", "-qm", "next");
      input.revision = git(input.repository, "rev-parse", "HEAD");
    }
    const result = await runHostedScan(input, {
      executor: draftExecutor(() =>
        appendFile(join(input.repository, "service-a/index.ts"), "changed"),
      ),
    });
    if (checkout === "diff") {
      expect(result).toMatchObject({
        status: "failed",
        execution: { status: "completed" },
        error: expect.stringMatching(/clean repository checkout/i),
        artifacts: [],
      });
    } else {
      expect(result.status, JSON.stringify(result)).toBe("completed");
      expect(result.artifacts.map(({ path }) => path)).toContain("report.md");
    }
  },
);

test("a changed checkout cannot produce accepted completed output", async () => {
  const input = await fixture();
  input.severityRubric = severityRubric;
  const result = await runHostedScan(input, {
    executor: draftExecutor(() => {
      git(input.repository, "commit", "--allow-empty", "-qm", "changed");
    }),
  });
  expect(result).toMatchObject({
    status: "failed",
    execution: { status: "completed" },
    error: expect.stringMatching(/checkout changed.*revision/i),
    artifacts: [],
  });
  expect(result.severityRubric).toEqual(severityRubric);
});

test
  .skipIf(process.platform === "win32")
  .each(["paths", "diff", "reset", "wildcard", "nested"])(
  "a hosted scan follows safe.directory for a checkout of another account (%s)",
  async (scope) => {
    const input = await fixture();
    const { repository } = input;
    if (scope === "diff") {
      delete input.scope;
      input.baseRevision = input.revision;
      // Force cleanliness verification to read the tree into a private index.
      git(
        repository,
        "update-index",
        "--assume-unchanged",
        "service-b/index.ts",
      );
      git(repository, "rm", "-q", "service-a/index.ts");
      git(repository, "commit", "-qm", "remove file");
      input.revision = git(repository, "rev-parse", "HEAD");
    }
    if (scope === "wildcard") delete input.scope;
    const home = await temporaryDirectory();
    const config = join(home, ".gitconfig");
    if (scope === "nested") {
      delete input.scope;
      input.baseRevision = input.revision;
      await addSubmodule(repository);
      input.revision = git(repository, "rev-parse", "HEAD");
      git(home, "config", "--file", config, "safe.directory", "*");
      await otherOwnerGit(home, join(repository, "dependency"));
    } else await otherOwnerGit(home, repository);
    if (scope === "paths" || scope === "reset")
      git(home, "config", "--file", config, "safe.directory", repository);
    const grant =
      scope === "reset" ? "" : scope === "wildcard" ? "*" : repository;
    const { messages, code, stderr } = await runHostCli(
      process.execPath,
      [join(import.meta.dirname, "../src/cli.ts"), "scan", "--host"],
      { id: "run", method: "run", params: input },
      async (message, send) => {
        if (message.method !== "execution.run") return;
        // The executor keeps its own home directory and Git configuration.
        const keys = Object.keys(message.params.runtime.environment);
        expect(keys.filter((key) => /^(HOME$|GIT_)/iu.test(key))).toEqual([]);
        await writeDraft(message.params);
        send({ id: message.id, result: receipt(message.params) });
      },
      {
        env: {
          GIT_CONFIG_COUNT: scope === "paths" ? "1" : "2",
          GIT_CONFIG_KEY_0: "http.extraHeader",
          GIT_CONFIG_VALUE_0: "synthetic-header",
          GIT_CONFIG_KEY_1: "safe.directory",
          GIT_CONFIG_VALUE_1: grant,
          HOME: home,
          PATH: [home, process.env["PATH"]].join(delimiter),
          TMPDIR: process.env["TMPDIR"],
        },
      },
    );
    if (scope !== "paths" && scope !== "diff") {
      expect(code).not.toBe(0);
      expect(
        messages.some((message) => message.method === "execution.run"),
      ).toBe(false);
      return;
    }
    expect(code, stderr || JSON.stringify(messages.at(-1))).toBe(0);
    expect(messages.at(-1).result.status).toBe("completed");
  },
);

test("hosted scopes and snapshots use the original commit", async () => {
  const input = await fixture();
  const { repository, revision } = input;
  const path = "local.ts";
  await appendFile(join(repository, path), "local");
  git(repository, "add", path);
  git(repository, "commit", "-qm", "add local file");
  git(repository, "replace", revision, "HEAD");
  git(repository, "update-ref", "HEAD", revision);

  const executor = draftExecutor();
  await expect(
    runHostedScan({ ...input, scope: { paths: [path] } }, { executor }),
  ).rejects.toMatchObject({ reason: "scope_missing" });
  expect(executor.run).not.toHaveBeenCalled();

  // A path present in the original commit is valid, but the staged file
  // still makes this a worktree scan.
  const result = await runHostedScan(input, { executor });
  expect(result.status).toBe("completed");
  const { scan } = await readJson<ScanManifest>(
    join(result.outputDirectory, "scan-manifest.json"),
  );
  expect(scan.target).toMatchObject({
    kind: "git_worktree",
    revision,
    snapshotDigest: expect.any(String),
  });
});

test("a frozen diff base is sufficient and cannot be narrowed or overridden", async () => {
  const params = await fixture();
  params.baseRevision = params.revision;
  expect((await protocolError(params)).data).toEqual({
    reason: "scope_syntax",
  });
  params.scope = { paths: ["."], excludePaths: ["service-a"] };
  expect((await protocolError(params)).data).toEqual({
    reason: "scope_syntax",
  });
  delete params.scope;
  git(params.repository, "commit", "--allow-empty", "-qm", "next");
  params.revision = git(params.repository, "rev-parse", "HEAD");
  expect((await protocolError(params, "HEAD")).data).toEqual({
    reason: "revision_mismatch",
  });
  // Even a local replacement of the wrong type must not hide the frozen base.
  git(
    params.repository,
    "update-ref",
    `refs/replace/${params.baseRevision}`,
    "HEAD^{tree}",
  );
  const executor = draftExecutor(({ runtime }) => {
    expect(runtime.environment["CODEX_SECURITY_POLICY_BASE"]).toBe(
      params.baseRevision,
    );
  });
  expect(await runHostedScan(params, { executor })).toMatchObject({
    status: "completed",
    baseRevision: params.baseRevision,
  });
});

test.each(["valid", "tampered"] as const)(
  "scan --host receives an immediate cancellation with a %s rubric",
  async (rubric) => {
    const params = await fixture();
    params.severityRubric =
      rubric === "valid"
        ? severityRubric
        : { ...severityRubric, markdown: severityRubric.markdown.trimEnd() };
    const input = new PassThrough();
    const output = capture();
    const run = main(["scan", "--host=true"], output.stream, capture().stream, {
      ...dependencies(),
      recordsInput: input,
    });
    try {
      send(input, { id: "run", method: "run", params });
      send(input, { method: "cancel", params: { id: "run" } });
      expect(await run).toBe(rubric === "valid" ? 1 : 2);
      const messages = parseJsonLines(output.text());
      expect(messages).toHaveLength(1);
      expect(messages[0]).toMatchObject({ jsonrpc: "2.0", id: "run" });
      if (rubric === "tampered") {
        expect(messages[0].error).toMatchObject({
          code: -32602,
          message: expect.stringContaining("SHA-256"),
        });
      } else {
        expect(messages[0].result).toMatchObject({
          status: "canceled",
          identity: params.identity,
          repository: params.repository,
          revision: params.revision,
          scope: params.scope,
          severityRubric,
          outputDirectory: params.outputDirectory,
          provenance: { buildId: params.identity.buildId },
          artifacts: [],
        });
        expect(messages[0].result).not.toHaveProperty("scanId");
        expect(messages[0].result).not.toHaveProperty("execution");
      }
    } finally {
      input.destroy();
    }
  },
);

test.each([
  { args: ["scan", "--host", "--path", "service-a"] },
  { args: ["scan", "--host", "--exclude-path", "generated"] },
  { args: ["scan", ".", "--host"] },
  { args: ["scan", "--host", "--diff"] },
  { args: ["scan", "--host", "--diff=main", "--diff=other"] },
  { args: ["scan", "--host", "--diff", "main", "--head", "other"] },
  { args: ["patch", "--host", "--create-pr"] },
  { args: ["verify-fix", "finding.md", "--host"] },
])("host mode rejects unsupported combinations $args", async ({ args }) => {
  const { stdout, stderr } = await expectCliExit(2, args, dependencies());
  expect(stdout).toBe("");
  expect(stderr).toContain("--host must be used alone");
});

test("--host=false leaves a scan preview in CLI mode", async () => {
  const { stdout } = await expectCliExit(
    0,
    ["scan", ".", "--host=false", "--dry-run", "--json"],
    dependencies(),
  );
  expect(JSON.parse(stdout).dryRun).toBe(true);
});

test.each(["paths", "diff", "cancel"])(
  "CLI pipes retain reasoning effort, progress and execution receipts (%s)",
  async (scenario) => {
    const cancel = scenario === "cancel";
    const input = await fixture(
      scenario === "paths" ? ["service-a/generated.ts"] : [],
    );
    const baseRevision = scenario === "diff" ? input.revision : undefined;
    if (baseRevision) {
      delete input.scope;
      git(input.repository, "rm", "service-a/index.ts");
      git(input.repository, "commit", "-qm", "remove file");
      input.revision = git(input.repository, "rev-parse", "HEAD");
    }
    if (scenario === "paths") {
      input.scope = {
        paths: ["service-a"],
        excludePaths: ["missing", "service-a/generated.ts"],
      };
    }
    if (!cancel) {
      input.reasoningEffort = "synthetic-future-effort";
      input.ownerSuggestions = true;
      input.severityRubric = severityRubric;
    }
    const usage = { input_tokens: 88 };
    let requestId: string | undefined;
    const { messages, code, stderr } = await runHostCli(
      process.execPath,
      [
        join(import.meta.dirname, "../src/cli.ts"),
        "scan",
        ...(baseRevision ? ["--diff", "HEAD~1"] : []),
        "--host",
      ],
      { id: "run", method: "run", params: input },
      async (message, send) => {
        if (message.method === "execution.run") {
          for (const key of ["OPENAI_API_KEY", "CODEX_API_KEY"])
            expect(message.params.runtime.environment).not.toHaveProperty(key);
          expect(message.params.reasoningEffort).toBe(input.reasoningEffort);
          expect(message.params.scope).toEqual(input.scope ?? { paths: ["."] });
          expect(
            message.params.runtime.environment.CODEX_SECURITY_SURFACE,
          ).toBe("cli");
          if (cancel) {
            expect(message.params).not.toHaveProperty("severityRubric");
            expect(message.params.prompt).not.toContain('"severityRubric"');
          } else {
            expect(message.params.severityRubric).toEqual(severityRubric);
            expect(message.params.prompt).toContain(
              JSON.stringify({ severityRubric: message.params.severityRubric }),
            );
          }
          expect(message.params.baseRevision).toBe(baseRevision);
          if (baseRevision) {
            expect(message.params.prompt).toContain("security-diff-scan");
            expect(message.params.prompt).not.toContain(
              "complete_codex_security_scan",
            );
          }
          requestId = message.params.requestId;
          for (const event of [
            progressEvent,
            reviewProgressEvent,
            {
              type: "progress",
              progress: {
                phase: "discovery",
                filesCompleted: 3,
                filesTotal: 2,
              },
            },
            { invalid: true },
          ])
            send({
              method: "execution.progress",
              params: { requestId, event },
            });
          if (cancel) {
            send({ method: "cancel", params: { id: "run" } });
          } else {
            await writeDraft(message.params);
            send({
              id: message.id,
              result: receipt(message.params, {
                sessionId: "fake-host",
                usage,
              }),
            });
          }
        } else if (message.method === "execution.cancel") {
          expect(message.params.requestId).toBe(requestId);
          send({
            id: requestId,
            result: receipt(message.params, {
              status: "canceled",
              sessionId: "fake-host",
              usage,
            }),
          });
        }
      },
      {
        env: {
          PATH: process.env["PATH"],
          TMPDIR: process.env["TMPDIR"],
          SYSTEMROOT: process.env["SYSTEMROOT"],
          OPENAI_API_KEY: "host-primary",
          CODEX_API_KEY: "host-secondary",
        },
      },
    );
    expect(code, stderr).toBe(cancel ? 1 : 0);
    expect(
      messages.filter((message) => message.method === "execution.run"),
    ).toHaveLength(1);
    for (const event of [progressEvent, reviewProgressEvent])
      expect(messages).toContainEqual({
        jsonrpc: "2.0",
        method: "scan.progress",
        params: { id: "run", event },
      });
    const response = messages.at(-1);
    expect(response.result.baseRevision).toBe(baseRevision);
    if (baseRevision) {
      const { scan } = await readJson<ScanManifest>(
        join(input.outputDirectory, "scan-manifest.json"),
      );
      expect(scan).toMatchObject({
        mode: "branch_diff",
        target: {
          kind: "git_diff",
          baseRevision,
          headRevision: input.revision,
        },
      });
    }
    expect(response).toMatchObject({
      id: "run",
      result: {
        status: cancel ? "canceled" : "completed",
        execution: { sessionId: "fake-host", usage },
      },
    });
    expect(
      messages
        .filter((message) => message.method === "scan.progress")
        .some(
          ({ params: { event } }) =>
            event.invalid ||
            event.progress?.filesCompleted > event.progress?.filesTotal,
        ),
    ).toBe(false);
    if (cancel) {
      expect(response.result).not.toHaveProperty("severityRubric");
    } else {
      expect(response.result.severityRubric).toEqual(severityRubric);
      const manifest = await readFile(
        join(input.outputDirectory, "scan-manifest.json"),
        "utf8",
      );
      expect(manifest).not.toContain("owner-suggestions.json");
      expect(response.result).not.toHaveProperty("ownerSuggestionsError");
      expect(response.result.artifacts).toContainEqual(
        expect.objectContaining({ path: "owner-suggestions.json" }),
      );
      expect(
        await readJson(join(input.outputDirectory, "owner-suggestions.json")),
      ).toMatchObject({
        schemaVersion: 2,
        revision: input.revision,
        results: [],
      });
    }
  },
);

const progressEvent: ScanExecutionEvent = {
  type: "progress",
  progress: { phase: "discovery", filesCompleted: 1, filesTotal: 2 },
};
const reviewProgressEvent: ScanExecutionEvent = {
  type: "progress",
  progress: {
    ...progressEvent.progress,
    phase: "validation",
    reviewItems: { completed: 3, total: 4 },
  },
};

test.each([
  { completed: -1, total: 4 },
  { completed: 5, total: 4 },
  { completed: 1.5, total: 4 },
])("rejects invalid hosted review counts %j", (reviewItems) => {
  expect(
    ScanExecutionEventSchema.safeParse({
      ...progressEvent,
      progress: { ...progressEvent.progress, reviewItems },
    }).success,
  ).toBe(false);
});

const activityEvent: ScanExecutionEvent = {
  type: "activity",
  activity: {
    id: "activity-1",
    kind: "tool",
    status: "running",
    description: "Reading selected files",
    paths: ["service-a/index.ts"],
  },
};

test("empty or root-mixed explicit scopes fail instead of broadening", () => {
  expect(() => normalizeHostedPaths([])).toThrow();
  expect(() => normalizeHostedPaths(["service-a", "."])).toThrow();
  expect(() => normalizeHostedPaths(["service-a", "./"])).toThrow();
  expect(normalizeHostedPaths()).toEqual(["."]);
  expect(normalizeHostedPaths(["\u{10000}", "\uE000"])).toEqual([
    "\uE000",
    "\u{10000}",
  ]);
});

test("standalone SDK forwards progress and seals a full scan despite observer and cleanup errors", async () => {
  using _close = failHostedCleanup();
  const input = await fixture();
  delete input.scope;
  const events: ScanExecutionEvent[] = [];
  const executor = draftExecutor((request, options) => {
    expect(request.scope.paths).toEqual(["."]);
    // @ts-expect-error A JavaScript executor can send an invalid event.
    options.onEvent?.({ type: "invalid" });
    options.onEvent?.(structuredClone(progressEvent));
    const activity = structuredClone(activityEvent);
    options.onEvent?.(activity);
    activity.activity.paths.push("mutated after dispatch");
  });
  class Options {
    get executor() {
      return executor;
    }
    onEvent(event: ScanExecutionEvent) {
      events.push(event);
      throw new Error("Optional observer failed");
    }
  }
  const result = await runHostedScan(input, new Options());
  expect(result.status, JSON.stringify(result)).toBe("completed");
  expect(executor.run).toHaveBeenCalledTimes(1);
  const [request] = executor.run.mock.calls[0]!;
  expect(result).toMatchObject({
    identity: input.identity,
    scanId: request.scanId,
  });
  expect(result.execution).toEqual(receipt(request));
  expect(result.scope.paths).toEqual(["."]);
  const manifest = await readJson(
    join(input.outputDirectory, "scan-manifest.json"),
  );
  expect(manifest).toMatchObject({
    scan: { mode: "repository", scope: { includePaths: ["."] } },
  });
  const paths = result.artifacts.map((a) => a.path);
  expect(paths).toContain("scan-manifest.json");
  expect(paths).not.toContain("owner-suggestions.json");
  expect(events).toEqual([progressEvent, activityEvent, cleanupEvent]);
});

async function telemetry(input: HostedScanInput) {
  const journal = await readOperationTelemetry(input.stateDirectory);
  const finished = journal.events.filter(
    (entry) => entry.type === "attempt_finished",
  );
  expect(finished).toHaveLength(1);
  return finished[0]!;
}

const usage = { input_tokens: 123, cached_input_tokens: 0, output_tokens: 7 };
const remoteError = {
  code: -32010,
  message: "Recorded remote outcome",
  data: { remoteTurnId: "turn-1" },
};

test.each([
  ["failed", "host-session", undefined, "failed"],
  ["failed", undefined, "cancel", "canceled"],
  ["acceptance_unknown", undefined, undefined, "acceptance_unknown"],
  ["acceptance_unknown", "host-session", "cancel", "acceptance_unknown"],
  ["canceled", "host-session", undefined, "canceled"],
  ["canceled", "host-session", "deadline", "failed"],
] as const)(
  "host outcome %s, session %p and caller interruption %p yield a measured %s scan",
  async (status, sessionId, stop, scanStatus) => {
    const input = await fixture();
    const unpriced = status === "failed" && stop === undefined;
    if (unpriced) input.model = "unpriced-model";
    const outcome = { status, sessionId, usage, error: remoteError };
    input.severityRubric = { ...severityRubric };
    const controller = new AbortController();
    const run = mock<ScanExecutor["run"]>(async (request, options) => {
      expect(request.severityRubric).toEqual(severityRubric);
      Reflect.set(request.severityRubric!, "markdown", "Edited by executor.");
      if (stop) {
        controller.abort(
          stop === "deadline"
            ? new DOMException("Host deadline exceeded", "TimeoutError")
            : undefined,
        );
        expect(options.signal.aborted).toBe(true);
      }
      return receipt(request, outcome);
    });
    const pending = runHostedScan(input, {
      signal: controller.signal,
      executor: { run },
    });
    input.severityRubric.markdown = "Edited by caller.";
    const terminal = await pending;
    expect(run).toHaveBeenCalledTimes(1);
    const [request] = run.mock.calls[0]!;
    expect(terminal.execution).toEqual(receipt(request, outcome));
    expect(terminal).toMatchObject({
      status: scanStatus,
      artifacts: [],
      severityRubric,
    });
    const { scanId } = request;
    expect(terminal.scanId).toBe(scanId);
    expect(
      readSavedScanLifecycle(
        { CODEX_SECURITY_STATE_DIR: input.stateDirectory },
        scanId,
      ),
    ).toMatchObject({
      scanId,
      status: scanStatus === "canceled" ? "canceled" : "failed",
    });
    const finished = await telemetry(input);
    expect(request.runtime.requestMetadata).not.toHaveProperty(
      "codex_security_provider",
    );
    expect(finished).not.toHaveProperty("providerFamily");
    expect(finished).toMatchObject({
      outcome: scanStatus === "acceptance_unknown" ? "unresolved" : scanStatus,
      failureCategory: scanStatus === "canceled" ? "canceled" : "execution",
      measurement: {
        coverage: "complete",
        usage: { input_tokens: 123, output_tokens: 7, total_tokens: 130 },
      },
    });
    const summary = summarizeOperationTelemetry([finished]);
    expect(summary.pricedAttempts).toBe(unpriced ? 0 : 1);
    if (unpriced) {
      expect(finished.measurement?.cost).toBeNull();
      expect(summary.totalEstimatedCostUsd).toBeNull();
    } else {
      expect(summary.totalEstimatedCostUsd).toBeGreaterThan(0);
    }
  },
);

test("failed hosted config preparation removes its temporary runtime home", async () => {
  const input = await fixture();
  const executor = noExecution();
  const controller = new AbortController();
  const run = CodexSecurity.prototype.run;
  using _cancel = spyOn(CodexSecurity.prototype, "run").mockImplementation(
    function (this: CodexSecurity, ...args) {
      return run.apply(this, args).finally(() => controller.abort());
    },
  );
  let runtimeHome: string | undefined;
  const writeConfig = spyOn(config, "writeCodexConfig").mockImplementation(
    async (path) => {
      runtimeHome = dirname(path);
      throw new Error("Synthetic hosted config preparation failed");
    },
  );
  try {
    const result = await runHostedScan(input, {
      executor,
      signal: controller.signal,
    });
    expect(result).toMatchObject({
      status: "failed",
      error: "Synthetic hosted config preparation failed",
    });
    expect(executor.run).not.toHaveBeenCalled();
    expect(runtimeHome).toBeDefined();
    await expect(stat(runtimeHome!)).rejects.toMatchObject({ code: "ENOENT" });
  } finally {
    writeConfig.mockRestore();
    if (runtimeHome !== undefined) await removeTemporaryDirectory(runtimeHome);
  }
});

const cleanupEvent: ScanExecutionEvent = {
  type: "activity",
  activity: {
    id: "runtime.cleanup",
    kind: "message",
    status: "failed",
    description: expect.stringContaining(cleanupFailureMessage),
    paths: [],
  },
};
test("wire cleanup failure retains an uncertain terminal result and reports cleanup separately", async () => {
  const params = await fixture();
  const input = new PassThrough();
  const output = new PassThrough();
  const lines = createInterface({ input: output });
  type Message = { jsonrpc: "2.0" } & (
    | { method: "execution.run"; params: ScanExecutionRequest; id: string }
    | {
        method: "scan.progress";
        id?: never;
        params: { id: string; event: ScanExecutionEvent };
      }
    | { method?: never; id: string; result: hostedScan.HostedScanResult }
  );
  const messages: Message[] = [];
  let execution: ScanExecutionResult | undefined;
  using _close = failHostedCleanup();
  try {
    const finished = runHostedScanProtocol(input, output).finally(() =>
      output.end(),
    );
    send(input, { id: "run", method: "run", params });
    for await (const line of lines) {
      const message: Message = JSON.parse(line);
      messages.push(message);
      if (message.method === "execution.run") {
        execution = receipt(message.params, {
          status: "acceptance_unknown",
          sessionId: "known-host-session",
          usage: { authoritative_snapshot: { input_tokens: 42 } },
          error: remoteError,
        });
        send(input, { id: message.id, result: execution });
      }
    }
    expect(await finished).toBe(1);
    expect(
      messages.filter((message) => message.method === "execution.run"),
    ).toHaveLength(1);
    expect(messages.filter((message) => message.id === "run")).toHaveLength(1);
    expect(messages.at(-1)).toMatchObject({
      id: "run",
      result: {
        status: "acceptance_unknown",
        error: remoteError.message,
        artifacts: [],
        execution,
      },
    });
    expect(messages.at(-1)).toHaveProperty("result.execution", execution);
    expect(messages.filter((message) => "error" in message)).toEqual([]);
    expect(messages).toContainEqual({
      jsonrpc: "2.0",
      method: "scan.progress",
      params: {
        id: "run",
        event: cleanupEvent,
      },
    });
  } finally {
    lines.close();
    input.destroy();
    output.destroy();
  }
});

async function hostedHistory(input: HostedScanInput, scanId: string) {
  return runWorkbench(
    {
      pluginRoot: PLUGIN_ROOT,
      environment: {
        PATH: process.env["PATH"],
        SYSTEMROOT: process.env["SYSTEMROOT"],
        CODEX_SECURITY_STATE_DIR: input.stateDirectory,
      },
    },
    ["get-scan", "--scan-id", scanId],
  );
}

test.each([false, true])(
  "stopping after registration retains scan identity before executor dispatch (timeout=%p)",
  async (timedOut) => {
    const input = await fixture();
    const controller = new AbortController();
    const executor = noExecution();
    const run = CodexSecurity.prototype.run;
    using _cancel = spyOn(CodexSecurity.prototype, "run").mockImplementation(
      function (this: CodexSecurity, repository, options) {
        return run.call(this, repository, {
          ...options,
          onScanRegistered(scan) {
            options?.onScanRegistered?.(scan);
            controller.abort(
              timedOut
                ? new DOMException("Host deadline exceeded", "TimeoutError")
                : undefined,
            );
          },
        });
      },
    );
    const result = await runHostedScan(input, {
      signal: controller.signal,
      executor,
    });
    const status = timedOut ? "failed" : "canceled";
    expect(result.status).toBe(status);
    expect(executor.run).not.toHaveBeenCalled();
    expect(result.scanId).toBeString();
    expect(result.execution).toBeUndefined();
    const history = await hostedHistory(input, result.scanId!);
    expect(history["scan"]).toMatchObject({
      scanId: result.scanId,
      scanDir: result.outputDirectory,
      progress: { status, phase: "preflight" },
      lifecycle: { status },
    });
  },
);

test("an executor failure preserves a cancellation committed by the workbench", async () => {
  const input = await fixture();
  const result = await runHostedScan(input, {
    executor: {
      async run(request) {
        const { pluginRoot, environment } = request.runtime;
        await runWorkbench({ pluginRoot, environment }, [
          "cancel-scan",
          "--scan-id",
          request.scanId,
        ]);
        return receipt(request, { status: "failed" });
      },
    },
  });
  expect(result).toMatchObject({
    status: "canceled",
    execution: { status: "failed" },
  });
});

test("a late cancel preserves a previously committed hosted failure", async () => {
  const input = await fixture();
  const controller = new AbortController();
  using _cancel = abortOnFailedLifecycle(controller);
  const result = await runHostedScan(input, {
    signal: controller.signal,
    executor: {
      run: async (request) =>
        receipt(request, { status: "failed", message: "Recorded failure" }),
    },
  });
  expect(result).toMatchObject({
    status: "failed",
    execution: { status: "failed", message: "Recorded failure" },
  });
  expect(controller.signal.aborted).toBe(true);
  expect(await telemetry(input)).toMatchObject({
    outcome: "failed",
    failureCategory: "execution",
  });
  const history = await hostedHistory(input, result.scanId!);
  expect(history["scan"]).toMatchObject({
    scanId: result.scanId,
    progress: { status: "failed", phase: "threat_model" },
  });
});

test.each([
  { status: "completed" as const, sessionId: "known-session", mutate: false },
  { status: "failed" as const, sessionId: undefined, mutate: false },
  { status: "completed" as const, sessionId: "known-session", mutate: true },
])(
  "$status mismatched execution receipts (mutate request: $mutate) are retained without accounting or retry",
  async ({ status, sessionId, mutate }) => {
    const input = await fixture();
    const usage = { input_tokens: 9, output_tokens: 1 };
    const executor = {
      run: mock(async (request: ScanExecutionRequest) => {
        if (mutate) request.requestId = "other-request";
        return receipt(
          { requestId: "other-request" },
          { status, sessionId, usage },
        );
      }),
    };
    const result = await runHostedScan(input, { executor });
    expect(executor.run).toHaveBeenCalledTimes(1);
    expect(result.status).toBe("acceptance_unknown");
    expect(result.execution?.requestId).toBe("other-request");
    expect(result.execution?.sessionId).toBe(sessionId);
    expect(result.execution?.usage).toEqual(usage);
    expect(result.artifacts).toEqual([]);
    const terminal = await telemetry(input);
    expect(terminal).toMatchObject({ outcome: "unresolved" });
    expect(terminal?.measurement?.usage ?? null).toBeNull();
    expect(terminal?.measurement?.cost ?? null).toBeNull();
    const saved = await hostedHistory(input, result.scanId!);
    const scan = saved["scan"] as Record<string, unknown>;
    expect(scan).toBeDefined();
    expect(scan["usage"]).toMatchObject({
      coverage: "unavailable",
      threadCount: 0,
    });
    expect(scan["usage"]).not.toHaveProperty("totalTokens");
    expect(scan["cost"] ?? null).toBeNull();
  },
);

test("a host can retry the same uncertain attempt or start another with the frozen rubric", async () => {
  const input = await fixture();
  const ids = new Set();
  for (const [index, status] of (
    ["acceptance_unknown", "canceled", "completed"] as const
  ).entries()) {
    const identity = {
      ...input.identity,
      attemptId: index === 2 ? "new-attempt" : "original",
    };
    const run = mock<ScanExecutor["run"]>(async (request) => {
      if (status === "completed") await writeDraft(request);
      return receipt(request, { status });
    });
    const result = await runHostedScan(
      {
        ...input,
        identity,
        outputDirectory: join(input.outputDirectory, String(index)),
        severityRubric,
      },
      { executor: { run } },
    );
    expect(run).toHaveBeenCalledTimes(1);
    const [request] = run.mock.calls[0]!;
    expect(request).toMatchObject({ identity, severityRubric });
    expect(request.prompt).toContain(JSON.stringify(severityRubric.markdown));
    expect(request.prompt).toContain(severityRubric.sha256);
    expect(result).toMatchObject({
      identity,
      status,
      severityRubric,
      execution: { requestId: request.requestId, status },
    });
    ids.add(request.requestId);
  }
  expect(ids.size).toBe(3);
});

test.each(["cancel", "signal"])(
  "blocked execution request terminates on %s",
  async (action) => {
    const params = await fixture();
    const input = new PassThrough();
    const controller = new AbortController();
    const { output, writing, release } = blockedOutput("execution.run");
    const run = spyOn(hostedScan, "runHostedScanInternal");
    try {
      const finished = runHostedScanProtocol(input, output, controller.signal);
      send(input, { id: "run", method: "run", params });
      await writing;
      if (action === "cancel")
        send(input, { method: "cancel", params: { id: "run" } });
      else controller.abort();
      expect(await finished).toBe(2);
      expect(output.destroyed).toBe(true);
      expect(run).toHaveBeenCalledTimes(1);
      const result = (await run.mock.results[0]!.value) as Awaited<
        ReturnType<typeof runHostedScan>
      >;
      expect(result.status).toBe("acceptance_unknown");
      expect(
        readSavedScanLifecycle(
          { CODEX_SECURITY_STATE_DIR: params.stateDirectory },
          result.scanId!,
        ),
      ).toMatchObject({ status: "failed" });
    } finally {
      release();
      input.destroy();
      output.destroy();
      // Transport cancellation can finish before the scan closes its client.
      await Promise.allSettled(run.mock.results.map(({ value }) => value));
      run.mockRestore();
    }
  },
);

test.each(["result", "error"])(
  "output closure interrupts a blocked terminal %s without a second response",
  async (terminal) => {
    const input = new PassThrough();
    const { output, writing, release, write } = blockedOutput();
    const finished = runHostProtocol(input, output, {
      label: "Scan",
      requestMethod: "execution.run",
      async run() {
        if (terminal === "error") throw new Error("Invalid run parameters");
        return { status: "completed" };
      },
    });
    send(input, { id: "run", method: "run", params: {} });
    await writing;
    input.end();
    output.destroy();
    try {
      expect(await finished).toBe(2);
      expect(write).toHaveBeenCalledTimes(1);
    } finally {
      release();
      input.destroy();
      output.destroy();
    }
  },
);

test("the exported contract fixture matches v2 and rejects explicit empty scope", async () => {
  const fixture = hostedContract;
  const input = HostedScanInputSchema.parse(fixture.run.params);
  expect(input.severityRubric).toEqual(severityRubric);
  expect(fixture.execution.params.severityRubric).toEqual(severityRubric);
  expect(input.scope).toEqual({
    paths: ["service-a", "service-b"],
    excludePaths: ["service-a/generated"],
  });
  expect(
    HostedScanInputSchema.safeParse({
      ...fixture.run.params,
      scope: { paths: [] },
    }).success,
  ).toBe(false);
  expect(
    HostedScanInputSchema.safeParse({ ...fixture.run.params, scope: undefined })
      .success,
  ).toBe(true);
  expect(fixture.terminal.id).toBe(fixture.run.id);
  expect(fixture.terminal.result).toMatchObject({
    version: 2,
    status: "completed",
    identity: fixture.run.params.identity,
    scope: fixture.run.params.scope,
    severityRubric,
    scanId: fixture.execution.params.scanId,
    execution: ScanExecutionResultSchema.parse(fixture.response.result),
  });
});

test("standalone SDK rejects local scan options and configuration before dispatch", async () => {
  const input = await fixture();
  const executor = noExecution();
  for (const extra of [
    { mode: "deep" },
    { config: { codexOverrides: { profile: "local" } } },
  ])
    await expect(
      runHostedScan({ ...input, ...extra }, { executor }),
    ).rejects.toThrow("Unrecognized key");
  expect(executor.run).not.toHaveBeenCalled();
});

test("ordinary SDK rejects the removed hosted option instead of using local inference", async () => {
  await using client = new CodexSecurity();
  await expect(
    client.run("unused-repository", {
      // @ts-expect-error Legacy JavaScript callers must fail before local inference.
      hosted: {},
    }),
  ).rejects.toThrow("Use runHostedScan with an executor");
});

const hostRequest = { id: "run", method: "run", params: {} };
function hostOperation(run: Parameters<typeof runHostProtocol>[2]["run"]) {
  return { label: "Scan", requestMethod: "execution.run", run };
}

test.each(["invalid", "truncated", "valid"])(
  "decodes %s UTF-8 across host writes",
  async (variant) => {
    const input = new PassThrough();
    const output = capture();
    const run = mock(async () => ({ status: "completed" }));
    const finished = runHostProtocol(input, output.stream, hostOperation(run));
    input.write('{"jsonrpc":"2.0","id":"');
    input.write(Buffer.from([0xc3]));
    if (variant === "truncated") input.end();
    else {
      input.write(Buffer.from([variant === "valid" ? 0xa9 : 0xff]));
      input.write('","method":"run","params":{}}\r\n');
    }
    expect(await finished).toBe(variant === "valid" ? 0 : 2);
    expect(run).toHaveBeenCalledTimes(variant === "valid" ? 1 : 0);
    expect(JSON.parse(output.text())).toMatchObject(
      variant === "valid" ? { id: "é" } : { error: { code: -32700 } },
    );
    input.destroy();
  },
);

test("an already interrupted host never starts a buffered run", async () => {
  const input = new PassThrough();
  const run = mock(async () => ({ status: "completed" }));
  send(input, hostRequest);
  const code = await runHostProtocol(
    input,
    capture().stream,
    hostOperation(run),
    AbortSignal.abort(),
  );
  expect(code).toBe(2);
  expect(run).not.toHaveBeenCalled();
  input.destroy();
});

async function startHost(run: Parameters<typeof runHostProtocol>[2]["run"]) {
  const input = new PassThrough();
  const started = Promise.withResolvers<AbortSignal>();
  const finished = runHostProtocol(
    input,
    capture().stream,
    hostOperation((params, execute, signal, progress) => {
      started.resolve(signal);
      return run(params, execute, signal, progress);
    }),
  );
  send(input, hostRequest);
  return { input, finished, signal: await started.promise };
}

test("a disconnected host releases a scan that never settles", async () => {
  const { input, finished, signal } = await startHost(
    () => new Promise<never>(() => {}),
  );
  input.end();
  expect(await finished).toBe(2);
  expect(signal.aborted).toBe(true);
});

test("a disconnected host waits for local execution cleanup", async () => {
  let cleaned = false;
  const { input, finished } = await startHost(async (_params, execute) => {
    try {
      await execute("worker", {});
      return { status: "completed" };
    } finally {
      await new Promise<void>((resolve) => setImmediate(resolve));
      cleaned = true;
    }
  });
  input.end();
  expect(await finished).toBe(2);
  expect(cleaned).toBe(true);
});

test.each(["joined", "split"])(
  "keeps a receipt before malformed UTF-8 in %s reads",
  async (variant) => {
    let receipt: unknown;
    const { input, finished } = await startHost(async (_params, execute) => {
      receipt = await execute("worker", {});
      return { status: "failed" };
    });
    const result = { status: "failed", usage: { tokens: 27 } };
    const reply = Buffer.from(
      JSON.stringify({ jsonrpc: "2.0", id: "worker", result }) + "\r\n",
    );
    const invalid = Buffer.from([0xff]);
    if (variant === "joined") input.write(Buffer.concat([reply, invalid]));
    else {
      input.write(reply);
      input.write(invalid);
    }
    expect(await finished).toBe(2);
    expect(receipt).toEqual(result);
    input.destroy();
  },
);
