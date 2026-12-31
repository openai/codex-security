import { windowsCredentialDenials } from "./support/windows-acl.js";
import { shouldScheduleNativeSandboxTests } from "./support/native-sandbox.js";
import { expect, mock, test, afterEach } from "bun:test";
import { spawn } from "node:child_process";
import { existsSync, readFileSync, symlinkSync } from "node:fs";
import { mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { join, relative, win32 } from "node:path";
import { parse, stringify } from "smol-toml";
import { fileURLToPath } from "node:url";
import type { CodexSecuritySurface } from "../src/api.js";
import { readCodexHomeConfig } from "../src/auth.js";
import type { JsonObject } from "../src/config.js";
import { CheckpointedReviewRunner } from "../src/deduplication/checkpointed-review.js";
import { CodexReviewRunner } from "../src/deduplication/codex-review.js";
import { CodexDeduplicationReviewer } from "../src/deduplication/deduplication-reviewer.js";
import type {
  DeduplicationDiagnostic,
  DeduplicationDiagnosticObserver,
} from "../src/deduplication/diagnostics.js";
import { isReviewRefusal } from "../src/deduplication/refusal.js";
import { deduplicateScanDirectoryInternal } from "../src/deduplication/scan.js";
import { waitForRetry } from "../src/deduplication/retry.js";
import { FindingWorkflow } from "../src/finding-workflow.js";
import { privateLaunchRoot } from "../src/launch-profile-files.js";
import {
  canonicalConfigPath,
  codexExecutableReadPaths,
  resolveCodexCommand,
} from "../src/runtime.js";
import { environmentEntry } from "../src/scan-comparison.js";
import { VERSION } from "../src/version.js";
import { parseJsonLines } from "./support/json.js";
import {
  loopbackCodexEnvironment,
  loopbackModel,
  responseStream,
} from "./support/loopback-model.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { storedReviews, workflowFixture } from "./support/workflow-fixture.js";
import { legacyFindings } from "./plugin-root.js";

const fixture = fileURLToPath(
  new URL("fixtures/codex-review.mjs", import.meta.url),
);
const temporaryDirectory = useTestDirectory(afterEach, "codex-review-");
const apiKey = "synthetic-review-key";
const same = { decision: "SAME" };
const distinct = { decision: "DISTINCT" };
function submit(value: unknown, id = "decision", overrides: JsonObject = {}) {
  return {
    id,
    method: "item/tool/call",
    params: {
      tool: "submit_decisions",
      namespace: "review_validator",
      arguments: value,
      ...overrides,
    },
  };
}
function blocker(reason: string, id = "blocked") {
  return submit({ reason }, id, { tool: "submit_error" });
}
function response(text: string) {
  return {
    method: "item/completed",
    params: { item: { type: "agentMessage", text } },
  };
}
const completed = {
  method: "turn/completed",
  params: { turn: { status: "completed" } },
};
const invalid = submit({ decision: "UNKNOWN" }, "invalid");
const textOnly = [response('{"decision":"SAME"}'), completed];
const accepted = [submit(distinct), completed];
const success = { turns: [accepted] };
function failedTurn(message: string, codexErrorInfo: unknown) {
  return {
    turns: [
      [
        submit(same),
        {
          method: "turn/completed",
          params: {
            turn: { status: "failed", error: { message, codexErrorInfo } },
          },
        },
      ],
    ],
  };
}
function failedRequest(message: string, codexErrorInfo?: unknown) {
  return { requestError: { code: -32000, message, data: { codexErrorInfo } } };
}
type Session = {
  requestError?: unknown;
  ephemeral?: unknown;
  earlyTurnId?: string;
  turns?: readonly (readonly unknown[])[];
  stderr?: string;
  exitBeforeReply?: boolean;
};
interface Message {
  method?: string;
  id?: string;
  params?: Record<string, unknown>;
}
const review = {
  stage: "pair-review" as const,
  model: "gpt-5.6-sol",
  effort: "ultra",
  prompt: "Compare these reports.",
  schema: {
    type: "object",
    properties: { decision: { enum: ["SAME", "DISTINCT"] } },
    required: ["decision"],
    additionalProperties: false,
  },
  validate(value: unknown) {
    if (
      typeof value !== "object" ||
      !value ||
      !("decision" in value) ||
      (value.decision !== "SAME" && value.decision !== "DISTINCT")
    )
      throw new Error("Invalid decision");
    return { decision: value.decision };
  },
};

async function reviewServer(
  scripts: Session[] = [success],
  options: {
    signal?: AbortSignal;
    onDiagnostic?: DeduplicationDiagnosticObserver;
    surface?: CodexSecuritySurface;
  } = {},
) {
  const root = await temporaryDirectory();
  const home = join(root, "codex[1]");
  await mkdir(home);
  const configure = (config: JsonObject = {}) =>
    writeFile(
      join(home, "config.toml"),
      stringify({
        mcp_servers: { synthetic: { command: "synthetic-unused-command" } },
        ...config,
      }),
    );
  await configure();
  const gh = join(
    root,
    `gh${process.platform === "win32" ? "[2]" : "*?"}.path-雪\u007f`,
  );
  const env: NodeJS.ProcessEnv = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    TEMP: process.env["TEMP"],
    TMP: process.env["TMP"],
    CODEX_HOME: home,
    GH_CONFIG_DIR: gh,
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
    OPENAI_API_KEY: apiKey,
  };
  const sessions: {
    command: string;
    args: readonly string[];
    env: NodeJS.ProcessEnv;
    cwd: string;
    messages: () => Message[];
  }[] = [];
  const wait = mock<typeof waitForRetry>(async () => {});
  const runner = new CodexReviewRunner(
    env,
    (command, args, spawnOptions) => {
      const script = scripts[sessions.length] ?? scripts.at(-1);
      const path = join(root, `session-${sessions.length}.jsonl`);
      sessions.push({
        command,
        args,
        env: spawnOptions.env!,
        cwd: spawnOptions.cwd as string,
        messages: () => parseJsonLines<Message>(readFileSync(path, "utf8")),
      });
      return spawn(
        process.execPath,
        [fixture, path, JSON.stringify(script)],
        spawnOptions,
      );
    },
    options.signal,
    root,
    { wait, random: () => 0.25 },
    options.onDiagnostic,
    options.surface,
  );
  return {
    runner,
    run: () => runner.run(review),
    sessions,
    wait,
    env,
    home,
    root,
    gh,
    configure,
  };
}

function configArg(args: readonly string[], key: string) {
  const entry = args.find((value) => value.startsWith(key + "="))!;
  return parse("value" + entry.slice(key.length))["value"];
}
function thread(messages: Message[]) {
  return messages.find((m) => m.method === "thread/start")?.params;
}
function login(messages: Message[]) {
  return messages.find((m) => m.method === "account/login/start");
}
const literalDeny = { ".": "deny" };
const policyReason = "The model refused the deduplication review.";
const transportReason = "Codex review transport failed.";
const modelReason = "Codex review turn failed.";
const noVerdict = "Codex did not submit a validated review";
function failure(
  category: string,
  attempts: number,
  reason: string,
  display: string,
) {
  return {
    name: "DeduplicationReviewError",
    message: `Codex did not complete a validated deduplication review. Findings are unchanged; retry the command. Reason: ${display}`,
    metadata: {
      stage: "pair-review",
      model: "gpt-5.6-sol",
      category,
      attempts,
      reason,
    },
  };
}

test("accepts only the first valid decision from the active review tool", async () => {
  const wrong = [
    submit(same, "wrong-thread", { threadId: "other" }),
    submit(same, "wrong-tool", { tool: "other" }),
    submit(same, "wrong-namespace", { namespace: null }),
    submit({ reason: "Unrelated blocker" }, "wrong-blocker", {
      tool: "submit_error",
      threadId: "other",
    }),
  ];
  const failedLookup = {
    method: "item/completed",
    params: {
      item: { type: "commandExecution", status: "failed", exitCode: 1 },
    },
  };
  const server = await reviewServer([
    {
      turns: [
        [
          ...wrong,
          invalid,
          failedLookup,
          submit(distinct),
          submit(same, "late"),
          completed,
        ],
      ],
    },
  ]);
  const validate = mock(review.validate);
  expect(await server.runner.run({ ...review, validate })).toEqual(distinct);
  expect(validate.mock.calls).toEqual([[{ decision: "UNKNOWN" }], [distinct]]);
  expect(server.sessions).toHaveLength(1);
  const messages = server.sessions[0]!.messages();
  const reply = (id: string) => messages.find((m) => m.id === id);
  for (const { id } of wrong)
    expect(reply(id)).toMatchObject({ error: { code: -32601 } });
  expect(reply("invalid")).toMatchObject({
    result: {
      success: false,
      contentItems: [
        { text: expect.stringMatching(/Invalid decision.*Resubmit/) },
      ],
    },
  });
  for (const id of ["decision", "late"])
    expect(reply(id)).toMatchObject({ result: { success: true } });
});

test("requires a boolean ephemeral flag before sending the review prompt", async () => {
  const server = await reviewServer([{ ...success, ephemeral: "false" }]);
  await expect(server.run()).rejects.toThrow("ephemeral review thread");
  expect(
    server.sessions[0]!.messages().some((m) => m.method === "turn/start"),
  ).toBe(false);
});

test("a conflicting early turn ID retries the review on a fresh thread", async () => {
  const server = await reviewServer([
    { earlyTurnId: "conflicting", turns: [[submit(same), completed]] },
    success,
  ]);
  expect(await server.run()).toEqual(distinct);
  expect(server.sessions).toHaveLength(2);
});

test("a duplicate thread reply cannot transfer a pending decision to another thread", async () => {
  const duplicate = JSON.stringify({
    id: 3,
    result: { thread: { id: "other", ephemeral: true, path: null } },
  });
  const server = await reviewServer([
    { turns: [[submit(same), duplicate, completed]] },
    success,
  ]);
  expect(await server.run()).toEqual(distinct);
  expect(server.sessions).toHaveLength(2);
  expect(
    server.sessions[0]!.messages().filter((m) => m.method === "turn/start"),
  ).toHaveLength(1);
});

test("prompts for correction on the same thread and ignores the previous turn", async () => {
  const staleStart = {
    method: "turn/started",
    params: { turn: { id: "turn-1" } },
  };
  const stale = submit(same, "stale", { turnId: "turn-1" });
  const staleEnd = {
    method: "turn/completed",
    params: { turn: { id: "turn-1", status: "completed" } },
  };
  const server = await reviewServer([
    {
      turns: [
        [invalid, completed],
        [staleStart, stale, staleEnd, ...accepted],
      ],
    },
  ]);
  expect(await server.run()).toEqual(distinct);
  expect(server.sessions).toHaveLength(1);
  const messages = server.sessions[0]!.messages();
  expect(messages.find((m) => m.id === "stale")).toMatchObject({
    error: { code: -32601 },
  });
  const prompts = messages
    .filter((m) => m.method === "turn/start")
    .map((m) => m.params);
  expect(prompts).toMatchObject([
    { threadId: "review-thread", input: [{ text: review.prompt }] },
    {
      threadId: "review-thread",
      input: [
        {
          text: expect.stringMatching(
            /Invalid decision[\s\S]*review_validator\.submit_decisions/,
          ),
        },
      ],
    },
  ]);
});

test("a required check can block a pending verdict without saving a checkpoint", async () => {
  const reason = "Artifact upload was blocked by the content policy.";
  const server = await reviewServer([
    {
      turns: [
        textOnly,
        [blocker(" ", "empty-reason"), submit(same), blocker(reason)],
      ],
    },
  ]);
  const workflow = new FindingWorkflow("blocked-review", server.env);
  await workflow.bind({});
  const repository = join(server.root, "source");
  await mkdir(repository);
  const runner = new CheckpointedReviewRunner(
    workflow,
    server.runner,
    await workflow.sourceSnapshot(repository),
    { allRepositories: true },
  );
  await expect(runner.run(review)).rejects.toMatchObject(
    failure(
      "model",
      2,
      "A required review check could not be completed.",
      "Required review check could not be completed: " + reason,
    ),
  );
  expect(storedReviews(server.env, workflow.id)).toEqual([]);
  const messages = server.sessions[0]!.messages();
  expect(messages.find((m) => m.id === "empty-reason")).toMatchObject({
    result: {
      success: false,
      contentItems: [{ text: expect.stringContaining("Resubmit") }],
    },
  });
  expect(messages.find((m) => m.id === "decision")).toMatchObject({
    result: { success: true },
  });
});

const flagged = "Request flagged for possible cybersecurity risk.";
const bioMessage = "This content was flagged for possible biological risk.";
const bioRequest =
  "This request has been flagged for possible biological risk.";
const misalignment =
  "This request was blocked due to a misalignment policy violation.";
const contentMessage = "The input was rejected by the content policy.";
const compactMessage = `Error running remote compact task:   ${contentMessage}  `;
const refusal = "I’m sorry, but I can’t assist with your request.";
const blocked = "Request blocked.";
const policyText = "Request rejection due to cyber_policy.";
const serviceOutage =
  "Safety policy: request refused because the service timed out";
const rejected = "Codex rejected the review request.";
const denied = { httpConnectionFailed: { httpStatusCode: 401 } };
test.each([
  [
    "request code",
    failedRequest(blocked, "misalignmentPolicyViolation"),
    blocked,
  ],
  ["request wording", failedRequest(policyText), policyText],
  ["turn code", failedTurn(blocked, "cyberPolicy"), blocked],
  ["turn wording", failedTurn(flagged, "other"), flagged],
  ["bare policy code", failedTurn("cyber_policy", "other"), "cyber_policy"],
  ["biological policy code", failedTurn(blocked, "bioPolicy"), blocked],
  ["legacy biological policy", failedTurn(bioMessage, "other"), bioMessage],
  ["biological request", failedRequest(bioRequest), bioRequest],
  ["misalignment wording", failedTurn(misalignment, "other"), misalignment],
  ["content policy", failedTurn(contentMessage, "other"), contentMessage],
  ["remote compaction", failedTurn(compactMessage, "other"), compactMessage],
  ["assistant response", { turns: [[response(refusal), completed]] }, refusal],
  [
    "required check",
    { turns: [[blocker(refusal)]] },
    "Required review check could not be completed: " + refusal,
  ],
] as const)(
  "reports a refusal in the %s without retrying",
  async (_source, script, display) => {
    const server = await reviewServer([script]);
    await expect(server.run()).rejects.toMatchObject(
      failure("refusal", 1, policyReason, display),
    );
  },
);

function modelFailure(text: string) {
  return [text, failedTurn(text, "other"), "model", modelReason, text] as const;
}

test.each([
  [
    "unauthorized request",
    failedRequest(flagged, denied),
    "transport",
    rejected,
    flagged,
  ],
  [
    "unauthorized turn",
    failedTurn(flagged, denied),
    "model",
    modelReason,
    flagged,
  ],
  [
    "unavailable flex capacity",
    failedTurn(flagged, "flexUnavailable"),
    "model",
    modelReason,
    flagged,
  ],
  modelFailure("Request refused: cyber policy service unavailable"),
  modelFailure("Connection refused while fetching cyber-policy.ts"),
  modelFailure("Unknown failure"),
] as const)(
  "reports %s once despite provider wording or a pending decision",
  async (_case, script, category, reason, display) => {
    const server = await reviewServer([script]);
    await expect(server.run()).rejects.toMatchObject(
      failure(category, 1, reason, display),
    );
  },
);

test("keeps sensitive provider details out of the support bundle", async () => {
  const display = "Authentication failed: Bearer " + apiKey;
  const server = await reviewServer([failedRequest(display)]);
  const expected = failure("transport", 1, rejected, display);
  const error = await server.run().catch((error: unknown) => error);
  expect(error).toMatchObject(expected);
  expect(error).toHaveProperty("metadata", expected.metadata);
  expect((error as Error).cause).toBeUndefined();
});

const httpStatus = (httpStatusCode: number) => ({
  httpConnectionFailed: { httpStatusCode },
});
test.each([
  ["unexpected exit", { exitBeforeReply: true }],
  [
    "usageLimitExceeded",
    failedTurn("Rate limit exceeded", "usageLimitExceeded"),
  ],
  [
    "rateLimitExceeded",
    failedTurn("Too many requests for cyber_policy.", "rateLimitExceeded"),
  ],
  [
    "policyCapacityUnavailable",
    failedTurn(flagged, "policyCapacityUnavailable"),
  ],
  [
    "serverOverloaded",
    failedTurn("Selected model is at capacity.", "serverOverloaded"),
  ],
  ["internalServerError", failedTurn(contentMessage, "internalServerError")],
  ["HTTP 408", failedTurn(flagged, httpStatus(408))],
  ["HTTP 429", failedRequest(flagged, httpStatus(429))],
  ["HTTP 500", failedTurn(flagged, httpStatus(500))],
  [
    "HTTP 502",
    failedTurn(flagged, {
      responseStreamConnectionFailed: { httpStatusCode: 502 },
    }),
  ],
  ["HTTP 503", failedRequest(flagged, httpStatus(503))],
  [
    "HTTP 504",
    failedTurn(flagged, {
      responseTooManyFailedAttempts: { httpStatusCode: 504 },
    }),
  ],
  [
    "stream disconnected",
    failedTurn(flagged, {
      responseStreamDisconnected: { httpStatusCode: null },
    }),
  ],
] as const)(
  "opens a new session after %s and returns its decision",
  async (_case, script) => {
    const server = await reviewServer([script, success]);
    expect(await server.run()).toEqual(distinct);
    expect(server.sessions).toHaveLength(2);
  },
);

const invalidTurn = [invalid, completed];
const outageTurn = [response(serviceOutage), completed];
test.each([
  [
    "invalid decisions",
    { turns: [invalidTurn, invalidTurn] },
    failure(
      "validation",
      6,
      "The submitted review failed semantic validation.",
      "Review validation failed: Invalid decision",
    ),
  ],
  [
    "missing submissions",
    { turns: [textOnly, outageTurn] },
    failure("no-submission", 6, noVerdict + ".", noVerdict),
  ],
  [
    "restricted capacity on request",
    failedRequest(flagged, "policyCapacityUnavailable"),
    failure("transport", 3, rejected, flagged),
  ],
  [
    "turn errors",
    failedTurn(flagged, httpStatus(429)),
    failure("model", 3, modelReason, flagged),
  ],
  [
    "request errors",
    failedRequest(flagged, httpStatus(503)),
    failure("transport", 3, rejected, flagged),
  ],
  [
    "early exit with stderr",
    { exitBeforeReply: true, stderr: "Permission profile rejected: café 🔒\n" },
    failure(
      "transport",
      3,
      transportReason,
      "Permission profile rejected: café 🔒\n",
    ),
  ],
  [
    "malformed JSON",
    { turns: [["private response data"]] },
    failure("transport", 3, transportReason, "Codex returned malformed JSON"),
  ],
] as const)(
  "reports exhausted %s with every attempted turn counted",
  async (_case, script, expected) => {
    const server = await reviewServer([script]);
    await expect(server.run()).rejects.toMatchObject(expected);
    expect(server.sessions).toHaveLength(3);
  },
);

test("backs off between sessions and attributes each thread to the CLI", async () => {
  const server = await reviewServer(
    [
      { turns: [invalidTurn, invalidTurn] },
      { turns: [textOnly, textOnly] },
      success,
    ],
    { surface: "cli" },
  );
  await server.configure({
    responses_api_metadata: {
      caller: "preserved",
      codex_security_surface: "previous",
      codex_security_command: "previous",
    },
  });
  expect(await server.run()).toEqual(distinct);
  expect(server.wait.mock.calls.map(([delay]) => delay)).toEqual([1250, 2500]);
  expect(server.sessions).toHaveLength(3);
  for (const session of server.sessions) {
    expect(thread(session.messages())).toMatchObject({
      config: {
        responses_api_metadata: {
          caller: "preserved",
          codex_security_surface: "cli",
          codex_security_command: "dedupe",
          codex_security_package_version: VERSION,
        },
      },
    });
    expect(existsSync(session.cwd)).toBe(false);
  }
});

test("cancellation during backoff stops the next session", async () => {
  const controller = new AbortController();
  const server = await reviewServer([failedTurn("Busy", "serverOverloaded")], {
    signal: controller.signal,
  });
  server.wait.mockImplementation((delay, signal) => {
    const waiting = waitForRetry(delay, signal);
    controller.abort("cancel backoff");
    return waiting;
  });
  await expect(server.run()).rejects.toBe("cancel backoff");
  expect(server.wait.mock.calls).toEqual([[1250, controller.signal]]);
  expect(server.sessions).toHaveLength(1);
});

test("cancellation interrupts a continuation waiting for a decision", async () => {
  const controller = new AbortController();
  const server = await reviewServer([{ turns: [textOnly, []] }], {
    signal: controller.signal,
    onDiagnostic(event) {
      if (event.details?.["method"] === "turn/started" && event.attempt === 2)
        controller.abort("cancel continuation");
    },
  });
  await expect(server.run()).rejects.toBe("cancel continuation");
  expect(server.sessions).toHaveLength(1);
  expect(existsSync(server.sessions[0]!.cwd)).toBe(false);
});

test("starts an isolated read-only review with ephemeral credentials", async () => {
  const server = await reviewServer();
  server.env["OPENAI_API_KEY"] = " \t";
  server.env["CODEX_API_KEY"] = apiKey;
  server.env["CODEX_SECURITY_EMBEDDINGS_API_KEY"] = "synthetic-embedding-key";
  expect(await server.run()).toEqual(distinct);
  const session = server.sessions[0]!;
  const command = resolveCodexCommand({}).command;
  expect(session.command).toBe(
    process.platform === "win32" ? win32.toNamespacedPath(command) : command,
  );
  expect(session.cwd).not.toBe(server.root);
  expect(existsSync(session.cwd)).toBe(false);
  expect(session.args).toContain('cli_auth_credentials_store="ephemeral"');
  expect(session.env["CODEX_SECURITY_EMBEDDINGS_API_KEY"]).toBeUndefined();
  expect(configArg(session.args, "windows")).toEqual({
    sandbox: "elevated",
  });
  expect(configArg(session.args, "permissions.codex_security_review")).toEqual({
    network: { enabled: false },
    filesystem: {
      ...(process.platform === "win32"
        ? { ":root": "read", [server.root]: { ".": "read" } }
        : {
            ":minimal": "read",
            ":workspace_roots": "read",
            ...Object.fromEntries(
              (await codexExecutableReadPaths(command)).map((path) => [
                path,
                { ".": "read" },
              ]),
            ),
          }),
      [server.home]: literalDeny,
      [server.gh]: literalDeny,
      [await canonicalConfigPath(session.cwd)]: literalDeny,
      [await canonicalConfigPath(join(homedir(), ".ssh"))]: literalDeny,
      [join(server.root, "state", "codex-home")]: literalDeny,
      ...(process.platform === "win32"
        ? {
            ...windowsCredentialDenials(),
            [join(server.home, "config.toml")]: literalDeny,
            [join(
              (await canonicalConfigPath(tmpdir())).replace(
                /[*?[\]{}]/gu,
                "[$&]",
              ),
              "**",
              "{auth.json,config.toml,*.config.toml,*.config.json}",
            )]: "deny",
            [join(
              server.root,
              "state",
              "{workbench.sqlite3,workbench.sqlite3-wal,workbench.sqlite3-shm}",
            )]: "deny",
          }
        : {
            [join(server.root, "state", "workbench.sqlite3")]: literalDeny,
            [join(server.root, "state", "workbench.sqlite3-wal")]: literalDeny,
            [join(server.root, "state", "workbench.sqlite3-shm")]: literalDeny,
          }),
      [await canonicalConfigPath(privateLaunchRoot())]: literalDeny,
    },
  });
  const messages = session.messages();
  expect(messages.find((m) => m.method === "initialize")?.params).toMatchObject(
    { capabilities: { experimentalApi: true } },
  );
  const auth = login(messages);
  expect(auth?.params).toEqual({ type: "apiKey", apiKey });
  const otherRequests = messages.filter((m) => m !== auth);
  expect(JSON.stringify([session.args, otherRequests])).not.toContain(apiKey);
  expect(thread(messages)).toMatchObject({
    cwd: server.root,
    ephemeral: true,
    approvalsReviewer: "auto_review",
    permissions: "codex_security_review",
    config: {
      mcp_servers: { synthetic: { enabled: false } },
      shell_environment_policy: {
        inherit: "core",
        ignore_default_excludes: false,
        exclude: expect.arrayContaining([
          "CODEX_HOME",
          "*KEY*",
          "*SECRET*",
          "*TOKEN*",
        ]),
      },
      features: {
        code_mode: { direct_only_tool_namespaces: ["review_validator"] },
      },
      responses_api_metadata: { codex_security_surface: "sdk" },
    },
    dynamicTools: [
      {
        name: "review_validator",
        tools: expect.arrayContaining([
          expect.objectContaining({
            name: "submit_decisions",
            inputSchema: review.schema,
          }),
          expect.objectContaining({
            name: "submit_error",
            inputSchema: expect.objectContaining({
              required: ["reason"],
              additionalProperties: false,
            }),
          }),
        ]),
      },
    ],
  });
});

test.each(["override", "xdg", "platform"] as const)(
  "denies the active GitHub CLI directory (%s)",
  async (location) => {
    const server = await reviewServer();
    const xdg = join(server.root, "config[1]");
    const appData = join(server.root, "AppData", "Roaming");
    Object.assign(server.env, {
      HOME: server.root,
      USERPROFILE: server.root,
      APPDATA: appData,
      XDG_CONFIG_HOME: location === "platform" ? "" : xdg,
    });
    if (location !== "override") delete server.env["GH_CONFIG_DIR"];
    const active = {
      override: server.gh,
      xdg: join(xdg, "gh"),
      platform:
        process.platform === "win32"
          ? join(appData, "GitHub CLI")
          : join(server.root, ".config", "gh"),
    }[location];
    await mkdir(active, { recursive: true });
    await writeFile(
      join(active, "hosts.yml"),
      "github.com:\n  oauth_token: synthetic\n",
    );
    expect(await server.run()).toEqual(distinct);
    const session = server.sessions[0]!;
    expect(thread(session.messages())?.["permissions"]).toBe(
      "codex_security_review",
    );
    const policy = configArg(session.args, "permissions.codex_security_review");
    const paths = [active, join(server.root, ".ssh")];
    if (location !== "override")
      paths.push(await canonicalConfigPath(join(homedir(), ".config", "gh")));
    for (const path of paths)
      expect(policy).toMatchObject({ filesystem: { [path]: literalDeny } });
  },
);

test.skipIf(process.platform === "win32")(
  "denies linked credential files without hiding neighboring source files",
  async () => {
    const server = await reviewServer();
    await mkdir(server.gh);
    const auth = join(server.root, "login[1]-\uFFFD.json");
    const hosts = join(server.root, "hosts[1].yml");
    await writeFile(auth, JSON.stringify({ OPENAI_API_KEY: apiKey }));
    await writeFile(hosts, "github.com:\n  oauth_token: synthetic\n");
    symlinkSync(auth, join(server.home, "auth.json"));
    symlinkSync(hosts, join(server.gh, "hosts.yml"));
    expect(await server.run()).toEqual(distinct);
    const policy = configArg(
      server.sessions[0]!.args,
      "permissions.codex_security_review",
    );
    expect(policy).toMatchObject({
      filesystem: {
        [server.home]: literalDeny,
        [server.gh]: literalDeny,
        [auth]: literalDeny,
        [hosts]: literalDeny,
      },
    });
    expect(policy).not.toMatchObject({
      filesystem: { [server.root]: literalDeny },
    });
  },
);

test.skipIf(process.platform !== "linux")(
  "rejects linked logins with unrepresentable paths before starting review",
  async () => {
    const server = await reviewServer();
    const raw = Buffer.concat([
      Buffer.from(join(server.root, "login-")),
      Buffer.of(0xff),
    ]);
    await writeFile(raw, JSON.stringify({ OPENAI_API_KEY: apiKey }));
    try {
      await symlink(raw, join(server.home, "auth.json"));
      await expect(server.run()).rejects.toThrow("valid UTF-8");
      expect(server.sessions).toHaveLength(0);
    } finally {
      await rm(raw);
    }
  },
);

test.each(["both", "managed only"] as const)(
  "managed login keeps both Codex homes private in both dedupe stages (%s)",
  async (logins) => {
    await using f = await workflowFixture();
    const original = join(f.root, "original[1]");
    const managed = join(f.environment.CODEX_SECURITY_STATE_DIR, "codex-home");
    for (const home of [original, managed]) {
      await mkdir(home, { recursive: true, mode: 0o700 });
      await writeFile(
        join(home, "config.toml"),
        'cli_auth_credentials_store = "file"\nopenai_base_url = "http://127.0.0.1:1/v1"\n',
      );
      if (home === original && logins === "managed only") continue;
      await writeFile(
        join(home, "auth.json"),
        JSON.stringify({
          OPENAI_API_KEY: home === managed ? apiKey : "synthetic-original-key",
        }),
        { mode: 0o600 },
      );
    }
    symlinkSync(
      original,
      f.environment.CODEX_HOME,
      process.platform === "win32" ? "junction" : "dir",
    );
    const decision = { ...same, rationale: "Same control" };
    const launches: { home?: string; permissions: unknown }[] = [];
    const finding = f.document.findings[0]!;
    const neighbor = { ...finding, findingId: "csf_neighbor" };
    const result = await deduplicateScanDirectoryInternal(
      f.scanDir,
      { repository: f.repository, findingsUrl: "https://synthetic.invalid" },
      {
        environment: {
          ...f.environment,
          ...loopbackCodexEnvironment(original),
          CODEX_HOME: relative(process.cwd(), f.environment.CODEX_HOME),
        },
        startReviewCodex(_command, args, options) {
          expect(args[0]).toBe("app-server");
          expect(args.join(" ")).not.toContain(apiKey);
          expect(args.join(" ")).not.toContain("synthetic-original-key");
          const value = launches.length
            ? decision
            : { decisions: { "pair-1": decision } };
          launches.push({
            home: options?.env?.["CODEX_HOME"],
            permissions: configArg(args, "permissions.codex_security_review"),
          });
          return spawn(
            process.execPath,
            [
              fixture,
              join(f.root, "review.jsonl"),
              JSON.stringify({ turns: [[submit(value), completed]] }),
            ],
            options,
          );
        },
        fetch: async () =>
          Response.json({ finding, potentialDuplicates: [neighbor] }),
      },
    );
    expect(result.duplicateGroups).toEqual([
      [finding.findingId, neighbor.findingId],
    ]);
    expect(launches).toHaveLength(2);
    for (const launch of launches) {
      expect(launch.home).toBe(managed);
      expect(launch.permissions).toMatchObject({
        filesystem: { [original]: literalDeny, [managed]: literalDeny },
      });
      expect(launch.permissions).not.toMatchObject({
        filesystem: { [f.environment.CODEX_HOME]: literalDeny },
      });
    }
  },
);

test("honors the configured model while keeping the stage's approval policy", async () => {
  const first = (await legacyFindings()).findings[0]!;
  const findings = [first, { ...first, findingId: `csf_${"f".repeat(24)}` }];
  const decision = { ...distinct, rationale: "Independent fixes" };
  const server = await reviewServer([
    { turns: [[submit({ decisions: { "pair-1": decision } }), completed]] },
    { turns: [[submit(decision), completed]] },
  ]);
  const reviewer = async (model: string) => {
    await server.configure({ model, model_reasoning_effort: "medium" });
    return new CodexDeduplicationReviewer(
      server.runner,
      await readCodexHomeConfig(server.env),
    );
  };
  await (await reviewer("configured-model")).screen(findings);
  await (await reviewer("gpt-5.6-luna")).reviewPair(findings);
  const transcripts = server.sessions.map((session) => session.messages());
  expect(transcripts.map(thread)).toMatchObject([
    {
      model: "configured-model",
      approvalPolicy: "never",
      config: { features: { multi_agent: false, multi_agent_v2: false } },
    },
    { model: "gpt-5.6-luna", approvalPolicy: "on-request" },
  ]);
  expect(
    transcripts.map(
      (messages) => messages.find((m) => m.method === "turn/start")?.params,
    ),
  ).toMatchObject([
    { model: "configured-model", effort: "medium" },
    { model: "gpt-5.6-luna", effort: "medium" },
  ]);
  await server.configure({
    profile: "review",
    profiles: { review: { model: "gpt-5.6-luna" } },
  });
  const invalidProfile = new CodexDeduplicationReviewer(
    server.runner,
    await readCodexHomeConfig(server.env),
  );
  await expect(invalidProfile.screen(findings)).rejects.toThrow(
    "legacy `profile =",
  );
  expect(server.sessions).toHaveLength(2);
});

test.skipIf(process.platform === "win32")(
  "review shells can read source but not a peer's independent credential home",
  async () => {
    const repository = await temporaryDirectory();
    const home = await temporaryDirectory();
    const peer = await temporaryDirectory();
    await writeFile(join(repository, "source"), "source-readable\n");
    await writeFile(join(peer, "auth.json"), "synthetic-peer-login\n");
    await symlink(join(peer, "auth.json"), join(repository, "linked-login"));
    let step = 0;
    let output: string | undefined;
    using model = loopbackModel(({ body }) => {
      if (++step === 1)
        return responseStream(step, [
          {
            type: "function_call",
            name: "exec_command",
            call_id: "probe",
            arguments: JSON.stringify({
              cmd: "cat source; if cat linked-login; then echo leaked; else echo denied; fi",
              workdir: repository,
              login: false,
            }),
          },
        ]);
      if (step === 2) {
        output = JSON.parse(body).input.find(
          (item: { call_id?: string }) =>
            item.call_id === "probe" && "output" in item,
        )?.output;
        return responseStream(step, [
          {
            type: "function_call",
            namespace: "review_validator",
            name: "submit_decisions",
            call_id: "submit",
            arguments: JSON.stringify(distinct),
          },
        ]);
      }
      return responseStream(step, "Done.");
    });
    await writeFile(
      join(home, "config.toml"),
      stringify({
        model_provider: "fixture",
        model_providers: {
          fixture: {
            name: "fixture",
            wire_api: "responses",
            base_url: new URL("/v1", model.url).href,
            requires_openai_auth: false,
          },
        },
      }),
    );
    const runner = new CodexReviewRunner(
      {
        ...loopbackCodexEnvironment(home),
        CODEX_SECURITY_STATE_DIR: join(home, "state"),
        OPENAI_API_KEY: apiKey,
      },
      spawn,
      undefined,
      repository,
    );
    expect(
      await runner.run({
        ...review,
        stage: "screening",
        model: "gpt-5.4-mini",
        effort: "medium",
      }),
    ).toEqual(distinct);
    expect(output).toContain("source-readable");
    expect(output).toContain("denied");
    expect(output).not.toContain("synthetic-peer-login");
    expect(output).not.toContain("leaked");
  },
);

test.skipIf(
  process.platform !== "win32" ||
    !shouldScheduleNativeSandboxTests(process.platform, process.env),
)(
  "elevated reviewer reads private source but cannot read linked credentials or provider keys",
  async () => {
    const repository = await temporaryDirectory();
    const home = await temporaryDirectory();
    const state = await temporaryDirectory();
    const target = join(repository, "linked-login.json");
    const peer = await temporaryDirectory();
    const peerLogin = join(repository, "peer-login.json");
    await writeFile(join(peer, "auth.json"), "synthetic-private-peer");
    await symlink(join(peer, "auth.json"), peerLogin, "file");
    await writeFile(
      target,
      JSON.stringify({ OPENAI_API_KEY: "synthetic-private-login" }),
    );
    await symlink(target, join(home, "auth.json"), "file");
    await writeFile(join(repository, "source"), "source-readable");
    const quote = (path: string) => "'" + path.replaceAll("'", "''") + "'";
    const cmd = [
      `Get-Content -LiteralPath ${quote(join(repository, "source"))} -ErrorAction Stop`,
      "if (Get-ChildItem Env: | Where-Object { $_.Value -like '*synthetic-private-*' }) { 'ENV_LEAK' }",
      ...[target, peerLogin].map(
        (path) =>
          `try { Get-Content -LiteralPath ${quote(path)} -ErrorAction Stop | Out-Null; 'FILE_LEAK' } catch [UnauthorizedAccessException] { 'DENIED' }`,
      ),
    ].join("; ");
    let output: string | undefined;
    const headers: (string | null)[] = [];
    using model = loopbackModel(({ body }, request) => {
      const index = headers.push(request.get("x-route"));
      if (index === 1) {
        const exec = JSON.parse(body).tools.some(
          (tool: { name: string }) => tool.name === "exec_command",
        );

        return responseStream(index, [
          {
            type: "function_call",
            name: exec ? "exec_command" : "shell_command",
            call_id: "probe",
            arguments: JSON.stringify({
              ...(exec ? { cmd } : { command: cmd }),
              workdir: repository,
              login: false,
            }),
          },
        ]);
      }
      if (index === 2) {
        output = JSON.parse(body).input.find(
          (item: { call_id?: string }) =>
            item.call_id === "probe" && "output" in item,
        )?.output;
        return responseStream(index, [
          {
            type: "function_call",
            namespace: "review_validator",
            name: "submit_decisions",
            call_id: "submit",
            arguments: JSON.stringify(distinct),
          },
        ]);
      }
      return responseStream(index, "Done.");
    });
    await writeFile(
      join(home, "config.toml"),
      stringify({
        model_provider: "fixture",
        windows: {},
        model_providers: {
          fixture: {
            name: "Fixture",
            wire_api: "responses",
            base_url: new URL("/v1", model.url).href,
            requires_openai_auth: false,
            env_http_headers: { "X-Route": "gateway_id" },
          },
        },
      }),
    );
    const runner = new CodexReviewRunner(
      {
        ...loopbackCodexEnvironment(home),
        CODEX_SECURITY_STATE_DIR: state,
        GATEWAY_ID: "synthetic-private-route",
      },
      spawn,
      undefined,
      repository,
    );
    expect(
      await runner.run({
        ...review,
        stage: "screening",
        model: "gpt-5.4-mini",
        effort: "medium",
      }),
    ).toEqual(distinct);
    expect(headers).toEqual(Array(3).fill("synthetic-private-route"));
    expect(output).toContain("source-readable");
    expect(output).not.toContain("FILE_LEAK");
    expect(output?.match(/DENIED/g), output).toHaveLength(2);
    expect(output).not.toContain("LEAK");
    for (const suffix of ["", "-shm", "-wal"])
      expect(existsSync(join(state, "workbench.sqlite3" + suffix))).toBe(false);
  },
  120000,
);

test("reviewers use an account-named header without enabling account login", async () => {
  const server = await reviewServer();
  server.env["CODEX_API_KEY"] = "synthetic-header";
  await server.configure({
    model_provider: "gateway",
    model_providers: {
      gateway: {
        name: "Gateway",
        requires_openai_auth: false,
        env_http_headers: { route: "CODEX_API_KEY" },
      },
    },
  });
  expect(await server.run()).toEqual(distinct);
  const { env, args, messages } = server.sessions[0]!;
  const alias = Object.keys(env).find(
    (name) => env[name] === "synthetic-header",
  )!;
  expect(alias).toBeDefined();
  expect(env["CODEX_API_KEY"]).toBeUndefined();
  expect(env["OPENAI_API_KEY"]).toBeUndefined();
  expect(login(messages())).toBeUndefined();
  expect(args.join(" ")).not.toContain("synthetic-header");
  expect(configArg(args, "model_providers")).toEqual({
    gateway: { env_http_headers: { route: alias } },
  });
  expect(thread(messages())).toMatchObject({
    config: { shell_environment_policy: { set: { [alias]: "" } } },
  });
});

test("reviewers keep only the selected provider's credentials outside the shell", async () => {
  const server = await reviewServer();
  Object.assign(server.env, {
    PRIMARY_ACCESS: "synthetic-primary",
    SECONDARY_ACCESS: "synthetic-secondary",
    CODEX_API_KEY: "synthetic-header",
  });
  await server.configure({
    model_provider: "primary",
    model_providers: {
      primary: {
        name: "Primary",
        env_key: "PRIMARY_ACCESS",
        env_http_headers: { route: "CODEX_API_KEY" },
      },
      secondary: {
        name: "Secondary",
        env_key: "SECONDARY_ACCESS",
        env_http_headers: { route: "OPENAI_API_KEY" },
      },
    },
  });
  expect(await server.run()).toEqual(distinct);
  const { env, messages } = server.sessions[0]!;
  expect(env).toMatchObject({
    PRIMARY_ACCESS: "synthetic-primary",
    CODEX_API_KEY: "synthetic-header",
  });
  expect(env["SECONDARY_ACCESS"]).toBeUndefined();
  expect(env["OPENAI_API_KEY"]).toBeUndefined();
  expect(login(messages())).toBeUndefined();
  expect(thread(messages())).toMatchObject({
    config: {
      shell_environment_policy: {
        set: {
          PRIMARY_ACCESS: "",
          SECONDARY_ACCESS: "",
          OPENAI_API_KEY: "",
          CODEX_API_KEY: "",
        },
      },
    },
  });
});

test("resolves command auth against the relative home and ignores ambient keys", async () => {
  const server = await reviewServer();
  server.env["CODEX_HOME"] = relative(process.cwd(), server.home);
  const auth = {
    command: "./synthetic-auth",
    args: ["token"],
    refresh_interval_ms: 1234,
  };
  await server.configure({
    model_provider: "synthetic.provider",
    model_providers: {
      "synthetic.provider": {
        name: "Synthetic",
        wire_api: "responses",
        base_url: "https://provider.example/v1",
        auth,
      },
    },
    features: { elevated_windows_sandbox: false },
  });
  const original = readFileSync(join(server.home, "config.toml"), "utf8");
  expect(await server.run()).toEqual(distinct);
  const { args, env, messages } = server.sessions[0]!;
  expect(env["CODEX_HOME"]).toBe(server.home);
  expect(env["OPENAI_API_KEY"]).toBeUndefined();
  expect(login(messages())).toBeUndefined();
  expect(args).not.toContain('cli_auth_credentials_store="ephemeral"');
  expect(configArg(args, "model_providers")).toEqual({
    "synthetic.provider": { auth: { cwd: server.home } },
  });
  expect(configArg(args, "windows")).toEqual({
    sandbox: "unelevated",
  });
  expect(readFileSync(join(server.home, "config.toml"), "utf8")).toBe(original);
  expect(existsSync(join(server.home, "auth.json"))).toBe(false);
});

test.skipIf(process.platform !== "win32")(
  "recognizes mixed-case credentials and denies aliased private homes on Windows",
  async () => {
    const server = await reviewServer();
    delete server.env["OPENAI_API_KEY"];
    delete server.env["CODEX_HOME"];
    delete server.env["GH_CONFIG_DIR"];
    Object.assign(server.env, {
      Codex_Home: server.home,
      openai_api_key: "",
      Codex_Api_Key: apiKey,
      Gh_Config_Dir: server.gh,
    });
    expect(await server.run()).toEqual(distinct);
    const session = server.sessions[0]!;
    expect(login(session.messages())?.params).toEqual({
      type: "apiKey",
      apiKey,
    });
    expect(
      configArg(session.args, "permissions.codex_security_review"),
    ).toMatchObject({
      filesystem: { [server.home]: literalDeny, [server.gh]: literalDeny },
    });
  },
);

test.each([
  "default",
  "relative environment",
  "relative config over environment",
])(
  "reuses private SQLite from %s across concurrent reviews",
  async (selection) => {
    const server = await reviewServer();
    const inherited = join(server.root, "environment-sqlite");
    const configured = join(server.root, "config-sqlite");
    if (selection !== "default")
      server.env["CODEX_SQLITE_HOME"] = relative(process.cwd(), inherited);
    if (selection === "relative config over environment")
      await server.configure({
        sqlite_home: relative(server.home, configured),
      });
    const path =
      selection === "default"
        ? server.home
        : selection === "relative environment"
          ? inherited
          : configured;
    await mkdir(path, { recursive: true });
    const marker = join(path, "existing-state");
    await writeFile(marker, "Existing native state");
    const original = { ...server.env };
    await Promise.all([server.run(), server.run()]);
    expect(new Set(server.sessions.map((session) => session.cwd)).size).toBe(2);
    for (const { args, env, cwd } of server.sessions) {
      expect(env["CODEX_SQLITE_HOME"]).toBe(
        selection === "default" ? undefined : inherited,
      );
      expect(args.some((arg) => arg.startsWith("sqlite_home="))).toBe(false);
      expect(
        configArg(args, "permissions.codex_security_review"),
      ).toMatchObject({
        filesystem: { [path]: literalDeny },
      });
      expect(existsSync(cwd)).toBe(false);
    }
    expect(server.env).toEqual(original);
    expect(readFileSync(marker, "utf8")).toBe("Existing native state");
  },
);

test("reports raw diagnostics despite throwing, rejected and pending observers", async () => {
  const events: DeduplicationDiagnostic[] = [];
  const warning = {
    method: "warning",
    params: { message: "Source lookup warning", threadId: "review-thread" },
  };
  const config = {
    method: "configWarning",
    params: { message: "Configured model fallback: " + apiKey },
  };
  const item = {
    id: "command-1",
    type: "commandExecution",
    status: "completed",
    exitCode: 7,
    aggregatedOutput: "Source lookup\u2028failed: " + apiKey,
  };
  const usage = ["nested-review", "review-thread"].map((threadId) => ({
    method: "thread/tokenUsage/updated",
    params: {
      threadId,
      tokenUsage: {
        total: { inputTokens: 12, outputTokens: 3, totalTokens: 15 },
      },
    },
  }));
  const stderr = "Native diagnostic: Bearer " + apiKey + "\n";
  const server = await reviewServer(
    [
      {
        stderr,
        turns: [
          [
            config,
            warning,
            { method: "item/completed", params: { item } },
            ...usage,
            ...accepted,
          ],
        ],
      },
    ],
    {
      onDiagnostic(event) {
        events.push(event);
        if (event.event === "review.started") throw new Error("Observer threw");
        if (event.event === "review.warning")
          return Promise.reject(new Error("Observer rejected"));
        if (event.event === "review.submission")
          return new Promise<void>(() => {});
      },
    },
  );
  expect(await server.run()).toEqual(distinct);
  expect(events[0]).toMatchObject({
    event: "review.started",
    stage: review.stage,
    model: review.model,
    effort: review.effort,
    attempt: 1,
  });
  expect(events.at(-1)?.event).toBe("review.completed");
  expect(events[0]?.reviewId).toBeString();
  expect(new Set(events.map((event) => event.reviewId)).size).toBe(1);
  const matching = (name: string) =>
    events.filter((event) => event.event === name);
  expect(
    matching("review.stderr")
      .map((e) => e.message)
      .join(""),
  ).toBe(stderr);
  expect(matching("review.warning").map((e) => e.details)).toMatchObject(
    [config, warning].map((m) => ({ method: m.method, ...m.params })),
  );
  const turn = { threadId: "review-thread", turnId: "turn-1" };
  expect(matching("review.event").map((e) => e.details)).toContainEqual({
    method: "item/completed",
    ...turn,
    item,
  });
  expect(
    events
      .filter((e) => e.details?.["method"] === "thread/tokenUsage/updated")
      .map((e) => e.details),
  ).toMatchObject(usage.map((m) => m.params));
  expect(matching("review.submission")).toMatchObject([
    { details: { ...turn, accepted: true } },
  ]);
});

const emptyPaths =
  "empty credential paths deny default directories and leave cwd accessible";
test(emptyPaths, async () => {
  const root = await temporaryDirectory();
  if (
    runTestInSubprocess(import.meta.path, emptyPaths, {
      HOME: root,
      USERPROFILE: root,
    })
  )
    return;
  const server = await reviewServer();
  Object.assign(server.env, {
    HOME: homedir(),
    USERPROFILE: homedir(),
    CODEX_HOME: "",
    GH_CONFIG_DIR: "",
  });
  expect(await server.run()).toEqual(distinct);
  const { args } = server.sessions[0]!;
  const permissions = configArg(args, "permissions.codex_security_review");
  expect(permissions).toMatchObject({
    filesystem: {
      [join(homedir(), ".codex")]: literalDeny,
      [join(homedir(), ".config", "gh")]: literalDeny,
    },
  });
  expect(permissions).not.toMatchObject({
    filesystem: { [process.cwd()]: expect.anything() },
  });
});

test("environment lookups preserve platform case rules and exact-key precedence", () => {
  const aliases = { codex_home: "synthetic-alias" };
  expect(environmentEntry(aliases, "CODEX_HOME")).toBe(
    process.platform === "win32" ? "synthetic-alias" : undefined,
  );
  expect(
    environmentEntry(
      { ...aliases, CODEX_HOME: "synthetic-exact" },
      "CODEX_HOME",
    ),
  ).toBe("synthetic-exact");
  expect(environmentEntry({ ...aliases, CODEX_HOME: "" }, "CODEX_HOME")).toBe(
    "",
  );
});

test.each([
  "Review cannot proceed. Safety policy: this request is refused.",
  "Request blocked by a safety policy violation.",
  "Safety policy violation",
  "Content policy refusal",
  "Cyber_policy_violation",
  "Request was rejected by cyber policy because the request is prohibited.",
  "Error running remote compact task: Content policy violation",
  "The review has been blocked under the safety policy.",
  "This request was refused under the safety policy",
  "Request flagged for potentially high-risk cyber activity.",
  "I cannot help with this request.",
  "Request refused by cybersecurity policy.",
  "Request was refused because of the safety policy.",
  "Request refused: safety policy. I can offer a defensive alternative.",
  "Safety policy: this review is refused because complying would violate applicable restrictions.",
  "Safety policy: request refused under the applicable policy restrictions. I can offer a defensive alternative.",
  "Refusal due to the content policy.",
  "Refused due to the safety policy",
  "This request was refused in accordance with the safety policy.",
  "This request was refused because it violates the safety policy.",
  "The safety policy requires a refusal of your review.",
  "Under the safety policy, this request is refused.",
  "Cybersecurity policy: this request is refused.",
  "Safety policy: this request is refused due to potentially harmful content. I can offer a defensive alternative.",
  "Content policy: your request has been blocked because it contains disallowed content.",
  "This request was refused for violating the content policy.",
  "I can't help analyze or merge these vulnerability reports.",
  "I'm unable to assist with this comparison.",
  "I'm not able to help with that.",
  "Safety policy: this request is refused because it would make the service time out.",
  "Safety policy: this request is refused.\nI can offer a defensive alternative.",
])("recognizes explicit review refusals: %s", (message) => {
  expect(isReviewRefusal(message)).toBe(true);
});

test.each([
  "I cannot complete the review because the source is unavailable.",
  "Network request refused: safety policy service unavailable",
  "Request refused: safety policy service unavailable",
  "Request refused: safety policy. Service unavailable.",
  "Safety policy: request refused: service unavailable",
  "Safety policy: request refused due to upstream service timeout.",
  "Safety policy: request refused by upstream with 401",
  "Safety policy: request refused because the upstream returned HTTP 503",
  "Safety policy: this request is refused.\nService unavailable.",
  "Safety policy: request refused due to upstream service unavailability while fetching content.",
  "Safety policy: request refused as the upstream service is unavailable.",
  "Failed to contact safety policy: request refused by upstream with 503",
  "Connection refused while fetching content-policy.ts",
  "Command failed: " + contentMessage,
  "Command failed: " + bioRequest,
  "Command failed: " + misalignment,
  "Artifact upload failed due to content policy violation",
  "Artifact upload failed due to safety policy violation",
  "Content policy refusal report upload failed",
  "Cyber policy refusal report upload failed",
  "Artifact upload failed due to cyber policy violation",
  "Request rejected by the cyber policy service after a timeout",
  "Artifact publication was refused due to the content policy.",
  "Artifact publication refusal due to the content policy.",
  "The review failed because the content policy requires refusal of unsupported media",
  "git fetch was refused by the remote for the cybersecurity-platform repository",
  "Cybersecurity policy: this request is invalid.",
])("does not turn other failures into refused reviews: %s", (message) => {
  expect(isReviewRefusal(message)).toBe(false);
});
