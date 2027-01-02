import { fixtureGit, gitFixtureEnv } from "./support/git-fixture.mjs";
import { continuumAssessmentVersion } from "../src/standalone-validation.ts";
import { finding, workerDraft } from "./scan-draft-fixture.ts";
import {
  helpersPath,
  installedPlugin as pluginRoot,
  serverPath,
} from "./support/commands.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import { readJson, writeJson } from "./support/json.ts";
import { assertNoError } from "./assertions.ts";
import { startRpcServer } from "./support/rpc-server.ts";
import { readOnlyParentSandboxState } from "./sandbox-state.ts";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { hash, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import {
  mkdir,
  readFile,
  realpath,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { withDatabase } from "./support/workbench-database.ts";
import { test, type TestContext } from "node:test";
import { setTimeout as delay } from "node:timers/promises";

function assertScanTarget(meta: unknown, scanId: string) {
  assert.deepEqual(meta, {
    "codex/telemetry": { span: { target_id: scanId } },
  });
}

const choice = {
  header: "Continue?",
  id: "continue_scan",
  question: "Should Codex Security continue?",
  options: [
    { label: "Continue", description: "Resume scan." },
    { label: "Cancel", description: "Stop scan." },
  ],
};
const requestInput = "request_codex_security_user_input";

const mcpAppRoot = path.resolve(import.meta.dirname, "..");
const sdkRoot = path.resolve(mcpAppRoot, "../../../sdk/typescript");
const includesSdkValidation =
  existsSync(path.join(sdkRoot, "src/plugin-validation.ts")) &&
  existsSync(path.join(sdkRoot, "node_modules"));

const windows = process.platform === "win32";
const startDeep = "start_codex_security_deep_scan";
const startStandard = "start_codex_security_standard_scan";
const startPromptOnly = "start_codex_security_prompt_only_scan";
const openWorkspace = "open_codex_security_workspace";
const submitSetup = "submit_codex_security_setup";
const startScan = "start_codex_security_scan";
const claimDelivery = "claim_codex_security_scan_handoff_delivery";
const attachThread = "attach_codex_security_scan_continuation_thread";
const getContext = "get_codex_security_scan_context";
const getScan = "get_codex_security_scan";
const updateContext = "update_codex_security_scan_context";
const updateProgress = "update_codex_security_scan_progress";
const completeScan = "complete_codex_security_scan";
const shareFinding = "get_codex_security_finding_for_sharing";
const cancelScan = "cancel_codex_security_scan";
const failScan = "fail_codex_security_scan";
const saveArtifact = "save_codex_security_artifact";
const note = {
  storage: "persistent",
  path: "artifacts/review.txt",
  content: "Selected scope.\n",
};
const triage = "set_codex_security_finding_triage";
const requestRemediation = "request_codex_security_finding_remediation";
const setRemediation = "set_codex_security_finding_remediation";
const listScans = "list_codex_security_scans";
const listFindings = "list_codex_security_findings";
const listGlobalFindings = "list_codex_security_global_findings";
const listRepositories = "list_codex_security_repositories";
const daybreak = "get_codex_security_daybreak_access";
const owner = { "openai/threadId": "fixture-thread" };
const other = { "openai/threadId": "other" };
const deepOwner = {
  ...owner,
  "codex/sandbox-state-meta": readOnlyParentSandboxState(pluginRoot),
};
const deniedAccess = {
  schemaVersion: 1,
  status: "not_granted",
  grants: [],
  stale: false,
};
function entitlements(snapshot: object) {
  return {
    "openai/entitlementContext": {
      schemaVersion: 1,
      entitlements: { cyber_trusted_access: snapshot },
    },
  };
}

function startTestServer({
  args = [serverPath, "--stdio"],
  command = process.execPath,
  cwd,
  env = {},
}: {
  args?: string[];
  command?: string;
  cwd: string;
  env?: NodeJS.ProcessEnv;
}) {
  const rpc = startRpcServer(
    {
      command,
      args,
      cwd,
      env: { ...process.env, ...env },
      stderr: "inherit",
    },
    { terminateOnStop: true },
  );
  let id = 1; // initialize uses 1
  const call = (name: string, args: object = {}, _meta?: object) =>
    rpc.callSuccessfulTool(++id, { name, arguments: args, _meta });
  return {
    ...rpc,
    call,
    async listTools() {
      const response = await rpc.request(++id, "tools/list");
      assertNoError(response);
      return response.result.tools;
    },
    async read(name: string, args: object = {}, _meta?: object) {
      return (await call(name, args, _meta)).structuredContent;
    },
    async reject(name: string, args: object, pattern: RegExp, _meta?: object) {
      const response = await rpc.callTool(++id, {
        name,
        arguments: args,
        _meta,
      });
      assert.equal(response.result.isError, true);
      assert.match(response.result.content[0].text, pattern);
      return response.result;
    },
    begin(params: object) {
      const requestId = ++id;
      rpc.sendRequest(requestId, "tools/call", params);
      return requestId;
    },
  };
}

type Options = Partial<Parameters<typeof startTestServer>[0]> & {
  capabilities?: Record<string, unknown>;
};

async function fixture(t: TestContext) {
  const root = await temporaryDirectory("mcp-smoke-");
  const stateDir = path.join(root, "state");
  const servers: ReturnType<typeof startTestServer>[] = [];
  t.after(async () => {
    for (const server of servers) await server.stop();
    await rm(root, { recursive: true, force: true, maxRetries: 10 });
  });
  return {
    root,
    stateDir,
    async connect({ env, capabilities, ...options }: Options = {}) {
      const server = startTestServer({
        cwd: pluginRoot,
        ...options,
        env: {
          CODEX_SECURITY_SCAN_ROOT: path.join(root, "scans"),
          CODEX_SECURITY_STATE_DIR: stateDir,
          ...env,
        },
      });
      servers.push(server);
      const { result: initialized } = await server.initialize(
        "codex-security-smoke",
        capabilities,
      );
      return { ...server, initialized };
    },
    async repository(name = "target") {
      const target = path.join(root, name);
      await mkdir(path.join(target, "src"), { recursive: true });
      await writeFile(path.join(target, "src/a.py"), "vulnerable\n");
      return target;
    },
  };
}

const remediationCriteria = Array.from(
  { length: 40 },
  (_, index) => `Regression ${index}. ${"Synthetic check. ".repeat(32)}`,
);

async function recordDraft(
  server: ReturnType<typeof startTestServer>,
  scanId: string,
  handoffClaimToken: string,
) {
  const primary = {
    ...finding("reflected", "src/a.py"),
    continuumAssessment: { provider: "continuum", verdict: "EXPLOITABLE" },
    validationAssessments: [{ provider: "tenzai", verdict: "CONFIRMED" }],
    remediationTests: remediationCriteria,
  };
  const secondary = {
    ...finding("informational", "src/info.py"),
    severity: { level: "informational" },
  };
  await server.call("record_codex_security_scan_draft", {
    ...workerDraft([primary, secondary]),
    scanId,
    handoffClaimToken,
  });
}

test("the packaged stdio configuration forwards credentials, runtime paths and scan settings", async () => {
  const config = (await readJson(pluginRoot, ".mcp.json")).mcpServers[
    "codex-security"
  ];
  assert.equal(config.command, "./scripts/launch_codex_security_mcp");
  assert.equal(path.resolve(pluginRoot, config.cwd ?? "."), pluginRoot);
  assert.deepEqual(config.args, ["--stdio"]);
  assert.equal(config.tool_timeout_sec, 349_200);
  const forwardedEnvironment = new Set(config.env_vars);
  assert.deepEqual(
    [
      "CODEX_HOME",
      "CODEX_SQLITE_HOME",
      "CODEX_API_KEY",
      "CODEX_OSS_BASE_URL",
      "CODEX_OSS_PORT",
      "CODEX_SAFETY_IDENTIFIER",
      "CODEX_BROWSER_USE_NODE_PATH",
      "CODEX_CLI_PATH",
      "CODEX_ELECTRON_RESOURCES_PATH",
      "CODEX_MANAGED_PACKAGE_ROOT",
      "CODEX_MCP_NODE_PATH",
      "_CODEX_SECURITY_SDK_NODE_SEARCH_PATH",
      "OPENAI_API_KEY",
      "OPENROUTER_API_KEY",
      "FIREWORKS_API_KEY",
      "GOOGLE_CLOUD_PROJECT",
      "GOOGLE_CLOUD_LOCATION",
      "GOOGLE_APPLICATION_CREDENTIALS",
      "AWS_BEARER_TOKEN_BEDROCK",
      "AWS_ACCESS_KEY_ID",
      "AWS_SECRET_ACCESS_KEY",
      "AWS_SESSION_TOKEN",
      "AWS_PROFILE",
      "AWS_REGION",
      "AWS_DEFAULT_REGION",
      "AWS_CONFIG_FILE",
      "AWS_SHARED_CREDENTIALS_FILE",
      "AWS_ROLE_ARN",
      "AWS_ROLE_SESSION_NAME",
      "AWS_WEB_IDENTITY_TOKEN_FILE",
      "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
      "AWS_CONTAINER_CREDENTIALS_FULL_URI",
      "AWS_CONTAINER_AUTHORIZATION_TOKEN",
      "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
      "CODEX_SECURITY_GIT",
      "CODEX_SECURITY_KNOWLEDGE_BASE",
      "CODEX_SECURITY_EXCLUDE_PATHS",
      "CODEX_SECURITY_LITERAL_EXCLUSIONS",
      "CODEX_SECURITY_CONFIG_PATH",
      "CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH",
      "CODEX_SECURITY_SCAN_DIR",
      "CODEX_SECURITY_POLICY_BASE",
      "CODEX_SECURITY_PLUGIN_ROOT",
      "CODEX_SECURITY_REPOSITORY",
      "CODEX_SECURITY_SCAN_ROOT",
      "CODEX_SECURITY_STATE_DIR",
      "CODEX_SECURITY_SURFACE",
      "HTTP_PROXY",
      "HTTPS_PROXY",
      "ALL_PROXY",
      "NO_PROXY",
      "SSL_CERT_FILE",
      "REQUESTS_CA_BUNDLE",
      "NODE_EXTRA_CA_CERTS",
      "XDG_CACHE_HOME",
    ].filter((name) => !forwardedEnvironment.has(name)),
    [],
    "The MCP process must forward all required environment variables.",
  );
});

test("the managed launcher exposes the intended stdio catalog without a system runtime", async (t) => {
  const { initialized, listTools, read, stateDir } = await managedLauncher(t);
  assert.equal(initialized.serverInfo.name, "codex-security");
  assert.equal(initialized.serverInfo.title, "Codex Security");
  assert.equal(
    initialized.serverInfo.version,
    (await readJson(mcpAppRoot, "package.json")).version,
  );
  assert.equal(initialized.capabilities.resources, undefined);
  assert.deepEqual(
    initialized.capabilities.experimental["codex/sandbox-state-meta"],
    {},
  );
  assert.deepEqual(initialized.capabilities.extensions["com.openai"], {});
  assert.deepEqual(initialized.capabilities.logging, {});

  const toolList = await listTools();
  function tool(name: string) {
    const entry = toolList.find(
      (entry: { name: string }) => entry.name === name,
    );
    assert.ok(entry, "Missing MCP tool " + name);
    return entry;
  }
  const fields = (name: string) => tool(name).inputSchema.properties;
  const description = (name: string) => tool(name).description;
  const roles = {
    model: [
      daybreak,
      getContext,
      requestInput,
      startPromptOnly,
      startStandard,
      updateContext,
      startDeep,
      cancelScan,
      updateProgress,
      completeScan,
      failScan,
      setRemediation,
    ],
    app: [
      openWorkspace,
      getScan,
      "recover_codex_security_scan_results",
      listScans,
      listGlobalFindings,
      listRepositories,
      "update_codex_security_scan_context_from_app",
      "rename_codex_security_scan",
      submitSetup,
      "inspect_codex_security_target",
      startScan,
      "cancel_codex_security_scan_from_app",
      "mark_codex_security_scan_handoff_delivered",
      claimDelivery,
      "release_codex_security_scan_handoff_delivery",
      attachThread,
      "finalize_codex_security_scan_usage",
      triage,
      requestRemediation,
      "request_codex_security_finding_remediation_action",
      "claim_codex_security_finding_remediation_resend",
      "release_codex_security_finding_remediation_claim",
      "cancel_codex_security_finding_remediation_request",
      "mark_codex_security_finding_remediation_delivered",
      "export_codex_security_findings",
      shareFinding,
      listFindings,
    ],
  };
  for (const [role, names] of Object.entries(roles)) {
    for (const name of names)
      assert.deepEqual(tool(name)._meta.ui.visibility, [role], name);
  }
  for (const name of [
    "inspect_codex_security_setup",
    "list_codex_security_finding_updates",
  ]) {
    assert.deepEqual(tool(name)._meta.ui.visibility, ["app", "model"], name);
    assert.equal(tool(name).annotations.readOnlyHint, true, name);
  }
  const retiredTools = [
    "await_codex_security_scan_start",
    "get_codex_security_setup_preference",
    "disable_codex_security_setup_ui",
    "open_codex_security_triage_results",
    "set_codex_security_capability_preflight",
  ];
  for (const tool of toolList) {
    assert.ok(!retiredTools.includes(tool.name), tool.name);
    if (tool._meta?.ui?.visibility?.includes("model") !== false) {
      const name = `mcp__codex_security__${tool.name}`;
      assert.ok(name.length <= 64, name);
    }
    assert.equal(tool._meta?.["openai/outputTemplate"], undefined);
    assert.equal(tool._meta?.["ui/resourceUri"], undefined);
    assert.equal(tool._meta?.ui?.resourceUri, undefined);
  }
  await assert.rejects(readFile(path.join(stateDir, "workbench.sqlite3")), {
    code: "ENOENT",
  });

  assert.deepEqual(await read(requestInput, { questions: [choice] }), {
    status: "unavailable",
  });

  for (const name of [
    listScans,
    listGlobalFindings,
    listRepositories,
    listFindings,
  ]) {
    for (const field of ["query", "limit", "offset"])
      assert.ok(fields(name)[field], name + "." + field);
  }
  for (const name of [listGlobalFindings, listFindings, triage])
    assert.deepEqual(fields(name).status.enum, ["open", "closed"]);
  assert.deepEqual(fields(triage).closeReason.enum, [
    "already_fixed",
    "wont_fix",
    "false_positive",
  ]);
  assert.deepEqual(fields(listScans).status.enum, [
    "running",
    "complete",
    "failed",
    "canceled",
  ]);
  assert.deepEqual(fields(listRepositories).status.enum, [
    "scanned",
    "not_scanned",
    "open_findings",
  ]);
  assert.deepEqual(fields(listGlobalFindings).severity.enum, [
    "critical",
    "high",
    "medium",
    "low",
    "informational",
  ]);
  assert.equal(fields(listGlobalFindings).limit.maximum, 20);
  assert.deepEqual(fields(openWorkspace).mode.enum, [
    "diff",
    "standard",
    "deep",
  ]);
  const requestAction = "request_codex_security_finding_remediation_action";
  assert.deepEqual(fields(requestAction).action.enum, ["apply", "verify"]);
  for (const name of [requestAction, setRemediation]) {
    for (const key of ["occurrenceId", "requestId", "actionToken"]) {
      assert.deepEqual(fields(name)[key], fields(requestRemediation)[key]);
      assert.ok(tool(name).inputSchema.required.includes(key));
    }
    assert.ok(tool(name).inputSchema.required.includes("expectedVersion"));
  }
  assert.deepEqual(fields(setRemediation).state.enum, [
    "generated",
    "applied",
    "verifying",
    "verified",
    "failed",
  ]);
  for (const name of [
    startDeep,
    getContext,
    updateContext,
    updateProgress,
    completeScan,
    failScan,
  ])
    assert.ok(fields(name).handoffClaimToken, name);
  for (const name of [
    startStandard,
    updateContext,
    "update_codex_security_scan_context_from_app",
  ])
    assert.equal(fields(name).userContext.maxLength, undefined, name);
  assert.deepEqual(
    tool("update_codex_security_scan_context_from_app").inputSchema.required,
    ["scanId", "userContext"],
  );
  assert.deepEqual(tool(requestInput).inputSchema.required, ["questions"]);
  assert.deepEqual(tool(startStandard).inputSchema.required, ["targetPath"]);
  assert.deepEqual(tool(startScan).inputSchema.required, ["sessionId"]);
  const recover = "recover_codex_security_scan_results";
  for (const name of [
    listScans,
    listGlobalFindings,
    listRepositories,
    requestInput,
    daybreak,
  ])
    assert.equal(tool(name).annotations.readOnlyHint, true, name);
  for (const name of [getScan, getContext, listFindings, recover])
    assert.equal(tool(name).annotations.readOnlyHint, false, name);
  for (const name of [recover, startDeep, cancelScan])
    assert.equal(tool(name).annotations.idempotentHint, true, name);
  for (const name of [openWorkspace, startScan, setRemediation, requestInput])
    assert.equal(tool(name).annotations.idempotentHint, false, name);
  for (const name of [recover, cancelScan, failScan])
    assert.equal(tool(name).annotations.destructiveHint, true, name);
  for (const name of [startStandard, startPromptOnly, getContext])
    assert.equal(
      tool(name)._meta["openai/requestedEntitlements"],
      undefined,
      name,
    );
  const trustedAccessTool = tool(daybreak);
  assert.doesNotMatch(
    JSON.stringify({
      name: trustedAccessTool.name,
      title: trustedAccessTool.title,
      description: trustedAccessTool.description,
    }),
    /\btac(?:[123])?\b/i,
  );
  assert.deepEqual(trustedAccessTool.inputSchema.properties, {});
  assert.deepEqual(trustedAccessTool.inputSchema.required ?? [], []);
  assert.deepEqual(trustedAccessTool._meta["openai/requestedEntitlements"], [
    "cyber_trusted_access",
  ]);
  assert.equal(trustedAccessTool.annotations.destructiveHint, false);
  assert.equal(trustedAccessTool.annotations.openWorldHint, false);
  assert.match(trustedAccessTool.description, /ChatGPT account/);
  assert.match(
    trustedAccessTool.description,
    /Skip it for Amazon Bedrock scans/,
  );

  assert.match(
    description(startPromptOnly),
    /Standard and diff scans save progress checkpoints before their final semantic draft/,
  );
  const counters = fields(updateProgress);
  for (const field of ["phaseItemsCompleted", "reviewItemsCompleted"])
    assert.match(counters[field].description, /only after/i);
  for (const field of ["phaseItemsTotal", "reviewItemsTotal"])
    assert.match(
      counters[field].description,
      /before .*newly discovered work/i,
    );
  assert.match(counters.deepReviewPass.description, /zero completed/i);
  assert.match(description(completeScan), /Finalization only/);
  assert.match(
    description(completeScan),
    /does not create missing artifacts or run skipped phases/,
  );
  assert.match(
    description(completeScan),
    /If it fails, surface the exact error and stop the current response/,
  );
  assert.match(description(failScan), /terminal/);
  assert.match(description(failScan), /unrecoverable/);
  assert.match(description(failScan), /use cancel_codex_security_scan/i);
});
test("Daybreak access is derived only from the current host request", async (t) => {
  const { connect } = await fixture(t);
  const { call, reject } = await connect();
  const getDaybreakAccess = (_meta?: object) => call(daybreak, {}, _meta);
  const checkedAt = "2026-07-13T12:00:00.000Z";
  const blue = { level: "tac1", source: "project" };
  const red = { level: "tac3", source: "current_account" };
  const grantedTrustedAccess = {
    schemaVersion: 1,
    status: "granted",
    checkedAt,
    stale: false,
    grants: [blue, red, { level: "tac1", source: "user" }],
  };
  const threadId = "host-thread";
  const untrustedThread = { "openai/threadId": "spoofed" };
  const access = (changes: object = {}) =>
    getDaybreakAccess({
      threadId,
      ...untrustedThread,
      ...entitlements({ ...grantedTrustedAccess, ...changes }),
    });
  const granted = await access();
  assert.deepEqual(granted.structuredContent, {
    schemaVersion: 1,
    status: "granted",
    checkedAt,
    stale: false,
    programs: ["Daybreak Blue", "Daybreak Red"],
  });
  assert.equal(granted._meta, undefined);
  assert.doesNotMatch(JSON.stringify(granted), /\btac(?:[123])?\b/i);
  assert.match(granted.content[0].text, /Daybreak Blue/);
  assert.match(granted.content[0].text, /Daybreak Red/);

  // The same host thread cannot replay a prior grant. A model-supplied
  // thread ID or entitlement in the tool arguments is not authority.
  for (const metadata of [
    { threadId },
    { threadId: "another-thread" },
    { ...untrustedThread, ...entitlements(grantedTrustedAccess) },
  ]) {
    const reply = await getDaybreakAccess(metadata);
    const { checkedAt, ...fields } = reply.structuredContent;
    assert.deepEqual(fields, {
      schemaVersion: 1,
      status: "unknown",
      stale: false,
      programs: [],
    });
    assert.ok(Number.isFinite(Date.parse(checkedAt)));
    assert.equal(reply._meta, undefined);
    assert.doesNotMatch(reply.content[0].text, /may not be displayable/);
  }
  await reject(
    daybreak,
    entitlements(grantedTrustedAccess),
    /Input validation error/,
    { threadId },
  );

  const government = await access({
    grants: [
      { level: "government", source: "current_account" },
      { level: "tac2", source: "user" },
    ],
    checkedAt: undefined,
  });
  assert.deepEqual(government.structuredContent.programs, [
    "Daybreak Red",
    "Daybreak Blue",
  ]);
  assert.ok(
    Number.isFinite(Date.parse(government.structuredContent.checkedAt)),
  );

  for (const grants of [
    [],
    [blue, { level: "tac2", source: "project" }],
    [blue, { level: "tac2", source: "current_account" }],
    [blue, { level: "tac3", source: "user" }],
    [blue, { level: "government", source: "project" }],
  ]) {
    const { structuredContent } = await access({ grants });
    assert.equal(structuredContent.status, "unknown");
    assert.deepEqual(structuredContent.programs, []);
  }

  const inconsistent = await access({ status: "not_granted" });
  assert.equal(inconsistent.structuredContent.status, "unknown");
  assert.doesNotMatch(inconsistent.content[0].text, /may not be displayable/);

  const stale = await access({ stale: true });
  assert.deepEqual(stale.structuredContent, {
    schemaVersion: 1,
    status: "unknown",
    checkedAt,
    stale: true,
    programs: [],
  });
  assert.doesNotMatch(stale.content[0].text, /may not be displayable/);

  const enrollmentUrl = "https://chatgpt.com/cyber";
  const denied = await access({
    status: "not_granted",
    grants: [],
    enrollmentUrl,
  });
  assert.deepEqual(denied.structuredContent, {
    schemaVersion: 1,
    status: "not_granted",
    checkedAt,
    stale: false,
    enrollmentUrl,
    programs: [],
  });
  assert.equal(denied._meta, undefined);
  assert.doesNotMatch(JSON.stringify(denied), /\btac(?:[123])?\b/i);
  assert.match(denied.content[0].text, /may not be displayable/);
  assert.match(
    denied.content[0].text,
    /does not determine Amazon Bedrock model access/,
  );
  const replay = await getDaybreakAccess({ threadId });
  assert.equal(replay.structuredContent.status, "unknown");
});
test("form elicitation returns the caller's answers and logs failures without the question", async (t) => {
  const { connect } = await fixture(t);
  const server = await connect({ capabilities: { elicitation: { form: {} } } });
  const seen = new Set();
  async function ask(questions = [choice]) {
    const id = server.begin({
      name: requestInput,
      arguments: { questions },
    });
    const prompt = await server.waitForMessage(
      (message) =>
        message.method === "elicitation/create" && !seen.has(message.id),
      "new elicitation request",
    );
    seen.add(prompt.id);
    return {
      prompt,
      async result() {
        const answer = await server.waitForResponse(id);
        assertNoError(answer);
        return answer.result.structuredContent;
      },
    };
  }
  const first = { ...choice, question: "Another scan is running. Continue?" };
  const second = {
    header: "Setup",
    id: "preflight",
    question: "Fix setup?",
    options: [
      { label: "Fix (Recommended)", description: "Apply changes." },
      { label: "Pause", description: "Keep for later." },
      { label: "Stop", description: "End review." },
    ],
  };
  const { prompt, result } = await ask([first, second]);
  assert.equal(prompt.params.mode, "form");
  assert.equal(
    prompt.params.message,
    [
      "Continue?",
      "Another scan is running. Continue?",
      "- Continue: Resume scan.",
      "- Cancel: Stop scan.",
      "",
      "Setup",
      "Fix setup?",
      "- Fix (Recommended): Apply changes.",
      "- Pause: Keep for later.",
      "- Stop: End review.",
    ].join("\n"),
  );
  const { properties, required } = prompt.params.requestedSchema;
  assert.deepEqual(required, ["continue_scan", "preflight"]);
  for (const { id, question, header, options } of [first, second]) {
    assert.equal(properties[id].title, header);
    assert.equal(properties[id].description, question);
    assert.deepEqual(
      properties[id].oneOf,
      options.map(({ label }) => ({ const: label, title: label })),
    );
  }

  const answers = { continue_scan: "Continue", preflight: "Pause" };
  server.sendResponse(prompt.id, {
    action: "accept",
    content: { ...answers, extra: "Ignored" },
  });
  assert.deepEqual(await result(), { status: "accepted", answers });
  await server.reject(
    requestInput,
    {
      questions: [
        { ...choice, options: [choice.options[0], choice.options[0]] },
      ],
    },
    /label/i,
  );
  for (const [reply, status] of [
    [{ action: "decline" }, "declined"],
    [{ action: "cancel" }, "cancelled"],
    [{ action: "accept" }, "unavailable"],
    [{ action: "accept", content: {} }, "unavailable"],
    [
      { action: "accept", content: { continue_scan: "Unknown option" } },
      "unavailable",
    ],
  ]) {
    const { prompt, result } = await ask();
    server.sendResponse(prompt.id, reply);
    assert.deepEqual(await result(), { status });
  }
  const { params: invalid } = await server.waitForMessage(
    (m) =>
      m.method === "notifications/message" &&
      m.params.data.event === "elicitation_failed" &&
      m.params.data.error?.name === "Error",
  );
  assert.match(
    invalid.data.error.message,
    /did not contain structured answers/,
  );

  const question = 'Review "sample"\nnow?';
  const failed = await ask([{ ...choice, question }]);
  assert.ok(failed.prompt.params.message.startsWith(question));
  server.sendError(
    failed.prompt.id,
    -32098,
    "Cancelled by host. Cannot answer " +
      question +
      " or " +
      JSON.stringify(question) +
      " with Continue",
  );
  assert.deepEqual(await failed.result(), { status: "unavailable" });
  const { params: log } = await server.waitForMessage(
    (m) =>
      m.method === "notifications/message" &&
      m.params.data.error?.code === -32098,
  );
  assert.equal(log.data.event, "elicitation_failed");
  assert.equal(log.level, "warning");
  assert.equal(log.logger, "codex-security.user-input");
  assert.equal(log.data.error.name, "McpError");
  assert.match(log.data.error.message, /Cancelled by host\. Cannot answer/);
  assert.ok(!log.data.error.message.includes("Continue"));
  assert.equal(log.data.error.stack, undefined);
  assert.ok(!JSON.stringify(log.data).includes("sample"));
});
async function managedLauncher(t: TestContext) {
  const { root: emptyPath, stateDir, connect } = await fixture(t);
  const launcherPath = path.join(
    pluginRoot,
    "scripts/launch_codex_security_mcp",
  );
  if (!windows) {
    const bundledNodePath = path.join(
      emptyPath,
      "codex-runtimes/codex-primary-runtime/dependencies/node/bin/node",
    );
    await mkdir(path.dirname(bundledNodePath), { recursive: true });
    await writeFile(
      bundledNodePath,
      '#!/bin/sh\nprintf bundled > "$XDG_CACHE_HOME/bundled-node-used"\nexec "$CODEX_SECURITY_TEST_NODE" "$@"\n',
      { mode: 0o755 },
    );
  }
  const server = await connect({
    args: windows
      ? ["/d", "/s", "/c", "call", `${launcherPath}.cmd`, "--stdio"]
      : ["--stdio"],
    command: windows
      ? (process.env.ComSpec ??
        path.join(
          process.env.SystemRoot ?? "C:\\Windows",
          "System32",
          "cmd.exe",
        ))
      : launcherPath,
    cwd: emptyPath,
    env: {
      CODEX_BROWSER_USE_NODE_PATH: undefined,
      CODEX_CLI_PATH: undefined,
      CODEX_ELECTRON_RESOURCES_PATH: undefined,
      CODEX_MCP_NODE_PATH: windows ? process.execPath : undefined,
      CODEX_SECURITY_TEST_NODE: process.execPath,
      PATH: emptyPath,
      XDG_CACHE_HOME: emptyPath,
    },
  });
  if (!windows)
    assert.equal(
      await readFile(path.join(emptyPath, "bundled-node-used"), "utf8"),
      "bundled",
    );
  return { ...server, stateDir };
}

test("the bundled app lists, renames and updates a saved scan with an empty PATH", async (t) => {
  const { root, stateDir, connect } = await fixture(t);
  const command = "rename_codex_security_scan";
  const scanId = randomUUID();
  const env = {
    PATH: "",
  };
  await mkdir(stateDir);
  const server = await connect({ env });
  assert.deepEqual(await server.read(listScans), { scans: [] });
  assert.deepEqual((await server.read(listRepositories)).repositories, []);
  assert.deepEqual((await server.read(listGlobalFindings)).findings, []);
  await server.reject(
    command,
    { scanId, name: "" },
    /^Codex Security scan not found\.$/,
  );
  withDatabase(stateDir, (db) => {
    db.exec(
      "INSERT INTO workspaces (id,created_at,updated_at) VALUES ('w','created','updated')",
    );
    db.prepare(
      `
      INSERT INTO scans (id, workspace_id, target_path, target_revision, scope, mode,
                         scan_dir, status, phase, started_at, created_at, updated_at)
      VALUES (?, 'w', '/repo', 'r', '.', 'standard', '/scan', 'complete',
              'reporting', 'started', 'created', 'updated')
    `,
    ).run(scanId);
    db.prepare(
      "INSERT INTO scan_progress(scan_id,updated_at) VALUES (?, 'updated')",
    ).run(scanId);
  });
  const renamed = await server.call(command, {
    scanId,
    name: "--audit=λ\0\ud800\u0085",
  });
  const name = "--audit=λ\0\ufffd";
  assert.equal(renamed.content[0].text, "Renamed Codex Security scan.");
  assert.deepEqual(renamed.structuredContent, { scanId, name });
  const page = await server.read(listScans, { sort: "started_desc", limit: 1 });
  assert.equal(page.total, 1);
  assert.equal(page.scans[0].name, name);
  assert.deepEqual(
    (await server.read(listFindings, { scanId })).findingsPage.findings,
    [],
  );
  const matches = await server.read(listScans, {
    query: "--AUDIT=Λ",
    sort: "name_asc",
    limit: 1,
  });
  assert.deepEqual(matches, page);
  await server.reject(
    command,
    { scanId, name: "\u001c " },
    /^Scan name cannot be empty\.$/,
  );
  const alternate = await connect({
    env: { ...env, CODEX_SECURITY_PLUGIN_ROOT: root },
  });
  await alternate.reject(
    command,
    { scanId, name: "other" },
    /Cannot find module.*helpers\.mjs/i,
  );
  await alternate.reject(listScans, {}, /Cannot find module.*helpers\.mjs/i);
  const handoffClaimToken = randomUUID();
  withDatabase(stateDir, (db) => {
    db.prepare(
      "UPDATE scans SET status='running', phase='preflight', handoff_claim_token=? WHERE id=?",
    ).run(handoffClaimToken, scanId);
  });
  const progress = { scanId, handoffClaimToken, phase: "discovery" };
  await alternate.reject(
    updateProgress,
    progress,
    /Cannot find module.*helpers\.mjs/i,
  );
  assert.equal(
    (await server.read(updateProgress, progress)).scan.progress.phase,
    "discovery",
  );
  withDatabase(stateDir, (db) => {
    const row = db
      .prepare("SELECT hex(name) AS bytes FROM scans WHERE id = ?")
      .get(scanId);
    assert.equal(row?.bytes, Buffer.from(name).toString("hex").toUpperCase());
  });
});

test("missing or broken helpers report their cause and a broken stdin pipe is recoverable", async (t) => {
  const { root, connect } = await fixture(t);
  const helper = path.join(root, "mcp/helpers.mjs");
  await mkdir(path.dirname(helper), { recursive: true });
  const server = await connect({ env: { CODEX_SECURITY_PLUGIN_ROOT: root } });
  const inspect = async (pattern: RegExp) => {
    const result = await server.reject(
      "inspect_codex_security_setup",
      {
        targetPath: root,
        scope: ".",
        mode: "diff",
        diffTarget: { kind: "working_tree" },
      },
      pattern,
    );
    return result.content[0].text;
  };
  const missingText = await inspect(/Cannot find module/i);
  assert.match(missingText, /helpers\.mjs/);
  await writeFile(helper, 'throw new Error("Synthetic helper failure")');
  await inspect(/Synthetic helper failure/);
  {
    await writeFile(helper, "process.exit(43);");
    await server.reject(
      updateContext,
      { scanId: randomUUID(), userContext: "x".repeat(2 * 1024 * 1024) },
      /exited with code 43/,
      owner,
    );
    await server.listTools();
  }
});

test(
  "the bundled app inspects and submits setup with an empty PATH",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { root, stateDir, repository, connect } = await fixture(t);
    const targetPath = await repository();
    const server = await connect({
      env: {
        CODEX_SECURITY_GIT: "/usr/bin/git",
        PATH: "",
        CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: path.join(root, "settings.toml"),
      },
    });
    const { target } = await server.read("inspect_codex_security_target", {
      targetPath,
    });
    assert.equal(target.targetPath, targetPath);
    const setup = { targetPath, mode: "deep", scope: "." };
    await writeFile(
      path.join(root, "settings.toml"),
      "[deep_scan]\nsubagents = 0\n",
    );
    const inspected = await server.read("inspect_codex_security_setup", setup);
    assert.equal(inspected.setup.deepScanConfig.sources.workers, "default");
    assert.equal(inspected.setup.deepScanConfig.sources.subagents, "legacy");
    assert.equal(inspected.setup.deepScanConfig.settings.subagents, 0);
    const checkout = await repository("git");
    const git = (...args: string[]) =>
      execFileSync("/usr/bin/git", args, {
        cwd: checkout,
        env: gitFixtureEnv(),
      });
    git("init", "-q");
    git(
      "-c",
      "user.name=Test",
      "-c",
      "user.email=test@example.invalid",
      "commit",
      "--no-gpg-sign",
      "--allow-empty",
      "-qm",
      "initial",
    );
    const diff = await server.read("inspect_codex_security_setup", {
      targetPath: checkout,
      mode: "diff",
      scope: ".",
      diffTarget: { kind: "working_tree" },
    });
    assert.match(
      diff.setup.diffTarget.contentDigest,
      /^codex-security-snapshot/,
    );
    await assert.rejects(readFile(path.join(stateDir, "workbench.sqlite3")), {
      code: "ENOENT",
    });
    const userContext = "--data\nprivate context";
    const { workspace } = await server.read(
      openWorkspace,
      { targetPath, userContext },
      owner,
    );
    assert.equal(workspace.userContext, userContext);
    const session = { sessionId: workspace.id };
    const saved = await server.read(submitSetup, {
      ...setup,
      ...session,
      userContext,
    });
    assert.deepEqual(
      saved.workspace.deepScanConfig,
      inspected.setup.deepScanConfig,
    );
    assert.deepEqual(
      (await server.read(openWorkspace, session, owner)).workspace,
      saved.workspace,
    );
    const pending = await server.read(
      "start_codex_security_scan",
      session,
      owner,
    );
    assert.equal(pending.workspace.results.handoffStatus, "pending");
    const args = { targetPath, userContext };
    const started = await server.read(startStandard, args, other);
    assert.equal(started.startDisposition, "created");
    const joined = await server.read(startStandard, args, other);
    assert.equal(joined.startDisposition, "joined");
    assert.equal(joined.scanId, started.scanId);
    assert.equal(joined.handoffClaimToken, started.handoffClaimToken);
  },
);

test("workspace setup, prompt launch and inventory preserve literal scope and target paths", async (t) => {
  const { root, connect } = await fixture(t);
  const scanRoot = path.join(
    await realpath(root),
    windows ? "scan root" : "scan root ",
  );
  const server = await connect({ env: { CODEX_SECURITY_SCAN_ROOT: scanRoot } });
  const scope = windows ? " component" : "./ ";
  const targetPath = path.join(root, windows ? "target" : "target ");
  await mkdir(targetPath);
  const alias = path.join(root, "alias");
  if (!windows) {
    await mkdir(path.join(root, "target"));
    await symlink(targetPath, alias, "dir");
  }
  for (const name of new Set([scope, "-sub", " component", "component"])) {
    await mkdir(path.join(targetPath, name));
    await writeFile(path.join(targetPath, name, "source.py"), "export {};\n");
  }
  await writeFile(path.join(targetPath, "SECURITY.md"), "Review this scope.");
  await writeFile(path.join(targetPath, "outside.py"), "export {};\n");
  const userContext = "--data\nUnicode Ä 日本語";
  const inspected = await server.read("inspect_codex_security_target", {
    targetPath: windows ? targetPath : alias,
  });
  const canonicalTarget = inspected.target.targetPath;
  assert.equal(canonicalTarget, await realpath(targetPath));
  assert.equal(inspected.target.displayName, path.basename(targetPath));
  const args = {
    targetPath: canonicalTarget,
    mode: "standard",
    targetTitle: "--user-context",
    targetSummary: "--fixture-summary",
    userContext,
  };
  const { workspace } = await server.read(
    openWorkspace,
    { ...args, scope: "./" + scope },
    { "openai/threadId": "workspace" },
  );
  assert.partialDeepStrictEqual(workspace, { ...args, scope });
  const saved = await server.read(submitSetup, {
    sessionId: workspace.id,
    targetPath: workspace.targetPath,
    scope: workspace.scope,
    mode: workspace.mode,
    targetSummary: "",
  });
  assert.equal(saved.workspace.scope, scope);
  assert.equal(saved.workspace.targetSummary, null);
  const setup = await server.read("inspect_codex_security_setup", {
    targetPath: workspace.targetPath,
    scope: workspace.scope,
    mode: workspace.mode,
  });
  assert.equal(setup.setup.scope, scope);
  const started = await server.read(startScan, {
    sessionId: workspace.id,
  });
  assert.equal(started.workspace.targetPath, canonicalTarget);
  assert.equal(started.workspace.scope, scope);
  assert.ok(started.workspace.results.scanDir.startsWith(scanRoot + path.sep));
  for (const [name, args, thread] of [
    [startPromptOnly, { mode: "standard", scope: "-sub" }, owner],
    [startStandard, { scope: " component" }, other],
  ] as const) {
    const { scope } = args;
    const launched = await server.call(
      name,
      { targetPath: canonicalTarget, ...args },
      thread,
    );
    const { scan, securityPolicyPaths } = launched.structuredContent;
    assertScanTarget(launched._meta, scan.scanId);
    assert.equal(scan.targetPath, canonicalTarget);
    assert.equal(scan.scope, scope);
    assert.equal(securityPolicyPaths, undefined);
    assert.deepEqual(scan.contract.scope.requiredIncludePaths, [scope]);
  }
  const inventoryPath = path.join(root, "in_scope_files.txt");
  execFileSync(process.execPath, [
    helpersPath,
    "generate-in-scope-files",
    "--repo",
    canonicalTarget,
    `--scope=${scope}`,
    "--out",
    inventoryPath,
  ]);
  assert.equal(await readFile(inventoryPath, "utf8"), `${scope}/source.py\n`);
  await server.reject(
    "inspect_codex_security_setup",
    { targetPath: canonicalTarget, scope: " \t\n", mode: "standard" },
    /must not be blank/,
  );
});

test("a headless standard scan joins with its owner, resumes its budget and conveys feedback to a later scan", async (t) => {
  const { connect, repository } = await fixture(t);
  const target = await repository();
  const server = await connect();
  const owner = "--help";
  const turnId = "completion-turn";
  const meta = { "openai/threadId": owner };
  const input = {
    targetPath: target,
    userContext:
      "Review https://example.test/internal. " + "x".repeat(1_000_000),
  };

  async function complete(
    {
      scanId,
      handoffClaimToken,
    }: { scanId: string; handoffClaimToken: string },
    threadSource?: string,
  ) {
    await recordDraft(server, scanId, handoffClaimToken);
    const response = await server.call(
      completeScan,
      { scanId, handoffClaimToken },
      {
        "x-codex-turn-metadata": {
          thread_id: owner,
          turn_id: turnId,
          thread_source: threadSource,
        },
      },
    );
    assertScanTarget(response._meta, scanId);
    const { scan } = response.structuredContent;
    assert.equal(scan.lifecycle.status, "completed");
    assert.equal(scan.progress.status, "complete");
    return scan;
  }
  const withoutOwner = await server.reject(
    startStandard,
    { targetPath: target, threadId: owner },
    /owning Codex thread context/,
  );
  assert.equal(withoutOwner._meta, undefined);

  const started = await server.call(
    startStandard,
    {
      ...input,
      mode: "diff",
      threadId: "untrusted-thread",
      model: "untrusted-model",
    },
    {
      ...meta,
      "x-codex-turn-metadata": {
        model: "gpt-5.6-sol",
        reasoning_effort: "high",
      },
    },
  );
  const { scan, scanId, handoffClaimToken } = started.structuredContent;
  const claim = { scanId, handoffClaimToken };
  assert.equal(started.structuredContent.startDisposition, "created");
  assert.match(scanId, /^[0-9a-f-]{36}$/);
  assert.match(handoffClaimToken, /^[0-9a-f-]{36}$/);
  assert.partialDeepStrictEqual(scan, {
    scanId,
    scanDir: started.structuredContent.scanDir,
    continuationThreadId: owner,
    progress: { phase: "threat_model", status: "running" },
    model: "gpt-5.6-sol",
    reasoningEffort: "high",
    userContext: input.userContext,
  });
  assert.equal(scan.handoffClaimToken, undefined);
  assert.equal(started.structuredContent.workspace, undefined);
  assert.equal(started.structuredContent.investigationPolicy, undefined);
  assert.match(
    started.content[0].text,
    /Skip it for Amazon Bedrock or API-key-only scans/,
  );

  await server.reject(
    saveArtifact,
    { scanId, ...note },
    /current continuation claim/,
    other,
  );
  await server.call(saveArtifact, { ...claim, ...note }, other);
  assert.equal(
    await readFile(path.join(scan.scanDir, note.path), "utf8"),
    note.content,
  );

  const { investigationPolicy } = await server.read(
    updateContext,
    { ...claim, maxTimeMinutes: 3 },
    meta,
  );
  assert.match(investigationPolicy, /3/);
  await server.call(updateProgress, { ...claim, phase: "discovery" }, meta);
  const joined = await server.call(startStandard, input, meta);
  assert.partialDeepStrictEqual(joined.structuredContent, {
    startDisposition: "joined",
    scanId,
    handoffClaimToken,
    investigationPolicy,
    scan: { progress: { phase: "discovery" } },
  });
  assert.ok(joined.content[0].text.includes(investigationPolicy));
  assert.doesNotMatch(joined.content[0].text, /access-advisory/);
  for (const result of [started, joined]) {
    assertScanTarget(result._meta, scanId);
    assert.equal(result.structuredContent.scan.lifecycle.status, "running");
    assert.equal(result.structuredContent.reviewerFeedbackPath, undefined);
    assert.doesNotMatch(
      result.content[0].text,
      /false_positive_feedback\.json|Daybreak|scan-runtime|preflight/,
    );
  }

  const first = await complete(claim);
  assert.equal(first.usage.completion, undefined);
  await server.call(triage, {
    occurrenceId: first.findings[0].occurrenceId,
    status: "closed",
    closeReason: "false_positive",
    note: "The caller escapes user input.",
  });

  const followUp = { targetPath: target, userContext: "Check again." };
  const next = await server.call(startStandard, followUp, meta);
  const second = next.structuredContent;
  assert.equal(second.startDisposition, "created");
  assert.notEqual(second.scanId, scanId);
  const retry = await server.call(startStandard, followUp, meta);
  assert.equal(retry.structuredContent.startDisposition, "joined");
  assert.equal(retry.structuredContent.scanId, second.scanId);
  assert.doesNotMatch(retry.content[0].text, /access-advisory/);
  const feedbackPath = path.join(
    second.scanDir,
    "artifacts",
    "01_context",
    "false_positive_feedback.json",
  );
  for (const result of [next, retry]) {
    assert.equal(result.structuredContent.reviewerFeedbackPath, feedbackPath);
    assert.ok(result.content[0].text.includes(feedbackPath));
  }
  assert.equal((await readJson(feedbackPath))[0].sourceScanId, scanId);

  const ownerScan = await complete(second, "security_scan");
  await server.reject(
    shareFinding,
    { scanId, occurrenceId: ownerScan.findings[0].occurrenceId },
    /not found/,
  );
  assert.deepEqual(ownerScan.usage.completion, {
    threadId: owner,
    turnId,
    finalized: false,
  });
  const finalized = await server.read("finalize_codex_security_scan_usage", {
    scanId: second.scanId,
    threadId: owner,
    turnId,
    turnStatus: "completed",
  });
  assert.deepEqual(finalized.scan.usage, ownerScan.usage);
});

test("deep worker startup stays retryable and resumed cancellation reports a publication error", async (t) => {
  const { root, stateDir, repository, connect } = await fixture(t);
  const target = await repository(windows ? "repository" : "repository ");
  if (!windows) await repository("repository");
  const config = path.join(root, "config.toml");
  await writeFile(config, "[deep_scan]\nworkers = 1\nsubagents = 1\n");
  const server = await connect({
    env: {
      CODEX_CLI_PATH: path.join(root, "missing-deep-scan-codex"),
      CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: config,
    },
  });
  const id = server.begin({
    name: startDeep,
    arguments: { targetPath: target, scope: target },
    _meta: deepOwner,
  });

  const deadline = Date.now() + 30000;
  let worker;
  while (Date.now() < deadline) {
    const { scans } = await server.read(listScans);
    if (!scans.length) {
      await delay(50);
      continue;
    }
    worker = withDatabase(stateDir, (db) =>
      db
        .prepare(
          `SELECT workers.scan_id, workers.status, runs.status AS runStatus
           FROM deep_scan_workers workers JOIN deep_scan_runs runs USING (scan_id)
           WHERE workers.error_message LIKE '%missing-deep-scan-codex%'`,
        )
        .get(),
    );
    if (worker) break;
    await delay(50);
  }
  assert.ok(worker, "Expected a persisted retryable startup error");
  assert.equal(worker.status, "running");
  assert.equal(worker.runStatus, "running");
  const { scans } = await server.read(listScans);
  assert.equal(scans.length, 1);
  const [scan] = scans;
  const { scanId } = scan;
  assert.equal(worker.scan_id, scanId);
  assert.equal(scan.progress.status, "running");
  assert.equal(scan.targetPath, await realpath(target));
  assert.equal(scan.scope, ".");
  await server.call(cancelScan, { scanId }, owner);
  await server.waitForResponse(id);
  await assert.rejects(
    readFile(
      path.join(
        scan.scanDir,
        "artifacts",
        "02_discovery",
        "in_scope_files.txt",
      ),
    ),
    { code: "ENOENT" },
  );

  const error =
    "Saved result publication failed: could not retain the last finding";
  withDatabase(stateDir, (db) =>
    db
      .prepare(
        "UPDATE deep_scan_runs SET error_message = ? WHERE scan_id = ? AND status = 'canceled'",
      )
      .run(error, scanId),
  );
  const reply = await server.reject(
    startDeep,
    { scanId },
    /could not retain the last finding/,
    deepOwner,
  );
  assertScanTarget(reply._meta, scanId);
  assert.equal(reply.structuredContent, undefined);
});

test("invalid deep launches stop the caller before discovery", async (t) => {
  const { repository, connect } = await fixture(t);
  const target = await repository();
  const { reject } = await connect();
  for (const args of [{}, { targetPath: target, scanId: randomUUID() }])
    await reject(startDeep, args, /exactly one Deep Scan identity/, owner);
  await reject(
    startDeep,
    { targetPath: target, scope: "src" },
    /requires the whole target/,
    owner,
  );
  await reject(
    startDeep,
    { targetPath: target },
    /owning Codex thread context/,
  );
  const missing = await reject(
    startDeep,
    { scanId: randomUUID(), userContext: " \t " },
    /Codex Security scan not found/,
    deepOwner,
  );
  assert.equal(missing._meta, undefined);
  assert.equal(missing.structuredContent, undefined);
  for (const instruction of [
    /discovery did not start or rejoin/,
    /Stop the current response and surface this exact MCP error/,
    /Do not call start_codex_security_deep_scan again/,
    /get_codex_security_scan_context/,
    /complete_codex_security_scan/,
    /emit benchmark JSON/,
  ])
    assert.match(missing.content[0].text, instruction);
});
test("diff setup resolves the commit and rejects a nested checkout as the repository root", async (t) => {
  const { connect, repository } = await fixture(t);
  const { read, reject } = await connect();
  const gitTarget = await repository();
  const git = (...args: string[]) => fixtureGit(gitTarget, args);
  git("init", "-q");
  async function commit(subject: string) {
    await writeFile(path.join(gitTarget, "fixture.txt"), subject);
    git("add", "fixture.txt");
    git("commit", "-qm", subject);
    return git("rev-parse", "HEAD");
  }
  const gitBase = await commit("base");
  const gitHead = await commit("update fixture");

  const diffTarget = { kind: "commit", headRevision: gitHead };
  const targetSummary = "Latest commit · fixture";
  const input = {
    targetPath: gitTarget,
    scope: ".",
    targetSummary,
    diffTarget,
  };
  const { workspace } = await read(openWorkspace, input, owner);
  assert.equal(workspace.mode, "diff");
  assert.equal(workspace.targetSummary, targetSummary);
  assert.equal(workspace.diffTarget.headRevision, gitHead);
  assert.equal(workspace.setupValidation.valid, true);
  await reject(
    openWorkspace,
    { ...input, mode: "standard" },
    /requires mode 'diff'/,
  );
  const nested = await read(
    openWorkspace,
    { ...input, targetPath: path.join(gitTarget, "src") },
    owner,
  );
  assert.equal(nested.workspace.setupValidation.valid, false);
  assert.match(nested.workspace.setupValidation.error, /repository root/);
  assert.equal(nested.workspace.targetMetadata.reviewChangesSupported, false);
  const { setup } = await read("inspect_codex_security_setup", {
    ...input,
    mode: "diff",
    diffTarget: { ...diffTarget, headRevision: "HEAD" },
  });
  assert.equal(setup.diffTarget.baseRevision, gitBase);
  assert.equal(setup.diffTarget.headRevision, gitHead);
  assert.equal(setup.target.targetMetadata.commitSubject, "update fixture");
  const saved = await read(submitSetup, {
    ...input,
    mode: "diff",
    sessionId: workspace.id,
    diffTarget: setup.diffTarget,
  });
  assert.deepEqual(saved.workspace.diffTarget, setup.diffTarget);
});
test("opening a workspace preserves scope and only its host thread can reopen the saved session", async (t) => {
  const { root, connect, repository } = await fixture(t);
  const targetPath = await repository();
  const replacement = await repository("replacement");
  const { read, reject } = await connect();
  const { workspace } = await read(
    openWorkspace,
    { targetPath, targetTitle: "Old title", scope: targetPath },
    owner,
  );
  const session = { sessionId: workspace.id };
  assert.equal(workspace.mode, "standard");
  assert.equal(workspace.scope, ".");
  assert.equal(workspace.setup.submitted, false);
  assert.equal(workspace.results, undefined);
  assert.deepEqual(workspace.targetMetadata, {
    hasHead: false,
    isGit: false,
    isWorktree: false,
    reviewChangesSupported: false,
  });
  assert.equal(
    (await read(openWorkspace, session, owner)).workspace.id,
    workspace.id,
  );
  const another = await read(openWorkspace, { targetPath: replacement }, other);
  assert.notEqual(another.workspace.id, workspace.id);
  assert.equal(another.workspace.targetPath, await realpath(replacement));
  await reject(
    openWorkspace,
    session,
    /workspace not found in this thread/,
    other,
  );
  await reject(openWorkspace, session, /thread metadata is required/i);
  await reject(
    openWorkspace,
    { ...session, scope: "." },
    /sessionId only reopens/,
  );
  // The server runs from the plugin root, so "./" must resolve against targetPath.
  const deep = await read(openWorkspace, {
    targetPath,
    scope: "./",
    mode: "deep",
  });
  assert.equal(deep.workspace.mode, "deep");
  assert.equal(deep.workspace.scope, ".");
  assert.equal(deep.workspace.setupValidation.valid, true);
  await reject(
    openWorkspace,
    { targetPath, scope: "src", mode: "deep" },
    /requires the whole target/,
  );
  const invalid = await read(openWorkspace, {
    targetPath: path.join(root, "missing"),
  });
  assert.equal(invalid.workspace.setupValidation.valid, false);
  assert.equal(invalid.workspace.targetMetadata, undefined);
  const saved = await read(submitSetup, {
    ...session,
    targetPath: replacement,
    scope: ".",
    mode: "standard",
  });
  assert.equal(saved.workspace.targetTitle, "replacement");
});
async function workspaceServer(t: TestContext) {
  const data = await fixture(t);
  const cwd = path.join(data.root, "launch-cwd");
  await mkdir(cwd);
  const server = await data.connect({
    cwd,
    env: { CODEX_SECURITY_SCAN_ROOT: undefined },
  });
  if (!windows) await rm(cwd, { recursive: true });
  return { ...data, server, target: await data.repository() };
}

async function appWorkspace(t: TestContext) {
  const { server, target, stateDir } = await workspaceServer(t);
  const args = { targetPath: target, scope: ".", mode: "standard" };
  const { workspace } = await server.read(openWorkspace, args, owner);
  const sessionId = workspace.id;
  const userContext = "Pay attention to the HTTP API.";
  const response = await server.call(submitSetup, {
    ...args,
    sessionId,
    userContext,
  });
  assert.equal(response._meta, undefined);
  assert.equal(response.structuredContent.workspace.setup.submitted, true);
  assert.equal(response.structuredContent.workspace.userContext, userContext);
  return { server, sessionId, target, stateDir };
}

test("an app handoff reaches the owning thread, tracks progress and completes for the original snapshot", async (t) => {
  const { server, sessionId, target, stateDir } = await appWorkspace(t);
  const { call, read, reject } = server;
  const started = await call(startScan, {
    model: "gpt-5.6-sol",
    reasoningEffort: "high",
    sessionId,
  });
  const initialScan = started.structuredContent.workspace.results;
  assert.partialDeepStrictEqual(initialScan, {
    model: "gpt-5.6-sol",
    reasoningEffort: "high",
    progress: { phase: "preflight", status: "running" },
    handoffStatus: "pending",
  });
  const { scanId, scanDir } = initialScan;
  const storedScans = path.join(await realpath(stateDir), "scans");
  assert.ok(scanDir.startsWith(storedScans + path.sep));
  assertScanTarget(started._meta, scanId);
  assert.deepEqual(initialScan.contract.scope.requiredIncludePaths, ["."]);
  const snapshotDigest = initialScan.contract.target.requiredSnapshotDigest;
  assert.match(
    snapshotDigest,
    /^codex-security-snapshot\/v1:sha256:[a-f0-9]{64}$/,
  );
  for (const name of ["progress.json", "events.jsonl"])
    await assert.rejects(readFile(path.join(scanDir, name)), {
      code: "ENOENT",
    });

  const handoffClaimToken = randomUUID();
  for (const [name, token] of [
    [claimDelivery, handoffClaimToken],
    ["release_codex_security_scan_handoff_delivery", null],
    [claimDelivery, handoffClaimToken],
  ] as const) {
    const { workspace } = await read(name, {
      scanId,
      claimToken: handoffClaimToken,
      threadId: "untrusted-thread",
    });
    assert.equal(workspace.results.handoffClaimToken, token);
  }
  await call(attachThread, {
    claimToken: handoffClaimToken,
    scanId,
    threadId: "fixture-thread",
  });

  const claim = { handoffClaimToken, scanId };
  const inspect = await read(getScan, { scanId });
  assert.equal(inspect.scan.continuationThreadId, "fixture-thread");
  await reject(getContext, claim, /owning Codex thread/, other);
  await reject(getContext, { scanId }, /Pass the handoffClaimToken/, owner);
  const delivered = await call(getContext, claim, {
    threadId: "fixture-thread",
    ...entitlements(deniedAccess),
  });
  const { scan, workspace } = delivered.structuredContent;
  assert.equal(scan.handoffStatus, "delivered");
  assert.equal(scan.handoffClaimToken, undefined);
  assert.equal(workspace.results.handoffClaimToken, undefined);
  assert.equal(scan.progress.phase, "threat_model");
  assert.equal(delivered.structuredContent.securityPolicyPaths, undefined);
  assert.match(
    delivered.content[0].text,
    /Skip it for Amazon Bedrock or API-key-only scans/,
  );
  assert.doesNotMatch(delivered.content[0].text, /lacks Daybreak access/);
  const reopened = await read(openWorkspace, { sessionId }, owner);
  assert.equal(reopened.workspace.results.handoffClaimToken, undefined);
  await reject(
    getContext,
    { scanId, handoffClaimToken: randomUUID() },
    /owned by another continuation/,
    owner,
  );
  await read(getContext, { scanId }, owner);
  const longUserContext = `${"Prioritize tenant isolation. ".repeat(120)}Read https://example.test/context.`;
  const renamedScan = await read("rename_codex_security_scan", {
    scanId,
    name: "  - Release audit  ",
  });
  assert.deepEqual(renamedScan, {
    scanId,
    name: "- Release audit",
  });
  const updatedContext = await read(
    updateContext,
    { ...claim, userContext: longUserContext },
    owner,
  );
  assert.equal(updatedContext.scan.userContext, longUserContext);
  assert.equal(updatedContext.workspace.userContext, longUserContext);

  const budget = await read(
    updateContext,
    { ...claim, maxTimeMinutes: 2.5 },
    owner,
  );
  assert.equal(budget.scan.userContext, longUserContext);
  const policy = budget.investigationPolicy;
  assert.ok(typeof policy === "string" && policy.includes("2.5"));
  const resumedBudget = await call(getContext, claim, {
    threadId: "fixture-thread",
    ...entitlements({
      schemaVersion: 1,
      status: "granted",
      stale: false,
      grants: [{ level: "tac1", source: "project" }],
    }),
  });
  assert.ok(resumedBudget.content[0].text.includes(policy));

  assert.doesNotMatch(
    resumedBudget.content[0].text,
    /Daybreak|access-advisory/,
  );
  const appUserContext = "Focus on account recovery. ".repeat(120).trim();
  const appUpdatedContext = await read(
    "update_codex_security_scan_context_from_app",
    { scanId, userContext: appUserContext },
  );
  assert.equal(appUpdatedContext.scan.userContext, appUserContext);

  const mappingProgress = await read(
    updateProgress,
    {
      ...claim,
      phaseItemsTotal: 4,
      phaseItemsCompleted: 4,
      phaseProgressUnit: "threat_surfaces",
    },
    {
      "openai/threadId": "fixture-thread",
      "x-codex-turn-metadata": {
        model: "gpt-5.6-terra",
        reasoning_effort: "low",
      },
    },
  );

  const { scan: savedScan } = await read(getScan, { scanId });
  assert.equal(savedScan.name, "- Release audit");
  assert.deepEqual(mappingProgress, {
    scan: {
      scanId,
      progress: savedScan.progress,
      userContext: appUserContext,
    },
  });
  assert.equal(savedScan.model, "gpt-5.6-terra");
  assert.equal(savedScan.reasoningEffort, "low");
  assert.deepEqual(savedScan.progress.phaseProgress, {
    completed: 4,
    total: 4,
    unit: "threat_surfaces",
  });

  await read(updateContext, { ...claim, userContext: longUserContext }, owner);
  const updated = await read(updateProgress, {
    ...claim,
    phase: "validation",
    phaseItemsTotal: 4,
    phaseItemsCompleted: 1,
    phaseProgressUnit: "candidate_findings",
    reviewItemsTotal: 31,
    reviewItemsCompleted: 22,
    reportableFindingsCount: 1,
  });
  assert.equal(updated.scan.userContext, longUserContext);
  assert.deepEqual(updated.scan.progress.coverage, {
    closedRows: 22,
    filesTotal: null,
    worklistRows: 31,
  });
  assert.deepEqual(updated.scan.progress.phaseProgress, {
    completed: 1,
    total: 4,
    unit: "candidate_findings",
  });
  assert.deepEqual(updated.scan.progress.preflightProgress, {
    completed: 0,
    total: 0,
  });

  await recordDraft(server, scanId, handoffClaimToken);
  await writeFile(path.join(target, "src/a.py"), "changed\n");
  const completed = await read(completeScan, claim);
  const historical = await read(getContext, claim);
  assert.equal(historical.investigationPolicy, undefined);
  assert.deepEqual(completed.scan.warnings, [
    "Directory contents changed while the scan was running; results were saved for the original snapshot.",
  ]);

  assert.equal(completed.scan.progress.status, "complete");
  assert.equal(completed.scan.findings.length, 2);
  assert.equal(completed.workspace.results.progress.status, "complete");
  const refreshed = await call(getScan, { scanId: scanId.toUpperCase() });
  assertScanTarget(refreshed._meta, scanId);
  const results = refreshed.structuredContent.scan;
  assert.equal(results.findings.length, 2);
  assert.deepEqual(results.severityCounts, { high: 1, informational: 1 });
  assert.partialDeepStrictEqual(results, {
    findingCount: 2,
    reportAvailable: true,
    artifacts: {
      findings: path.join(scanDir, "findings.json"),
      markdownReport: path.join(scanDir, "report.md"),
    },
  });
  assert.equal(
    results.findings[0].locations[0].absolutePath,
    path.join(await realpath(target), "src/a.py"),
  );
  assert.deepEqual(results.findings[0].triage, { status: "open" });
  assert.deepEqual(results.findings[0].remediationState, { state: "idle" });
});
async function completedScan(t: TestContext) {
  const data = await workspaceServer(t);
  const { server, target } = data;
  const { scanId, handoffClaimToken } = await server.read(
    startStandard,
    { targetPath: target },
    owner,
  );
  await recordDraft(server, scanId, handoffClaimToken);
  const { scan } = await server.read(
    completeScan,
    { scanId, handoffClaimToken },
    owner,
  );
  return { ...data, scan };
}
test("an empty report explains deferred review without publishing raw evidence and exports retain the count", async (t) => {
  const { server, target } = await workspaceServer(t);
  await writeFile(
    path.join(target, "src/fixture.py"),
    'import paper_reader\ndef parse(header):\n    return paper_reader.read(header, language="text")\n',
  );
  await writeFile(
    path.join(target, "requirements.txt"),
    "paper-reader==1.4.0\n",
  );
  const { scanDir, scanId, handoffClaimToken } = await server.read(
    startStandard,
    { targetPath: target },
    owner,
  );
  const claim = { scanId, handoffClaimToken };
  const draft = { ...workerDraft([]), ...claim };
  const candidateId = "document-marker";
  const reason =
    "src/fixture.py passes raw headers to paper-reader 1.4.0. Inspect the locked source to check whether a header can select a script evaluator.";
  const candidate = { evidence: "synthetic reviewer input" };
  await server.call("record_codex_security_scan_draft", {
    ...draft,
    complete: false,
    reviewState: {
      ...draft.reviewState,
      deferred: [{ candidateId, reason, candidate }],
    },
  });
  const limitation = `Follow up on ${candidateId}. ${reason}`;
  await server.call("record_codex_security_scan_draft", {
    ...draft,
    scope: { limitations: [limitation] },
  });
  await server.read(completeScan, claim, owner);
  const result = await server.read(
    "get_codex_security_completed_scan",
    claim,
    owner,
  );
  assert.equal(result.review.deferredCount, 1);
  assert.deepEqual(result.findings.findings, []);
  assert.partialDeepStrictEqual(result.manifest.scan.scope, {
    limitations: [limitation],
  });
  const report = await readFile(path.join(scanDir, "report.md"), "utf8");
  assert.ok(report.includes(limitation));
  assert.ok(!report.includes(candidate.evidence));
  for (const format of ["csv", "json", "sarif"]) {
    const result = await server.call("export_codex_security_findings", {
      scanId,
      format,
    });
    assert.equal(result.structuredContent.export.deferredCount, 1);
    assert.match(result.content[0].text, /Deferred review items: 1/);
  }
});

test("sharing reads only the selected sealed finding without publishing artifacts", async (t) => {
  const { server, stateDir, scan } = await completedScan(t);
  const { scanId, scanDir } = scan;
  const pathToFindings = path.join(scanDir, "findings.json");
  const pathToManifest = path.join(scanDir, "scan-manifest.json");
  const report = path.join(scanDir, "report.md");
  const document = await readJson(pathToFindings);
  const [first, selected] = document.findings;
  const input = { scanId, occurrenceId: selected.occurrenceId };
  const expected = {
    documentType: document.documentType,
    schemaVersion: document.schemaVersion,
    scanId,
    findings: [selected],
  };
  assert.deepEqual(await server.read(shareFinding, input), expected);

  // An older scan can have a valid seal without a digest recorded in SQLite.
  withDatabase(stateDir, (db) =>
    db
      .prepare("UPDATE scans SET seal_manifest_digest=NULL WHERE id=?")
      .run(scanId),
  );
  const manifest = await readJson(pathToManifest);
  const receipt = manifest.scan.artifacts.find(
    (item: { path: string }) => item.path === "findings.json",
  );
  async function reseal() {
    await writeJson(pathToFindings, document);
    receipt.sha256 = hash("sha256", await readFile(pathToFindings));
    await writeJson(pathToManifest, manifest);
  }
  document.notes = { otherFinding: first };
  selected.extension = { retained: true };
  await reseal();
  await writeFile(report, "Newer report from recovery");
  assert.deepEqual(await server.read(shareFinding, input), expected);
  assert.equal(await readFile(report, "utf8"), "Newer report from recovery");
  assert.deepEqual(
    await readFile(pathToManifest, "utf8"),
    JSON.stringify(manifest),
  );

  selected.summary = "Changed since indexing";
  await writeJson(pathToFindings, document);
  await server.reject(shareFinding, input, /sealed artifact changed/);
  await reseal();
  await server.reject(shareFinding, input, /does not match the sealed scan/);
  manifest.scan.artifacts = [];
  await writeJson(pathToManifest, manifest);
  await server.reject(shareFinding, input, /requires a sealed scan/);
});

test("native indexes filter before paging and exports point to the selected scan", async (t) => {
  const { target, server, scan, repository } = await completedScan(t);
  const { scanId, scanDir } = scan;
  const { read } = server;
  const [primary, secondary] = scan.findings;
  const repeat = await read(startStandard, { targetPath: target }, owner);
  await read(
    startStandard,
    { targetPath: await repository("unrelated") },
    other,
  );
  const occurrences = (page: { findings: { occurrenceId: string }[] }) =>
    page.findings.map((f) => f.occurrenceId);
  const page1 = await read(listGlobalFindings, { limit: 1 });
  assert.deepEqual(occurrences(page1), [primary.occurrenceId]);
  assert.equal(page1.limit, 1);
  assert.equal(page1.nextOffset, 1);
  const { targetId } = page1.findings[0];
  assert.match(targetId, /^target_sha256_[0-9a-f]{64}$/);
  assert.equal(page1.findings[0].occurrenceCount, 1);
  assert.equal(page1.findings[0].scanId, scanId);
  const page2 = await read(listGlobalFindings, {
    offset: page1.nextOffset,
    limit: 20,
  });
  assert.deepEqual(occurrences(page2), [secondary.occurrenceId]);
  assert.partialDeepStrictEqual(page2, {
    limit: 20,
    offset: 1,
    nextOffset: null,
  });
  const local = await read(listFindings, { scanId, limit: 1 });
  assert.deepEqual(occurrences(local.findingsPage), [primary.occurrenceId]);
  assert.equal(local.findingsPage.total, 2);
  assert.equal(local.findingsPage.nextOffset, 1);
  const global = await read(listGlobalFindings, {
    targetId,
    repository: "--unrelated",
    query: "SRC/",
    status: "open",
    severity: "informational",
    limit: 1,
  });
  assert.deepEqual(occurrences(global), [secondary.occurrenceId]);
  assert.equal(global.nextOffset, null);
  const filtered = await read(listFindings, {
    scanId,
    query: "SRC/INFO.PY",
    limit: 1,
  });
  assert.deepEqual(occurrences(filtered.findingsPage), [
    secondary.occurrenceId,
  ]);
  assert.equal(filtered.findingsPage.total, 1);
  const dash = await read(listScans, { query: "--synthetic-query" });
  assert.deepEqual(dash.scans, []);
  const listed = await read(listScans, {
    query: "MCP-SMOKE-",
    targetId,
    mode: "standard",
    status: "running",
    limit: 1,
  });
  assert.deepEqual(
    listed.scans.map((s: { scanId: string }) => s.scanId),
    [repeat.scanId],
  );
  assert.equal(listed.limit, 1);
  assert.equal(listed.nextOffset, null);
  assert.equal(listed.scans[0].progress.status, "running");
  assert.equal("artifacts" in listed.scans[0], false);
  assert.equal("findings" in listed.scans[0], false);
  const { repositories, nextOffset } = await read(listRepositories, {
    query: "MCP-SMOKE-",
    status: "open_findings",
    limit: 1,
  });
  assert.equal(repositories.length, 1);
  assert.equal(nextOffset, null);
  const [repo] = repositories;
  assert.equal(repo.targetId, targetId);
  assert.equal(repo.checkoutAvailable, true);
  assert.equal(repo.latestScan.scanId, repeat.scanId);
  assert.equal(repo.openFindingsCount, 2);
  assert.equal(repo.scanCount, 2);
  const csvExport = await read("export_codex_security_findings", {
    scanId,
    format: "csv",
  });
  assert.equal(csvExport.export.deferredCount, undefined);
  assert.equal(
    csvExport.export.path,
    path.join(scanDir, "exports", "findings.csv"),
  );
  assert.match(
    await readFile(csvExport.export.path, "utf8"),
    /occurrence_id,finding_id,title/,
  );

  const sarifExport = await read("export_codex_security_findings", {
    scanId,
    format: "sarif",
  });
  assert.equal(
    sarifExport.export.path,
    path.join(scanDir, "exports", "results.sarif"),
  );
});
test("remediation grants one finding, exposes trusted assessment only for generation and verification, and applies the reviewed patch", async (t) => {
  const { scan: results, target, server, stateDir } = await completedScan(t);
  const { scanId, scanDir } = results;
  const { call, read, reject } = server;
  const request = (occurrenceId: string) => ({
    occurrenceId,
    requestId: randomUUID(),
    actionToken: randomUUID(),
  });
  const occurrenceId = results.findings[0].occurrenceId;
  const generationRequest = request(occurrenceId);
  const context = (claim: object) =>
    read(getContext, { scanId, ...claim }, other);
  async function change(name: string, args: object) {
    const response = await read(name, args);
    if (name === setRemediation) {
      assert.deepEqual(Object.keys(response), ["scan"]);
      assert.equal(response.scan.findings.length, 1);
      assert.equal(response.scan.findings[0].occurrenceId, occurrenceId);
    }
    return response.scan.findings[0].remediationState;
  }
  const untrusted = await readJson(scanDir, "findings.json");
  assert.equal(
    untrusted.findings[0].continuumAssessment.verdict,
    "EXPLOITABLE",
  );
  const closed = await read(triage, {
    occurrenceId,
    status: "closed",
    closeReason: "false_positive",
    note: "--synthetic triage note",
  });
  const decision = closed.scan.findings[0].triage;
  assert.equal(decision.note, "--synthetic triage note");
  assert.equal(decision.status, "closed");
  assert.equal(decision.closeReason, "false_positive");
  await reject(requestRemediation, generationRequest, /Reopen this finding/);
  await call(triage, { occurrenceId, status: "open" });
  const canceled = request(occurrenceId);
  await call(requestRemediation, canceled);
  assert.deepEqual(
    await change("cancel_codex_security_finding_remediation_request", canceled),
    { state: "idle" },
  );
  for (const [name, token] of [
    [requestRemediation, generationRequest.actionToken],
    ["release_codex_security_finding_remediation_claim", null],
    [
      "claim_codex_security_finding_remediation_resend",
      generationRequest.actionToken,
    ],
  ] as const) {
    const state = await change(name, generationRequest);
    assert.equal(state.state, "requested");
    assert.equal(state.actionClaimToken, token);
  }
  const generationClaim = {
    occurrenceId,
    requestId: generationRequest.requestId.toUpperCase(),
    actionToken: generationRequest.actionToken.toUpperCase(),
  };
  const configFile = path.join(
    stateDir,
    "validation-providers",
    scanId + ".json",
  );
  const configuration = {
    provider: "continuum",
    continuum: { environment_id: "fixture" },
  };
  const assessment = {
    itemId: occurrenceId,
    provider: "continuum",
    findingId: "f",
    findingArn:
      "arn:aws:continuum:us-east-1:000000000000:environments/fixture/code-findings/f",
    submittedAt: "2026-10-01T00:00:00.000Z",
    verdict: "UNCERTAIN",
    terminalStatus: "FAILED",
    claimMatch: "unknown",
    freshness: { stale: false, reasons: [] },
    reasons: [],
  };
  const projection = path.join(scanDir, "validation.json");
  const writePrivate = (file: string, value: object) =>
    writeFile(file, JSON.stringify(value), { mode: 0o600 });
  assert.equal(typeof results.sealManifestDigest, "string");
  const save = (
    record: object,
    sealManifestDigest = results.sealManifestDigest,
  ) =>
    writePrivate(configFile + ".result", {
      schemaVersion: continuumAssessmentVersion,
      sealManifestDigest,
      configuration,
      repositoryPath: results.targetPath,
      result: { provider: "continuum" },
      retry: null,
      records: {
        schemaVersion: 1,
        items: [
          { ...assessment, itemId: results.findings[1].occurrenceId },
          record,
        ],
      },
    });
  await mkdir(path.dirname(configFile), { recursive: true, mode: 0o700 });
  await writePrivate(configFile, configuration);
  // Both the draft finding and the scan-local artifact can contain model-authored claims.
  await writeJson(projection, {
    schemaVersion: 1,
    items: [{ ...assessment, verdict: "EXPLOITABLE" }],
  });

  const general = await call(getContext, { scanId, occurrenceId }, owner);
  assert.equal(
    general.structuredContent.scan.findings[0].remediationState.requestId,
    generationRequest.requestId,
  );
  const reply = JSON.stringify(general).toLowerCase();
  assert.ok(!reply.includes(generationRequest.actionToken));

  const baseline = await context(generationClaim);
  const original = baseline.scan.findings[0];
  assert.equal(original.occurrenceId, occurrenceId);
  assert.equal(
    original.remediationState.actionClaimToken,
    generationRequest.actionToken,
  );
  assert.equal(original.continuumAssessment, undefined);
  assert.equal(original.validationAssessments, undefined);
  assert.deepEqual(original.remediationTests, remediationCriteria);
  const modelAssessment = {
    itemId: occurrenceId,
    provider: "continuum",
    verdict: assessment.verdict,
    terminalStatus: assessment.terminalStatus,
    claimMatch: "unknown",
    freshness: { stale: false },
  };
  await save(assessment, "another-seal");
  assert.equal(
    (await context(generationClaim)).scan.findings[0].validationAssessments,
    undefined,
  );
  await save(assessment);

  const unauthorized =
    /no longer owned by the supplied request and action token/;
  await reject(
    getContext,
    {
      scanId,
      ...generationClaim,
      occurrenceId: results.findings[1].occurrenceId,
    },
    unauthorized,
    other,
  );
  const scoped = await context(generationClaim);
  assert.deepEqual(Object.keys(scoped), ["scan"]);
  assert.deepEqual(Object.keys(scoped.scan).sort(), [
    "findings",
    "scanDir",
    "scanId",
    "targetPath",
    "targetRevision",
  ]);
  assert.deepEqual(scoped.scan.findings, [
    includesSdkValidation
      ? { ...original, validationAssessments: [modelAssessment] }
      : original,
  ]);
  await reject(
    triage,
    { occurrenceId, status: "closed", closeReason: "already_fixed" },
    /pending remediation operation/,
  );

  const manifestPath = path.join(scanDir, "scan-manifest.json");
  const sealedManifest = await readFile(manifestPath);
  const remediationPatch = `diff --git a/src/a.py b/src/a.py
--- a/src/a.py
+++ b/src/a.py
@@ -1 +1 @@
-vulnerable
+fixed
`;

  const remediation = await change(setRemediation, {
    ...generationClaim,
    expectedVersion: 1,
    state: "generated",
    patch: remediationPatch,
    summary: "Fix the first line.",
  });
  const savedPatchPath = path.join(scanDir, remediation.patchPath);
  assert.equal(remediation.state, "generated");
  assert.equal(remediation.patch, remediationPatch);
  assert.equal(
    remediation.patchDigest,
    `sha256:${hash("sha256", remediationPatch)}`,
  );
  assert.deepEqual(
    await readFile(savedPatchPath),
    Buffer.from(remediationPatch),
  );
  assert.deepEqual(await readFile(manifestPath), sealedManifest);
  assert.equal(
    await readFile(path.join(target, "src/a.py"), "utf8"),
    "vulnerable\n",
  );

  async function next(action: "apply" | "verify", expectedVersion: number) {
    const claim = { ...generationRequest, actionToken: randomUUID() };
    const pending = await change(
      "request_codex_security_finding_remediation_action",
      { ...claim, action, expectedVersion },
    );
    assert.equal(pending.pendingAction, action);
    assert.equal(pending.version, expectedVersion + 1);
    return claim;
  }
  const apply = await next("apply", 2);
  const expired = { scanId, ...generationClaim };
  await reject(getContext, expired, /no longer owned/, other);
  const assigned = (await context(apply)).scan.findings[0];
  assert.equal(assigned.triage.status, "open");
  assert.equal(assigned.validationAssessments, undefined);
  assert.equal(assigned.remediationState.patch, remediationPatch);
  const marked = await change(
    "mark_codex_security_finding_remediation_delivered",
    apply,
  );
  assert.ok(marked.actionDeliveredAt);
  fixtureGit(
    target,
    ["apply", "--no-index", "-"],
    await readFile(savedPatchPath),
  );
  assert.match(
    await readFile(path.join(target, "src/a.py"), "utf8"),
    /^fixed\r?\n$/,
  );

  const baseRevision = "unversioned";
  const applied = await change(setRemediation, {
    ...apply,
    baseRevision,
    expectedVersion: 3,
    state: "applied",
    patchPath: remediation.patchPath,
  });
  assert.equal(applied.state, "applied");
  const verify = await next("verify", 4);
  const verifying = await change(setRemediation, {
    ...verify,
    baseRevision,
    expectedVersion: 5,
    state: "verifying",
  });
  assert.equal(verifying.state, "verifying");
  assert.equal(verifying.pendingAction, "verify");
  await reject(getContext, { scanId, ...generationClaim }, unauthorized, other);
  const revised = {
    ...assessment,
    statusMessage: "Synthetic validation failed during setup.",
    freshness: { stale: true, reasons: ["Synthetic stale evidence"] },
  };
  await save(revised, "another-seal");
  assert.equal(
    (await context(verify)).scan.findings[0].validationAssessments,
    undefined,
  );
  await save(revised);

  const refreshed = (await context(verify)).scan.findings[0];
  assert.deepEqual(
    refreshed.validationAssessments,
    includesSdkValidation
      ? [{ ...modelAssessment, freshness: { stale: true } }]
      : undefined,
  );
  assert.deepEqual(refreshed.remediationTests, remediationCriteria);
  const verificationSummary = "Focused remediation checks passed.";
  const verified = await change(setRemediation, {
    ...verify,
    baseRevision,
    expectedVersion: 6,
    state: "verified",
    verificationSummary,
  });
  assert.equal(verified.state, "verified");
  assert.equal(verified.pendingAction, null);
  assert.equal(verified.verificationSummary, verificationSummary);
  const latin1Source = path.join(target, "src/info.py");
  await writeFile(latin1Source, "café\n", "latin1");
  const latin1Patch = Buffer.from(
    "--- a/src/info.py\n+++ b/src/info.py\n@@ -1 +1 @@\n-café\n+résolu\n",
    "latin1",
  );
  const latin1Request = request(results.findings[1].occurrenceId);
  await call(requestRemediation, latin1Request);
  const latin1Generation = {
    ...latin1Request,
    expectedVersion: 1,
    state: "generated",
  };
  await reject(
    setRemediation,
    { ...latin1Generation, patch: "bad\ud800" },
    /unpaired Unicode surrogate.*base64/,
  );

  const generatedLatin1 = await read(setRemediation, {
    ...latin1Generation,
    patch: { encoding: "base64", content: latin1Patch.toString("base64") },
  });
  const { patchDigest, patchPath } =
    generatedLatin1.scan.findings[0].remediationState;
  const latin1PatchPath = path.join(scanDir, patchPath);
  assert.equal(patchDigest, `sha256:${hash("sha256", latin1Patch)}`);
  const savedLatin1Patch = await readFile(latin1PatchPath);
  assert.deepEqual(savedLatin1Patch, latin1Patch);
  fixtureGit(target, ["apply", "--no-index", "-"], savedLatin1Patch);
  assert.match(await readFile(latin1Source, "latin1"), /^résolu\r?\n$/);
});
test("an unattached handoff requires the claim and canceling an older scan preserves the current workspace", async (t) => {
  const { server, sessionId } = await appWorkspace(t);
  const { read, call, reject } = server;
  const started = await read(startScan, { sessionId });
  const scanId = started.workspace.results.scanId;
  const unclaimed = await reject(
    getContext,
    { scanId },
    /handoff has not been delivered/,
    owner,
  );
  assert.match(
    unclaimed.content[0].text,
    /Claim the pending Codex Security scan handoff/,
  );
  const claimToken = randomUUID();
  await call(claimDelivery, { scanId, claimToken });
  const { scan } = await read(
    getContext,
    { scanId, handoffClaimToken: claimToken },
    owner,
  );
  assert.equal(scan.handoffStatus, "delivered");
  assert.equal(scan.continuationThreadId, null);
  await reject(
    saveArtifact,
    { scanId, ...note },
    /current continuation claim/,
    owner,
  );
  await reject(cancelScan, { scanId }, /owning Codex thread/, other);
  await reject(
    cancelScan,
    { scanId },
    /continuation thread.*Codex Security workbench/,
  );
  const nativeCancel = "cancel_codex_security_scan_from_app";
  const native = await call(nativeCancel, { scanId });
  assertScanTarget(native._meta, scanId);
  const canceled = await call(
    cancelScan,
    { scanId: scanId.toUpperCase() },
    owner,
  );
  assertScanTarget(canceled._meta, scanId);
  assert.equal(
    canceled.structuredContent.workspace.results.progress.status,
    "canceled",
  );
  assert.equal(
    typeof canceled.structuredContent.workspace.results.canceledAt,
    "string",
  );
  await reject(
    updateProgress,
    { scanId, phase: "discovery" },
    /Only a running scan/,
  );
  const next = await read(startScan, { sessionId });
  const replacement = next.workspace.results.scanId;
  assert.notEqual(replacement, scanId);
  const old = await call(nativeCancel, { scanId });
  assert.equal(old.structuredContent.workspace.results.scanId, replacement);
  assertScanTarget(old._meta, scanId);
  const modelReplay = await read(cancelScan, { scanId }, owner);
  assert.equal(modelReplay.workspace.results.scanId, scanId);
  assert.equal(modelReplay.workspace.results.progress.status, "canceled");
  await call(claimDelivery, { scanId: replacement, claimToken });
  await reject(
    completeScan,
    { scanId: replacement, handoffClaimToken: claimToken },
    /scan-manifest\.json/,
  );
  assert.equal(
    (await read(getScan, { scanId: replacement })).scan.progress.status,
    "running",
  );
});

test("a replacement thread must present the live recovery token, including after claim rotation", async (t) => {
  const { server, stateDir, sessionId } = await appWorkspace(t);
  const { call, read, reject } = server;
  const { workspace } = await read(startScan, { sessionId });
  const scanId = workspace.results.scanId;
  const claimToken = "recovery_" + randomUUID();
  const recovery = { scanId, claimToken };
  const claimed = await read(claimDelivery, {
    ...recovery,
    takeOverStale: true,
  });
  assert.equal(claimed.workspace.results.handoffClaimToken, claimToken);
  const threadId = owner["openai/threadId"];
  const attached = await read(attachThread, { ...recovery, threadId });
  assert.equal(attached.workspace.results.continuationThreadId, threadId);
  const stale =
    /handoff delivery could not be recorded|owned by another continuation/i;
  const rejectToken = (token: string, pattern: RegExp) =>
    reject(getContext, { scanId, handoffClaimToken: token }, pattern, other);
  await rejectToken(claimToken + "-extra", /invalid/i);
  await rejectToken("recovery_" + randomUUID(), stale);
  async function recover(meta?: object) {
    const { scan, workspace } = await read(
      getContext,
      { scanId, handoffClaimToken: claimToken },
      meta,
    );
    assert.equal(scan.handoffStatus, "delivered");
    assert.equal(scan.continuationThreadId, threadId);
    assert.equal(scan.handoffClaimToken, undefined);
    assert.equal(workspace.results.handoffClaimToken, undefined);
  }
  await recover();
  const input = { scanId, ...note };
  const destination = path.join(workspace.results.scanDir, note.path);
  await reject(saveArtifact, input, /current continuation claim/, other);
  await assert.rejects(readFile(destination), { code: "ENOENT" });
  await recover(other);
  await read(getContext, { scanId }, other);
  await call(saveArtifact, input, other);
  assert.equal(await readFile(destination, "utf8"), note.content);
  const ack = await read(
    "mark_codex_security_scan_handoff_delivered",
    recovery,
  );
  assert.equal(ack.workspace.results.handoffStatus, "delivered");
  const rotated = "recovery_" + randomUUID();
  withDatabase(stateDir, (db) =>
    db
      .prepare(
        "UPDATE scans SET handoff_status = 'pending', handoff_claim_token = ?, continuation_thread_id = NULL WHERE id = ?",
      )
      .run(rotated, scanId),
  );
  await rejectToken(claimToken, stale);
  const newThread = "rotated-owner";
  await call(attachThread, {
    scanId,
    claimToken: rotated,
    threadId: newThread,
  });
  assert.equal(
    (await read(getScan, { scanId })).scan.continuationThreadId,
    newThread,
  );
  for (const [name, args] of [
    [
      updateProgress,
      { phase: "discovery", modelThreadId: newThread, claimToken: rotated },
    ],
    [completeScan, {}],
    [failScan, { message: "stale continuation" }],
  ] as const) {
    for (const token of [undefined, claimToken])
      await reject(
        name,
        { ...args, scanId, handoffClaimToken: token },
        /owned by another continuation/,
      );
  }
  const current = { scanId, handoffClaimToken: rotated };
  await call(updateProgress, { ...current, phase: "discovery" });
  const message = "--failure\n" + "diagnostic ".repeat(500) + "final cause";
  const failure = await call(failScan, { ...current, message });
  assertScanTarget(failure._meta, scanId);
  assert.equal(failure.structuredContent.scan.failureMessage, message);
  assert.equal(failure.structuredContent.scan.progress.status, "failed");
  await reject(
    "recover_codex_security_scan_results",
    { scanId },
    /No saved stopped-scan results were available to recover/,
  );
});
