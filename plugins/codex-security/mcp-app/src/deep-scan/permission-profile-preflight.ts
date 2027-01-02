import type { DeepSession } from "./session-schema.js";
import {
  WORKER_DRAFT_TOOL,
  effectiveWriterSettings,
  readWriterModel,
  type WriterUnavailable,
} from "./worker-writer.js";
import type { JsonObject as JsonRecord } from "../types.js";
import type { CyberAccessProgram } from "@openai/codex-sdk";
import { asRecord as record, isArray, isStringList } from "../record.js";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface, type Interface } from "node:readline";
import { createReadStream } from "node:fs";
import { lstat, mkdir, open, realpath, rm } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { join, relative } from "node:path";
import { requireScanParents } from "../scan-read-root.js";
import { isDeepStrictEqual } from "node:util";
import { version as MCP_APP_VERSION } from "../../package.json";
import { DeepScanNonRetryableError, parentPolicyRefusal } from "./errors.js";
import { executablePathForSpawn } from "../executable-path.js";
import {
  isPermissionProfileFallbackWarning,
  profileConfigOverrides,
} from "../../../scripts/codex_profile.mjs";

export {
  createTemporaryProfile,
  takePrivateProfile,
} from "./private-profile.js";

/** The stable profile id selected by the worker's raw config overrides. */
export const DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID =
  "codex_security_deep_scan_worker";

export interface DeepScanPermissionProfilePreflightOptions {
  /** The exact Codex executable that will run the worker turn. */
  readonly codexPath: string;
  /** The worker cwd used for app-server startup and cwd-scoped config RPCs. */
  readonly cwd: string;
  /** Worker overrides, including the effective provider selection. */
  readonly configOverrides: readonly string[];
  /** Provider metadata needed for managed selection; credentials stay in private profiles. */
  readonly providerConfigOverrides?: readonly string[];
  /**
   * Shared worker environment before moving temp files to verified scratch. The caller resolves
   * relative CODEX_HOME values before changing the preflight subprocess cwd.
   * Omit it to retain Node's default child-process environment inheritance.
   */
  readonly env?: Readonly<Record<string, string>>;
  /** Check native authentication before using an otherwise ignored OPENAI_API_KEY. */
  readonly allowOpenAiApiKeyFallback?: boolean;
  /** The injected profile before app-server expands omitted options to null. */
  readonly scratchPath?: string;
  readonly expectedProfile: Readonly<Record<string, unknown>>;
  /** Only the Deep Scan executor can apply managed approval settings to exec. */
  readonly worker?: { model?: string };
  /** Only discovery workers with a coordinator-bound result directory need this tool. */
  readonly artifactWriter?: {
    registration: JsonRecord;
    profileSettings?: JsonRecord;
    verifyExecutable: () => Promise<void>;
  };
  readonly signal: AbortSignal;
  /** Internal SDK helper context changes the wrapper-owned subject label. */
  readonly context?: "helper";
}

type PendingRequest = {
  readonly id: number;
  readonly method: string;
  readonly resolve: (message: JsonRecord) => void;
  readonly reject: (error: Error) => void;
};

type RuntimeConfigReadOptions = Pick<
  DeepScanPermissionProfilePreflightOptions,
  "codexPath" | "cwd" | "configOverrides" | "env" | "signal"
> & {
  readonly context?: PreflightContext;
  readonly commandArgs?: readonly string[];
  readonly configCwd?: string;
  /** Full app-server invocation for callers that already constructed its arguments. */
  readonly appServerArgs?: readonly string[];
  readonly providerConfigOverrides?: readonly string[];
};

type PreflightContext = "helper" | "parent-config" | "scan-catalog";

/** Read native effective settings, including managed provider requirements, without a turn. */
export async function readDeepScanRuntimeConfig(
  options: RuntimeConfigReadOptions & {
    readonly plugin?: { marketplacePath: string; pluginName: string };
  },
  inspect?: (
    config: JsonRecord,
    hasEmptyCatalog: (server: string) => Promise<boolean>,
  ) => Promise<JsonRecord>,
): Promise<JsonRecord | undefined> {
  return withPreflightClient(options, async (client) => {
    const response = await client.request("config/read", {
      cwd: options.configCwd ?? options.cwd,
      includeLayers: false,
    });
    let config = record(response.config);
    if (!config) throw malformedPreflightError(options.context);
    // Portable plugins expose their admitted server names through native discovery.
    // Preserve native routing if the selected Codex cannot provide that metadata.
    if (options.plugin) {
      const detail = await client
        .request("plugin/read", options.plugin)
        .catch(() => undefined);
      options.signal.throwIfAborted();
      const plugin = record(detail?.plugin);
      const summary = record(plugin?.summary);
      const servers = plugin?.mcpServers;
      if (
        summary?.installed !== true ||
        summary.enabled !== true ||
        !isStringList(servers)
      )
        return undefined;
      config = {
        ...config,
        mcp_servers: {
          ...Object.fromEntries(servers.map((name) => [name, {}])),
          ...record(config.mcp_servers),
        },
      };
    }
    if (!inspect) return config;
    return inspect(config, async (serverName) => {
      const match = await client
        .mcpServerStatus(serverName)
        .catch(() => undefined);
      options.signal.throwIfAborted();
      const tools = record(match?.tools);
      // Native status applies tool filters before it returns the catalog.
      return (
        match?.toolsError === null &&
        tools !== undefined &&
        Object.keys(tools).length === 0
      );
    });
  });
}

/** Read native origins and ordered layers without starting a thread. */
export async function readDeepScanRuntimeConfigWithOrigins(
  options: RuntimeConfigReadOptions,
): Promise<JsonRecord> {
  return withPreflightClient(options, (client) =>
    client.request("config/read", { cwd: options.cwd, includeLayers: true }),
  );
}

/** Codex exec can omit the policy code and turn ID from its failure event. */
export async function workerTurnWasRefused(
  options: RuntimeConfigReadOptions,
  threadId: string,
  failure: { turnId?: string; startedAt: number; message: string },
): Promise<boolean> {
  return withPreflightClient(options, async (client) => {
    const { data } = await client.request("thread/turns/list", {
      threadId,
      limit: 1,
    });
    const turn = Array.isArray(data) ? record(data[0]) : undefined;
    if (turn?.status !== "failed") return false;
    // A resumed thread may still show the previous failed attempt.
    if (
      failure.turnId !== undefined
        ? turn.id !== failure.turnId
        : typeof turn.startedAt !== "number" ||
          turn.startedAt < failure.startedAt
    )
      return false;
    const error = record(turn.error);
    if (error?.message !== failure.message) return false;
    return (
      error.codexErrorInfo === "cyberPolicy" ||
      error.codexErrorInfo === "bioPolicy" ||
      error.codexErrorInfo === "inferenceHookDenied" ||
      // Native token refresh failed. A generic HTTP 401 has httpConnectionFailed.
      error.codexErrorInfo === "unauthorized" ||
      error.codexErrorInfo === "misalignmentPolicyViolation"
    );
  });
}

export interface DeepScanParentTurn {
  readonly threadId: string;
  readonly turnId: string;
}

/** Read the program and monitor the outcome of the exact turn that invoked the plugin. */
export async function readDeepScanParentTurn(
  options: RuntimeConfigReadOptions & {
    readonly parentTurn: DeepScanParentTurn;
    readonly watchRefusal?: boolean;
  },
) {
  return withPreflightClient(options, async (client) => {
    let response: JsonRecord;
    try {
      response = await client.request("thread/read", {
        threadId: options.parentTurn.threadId,
        includeTurns: false,
      });
    } catch (error) {
      const nativeError = record(
        error instanceof Error ? error.cause : undefined,
      );
      // Ephemeral parent threads have no persisted rollout for this separate client.
      if (
        nativeError?.code === -32600 &&
        nativeError.message ===
          `thread not loaded: ${options.parentTurn.threadId}`
      )
        return undefined;
      throw error;
    }
    const thread = record(response.thread);
    if (
      thread?.id !== options.parentTurn.threadId ||
      typeof thread.path !== "string"
    )
      return undefined;
    return readParentRollout(
      thread.path,
      options.parentTurn,
      options.watchRefusal,
    );
  });
}

async function readParentRollout(
  path: string,
  { threadId, turnId }: DeepScanParentTurn,
  watchRefusal = false,
) {
  let position = 0;
  let identity: string | undefined;
  let replaying = false;
  let context: JsonRecord | undefined;
  let outcome: Promise<string | undefined> | undefined;

  async function refresh(initial = false) {
    let file;
    try {
      file = await open(path, "r");
      const { dev, ino, size } = await file.stat();
      const id = `${dev}:${ino}`;
      identity ??= id;
      // Never apply an offset or a turn context to a replacement log.
      if (identity !== id || size < position) return;
      let incomplete = false;
      let malformed: unknown;
      if (size > position)
        for await (const line of file.readLines({
          start: position,
          end: size - 1,
          autoClose: false,
        })) {
          if (!line.trim()) continue;
          let entry;
          try {
            entry = record(JSON.parse(line));
            incomplete = false;
          } catch (error) {
            if (initial && !context) malformed ??= error;
            incomplete = true;
            continue;
          }
          const payload = record(entry?.payload);
          if (entry?.type === "session_meta")
            replaying = payload?.id !== threadId;
          if (payload?.turn_id !== turnId) continue;
          if (entry?.type === "event_msg" && payload.type === "task_started")
            replaying = false;
          if (replaying) continue;
          if (entry?.type === "turn_context") {
            context ??= payload;
            if (!watchRefusal) return;
          }
          if (!context || !watchRefusal || entry?.type !== "event_msg")
            continue;
          if (payload.type === "task_complete")
            return parentPolicyRefusal(payload.error);
          if (payload.type === "turn_aborted") return;
        }
      // Older rows can be damaged while the exact initiating turn is intact.
      if (malformed && !context) throw malformed;
      // Retry a partial tail, but keep inspecting records after a damaged line.
      if (!incomplete) position = size;
    } catch (error) {
      if (initial && !context) throw error;
    } finally {
      await file?.close();
    }
    // Share reads across workers. Only terminal records keep a cached outcome.
    outcome = undefined;
  }

  outcome = refresh(true);
  await outcome;
  const program = context?.cyber_access_program;
  return {
    // Only a matching turn can tell us the host left selection to the server.
    useServerDefault: context !== undefined && program == null,
    cyberAccessProgram:
      typeof program === "string" ? (program as CyberAccessProgram) : undefined,
    readRefusal: watchRefusal ? () => (outcome ??= refresh()) : undefined,
  };
}

/** Persist the owning session and obtain native permissions without a model turn. */
export async function prepareCliDeepScanSession(
  options: RuntimeConfigReadOptions & {
    prompt: string;
  },
): Promise<DeepSession> {
  return withPreflightClient(options, async (client) => {
    const response = await client.request("thread/start", {
      cwd: options.cwd,
      threadSource: "security_scan",
      ephemeral: false,
    });
    const thread = record(response.thread);
    if (
      typeof thread?.id !== "string" ||
      typeof thread.path !== "string" ||
      typeof response.model !== "string"
    ) {
      throw new Error("Codex did not return the owning Deep Scan session.");
    }
    // Native history persistence records the effective turn context, including
    // managed filesystem denials. No turn/start or model request is needed.
    await client.request("thread/inject_items", {
      threadId: thread.id,
      items: [
        {
          type: "message",
          role: "user",
          content: [{ type: "input_text", text: options.prompt }],
        },
      ],
    });
    let permissionProfile: unknown;
    const input = createReadStream(thread.path, { encoding: "utf8" });
    const lines = createInterface({ input, crlfDelay: Infinity });
    try {
      for await (const line of lines) {
        if (!line.trim()) continue;
        const entry = record(JSON.parse(line));
        if (entry?.type === "turn_context") {
          permissionProfile = record(entry.payload)?.permission_profile;
        }
      }
    } finally {
      lines.close();
      input.destroy();
    }
    if (permissionProfile === undefined) {
      throw new Error(
        "Codex did not persist the Deep Scan session's effective permissions.",
      );
    }
    return {
      threadId: thread.id,
      model: response.model,
      ...(typeof response.reasoningEffort === "string"
        ? { reasoningEffort: response.reasoningEffort }
        : {}),
      permissionProfile,
    };
  });
}

/**
 * Verify the worker profile with the same executable, effective worker cwd,
 * Codex home, and permission overrides that the real worker will use. App-server must
 * start in the worker cwd because startup config also selects authentication
 * and cloud-managed requirements; cwd-scoped RPCs alone do not replace that
 * startup context. This must finish before starting a turn: startup warnings
 * arrive too late to keep a fallback profile safe.
 *
 * This is intentionally a pragmatic preflight, not an atomic reservation:
 * managed config can change between this check and `codex exec`. Callers must
 * also reject the exact runtime fallback warning via
 * `deepScanPermissionProfileFallbackError` before accepting worker output.
 */
export async function preflightDeepScanWorkerPermissionProfile(
  options: DeepScanPermissionProfilePreflightOptions,
): Promise<{
  scratchWritable?: boolean;
  useOpenAiApiKey: boolean;
  hasDaybreakSetting: boolean;
  mcpServerNames: string[];
  writerUnavailable?: WriterUnavailable;
  approvals?: WorkerApprovals;
}> {
  const writer = options.artifactWriter;
  const probe = writer ? withWriter(options, writer.registration) : options;
  return withPreflightClient(probe, async (client) => {
    const configResponse = await client.request("config/read", {
      cwd: options.cwd,
      includeLayers: !!writer,
    });
    if (!(await client.workerProfileAllowed(options.cwd))) {
      const requirements =
        await client.readConfigRequirementsForClassification();
      throw existingAllowlistExcludesProfile(requirements)
        ? disallowedProfileAllowlistError(options.context)
        : managedPolicyRejectedError(options.context);
    }
    const config = verifiedWorkerConfig(options, configResponse);
    const model =
      options.worker?.model ||
      (typeof config.model === "string" ? config.model : undefined);
    const approvals =
      options.worker &&
      workerApprovals(
        await client.request("configRequirements/read"),
        config.approvals_reviewer,
        model,
      );
    const writerUnavailable = await checkWorkerWriter(
      client,
      options,
      configResponse,
      model,
    );
    const scratchWritable =
      !writerUnavailable && options.scratchPath !== undefined
        ? await probeScratchDirectory(client, options, options.scratchPath)
        : undefined;
    // Let Codex check its selected credential store, including the keyring.
    const account =
      !writerUnavailable &&
      options.allowOpenAiApiKeyFallback &&
      config.forced_login_method !== "chatgpt"
        ? await client.request("account/read", { refreshToken: false })
        : undefined;
    return {
      ...(scratchWritable === undefined ? {} : { scratchWritable }),
      approvals,
      hasDaybreakSetting:
        config.daybreak != null ||
        record(config.features)?.cli_daybreak != null,
      mcpServerNames: Object.keys(record(config.mcp_servers) ?? {}),
      writerUnavailable,
      useOpenAiApiKey:
        account?.requiresOpenaiAuth === true && account.account === null,
    };
  });
}

// The path is an argv value, never evaluated as source or passed through a shell.
const scratchProbeScript = `
const fs = require("node:fs");
const path = process.argv[1];
let created = false;
try {
  fs.writeFileSync(path, "codex-security-scratch-probe", { flag: "wx" });
  created = true;
  if (fs.readFileSync(path, "utf8") !== "codex-security-scratch-probe") {
    process.exitCode = 1;
  }
} finally {
  if (created) fs.unlinkSync(path);
}
`;

async function probeScratchDirectory(
  client: AppServerPreflightClient,
  options: DeepScanPermissionProfilePreflightOptions,
  scratchPath: string,
): Promise<boolean> {
  options.signal.throwIfAborted();
  // Both candidates are single leaves. Never follow a pre-existing link or
  // adopt a shared directory, including when resuming an earlier worker.
  try {
    const uid = process.getuid?.();
    requireScanParents(scratchPath, uid);
    await mkdir(scratchPath, { mode: 0o700 }).catch(
      (error: NodeJS.ErrnoException) => {
        if (error.code !== "EEXIST") throw error;
      },
    );
    const info = await lstat(scratchPath);
    if (
      !info.isDirectory() ||
      (uid !== undefined && (info.uid !== uid || (info.mode & 0o077) !== 0)) ||
      relative(scratchPath, await realpath(scratchPath)) !== ""
    )
      return false;
  } catch {
    options.signal.throwIfAborted();
    return false;
  }
  const probePath = join(scratchPath, `.codex-security-probe-${randomUUID()}`);
  try {
    // Omit sandboxPolicy and permissionProfile: command/exec uses this
    // session's exact default profile, already verified above.
    const result = await client.request("command/exec", {
      command: [
        process.execPath,
        "--input-type=commonjs",
        "-e",
        scratchProbeScript,
        probePath,
      ],
      cwd: options.cwd,
    });
    if (
      typeof result.exitCode !== "number" ||
      !Number.isInteger(result.exitCode) ||
      typeof result.stdout !== "string" ||
      typeof result.stderr !== "string"
    )
      throw malformedPreflightError(options.context);
    return result.exitCode === 0;
  } finally {
    // Native finally normally removes the file. Cancellation or a read/delete
    // denial must not leave a probe artifact or mask the original failure.
    await rm(probePath, { force: true }).catch(() => {});
  }
}

type WorkerApprovals =
  | { approval_policy: "never"; approvals_reviewer?: unknown }
  | { approval_policy: "on-request"; approvals_reviewer: "user" };

function requirementList(value: unknown): unknown[] | undefined {
  if (value == null) return;
  if (!isArray(value)) throw malformedPreflightError();
  return value;
}

function workerApprovals(
  response: JsonRecord,
  reviewer: unknown,
  model: string | undefined,
): WorkerApprovals {
  // config/read can echo the requested settings before Codex applies requirements.
  const requirements = record(response.requirements);
  if (!requirements && response.requirements !== null)
    throw malformedPreflightError();
  const policies = requirementList(requirements?.allowedApprovalPolicies);
  const reviewers = requirementList(requirements?.allowedApprovalsReviewers);
  const requiredModels = requirementList(
    record(requirements?.autoReview)?.requiredOnModels,
  );
  if (!policies || policies.includes("never")) {
    if (reviewers?.length && !reviewers.includes(reviewer))
      return { approval_policy: "never", approvals_reviewer: reviewers[0] };
    return { approval_policy: "never" };
  }

  // Non-interactive exec denies user requests. Pin that reviewer even on resume.
  // Native auto-review rules match the model without its provider prefix.
  const modelAllowsUser =
    !requiredModels?.length ||
    (model && !requiredModels.includes(model.replace(/^[\w-]+\//u, "")));
  if (
    policies.includes("on-request") &&
    (reviewers == null || reviewers.includes("user")) &&
    modelAllowsUser
  )
    return { approval_policy: "on-request", approvals_reviewer: "user" };
  throw new DeepScanNonRetryableError(
    "Deep Scan cannot start a read-only worker under the managed approval settings. " +
      'Workers need approval_policy="never" or "on-request" with approvals_reviewer="user" so execution cannot approve extra permissions. ' +
      `Allowed policies: ${JSON.stringify(policies)}. ` +
      (reviewers ? `Allowed reviewers: ${JSON.stringify(reviewers)}. ` : "") +
      (modelAllowsUser
        ? ""
        : "Could not confirm that the model permits user review. ") +
      "Ask your Codex administrator to review these settings or use a Standard scan.",
  );
}

function withWriter(
  options: RuntimeConfigReadOptions,
  registration: JsonRecord,
) {
  const mcp_servers = { cs_artifacts: registration };
  return {
    ...options,
    configOverrides: [
      ...options.configOverrides,
      ...profileConfigOverrides({ mcp_servers }),
    ],
  };
}

async function checkWorkerWriter(
  client: AppServerPreflightClient,
  options: DeepScanPermissionProfilePreflightOptions,
  response: JsonRecord,
  model: string | undefined,
) {
  const writer = options.artifactWriter;
  if (!writer) return;
  options.signal.throwIfAborted();
  const { filters, unavailable } = await effectiveWriterSettings(
    response,
    writer.profileSettings,
    () => readWriterModel(options, model),
  );
  if (unavailable) return unavailable;
  if (!Object.keys(filters).length) return checkWriterCatalog(client);

  // Threadless status uses global config. Replay scoped filters only for the probe.
  await writer.verifyExecutable();
  return withPreflightClient(
    withWriter(options, { ...writer.registration, ...filters }),
    checkWriterCatalog,
  );
}

async function checkWriterCatalog(
  client: AppServerPreflightClient,
): Promise<WriterUnavailable | undefined> {
  const writer = await client.mcpServerStatus("cs_artifacts");
  if (typeof writer?.toolsError === "string")
    throw new Error(
      `Deep Scan could not load cs_artifacts tools: ${writer.toolsError}`,
    );
  const tools = record(writer?.tools);
  if (writer && !tools)
    throw new Error("Codex returned an invalid cs_artifacts tool catalog.");
  return tools && Object.hasOwn(tools, WORKER_DRAFT_TOOL)
    ? undefined
    : "missing";
}

export async function withPreflightClient<T>(
  options: RuntimeConfigReadOptions,
  operation: (client: AppServerPreflightClient) => Promise<T>,
): Promise<T> {
  if (options.signal.aborted)
    throw abortError(options.signal.reason, options.context);
  const client = new AppServerPreflightClient(options);
  try {
    await client.initialize();
    return await operation(client);
  } catch (error) {
    await client.close();
    const stderr = client.stderrText;
    if (error instanceof Error && stderr)
      Object.defineProperty(error, "message", {
        value: error.message + "\n" + stderr,
        writable: true,
        configurable: true,
        enumerable: false,
      });
    throw error;
  } finally {
    await client.close();
  }
}

class AppServerPreflightClient {
  private readonly child: ChildProcessWithoutNullStreams;
  private readonly childClose: Promise<void>;
  private readonly stdoutLines: Interface;
  private pending: PendingRequest | undefined;
  private nextId = 1;
  private readonly stderr: Buffer[] = [];
  private terminalError: Error | undefined;
  private closed = false;
  private childClosed = false;
  private readonly removeAbortListener: () => void;
  private readonly onStdioError = (error: Error): void => {
    const failure = codexExecutableStdioError(this.options);
    failure.message += "\n" + error.message;
    this.fail(failure);
  };

  constructor(private readonly options: RuntimeConfigReadOptions) {
    const args: string[] = [
      ...(options.appServerArgs ?? options.commandArgs ?? []),
    ];
    if (options.appServerArgs === undefined) {
      for (const override of options.configOverrides) {
        args.push("--config", override);
      }
      // App-server loads credential-free metadata; exec reads private provider profiles.
      for (const override of options.providerConfigOverrides ?? []) {
        args.push("--config", override);
      }
      args.push("app-server", "--stdio");
      if (options.configCwd !== undefined) args.push("--cd", options.configCwd);
    }

    this.child = spawn(executablePathForSpawn(options.codexPath), args, {
      cwd: options.cwd,
      ...(options.env === undefined ? {} : { env: options.env }),
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    this.childClose = new Promise((resolve) => {
      this.child.once("close", () => {
        this.childClosed = true;
        resolve();
      });
    });
    this.child.stderr.on("data", (chunk: Buffer) => this.stderr.push(chunk));
    this.stdoutLines = createInterface({
      input: this.child.stdout,
      crlfDelay: Infinity,
    });
    this.stdoutLines.on("line", (line) => this.consumeStdoutLine(line));
    this.stdoutLines.on("error", this.onStdioError);
    this.child.stdin.on("error", this.onStdioError);
    this.child.on("error", (error) => {
      this.fail(codexExecutableStartError(options, error));
    });
    this.child.on("close", (code, signal) => {
      if (!this.closed) {
        this.fail(codexExecutableExitError(options, code, signal));
      }
    });

    const onAbort = () => {
      this.fail(abortError(options.signal.reason, options.context));
      this.stopChild();
    };
    options.signal.addEventListener("abort", onAbort, { once: true });
    this.removeAbortListener = () =>
      options.signal.removeEventListener("abort", onAbort);
  }

  get stderrText(): string {
    return Buffer.concat(this.stderr).toString("utf8");
  }

  async initialize(): Promise<void> {
    await this.request("initialize", {
      clientInfo: {
        name: "codex_security_deep_scan",
        title: "Codex Security Deep Scan",
        version: MCP_APP_VERSION,
      },
      capabilities: { experimentalApi: true },
    });
    if (this.terminalError) throw this.terminalError;
    this.write({ jsonrpc: "2.0", method: "initialized", params: {} });
  }

  async mcpServerStatus(serverName: string): Promise<JsonRecord | undefined> {
    const result = await this.request("mcpServerStatus/list", {
      serverName,
      detail: "toolsAndAuthOnly",
    });
    // Confirm availability before cleanup, which can outlast the discovery deadline.
    this.options.signal.throwIfAborted();
    if (!Array.isArray(result.data))
      throw malformedPreflightError(this.options.context);
    return result.data.map(record).find((entry) => entry?.name === serverName);
  }

  async workerProfileAllowed(cwd: string): Promise<boolean> {
    const matches: boolean[] = [];
    const seenCursors = new Set<string>();
    let cursor: string | undefined;

    while (true) {
      const result = await this.request("permissionProfile/list", {
        cwd,
        ...(cursor === undefined ? {} : { cursor }),
      });
      const data = result.data;
      if (!Array.isArray(data))
        throw malformedPreflightError(this.options.context);
      for (const value of data) {
        const entry = record(value);
        // Catalog ids are opaque. Only our requested profile id is fixed and
        // non-empty; unrelated valid ids may be empty or otherwise unusual.
        if (!entry || typeof entry.id !== "string") {
          throw malformedPreflightError(this.options.context);
        }
        if (typeof entry.allowed !== "boolean")
          throw malformedPreflightError(this.options.context);
        if (entry.id === DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID)
          matches.push(entry.allowed);
      }

      const nextCursor = result.nextCursor;
      if (nextCursor === null) break;
      if (
        typeof nextCursor !== "string" ||
        nextCursor.length === 0 ||
        seenCursors.has(nextCursor)
      ) {
        throw malformedPreflightError(this.options.context);
      }
      seenCursors.add(nextCursor);
      cursor = nextCursor;
    }
    if (matches.length !== 1)
      throw malformedPreflightError(this.options.context);
    return matches[0];
  }

  /**
   * Classification is best effort after the catalog already rejected the
   * profile. An older runtime may not expose this API; that is still a safe
   * generic managed-policy rejection, not a reason to guess at remediation.
   */
  async readConfigRequirementsForClassification(): Promise<
    JsonRecord | undefined
  > {
    try {
      return await this.request("configRequirements/read");
    } catch (error) {
      if (this.options.signal.aborted || isAbortError(error)) throw error;
      return undefined;
    }
  }

  request(method: string, params?: JsonRecord): Promise<JsonRecord> {
    if (this.terminalError) return Promise.reject(this.terminalError);
    const id = this.nextId++;
    return new Promise<JsonRecord>((resolve, reject) => {
      // This no-turn preflight awaits each request before sending the next.
      this.pending = { id, method, resolve, reject };
      this.write({
        jsonrpc: "2.0",
        id,
        method,
        ...(params === undefined ? {} : { params }),
      });
    });
  }

  async close(): Promise<void> {
    this.closed = true;
    this.removeAbortListener();
    this.stopChild();
    if (this.childClosed) return;
    const forcedTermination = setTimeout(() => {
      if (this.child.exitCode === null && this.child.signalCode === null) {
        this.child.kill("SIGKILL");
      }
      // Descendants can keep inherited pipes open after the child exits.
      this.child.stdin.destroy();
      this.child.stdout.destroy();
      this.child.stderr.destroy();
    }, 1_000);
    try {
      await this.childClose;
    } finally {
      clearTimeout(forcedTermination);
    }
  }

  private write(message: JsonRecord): void {
    if (!this.child.stdin.writable) {
      this.fail(codexExecutableStdioError(this.options));
      return;
    }
    this.child.stdin.write(`${JSON.stringify(message)}\n`, (error) => {
      if (error) this.onStdioError(error);
    });
  }

  private consumeStdoutLine(line: string): void {
    if (this.terminalError || line.trim().length === 0) return;
    let value: unknown;
    try {
      value = JSON.parse(line);
    } catch {
      this.fail(malformedPreflightError(this.options.context));
      return;
    }
    const message = record(value);
    if (!message) {
      this.fail(malformedPreflightError(this.options.context));
      return;
    }
    const id = message.id;
    if (typeof id !== "number") {
      // Notifications and server-initiated requests are irrelevant to this
      // read-only preflight. We never answer them or start a turn.
      return;
    }
    const pending = this.pending;
    if (!pending || pending.id !== id) {
      this.fail(malformedPreflightError(this.options.context));
      return;
    }
    this.pending = undefined;
    if (message.error !== undefined) {
      pending.reject(
        jsonRpcPreflightError(this.options, pending.method, message.error),
      );
      return;
    }
    const result = record(message.result);
    if (!result) {
      pending.reject(malformedPreflightError(this.options.context));
      return;
    }
    pending.resolve(result);
  }

  private fail(error: Error): void {
    if (this.terminalError) return;
    this.terminalError = error;
    this.pending?.reject(error);
    this.pending = undefined;
  }

  private stopChild(): void {
    this.stdoutLines.close();
    if (!this.child.stdin.destroyed) this.child.stdin.end();
    if (this.child.exitCode === null && this.child.signalCode === null) {
      this.child.kill("SIGTERM");
    }
  }
}

function verifiedWorkerConfig(
  options: DeepScanPermissionProfilePreflightOptions,
  configResponse: JsonRecord,
): JsonRecord {
  const config = record(configResponse.config);
  const permissions = record(config?.permissions);
  const actualProfile = record(
    permissions?.[DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID],
  );
  if (!actualProfile || typeof config?.default_permissions !== "string")
    throw malformedPreflightError(options.context);

  if (config.default_permissions !== DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID) {
    throw profileNotSelectedError(options.context);
  }

  const expectedProfile = comparableProfile(options.expectedProfile);
  const actualWithoutDescription = comparableProfile(actualProfile);
  if (!isDeepStrictEqual(actualWithoutDescription, expectedProfile)) {
    throw profileCollisionError(options.context);
  }
  return config;
}

function existingAllowlistExcludesProfile(
  response: JsonRecord | undefined,
): boolean {
  if (!response || !Object.hasOwn(response, "requirements")) return false;
  const requirements = record(response.requirements);
  if (
    !requirements ||
    !Object.hasOwn(requirements, "allowedPermissionProfiles")
  )
    return false;
  const allowlist = record(requirements.allowedPermissionProfiles);
  if (!allowlist) return false;
  if (Object.values(allowlist).some((value) => typeof value !== "boolean"))
    return false;
  return allowlist[DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID] !== true;
}

/**
 * `config/read` serializes omitted TOML options as null. Drop only those null
 * placeholders; every unexpected non-null field still participates in the
 * strict comparison. A display description does not affect permissions.
 */
function comparableProfile(
  value: Readonly<Record<string, unknown>>,
): JsonRecord {
  const { description: _description, ...rest } = stripNullObjectFields(
    value,
  ) as JsonRecord;
  return rest;
}

function stripNullObjectFields(value: unknown): unknown {
  if (Array.isArray(value))
    return value.map((entry) => stripNullObjectFields(entry));
  const object = record(value);
  if (!object) return value;

  // Object.fromEntries defines literal data properties, including
  // `__proto__`; assigning untrusted config keys onto `{}` would invoke its
  // legacy prototype setter and could hide an unexpected profile field.
  return Object.fromEntries(
    Object.entries(object)
      .filter(([, entry]) => entry !== null)
      .map(([key, entry]) => [key, stripNullObjectFields(entry)]),
  );
}

// Verified permission incompatibilities explicitly stop the scan. A failed
// transport attempt alone does not establish that the scan cannot proceed.
function disallowedProfileAllowlistError(
  context?: "helper",
): DeepScanNonRetryableError {
  return new DeepScanNonRetryableError(
    `${subject(context)} cannot safely start a read-only worker because organization policy does not allow the required \`${DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID}\` permission profile. Ask your Codex administrator to define this read-only stub in a normal config layer:\n\n[permissions.${DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID}]\nextends = ":read-only"\n\nand add this entry to your existing allowlist in requirements.toml:\n\n[allowed_permission_profiles]\n${DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID} = true\n\n${subject(context)} did not run.`,
  );
}

function managedPolicyRejectedError(
  context?: "helper",
): DeepScanNonRetryableError {
  return new DeepScanNonRetryableError(
    `${subject(context)} cannot safely start a read-only worker because managed Codex policy rejected the required \`${DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID}\` permission profile. Ask your Codex administrator to review the managed permission, sandbox, and filesystem requirements. ${subject(context)} did not run.`,
  );
}

function profileNotSelectedError(
  context?: "helper",
): DeepScanNonRetryableError {
  return new DeepScanNonRetryableError(
    `${subject(context)} cannot safely start a read-only worker because Codex did not select the required \`${DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID}\` permission profile. Ask your Codex administrator to allow that profile for ${subject(context)}. ${subject(context)} did not run.`,
  );
}

function profileCollisionError(context?: "helper"): DeepScanNonRetryableError {
  return new DeepScanNonRetryableError(
    `${subject(context)} cannot safely start a read-only worker because existing Codex configuration changes the reserved \`${DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID}\` permission profile. Ask your Codex administrator to keep the normal-config \`[permissions.${DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID}]\` stub limited to \`extends = ":read-only"\`; ${subject(context)} supplies its deny rules at runtime. ${subject(context)} did not run.`,
  );
}

function failedOperation(context?: PreflightContext): string {
  if (context === "scan-catalog")
    return "Could not read the scan model catalog";
  return context === "parent-config"
    ? "Could not read the Deep Scan parent configuration"
    : `${subject(context)} cannot safely verify its read-only worker permission profile`;
}

function malformedPreflightError(context?: PreflightContext): Error {
  return new Error(
    context === "parent-config" || context === "scan-catalog"
      ? `${failedOperation(context)}. Codex returned an invalid app-server response.`
      : `${failedOperation(context)} with this Codex configuration. ${subject(context)} did not run.`,
  );
}

function executableFailurePrefix(options: RuntimeConfigReadOptions): string {
  return `${failedOperation(options.context)} because the selected Codex executable ${JSON.stringify(options.codexPath)}`;
}

function jsonRpcPreflightError(
  options: RuntimeConfigReadOptions,
  method: string,
  value: unknown,
): Error {
  const error = record(value);
  const code =
    typeof error?.code === "number" && Number.isFinite(error.code)
      ? error.code
      : undefined;
  const api = JSON.stringify(method);
  const prefix = executableFailurePrefix(options);
  const message =
    typeof error?.message === "string" ? error.message : undefined;
  const suffix =
    `${subject(options.context)} did not run.` +
    (message === undefined ? "" : "\n" + message);
  if (code === -32601)
    return new DeepScanNonRetryableError(
      `${prefix} does not support the required ${api} API. Update the Codex installation at that path (the desktop app if it is bundled, otherwise the selected CLI) and retry. ${suffix}`,
    );
  const detail = code === undefined ? "" : ` (JSON-RPC code ${code})`;
  const configError =
    method === "config/read" && code === -32603 ? (message ?? "") : "";
  const typeMismatch = configError.startsWith(
    "invalid configuration: invalid type: ",
  );
  const duplicateKey =
    /^failed to read configuration layers: .+:\d+:\d+: duplicate key$/u.test(
      configError,
    );
  const advice = typeMismatch
    ? "Check the setting's type against the selected Codex version. Update that installation if the setting requires a newer version."
    : "Check the Codex configuration and retry.";
  const Failure =
    typeMismatch || duplicateKey ? DeepScanNonRetryableError : Error;
  return new Failure(
    `${prefix} returned an error for ${api}${detail}. ${advice} ${suffix}`,
    { cause: value },
  );
}

function codexExecutableStartError(
  options: RuntimeConfigReadOptions,
  error: Error,
): Error {
  const code = "code" in error ? error.code : undefined;
  const codeDetail =
    typeof code === "string" && /^[A-Z0-9_]+$/u.test(code) ? ` (${code})` : "";
  const message = codexExecutableFailureMessage(
    options,
    "could not start" + codeDetail,
  );
  return new Error(message + "\n" + error.message, { cause: error });
}

function codexExecutableExitError(
  options: RuntimeConfigReadOptions,
  code: number | null,
  signal: NodeJS.Signals | null,
): Error {
  const operation =
    options.context === "parent-config" || options.context === "scan-catalog"
      ? "the configuration read"
      : "permission-profile verification";
  const detail =
    code !== null
      ? `exited before ${operation} completed with code ${code}`
      : signal !== null
        ? `was terminated before ${operation} completed by signal ${signal}`
        : `exited before ${operation} completed`;
  return new Error(codexExecutableFailureMessage(options, detail));
}

function codexExecutableStdioError(options: RuntimeConfigReadOptions): Error {
  return new Error(
    codexExecutableFailureMessage(
      options,
      "could not exchange app-server JSON-RPC over stdio",
    ),
  );
}

function codexExecutableFailureMessage(
  options: RuntimeConfigReadOptions,
  detail: string,
): string {
  const { context, codexPath } = options;
  if (context === "parent-config" || context === "scan-catalog")
    return `${failedOperation(context)}. Codex executable ${JSON.stringify(codexPath)} ${detail}.`;
  return `${executableFailurePrefix(options)} ${detail}. Check that the named executable runs with --version, and check CODEX_CLI_PATH/PATH, then retry. ${subject(context)} did not run.`;
}

/** Stop on a late policy change before accepting output. This cannot undo
 * work that may already have started under the fallback profile. */
export function deepScanPermissionProfileFallbackError(
  message: unknown,
  approvals?: WorkerApprovals,
): DeepScanNonRetryableError | undefined {
  if (typeof message !== "string") return;
  if (
    isPermissionProfileFallbackWarning(
      message,
      DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID,
    )
  )
    return new DeepScanNonRetryableError(
      `Deep Scan stopped a worker because organization policy rejected the required \`${DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID}\` permission profile after the turn started. The worker was stopped and its results were discarded. Ask your Codex administrator to define this read-only stub in a normal config layer:\n\n[permissions.${DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID}]\nextends = ":read-only"\n\nand add this entry to your existing allowlist in requirements.toml:\n\n[allowed_permission_profiles]\n${DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID} = true\n${message}`,
    );
  if (!approvals) return;
  const fallback =
    /^Configured value for `(approval_policy|approvals_reviewer)` is disallowed by requirements; falling back to required value (.+?)\. Details: /u.exec(
      message,
    );
  if (!fallback) return;
  const [, field, value] = fallback;
  if (field === "approval_policy" && value === "Never") return;
  if (
    field === "approvals_reviewer" &&
    (approvals.approval_policy === "never" || value === "User")
  )
    return;
  return new DeepScanNonRetryableError(
    "Deep Scan stopped a worker and discarded its results because managed approval settings changed after preflight. Check the approval policy and reviewer with your Codex administrator.\n" +
      message,
  );
}

function subject(context?: PreflightContext): string {
  if (context === "scan-catalog") return "The scan";
  return context === "helper" ? "Read-only Codex helper" : "Deep Scan";
}

function isAbortError(error: unknown): boolean {
  return error instanceof Error && error.name === "AbortError";
}

function abortError(reason: unknown, context?: PreflightContext): Error {
  if (reason instanceof Error) return reason;
  return new DOMException(
    context === "scan-catalog"
      ? "Scan model catalog read aborted."
      : context === "parent-config"
        ? "Deep Scan parent configuration read aborted."
        : "Deep Scan worker permission profile preflight aborted.",
    "AbortError",
  );
}
