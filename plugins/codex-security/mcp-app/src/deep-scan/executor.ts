import { randomUUID } from "node:crypto";
import { promises as fs } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, parse, resolve, sep } from "node:path";
import {
  Codex,
  type CyberAccessProgram,
  type ThreadEvent,
} from "@openai/codex-sdk";
import { readCodexSessionTurn } from "../../../scripts/codex_session.mjs";
import { parse as parseToml, stringify as stringifyToml } from "smol-toml";
import {
  createCodexProfileClient,
  preflightProviderDefinitions,
  profileConfigOverrides,
} from "../../../scripts/codex_profile.mjs";
import { DEEP_SCAN_SETTINGS } from "../deep-scan-settings.js";
import { executablePathForSpawn } from "../executable-path.js";
import { writePrivateFile } from "./artifacts.js";
import { workerTokenUsage } from "./usage-receipt.js";
import {
  classifyCodexWorkerError,
  codexWorkerTurnError,
  DeepScanNonRetryableError,
} from "./errors.js";
import {
  DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID,
  deepScanPermissionProfileFallbackError,
  preflightDeepScanWorkerPermissionProfile,
  readDeepScanParentTurn,
  workerTurnWasRefused,
  type DeepScanParentTurn,
} from "./permission-profile-preflight.js";
import type { DeepWorkerParentSandbox } from "./parent-sandbox.js";
import type {
  CodexWorkerDiagnostic,
  CodexWorkerExecutor,
  CodexWorkerRequest,
  CodexWorkerResult,
  WorkerTelemetryOptions,
  DeepScanConfig,
} from "./types.js";
import {
  createCodexExecutableLookup,
  environmentVariable,
  snapshotWorkerEnvironment,
  verifyBoundCodexExecutable,
} from "./worker-executable.js";
export { resolveCodexPath } from "./worker-executable.js";

export interface CodexSdkWorkerModelSettings {
  model?: string;
  reasoningEffort?: string;
  serviceTier?: string;
  deepScanConfig?: DeepScanConfig;
  artifactContext?: CodexSdkWorkerArtifactContext;
  parentSandbox?: DeepWorkerParentSandbox;
  parentTurn?: DeepScanParentTurn;
}

/** The coordinator supplies scan identity; worker tools never choose paths. */
export interface CodexSdkWorkerArtifactContext {
  pluginRoot: string;
  repoRoot: string;
  scanId: string;
  scope?: string;
  includePaths?: readonly string[];
  excludePaths?: readonly string[];
  filePaths?: readonly string[];
  pythonCommand?: string;
}

interface CodexSdkWorkerRuntimeSettings {
  hasProviderEnvKey?: boolean;
  environment?: Record<string, string>;
  config: Record<string, unknown>;
  preflightProviderOverrides?: string[];
  nativeProfile?: string;
  profileMcpServerNames?: string[];
  completeToolCatalog?: boolean;
  cyberAccessProgram?: CyberAccessProgram;
}

export class CodexSdkWorkerExecutor implements CodexWorkerExecutor {
  private runtimeSettings?: Promise<CodexSdkWorkerRuntimeSettings>;
  private readonly getCodexExecutable = createCodexExecutableLookup();
  private parentTurn?: ReturnType<typeof readDeepScanParentTurn>;
  private watchRefusal = false;
  readParentRefusal?: () => Promise<string | undefined>;
  private pluginVersion?: Promise<string | undefined>;

  constructor(
    private readonly modelSettings: CodexSdkWorkerModelSettings = {},
  ) {}

  watchParentTurn(threadId: string): void {
    this.watchRefusal = this.modelSettings.parentTurn?.threadId === threadId;
  }

  private async workerEnvironment(parentSandbox: DeepWorkerParentSandbox) {
    const childEnv = await snapshotWorkerEnvironment();
    // Snapshot the SDK's per-scan config once for this coordinator, including resumes.
    const runtimeSettings = await (this.runtimeSettings ??=
      workerRuntimeSettings(childEnv).catch((error: unknown) => {
        // A failed read produced no snapshot. Let the next worker retry it.
        this.runtimeSettings = undefined;
        throw error;
      }));
    for (const [name, value] of Object.entries(
      runtimeSettings.environment ?? {},
    )) {
      if (process.platform === "win32") {
        for (const key of Object.keys(childEnv)) {
          if (key.toUpperCase() === name.toUpperCase()) delete childEnv[key];
        }
      }
      childEnv[name] = value;
    }
    if (parentSandbox.pluginReadRoot !== undefined)
      childEnv.CODEX_SECURITY_PLUGIN_ROOT = parentSandbox.pluginReadRoot;
    return { childEnv, runtimeSettings };
  }

  async prepareParentTurn(cwd: string, signal: AbortSignal): Promise<void> {
    const { parentTurn, parentSandbox } = this.modelSettings;
    if (!this.watchRefusal || !parentTurn || !parentSandbox || this.parentTurn)
      return;
    signal.throwIfAborted();
    const { childEnv, runtimeSettings } =
      await this.workerEnvironment(parentSandbox);
    const executable = await this.getCodexExecutable(
      childEnv,
      process.cwd(),
      signal,
    );
    await verifyBoundCodexExecutable(executable, signal);
    // This client only reads the initiating thread. It never starts a turn.
    const parent = await readDeepScanParentTurn({
      codexPath: executable.path,
      cwd,
      configOverrides: profileConfigOverrides(runtimeSettings.config),
      providerConfigOverrides: runtimeSettings.preflightProviderOverrides,
      env: childEnv,
      signal,
      parentTurn,
      watchRefusal: true,
    });
    this.readParentRefusal = parent?.readRefusal;
  }

  async run(request: CodexWorkerRequest): Promise<CodexWorkerResult> {
    const { threadId, turnId, usage, diagnostics } =
      await this.runTurn(request);
    return { threadId, turnId, usage, ...(diagnostics && { diagnostics }) };
  }

  async compareFindings(
    prompt: string,
    workingDirectory: string,
    signal: AbortSignal,
    schema: Record<string, unknown>,
    telemetry?: WorkerTelemetryOptions,
  ): Promise<string> {
    const turn = await this.runTurn({
      ...telemetry,
      kind: "compare",
      prompt,
      workingDirectory,
      signal,
      schema,
    });
    return turn.finalResponse;
  }

  private async runTurn(
    request:
      | CodexWorkerRequest
      | (WorkerTelemetryOptions & {
          kind: "compare";
          prompt: string;
          workingDirectory: string;
          signal: AbortSignal;
          schema: Record<string, unknown>;
        }),
  ) {
    const discovery = request.kind === "discovery" ? request : undefined;
    const includePaths = this.modelSettings.artifactContext?.includePaths;
    const includePathsFile =
      !discovery || includePaths === undefined
        ? undefined
        : resolve(dirname(discovery.promptPath), `scope-${randomUUID()}.json`);
    const deepConfigFile =
      !discovery || this.modelSettings.deepScanConfig === undefined
        ? undefined
        : resolve(dirname(discovery.promptPath), `limits-${randomUUID()}.toml`);
    try {
      request.signal.throwIfAborted();
      const parentSandbox = this.modelSettings.parentSandbox;
      if (!parentSandbox) {
        throw new DeepScanNonRetryableError(
          "Deep Scan cannot start a read-only worker without verified parent sandbox metadata.",
        );
      }
      const workerProfile = workerPermissionProfile(
        parentSandbox,
        request.workerUsageDirectory,
      );
      const originalCwd = process.cwd();
      const { childEnv, runtimeSettings } =
        await this.workerEnvironment(parentSandbox);
      if (deepConfigFile !== undefined) {
        const config = this.modelSettings.deepScanConfig!;
        // The saved run owns these limits, including after a coordinator restart.
        // Runtime/provider inheritance was read above; workers only need the limits.
        await writePrivateFile(
          deepConfigFile,
          stringifyToml({
            deep_scan: Object.fromEntries(
              DEEP_SCAN_SETTINGS.filter(
                ([name]) => config[name] !== undefined,
              ).map(([name, key]) => [key, config[name]]),
            ),
          }),
        );
        for (const name of Object.keys(childEnv)) {
          if (name.toUpperCase() === "CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH")
            delete childEnv[name];
        }
        childEnv.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH = deepConfigFile;
      }
      if (includePathsFile !== undefined) {
        // Keep host-bound inputs beside the prompt, outside the worker's output root.
        await writePrivateFile(
          includePathsFile,
          JSON.stringify({
            paths: includePaths,
            filePaths: this.modelSettings.artifactContext?.filePaths ?? [],
            excludePaths:
              this.modelSettings.artifactContext?.excludePaths ?? [],
          }),
        );
      }
      childEnv.CODEX_SECURITY_EXCLUDE_PATHS = JSON.stringify(
        this.modelSettings.artifactContext?.excludePaths ?? [],
      );
      // Keep one native configuration for the policy check and the worker turn.
      // Worker-owned tool and permission settings take precedence over inheritance.
      const inheritedMetadata = isRecord(
        runtimeSettings.config.responses_api_metadata,
      )
        ? runtimeSettings.config.responses_api_metadata
        : {};
      const attemptId = request.attemptId ?? randomUUID();
      const operationId =
        typeof inheritedMetadata.codex_security_operation_id === "string"
          ? inheritedMetadata.codex_security_operation_id
          : this.modelSettings.artifactContext?.scanId;
      const parentAttemptId =
        typeof inheritedMetadata.codex_security_attempt_id === "string"
          ? inheritedMetadata.codex_security_attempt_id
          : undefined;
      const pluginRootForVersion =
        this.modelSettings.artifactContext?.pluginRoot;
      const pluginVersion =
        pluginRootForVersion === undefined
          ? undefined
          : await (this.pluginVersion ??= fs
              .readFile(
                join(pluginRootForVersion, ".codex-plugin", "plugin.json"),
                "utf8",
              )
              .then((text) => {
                const manifest: unknown = JSON.parse(text);
                return isRecord(manifest) &&
                  typeof manifest.version === "string"
                  ? manifest.version
                  : undefined;
              })
              .catch(() => undefined));
      try {
        request.onAttribution?.({ operationId, attemptId, parentAttemptId });
      } catch {
        // Optional observability cannot interrupt a worker.
      }
      const configOverrides = profileConfigOverrides({
        ...runtimeSettings.config,
        responses_api_metadata: {
          codex_security_surface: "plugin",
          codex_security_command: "scan",
          codex_security_scan_mode: "deep",
          ...(pluginVersion === undefined
            ? {}
            : {
                codex_security_plugin_version: pluginVersion,
              }),
          // Keep the host's integration/provider context as this coordinator
          // launches or resumes workers with a different role.
          ...inheritedMetadata,
          codex_security_worker_role: request.kind,
          ...(operationId === undefined
            ? {}
            : { codex_security_operation_id: operationId }),
          codex_security_attempt_id: attemptId,
          ...(parentAttemptId === undefined
            ? {}
            : {
                codex_security_parent_attempt_id: parentAttemptId,
              }),
        },
        ...(this.modelSettings.reasoningEffort
          ? { model_reasoning_effort: this.modelSettings.reasoningEffort }
          : {}),
        ...(this.modelSettings.serviceTier === undefined
          ? {}
          : { service_tier: this.modelSettings.serviceTier }),
        ...(discovery
          ? workerSubagentConfig(
              discovery.subagents,
              runtimeSettings.config.features,
            )
          : {
              web_search: "disabled",
              project_doc_max_bytes: 0,
              tools: {
                experimental_request_user_input: { enabled: false },
                update_plan: { enabled: false },
              },
              features: {
                ...(isRecord(runtimeSettings.config.features) &&
                  runtimeSettings.config.features),
                apps: false,
                plugins: false,
                shell_tool: false,
                view_image: false,
                image_generation: false,
                goals: false,
                request_permissions_tool: false,
                computer_use: false,
                unified_exec: false,
                code_mode: false,
                code_mode_only: false,
                js_repl: false,
                multi_agent: false,
                multi_agent_v2: false,
                enable_fanout: false,
              },
            }),
        approval_policy: "never",
        default_permissions: DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID,
        [`permissions.${DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID}`]:
          workerProfile,
      });
      if (runtimeSettings.completeToolCatalog)
        configOverrides.push("features.incremental_tools=false");
      const openAiApiKey = environmentVariable(
        childEnv,
        "OPENAI_API_KEY",
      )?.trim();
      const codexApiKey = environmentVariable(
        childEnv,
        "CODEX_API_KEY",
      )?.trim();
      const executable = await this.getCodexExecutable(
        childEnv,
        originalCwd,
        request.signal,
      );
      await verifyBoundCodexExecutable(executable, request.signal);
      const preflightOptions = {
        codexPath: executable.path,
        cwd: request.workingDirectory,
        configOverrides,
        providerConfigOverrides: runtimeSettings.preflightProviderOverrides,
        env: childEnv,
        signal: request.signal,
      };
      const parent = this.modelSettings.parentTurn
        ? await (this.parentTurn ??= readDeepScanParentTurn({
            ...preflightOptions,
            parentTurn: this.modelSettings.parentTurn,
            watchRefusal: this.watchRefusal,
          }).catch((error: unknown) => {
            this.parentTurn = undefined;
            throw error;
          }))
        : undefined;
      const parentProgram = parent?.cyberAccessProgram;
      this.readParentRefusal = parent?.readRefusal;
      const workerFeatures = runtimeSettings.config.features;
      if (
        parentProgram !== undefined &&
        (!isRecord(workerFeatures) ||
          workerFeatures.api_key_cyber_access_programs === undefined)
      ) {
        // Transmitting the inherited program requires this gate for API-key auth.
        // Explicit per-scan feature settings remain authoritative.
        configOverrides.push("features.api_key_cyber_access_programs=true");
      }
      const { useOpenAiApiKey, mcpServerNames } =
        await preflightDeepScanWorkerPermissionProfile({
          ...preflightOptions,
          expectedProfile: workerProfile,
          allowOpenAiApiKeyFallback: Boolean(
            openAiApiKey && !codexApiKey && !runtimeSettings.hasProviderEnvKey,
          ),
        });
      const inheritedServers = new Set([
        ...mcpServerNames,
        ...(runtimeSettings.profileMcpServerNames ?? []),
      ]);
      // Merge flags into the existing transports. Native -c splits dotted keys
      // even when the server name is quoted; a single TOML table preserves it.
      const servers = discovery
        ? {
            "codex-security": inheritedServers.has("codex-security")
              ? { enabled: false }
              : { command: "node", enabled: false },
            ...this.compactArtifactServer(discovery, includePathsFile),
          }
        : Object.fromEntries(
            [...inheritedServers].map((name) => [name, { enabled: false }]),
          );
      configOverrides.push(...profileConfigOverrides({ mcp_servers: servers }));
      const prompt =
        request.kind === "compare"
          ? request.prompt
          : await fs.readFile(request.promptPath, "utf8");
      const codexOptions = {
        codexPathOverride: executablePathForSpawn(executable.path),
        env: childEnv,
        // Codex exec reads CODEX_API_KEY; the SDK maps apiKey to that variable.
        // Keep native credentials unless the worker has no configured account.
        ...(useOpenAiApiKey ? { apiKey: openAiApiKey } : {}),
        // Raw overrides preserve literal filesystem and MCP keys.
        configOverrides,
      };
      const codex =
        runtimeSettings.nativeProfile === undefined
          ? new Codex(codexOptions)
          : createCodexProfileClient<ThreadEvent>({
              ...codexOptions,
              profileName: runtimeSettings.nativeProfile,
            });
      // The pinned SDK defaults missing cache writes to zero; native profiles
      // preserve field presence before defaulting in our profile adapter.
      const readUsage = (value: unknown) =>
        workerTokenUsage(value, runtimeSettings.nativeProfile === undefined);
      const threadOptions = {
        ...(this.modelSettings.model
          ? { model: this.modelSettings.model }
          : {}),
        threadSource: "security_scan",
        skipGitRepoCheck: true,
        workingDirectory: request.workingDirectory,
      } as const;
      const thread = discovery?.resumeThreadId
        ? codex.resumeThread(discovery.resumeThreadId, threadOptions)
        : codex.startThread(threadOptions);
      const workerPrompt = discovery?.resumeThreadId
        ? (discovery.continuationPrompt ?? prompt)
        : prompt;
      const pluginRoot = this.modelSettings.artifactContext?.pluginRoot;
      const input =
        discovery && pluginRoot
          ? `${workerPrompt}\n\nFor a Codex Security skill invoked by the assigned workflow, remove any codex-security: prefix from its name and read <skill-name>/SKILL.md beneath ${JSON.stringify(join(pluginRoot, "skills"))}. Follow that file and resolve its relative references from its directory. Give delegated workers the same readable skill paths. Load only skills required by the assigned workflow; this does not expand the worker's assigned role.`
          : workerPrompt;
      const controller = new AbortController();
      const forwardAbort = () => controller.abort(request.signal.reason);
      if (request.signal.aborted) {
        forwardAbort();
      } else {
        request.signal.addEventListener("abort", forwardAbort, { once: true });
      }

      try {
        const refusal = await this.readParentRefusal?.();
        if (refusal) throw new DeepScanNonRetryableError(refusal);
        // Detect updates during preflight before starting a fresh or resumed worker.
        await verifyBoundCodexExecutable(executable, controller.signal);
        const startedAt = Math.floor(Date.now() / 1000);
        const { events } = await thread.runStreamed(input, {
          signal: controller.signal,
          ...(request.kind === "compare" && { outputSchema: request.schema }),
          cyberAccessProgram:
            parentProgram ?? runtimeSettings.cyberAccessProgram,
        });
        const diagnostics: CodexWorkerDiagnostic[] = [];
        let turnId: string | undefined;
        const turn = await readCodexSessionTurn({
          thread,
          events,
          stopOnCompletion: true,
          onEvent: async (event) => {
            if (
              (event.type === "turn.started" ||
                event.type === "turn.completed") &&
              "turn_id" in event &&
              typeof event.turn_id === "string"
            )
              turnId = event.turn_id;
            if (event.type === "turn.completed") {
              try {
                await request.onUsage?.(readUsage(event.usage), turnId);
              } catch {
                // Retaining optional usage must not change turn acceptance.
              }
            }
            const item = event.type === "item.completed" ? event.item : event;
            if (item.type === "error") {
              const fallbackError = deepScanPermissionProfileFallbackError(
                item.message,
              );
              if (fallbackError) {
                controller.abort(fallbackError);
                throw fallbackError;
              }
            }
            if (event.type === "thread.started") {
              await request.onThreadStarted?.(event.thread_id);
            } else if (event.type === "item.completed") {
              appendItemDiagnostic(diagnostics, event.item);
            } else if (event.type === "turn.completed") {
              request.signal.removeEventListener("abort", forwardAbort);
            } else if (event.type === "turn.failed") {
              const { message } = event.error;
              let error = codexWorkerTurnError(message);
              if (!(error instanceof DeepScanNonRetryableError) && thread.id) {
                await verifyBoundCodexExecutable(executable, controller.signal);
                const refused = await workerTurnWasRefused(
                  preflightOptions,
                  thread.id,
                  { turnId, startedAt, message },
                ).catch(() => false);
                controller.signal.throwIfAborted();
                if (refused) error = new DeepScanNonRetryableError(message);
              }
              if (error instanceof DeepScanNonRetryableError)
                discovery?.onNonRetryableError?.(error);
              throw error;
            } else if (event.type === "error") {
              // Codex exec emits retry-in-progress notifications as error events.
              appendStreamDiagnostic(diagnostics, event.message);
            }
          },
        });
        if (turn.status !== "completed") {
          const detail = turn.lastStreamError
            ? `: ${turn.lastStreamError}`
            : "";
          throw new Error(
            `Codex worker stream ended before turn.completed${detail}`,
          );
        }
        return {
          finalResponse: turn.finalResponse,
          threadId: turn.threadId ?? thread.id ?? undefined,
          ...(turnId === undefined ? {} : { turnId }),
          usage: readUsage(turn.usage),
          ...(diagnostics.length > 0 ? { diagnostics } : {}),
        };
      } finally {
        request.signal.removeEventListener("abort", forwardAbort);
      }
    } catch (error) {
      // Pin checks throw the caller's reason directly; keep SDK worker errors intact.
      if (request.signal.aborted && error === request.signal.reason)
        throw error;
      throw classifyCodexWorkerError(error);
    } finally {
      if (includePathsFile !== undefined)
        await fs.rm(includePathsFile, { force: true });
      if (deepConfigFile !== undefined)
        await fs.rm(deepConfigFile, { force: true });
    }
  }

  private compactArtifactServer(
    request: CodexWorkerRequest,
    includePathsFile?: string,
  ) {
    const scan = this.modelSettings.artifactContext;
    if (!scan) return {};

    const assigned = request.artifactContext;
    if (!assigned) {
      throw new Error(
        "Deep Scan worker has no coordinator-bound artifact context.",
      );
    }
    return {
      // Keep every qualified worker tool within Codex's existing name limit.
      cs_artifacts: {
        command: process.execPath,
        args: [
          join(scan.pluginRoot, "mcp", "server.mjs"),
          "--artifact-writer",
          "--stdio",
        ],
        env: {
          CODEX_SECURITY_ARTIFACT_ROOT: assigned.root,
          CODEX_SECURITY_REPO_ROOT: scan.repoRoot,
          CODEX_SECURITY_ARTIFACT_LAYOUT: assigned.layout,
          CODEX_SECURITY_SCAN_ID: scan.scanId,
          CODEX_SECURITY_PLUGIN_ROOT: scan.pluginRoot,
          ...(assigned.discoveryBoard && {
            CODEX_SECURITY_DISCOVERY_BOARD_ROOT: assigned.discoveryBoard.root,
            CODEX_SECURITY_DISCOVERY_WORKER: assigned.discoveryBoard.author,
          }),
          ...(scan.scope !== undefined
            ? { CODEX_SECURITY_SCOPE: scan.scope }
            : {}),
          ...(includePathsFile === undefined
            ? {}
            : { CODEX_SECURITY_INCLUDE_PATHS_FILE: includePathsFile }),
          ...(scan.pythonCommand !== undefined
            ? { CODEX_SECURITY_PYTHON_COMMAND: scan.pythonCommand }
            : {}),
        },
        required: true,
        startup_timeout_sec: 180,
        tool_timeout_sec: 86_400,
      },
    };
  }
}

function workerSubagentConfig(subagents: number, inheritedFeatures: unknown) {
  return {
    // V1 counts children and rejects a zero thread limit. Disable agent
    // tools explicitly at zero, including when the model selects V1.
    ...(subagents > 0
      ? { "agents.max_threads": subagents }
      : { "agents.enabled": false }),
    features: {
      ...(isRecord(inheritedFeatures) ? inheritedFeatures : {}),
      multi_agent_v2: {
        enabled: false,
        max_concurrent_threads_per_session: subagents + 1,
      },
      ...(subagents === 0 ? { enable_fanout: false } : {}),
    },
  };
}

function workerPermissionProfile(
  sandbox: DeepWorkerParentSandbox,
  workerUsageDirectory?: string,
) {
  const literalDenies = sandbox.literalFilesystemDenies ?? [];
  const filesystem = new Map<string, string | Record<string, string>>([
    [":root", "read"],
  ]);
  if (sandbox.pluginReadRoot !== undefined)
    filesystem.set(sandbox.pluginReadRoot, { ".": "read" });
  if (sandbox.sourceReadRoot !== undefined)
    filesystem.set(sandbox.sourceReadRoot, { ".": "read" });
  for (const path of [...sandbox.filesystemDenies, ...literalDenies])
    filesystem.set(path, "deny");
  const pointDenies = literalDenies.filter((path) => /[*?[\]]/u.test(path));
  // Bubblewrap cannot mount a second mask inside a directory it already hid.
  if (
    workerUsageDirectory &&
    (process.platform !== "linux" ||
      !literalDenies.some(
        (path) =>
          workerUsageDirectory === path ||
          workerUsageDirectory.startsWith(
            path.endsWith(sep) ? path : `${path}${sep}`,
          ),
      ))
  ) {
    pointDenies.push(workerUsageDirectory);
  }
  for (const literal of pointDenies) {
    if (sandbox.filesystemDenies.includes(literal)) {
      const root = parse(literal).root;
      const scope = filesystem.get(root);
      filesystem.set(root, {
        ...(typeof scope === "object"
          ? scope
          : scope === undefined
            ? {}
            : { ".": scope }),
        [literal.slice(root.length)]: "deny",
      });
    }
    filesystem.set(literal, { ".": "deny" });
  }
  return {
    extends: ":read-only",
    // Object.fromEntries preserves literal keys such as "__proto__" without
    // letting a denied path mutate the serializer object prototype.
    filesystem: {
      ...Object.fromEntries(filesystem),
      ...(sandbox.globScanMaxDepth === undefined
        ? {}
        : { glob_scan_max_depth: sandbox.globScanMaxDepth }),
    },
    network: { enabled: false },
  };
}

/** Retain SDK failure messages for a later deterministic artifact check. */
function appendItemDiagnostic(
  diagnostics: CodexWorkerDiagnostic[],
  item: unknown,
): void {
  if (!isRecord(item) || typeof item.type !== "string") return;
  if (item.type === "error" && typeof item.message === "string") {
    appendStreamDiagnostic(diagnostics, item.message);
    return;
  }
  if (item.status !== "failed") return;
  if (item.type === "command_execution") {
    const output =
      typeof item.aggregated_output === "string" ? item.aggregated_output : "";
    if (isSandboxNamespaceExhaustion(output)) {
      appendUniqueDiagnostic(diagnostics, {
        code: "sandbox_namespace_exhausted",
        message: output,
      });
    }
    return;
  }
  if (item.type === "file_change") {
    appendUniqueDiagnostic(diagnostics, {
      code: "file_change_failed",
      message: "Codex worker file change failed.",
    });
    return;
  }
  if (item.type !== "mcp_tool_call") return;
  const message = isRecord(item.error) ? item.error.message : undefined;
  const owned =
    item.server === "cs_artifacts" ||
    item.server === "codex_security_artifacts";
  if (!owned || typeof item.tool !== "string") {
    if (typeof message === "string" && isCodeModeFrameError(message)) {
      appendUniqueDiagnostic(diagnostics, {
        code: "artifact_tool_failed",
        message,
      });
    }
    return;
  }
  const messages = [
    message,
    ...(isRecord(item.result) && Array.isArray(item.result.content)
      ? item.result.content.flatMap((content) =>
          isRecord(content) && content.type === "text" ? [content.text] : [],
        )
      : []),
  ].filter(
    (message): message is string =>
      typeof message === "string" && message.length > 0,
  );
  if (!messages.length) {
    const reason = isRecord(item.result)
      ? "returned an error"
      : isRecord(item.error)
        ? "transport failed"
        : "failed";
    messages.push(`Codex worker artifact tool ${item.tool} ${reason}.`);
  }
  for (const message of messages) {
    appendUniqueDiagnostic(diagnostics, {
      code: "artifact_tool_failed",
      message,
    });
  }
}

function isCodeModeFrameError(message: string): boolean {
  return /^code-mode delegate response exceeds the IPC frame limit: code-mode IPC frame length [0-9]+ exceeds [0-9]+ bytes$/u.test(
    message,
  );
}

function appendStreamDiagnostic(
  diagnostics: CodexWorkerDiagnostic[],
  message: string,
): void {
  appendUniqueDiagnostic(diagnostics, {
    code: isCodeModeFrameError(message)
      ? "artifact_tool_failed"
      : "worker_error",
    message,
  });
}

function isSandboxNamespaceExhaustion(output: string): boolean {
  return /bwrap:\s*Creating new namespace failed:.*(?:ENOSPC|max_[a-z_]*_namespaces exceeded|Resource temporarily unavailable)/is.test(
    output,
  );
}

function appendUniqueDiagnostic(
  diagnostics: CodexWorkerDiagnostic[],
  diagnostic: CodexWorkerDiagnostic,
): void {
  if (
    !diagnostics.some(
      (existing) =>
        existing.code === diagnostic.code &&
        existing.message === diagnostic.message,
    )
  ) {
    diagnostics.push(diagnostic);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function mergeConfigTables(
  base: Record<string, unknown>,
  override: Record<string, unknown>,
): Record<string, unknown> {
  return Object.fromEntries([
    ...Object.entries(base),
    ...Object.entries(override).map(([key, value]) => {
      const inherited = base[key];
      return [
        key,
        isRecord(inherited) &&
        !Array.isArray(inherited) &&
        isRecord(value) &&
        !Array.isArray(value)
          ? mergeConfigTables(inherited, value)
          : value,
      ];
    }),
  ]);
}

export async function workerRuntimeSettings(
  environment: Record<string, string>,
): Promise<CodexSdkWorkerRuntimeSettings> {
  const configPath = environmentVariable(
    environment,
    "CODEX_SECURITY_CONFIG_PATH",
  );
  if (!configPath) return { config: {} };
  const config = parseToml(await fs.readFile(configPath, "utf8"));
  const profiles = config.profiles;
  const profile =
    typeof config.profile === "string" && isRecord(profiles)
      ? profiles[config.profile]
      : undefined;
  const selected: Record<string, unknown> = {
    ...config,
    ...(isRecord(profile) ? profile : {}),
  };
  for (const key of [
    "analytics",
    "otel",
    "responses_api_metadata",
    "features",
  ]) {
    if (isRecord(config[key]) && isRecord(profile) && isRecord(profile[key])) {
      selected[key] = mergeConfigTables(config[key], profile[key]);
    }
  }
  const workerConfigPath = environmentVariable(
    environment,
    "CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH",
  );
  const snapshot = workerConfigPath
    ? parseToml(await fs.readFile(workerConfigPath, "utf8")).worker_runtime
    : undefined;
  const {
    environment: workerEnvironment,
    native_profile: nativeProfile,
    model_providers: legacyProviders,
    ...workerConfig
  } = isRecord(snapshot) ? snapshot : {};
  const settings: CodexSdkWorkerRuntimeSettings = {
    config: {
      ...selected,
      ...workerConfig,
      features: {
        ...(isRecord(selected.features) ? selected.features : {}),
        ...(isRecord(workerConfig.features) ? workerConfig.features : {}),
      },
    },
  };
  if (isRecord(workerEnvironment)) {
    settings.environment = workerEnvironment as Record<string, string>;
  }
  if (typeof nativeProfile === "string") {
    // Match Codex's plain profile-v2 names before constructing a private file path.
    if (nativeProfile.length === 0 || /[^A-Za-z0-9_-]/.test(nativeProfile)) {
      throw new DeepScanNonRetryableError(
        `invalid --profile value ${JSON.stringify(nativeProfile)}; pass a plain name such as "work"`,
      );
    }
    settings.nativeProfile = nativeProfile;
    const codexHome =
      environmentVariable(environment, "CODEX_HOME") ||
      join(homedir(), ".codex");
    const nativeProfileConfig = parseToml(
      await fs.readFile(
        join(codexHome, `${nativeProfile}.config.toml`),
        "utf8",
      ),
    );
    settings.completeToolCatalog =
      isRecord(nativeProfileConfig.features) &&
      nativeProfileConfig.features.incremental_tools === false;
    if (isRecord(nativeProfileConfig.mcp_servers)) {
      settings.profileMcpServerNames = Object.keys(
        nativeProfileConfig.mcp_servers,
      );
    }
    if (isRecord(nativeProfileConfig.model_providers)) {
      const providerId = settings.config.model_provider;
      const provider =
        typeof providerId === "string"
          ? nativeProfileConfig.model_providers[providerId]
          : undefined;
      if (
        isRecord(provider) &&
        typeof provider.env_key === "string" &&
        provider.auth == null
      ) {
        settings.hasProviderEnvKey =
          environmentVariable(settings.environment ?? {}, provider.env_key) !==
          undefined;
      }
      const providers = preflightProviderDefinitions(
        nativeProfileConfig.model_providers,
      );
      if (Object.keys(providers).length > 0) {
        settings.preflightProviderOverrides = profileConfigOverrides({
          model_providers: providers,
        });
      }
    }
  }
  if (
    settings.nativeProfile === undefined &&
    isRecord(legacyProviders) &&
    Object.keys(legacyProviders).length > 0
  ) {
    throw new DeepScanNonRetryableError(
      "This Deep Scan provider snapshot needs private native profile support. Update the SDK and bundled plugin together.",
    );
  }
  const security = config.codex_security;
  if (isRecord(security) && typeof security.cyber_access_program === "string") {
    settings.cyberAccessProgram =
      security.cyber_access_program as CyberAccessProgram;
  }

  // Profiles are resolved above; providers stay in their private native file.
  // Workers register their own tools and verified read-only permission profile.
  for (const key of [
    "profile",
    "profiles",
    "projects",
    "model_providers",
    "codex_security",
    "mcp_servers",
    "plugins",
    "marketplaces",
    "permissions",
    "sandbox_mode",
    "sandbox_workspace_write",
    "approvals_reviewer",
  ]) {
    delete settings.config[key];
  }
  const parentScanDirectory = environmentVariable(
    environment,
    "CODEX_SECURITY_SCAN_DIR",
  );
  if (parentScanDirectory) {
    for (const key of [
      "model_instructions_file",
      "model_catalog_json",
      "experimental_compact_prompt_file",
    ]) {
      const value = settings.config[key];
      if (
        typeof value === "string" &&
        value.length > 0 &&
        !isAbsolute(value) &&
        !value.startsWith("~")
      ) {
        settings.config[key] = resolve(parentScanDirectory, value);
      }
    }
  }
  return settings;
}
