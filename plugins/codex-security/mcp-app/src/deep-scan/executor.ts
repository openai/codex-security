import {
  outsideExecutableRoots,
  workerConfigSourcePaths,
  workerExecutableRoots,
} from "./executable-roots.js";
import {
  inventoryToolPath,
  needsScriptPath,
} from "../helpers/inventory-git.js";
import { createHash, randomUUID } from "node:crypto";
import {
  type BigIntStats,
  createReadStream,
  existsSync,
  promises as fs,
  readdirSync,
  statSync,
} from "node:fs";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import {
  delimiter,
  dirname,
  isAbsolute,
  join,
  parse,
  resolve,
  sep,
  win32,
} from "node:path";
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
import {
  configuredExecutableValue,
  executablePathForSpawn,
  isExecutableFile,
} from "../executable-path.js";
import {
  modelFileSettings,
  modelFilePath,
  readModelFileInputs,
  validateModelFileInputs,
  workerConfigDocuments,
  workerModelInputConfig,
  type ModelFileInputs,
} from "./model-file-inputs.js";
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

export interface CodexSdkWorkerModelSettings {
  model?: string;
  reasoningEffort?: string;
  serviceTier?: string;
  deepScanConfig?: DeepScanConfig;
  configSourcePaths?: readonly string[];
  modelFileInputs?: ModelFileInputs;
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

interface BoundCodexExecutable {
  readonly path: string;
  readonly identity: BigIntStats;
  readonly sha256?: string;
}

interface CodexSdkWorkerRuntimeSettings {
  sourcePaths?: string[];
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
  // Each live coordinator keeps the executable selected for its first worker.
  private codexExecutable?: {
    signal: AbortSignal;
    promise: Promise<BoundCodexExecutable>;
  };
  private readonly executableRoots = new Set<string>();
  private parentTurn?: ReturnType<typeof readDeepScanParentTurn>;
  private watchRefusal = false;
  readParentRefusal?: () => Promise<string | undefined>;
  private pluginVersion?: Promise<string | undefined>;

  constructor(
    private readonly modelSettings: CodexSdkWorkerModelSettings = {},
  ) {}

  async validateModelFileInputs(signal: AbortSignal): Promise<void> {
    const saved = this.modelSettings.modelFileInputs;
    if (!saved) return;
    const environment = await snapshotWorkerEnvironment();
    const runtime = await this.getRuntimeSettings(environment);
    const config = await workerModelInputConfig(environment, runtime, signal);
    await validateModelFileInputs(saved, config, signal);
  }

  private getRuntimeSettings(environment: Record<string, string>) {
    return (this.runtimeSettings ??= workerRuntimeSettings(environment).catch(
      (error: unknown) => {
        this.runtimeSettings = undefined;
        throw error;
      },
    ));
  }

  watchParentTurn(threadId: string): void {
    this.watchRefusal = this.modelSettings.parentTurn?.threadId === threadId;
  }

  private async workerEnvironment(parentSandbox: DeepWorkerParentSandbox) {
    const childEnv = await snapshotWorkerEnvironment();
    // Snapshot the SDK's per-scan config once for this coordinator, including resumes.
    const runtimeSettings = await this.getRuntimeSettings(childEnv);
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
    const originalCwd = process.cwd();
    const executable = await this.getCodexExecutable(
      childEnv,
      originalCwd,
      signal,
      runtimeSettings,
    );
    await verifyBoundCodexExecutable(executable, signal);
    const toolPath = this.prepareScriptPath(
      childEnv,
      originalCwd,
      executable.path,
    );
    try {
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
    } finally {
      toolPath?.cleanup();
    }
  }

  private prepareScriptPath(
    childEnv: Record<string, string>,
    originalCwd: string,
    executable: string,
  ) {
    if (!this.executableRoots.size || !needsScriptPath(executable)) return;
    const toolPath = inventoryToolPath(
      childEnv.PATH ?? "/usr/bin:/bin",
      originalCwd,
      [...this.executableRoots],
      "campaign",
    );
    if (!toolPath.allows(executable)) {
      toolPath.cleanup();
      throw protectedExecutableError();
    }
    // Preflight and execution share this path, including the launcher's interpreter.
    childEnv.PATH = toolPath.path;
    return toolPath;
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

  private async getCodexExecutable(
    environment: NodeJS.ProcessEnv,
    cwd: string,
    signal: AbortSignal,
    runtime: CodexSdkWorkerRuntimeSettings,
  ): Promise<BoundCodexExecutable> {
    signal.throwIfAborted();
    const refresh = async () => {
      const { artifactContext, configSourcePaths, modelFileInputs } =
        this.modelSettings;
      const sources = [
        ...(artifactContext ? [artifactContext.repoRoot] : []),
        ...(configSourcePaths ?? []),
        ...(runtime.sourcePaths ?? []),
        ...Object.values(modelFileInputs ?? {}).flatMap((input) =>
          input?.path ? [input.path] : [],
        ),
        ...workerConfigSourcePaths(runtime.config, cwd),
      ];
      for await (const document of workerConfigDocuments(
        environment,
        runtime.nativeProfile,
        signal,
      )) {
        sources.push(
          document.path,
          document.physical,
          ...workerConfigSourcePaths(document.config, document.home),
        );
        // A selected profile can add nested inputs alongside the base settings.
        const profile = selectedInlineProfile(document.config);
        if (profile)
          sources.push(...workerConfigSourcePaths(profile, document.home));
      }
      // Retain original boundaries and include sources the native worker will read this turn.
      for (const root of await workerExecutableRoots(sources))
        this.executableRoots.add(root);
    };
    const refreshed = refresh();
    const bind = async () => {
      await refreshed;
      return bindCodexExecutable(environment, cwd, signal, [
        ...this.executableRoots,
      ]);
    };
    while (true) {
      signal.throwIfAborted();
      let binding = this.codexExecutable;
      if (!binding) {
        binding = {
          signal,
          promise: bind().catch((error) => {
            // An unsuccessful snapshot has not pinned an executable yet.
            if (this.codexExecutable === binding)
              this.codexExecutable = undefined;
            throw error;
          }),
        };
        this.codexExecutable = binding;
      }
      const aborted = Promise.withResolvers<never>();
      const onAbort = () => aborted.reject(signal.reason);
      signal.addEventListener("abort", onAbort, { once: true });
      if (signal.aborted) onAbort();
      try {
        const [executable] = await Promise.race([
          Promise.all([binding.promise, refreshed]),
          aborted.promise,
        ]);
        signal.throwIfAborted();
        if (!outsideExecutableRoots([...this.executableRoots])(executable.path))
          throw protectedExecutableError();
        return executable;
      } catch (error) {
        signal.throwIfAborted();
        // Another worker's cancellation does not cancel this caller's first lookup.
        if (!binding.signal.aborted || this.codexExecutable === binding)
          throw error;
      } finally {
        signal.removeEventListener("abort", onAbort);
      }
    }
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
    let toolPath: ReturnType<typeof inventoryToolPath> | undefined;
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
        process.platform,
      )?.trim();
      const codexApiKey = environmentVariable(
        childEnv,
        "CODEX_API_KEY",
        process.platform,
      )?.trim();
      const executable = await this.getCodexExecutable(
        childEnv,
        originalCwd,
        request.signal,
        runtimeSettings,
      );
      await verifyBoundCodexExecutable(executable, request.signal);
      toolPath = this.prepareScriptPath(childEnv, originalCwd, executable.path);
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
      toolPath?.cleanup();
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
  if (
    item.type === "mcp_tool_call" &&
    isRecord(item.error) &&
    typeof item.error.message === "string" &&
    isCodeModeFrameError(item.error.message)
  ) {
    appendUniqueDiagnostic(diagnostics, {
      code: "artifact_tool_failed",
      message: item.error.message,
    });
  }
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
  if (
    item.type === "mcp_tool_call" &&
    (item.server === "cs_artifacts" ||
      item.server === "codex_security_artifacts") &&
    typeof item.tool === "string"
  ) {
    const messages = [
      ...(isRecord(item.error) ? [item.error.message] : []),
      ...(isRecord(item.result) && Array.isArray(item.result.content)
        ? item.result.content.flatMap((content) =>
            isRecord(content) && content.type === "text" ? [content.text] : [],
          )
        : []),
    ].filter(
      (message): message is string =>
        typeof message === "string" && message.length > 0,
    );
    const reason = isRecord(item.result)
      ? "returned an error"
      : isRecord(item.error)
        ? "transport failed"
        : "failed";
    for (const message of messages.length > 0
      ? messages
      : [`Codex worker artifact tool ${item.tool} ${reason}.`]) {
      appendUniqueDiagnostic(diagnostics, {
        code: "artifact_tool_failed",
        message,
      });
    }
  }
}

function isCodeModeFrameError(message: string): boolean {
  return (
    /^code-mode delegate response exceeds the IPC frame limit: code-mode IPC frame length [0-9]+ exceeds [0-9]+ bytes$/u.exec(
      message,
    )?.[0] === message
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

function protectedExecutableError() {
  return new DeepScanNonRetryableError(
    "The selected Codex executable is inside a protected scan or configuration checkout.",
  );
}

async function bindCodexExecutable(
  env: NodeJS.ProcessEnv,
  originalCwd: string,
  signal?: AbortSignal,
  roots: readonly string[] = [],
): Promise<BoundCodexExecutable> {
  signal?.throwIfAborted();
  const allow = outsideExecutableRoots(roots);
  const path = resolveCodexPath(
    env,
    process.platform,
    process.arch,
    originalCwd,
    allow,
  );
  if (!allow(path) || !allow(await fs.realpath(path)))
    throw protectedExecutableError();
  const identity = await codexExecutableIdentity(path);
  signal?.throwIfAborted();
  if (process.platform !== "win32") return { path, identity };
  const sha256 = await codexExecutableDigest(path, signal);
  const after = await codexExecutableIdentity(path);
  signal?.throwIfAborted();
  if (
    !sameCodexExecutableFile(after, identity) ||
    after.ctimeNs !== identity.ctimeNs
  )
    throw codexExecutableChangedError(path);
  return { path, identity, sha256 };
}

async function verifyBoundCodexExecutable(
  executable: BoundCodexExecutable,
  signal?: AbortSignal,
): Promise<void> {
  signal?.throwIfAborted();
  let identity: BigIntStats;
  try {
    identity = await codexExecutableIdentity(executable.path);
    signal?.throwIfAborted();
  } catch (error) {
    signal?.throwIfAborted();
    throw codexExecutableChangedError(executable.path, error);
  }
  if (!sameCodexExecutableFile(identity, executable.identity)) {
    throw codexExecutableChangedError(executable.path);
  }
  if (identity.ctimeNs !== executable.identity.ctimeNs) {
    if (process.platform === "win32" && executable.sha256 !== undefined) {
      // Windows can advance change time on first execution without changing bytes.
      try {
        while (true) {
          signal?.throwIfAborted();
          const sha256 = await codexExecutableDigest(executable.path, signal);
          const after = await codexExecutableIdentity(executable.path);
          signal?.throwIfAborted();
          if (
            !sameCodexExecutableFile(after, executable.identity) ||
            sha256 !== executable.sha256
          )
            break;
          if (after.ctimeNs === identity.ctimeNs) return;
          // Confirm a stable content snapshot if change time advanced during the read.
          identity = after;
        }
      } catch (error) {
        signal?.throwIfAborted();
        throw codexExecutableChangedError(executable.path, error);
      }
    }
    throw codexExecutableChangedError(executable.path);
  }
}

async function codexExecutableDigest(
  path: string,
  signal?: AbortSignal,
): Promise<string> {
  signal?.throwIfAborted();
  const digest = createHash("sha256");
  try {
    for await (const bytes of createReadStream(path, { signal })) {
      signal?.throwIfAborted();
      digest.update(bytes);
    }
  } catch (error) {
    signal?.throwIfAborted();
    throw error;
  }
  signal?.throwIfAborted();
  return digest.digest("hex");
}

function sameCodexExecutableFile(
  actual: BigIntStats,
  expected: BigIntStats,
): boolean {
  return (
    actual.dev === expected.dev &&
    actual.ino === expected.ino &&
    actual.size === expected.size &&
    actual.mtimeNs === expected.mtimeNs
  );
}

async function codexExecutableIdentity(path: string): Promise<BigIntStats> {
  const metadata = await fs.stat(path, { bigint: true });
  if (!metadata.isFile() || metadata.size === 0n) {
    throw new Error("Codex executable is not a non-empty file.");
  }
  return metadata;
}

function codexExecutableChangedError(path: string, cause?: unknown): Error {
  return new DeepScanNonRetryableError(
    "Deep Scan cannot start this worker because the Codex executable " +
      `"${path}" changed after this Deep Scan started or is no longer available. ` +
      "This usually means Codex updated while the scan was running. Retry after the update " +
      "finishes; completed work remains in the retained partial scan.",
    { cause },
  );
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

function selectedInlineProfile(config: Record<string, unknown>) {
  const { profile, profiles } = config;
  const selected =
    typeof profile === "string" && isRecord(profiles)
      ? profiles[profile]
      : undefined;
  return isRecord(selected) ? selected : undefined;
}

export async function workerRuntimeSettings(
  environment: Record<string, string>,
): Promise<CodexSdkWorkerRuntimeSettings> {
  const configPath = environmentVariable(
    environment,
    "CODEX_SECURITY_CONFIG_PATH",
    process.platform,
  );
  if (!configPath) return { config: {} };
  const sourcePaths: string[] = [];
  async function readSnapshot(path: string) {
    const physical = await fs.realpath(path);
    sourcePaths.push(
      isAbsolute(path) ? path : `${process.cwd()}${sep}${path}`,
      physical,
    );
    return parseToml(await fs.readFile(physical, "utf8"));
  }
  const config = await readSnapshot(configPath);
  const profile = selectedInlineProfile(config);
  const selected: Record<string, unknown> = {
    ...config,
    ...profile,
  };
  for (const key of [
    "analytics",
    "otel",
    "responses_api_metadata",
    "features",
  ]) {
    if (isRecord(config[key]) && profile && isRecord(profile[key])) {
      selected[key] = mergeConfigTables(config[key], profile[key]);
    }
  }
  const settings: CodexSdkWorkerRuntimeSettings = {
    config: selected,
    sourcePaths,
  };
  const workerConfigPath = environmentVariable(
    environment,
    "CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH",
    process.platform,
  );
  const snapshot = workerConfigPath
    ? (await readSnapshot(workerConfigPath)).worker_runtime
    : undefined;
  const {
    environment: workerEnvironment,
    native_profile: nativeProfile,
    model_providers: legacyProviders,
    ...workerConfig
  } = isRecord(snapshot) ? snapshot : {};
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
      environmentVariable(environment, "CODEX_HOME", process.platform) ||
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
      const providerId = workerConfig.model_provider ?? selected.model_provider;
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
          environmentVariable(
            settings.environment ?? {},
            provider.env_key,
            process.platform,
          ) !== undefined;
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
  settings.config = {
    ...selected,
    ...workerConfig,
    features: {
      ...(isRecord(selected.features) ? selected.features : {}),
      ...(isRecord(workerConfig.features) ? workerConfig.features : {}),
    },
  };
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
    process.platform,
  );
  for (const key of modelFileSettings) {
    const value = settings.config[key];
    if (typeof value === "string" && value.length > 0)
      settings.config[key] = modelFilePath(
        value,
        parentScanDirectory ?? dirname(configPath),
      );
  }
  return settings;
}

export async function currentModelFileInputs(): Promise<ModelFileInputs> {
  const environment = await snapshotWorkerEnvironment();
  const runtime = await workerRuntimeSettings(environment);
  return readModelFileInputs(
    await workerModelInputConfig(environment, runtime),
  );
}

async function snapshotWorkerEnvironment(): Promise<Record<string, string>> {
  const environment = Object.fromEntries(
    Object.entries(process.env).filter(
      (entry): entry is [string, string] => entry[1] !== undefined,
    ),
  ) as Record<string, string>;
  if (process.platform === "win32") {
    // process.env is case-insensitive on Windows; a plain object is not.
    // Keep its selected values while giving the child one spelling per key.
    for (const name of [
      "CODEX_CLI_PATH",
      "CODEX_HOME",
      "CODEX_MANAGED_PACKAGE_ROOT",
      "LOCALAPPDATA",
    ]) {
      const value = process.env[name];
      for (const key of Object.keys(environment)) {
        if (key.toUpperCase() === name) delete environment[key];
      }
      if (value !== undefined) environment[name] = value;
    }
  }
  const codexHome = environment.CODEX_HOME;
  if (
    codexHome !== undefined &&
    codexHome.length > 0 &&
    (!isAbsolute(codexHome) || isNativeWindowsRootRelativePath(codexHome))
  ) {
    // Keep the original home and credentials; only make the same path stable
    // after the worker switches cwd. Never create, copy, or mutate a home.
    // This runs before a worker cwd is passed to either child. realpath must
    // receive the original spelling; lexical resolve() would change
    // symlink/.. meaning.
    environment.CODEX_HOME = await fs.realpath(codexHome);
  }
  return environment;
}

export function resolveCodexPath(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  architecture: NodeJS.Architecture = process.arch,
  originalCwd: string = process.cwd(),
  allow: (path: string) => boolean = () => true,
): string {
  const searchPath = searchPathForPlatform(env, platform);
  const configured = configuredExecutableValue(
    environmentVariable(env, "CODEX_CLI_PATH", platform),
    platform,
    (value) =>
      isExecutableFile(absoluteCodexPath(value, platform, originalCwd)),
  );
  if (configured && (platform !== "win32" || !isWindowsAppsPath(configured))) {
    if (isBareCommandName(configured)) {
      const executableName =
        platform === "win32" && !configured.toLowerCase().endsWith(".exe")
          ? `${configured}.exe`
          : configured;
      const fromSearchPath =
        platform === "win32"
          ? configured === "codex" || configured === "codex.exe"
            ? resolveWindowsCodexFromSearchPath(
                searchPath,
                architecture,
                originalCwd,
                allow,
              )
            : resolveWindowsDirectFromSearchPath(
                searchPath,
                executableName,
                originalCwd,
                allow,
              )
          : resolveFromSearchPath(
              searchPath,
              executableName,
              originalCwd,
              allow,
            );
      if (fromSearchPath) return fromSearchPath;
    }
    const configuredPath = absoluteCodexPath(configured, platform, originalCwd);
    if (platform === "win32") {
      // Match Node's spawn lookup before binding the actual file's identity.
      const suffixBase = configuredPath.endsWith(".")
        ? configuredPath
        : `${configuredPath}.`;
      const hasExtension = /\.[^.]+$/u.test(win32.basename(configuredPath));
      const candidates = [
        ...(hasExtension ? [configuredPath] : []),
        `${suffixBase}com`,
        `${suffixBase}exe`,
      ];
      return candidates.find(isExecutableFile) ?? configuredPath;
    }
    return configuredPath;
  }

  if (platform !== "win32") {
    return (
      resolveFromSearchPath(searchPath, "codex", originalCwd, allow) ??
      resolve(originalCwd, "codex")
    );
  }

  const managedPackageRoot = environmentVariable(
    env,
    "CODEX_MANAGED_PACKAGE_ROOT",
    platform,
  )?.trim();
  if (managedPackageRoot) {
    const managedBinary = resolveWindowsPackageBinary(
      absoluteCodexPath(managedPackageRoot, platform, originalCwd),
      architecture,
    );
    if (
      managedBinary &&
      !isWindowsAppsPath(managedBinary) &&
      allow(managedBinary)
    )
      return managedBinary;
  }

  const pathBinary = resolveWindowsCodexFromSearchPath(
    searchPath,
    architecture,
    originalCwd,
    allow,
  );
  if (pathBinary) return pathBinary;

  const localAppData = environmentVariable(
    env,
    "LOCALAPPDATA",
    platform,
  )?.trim();
  return (
    resolveWindowsCachedBinary(
      localAppData
        ? absoluteCodexPath(localAppData, platform, originalCwd)
        : undefined,
      allow,
    ) ?? resolve(originalCwd, "codex.exe")
  );
}

function searchPathForPlatform(
  env: NodeJS.ProcessEnv,
  platform: NodeJS.Platform,
): string | undefined {
  if (platform !== "win32") return env.PATH?.trim() ? env.PATH : undefined;
  return Object.entries(env).find(
    ([name, value]) => name.toLowerCase() === "path" && value?.trim(),
  )?.[1];
}

function environmentVariable(
  env: NodeJS.ProcessEnv,
  name: string,
  platform: NodeJS.Platform,
): string | undefined {
  const value = env[name];
  if (value !== undefined || platform !== "win32") return value;
  return Object.entries(env).find(([key]) => key.toUpperCase() === name)?.[1];
}

function isBareCommandName(value: string): boolean {
  return (
    !value.includes("/") && !value.includes("\\") && !/^[A-Za-z]:/.test(value)
  );
}

function resolveFromSearchPath(
  searchPath: string | undefined,
  executableName: string,
  originalCwd: string,
  allow: (path: string) => boolean,
): string | undefined {
  for (const directory of searchPath?.split(delimiter) ?? []) {
    const candidate = `${absoluteCodexPath(directory, process.platform, originalCwd)}${sep}${executableName}`;
    if (isExecutableFile(candidate) && allow(candidate)) return candidate;
  }
  return undefined;
}

function resolveWindowsDirectFromSearchPath(
  searchPath: string | undefined,
  executableName: string,
  originalCwd: string,
  allow: (path: string) => boolean,
): string | undefined {
  for (const directory of searchPath?.split(delimiter) ?? []) {
    const candidate = join(resolve(originalCwd, directory), executableName);
    if (
      !isWindowsAppsPath(candidate) &&
      existsSync(candidate) &&
      allow(candidate)
    )
      return candidate;
  }
  return undefined;
}

function resolveWindowsCodexFromSearchPath(
  searchPath: string | undefined,
  architecture: NodeJS.Architecture,
  originalCwd: string,
  allow: (path: string) => boolean,
): string | undefined {
  for (const directory of searchPath?.split(delimiter) ?? []) {
    const absoluteDirectory = resolve(originalCwd, directory);
    const directBinary = join(absoluteDirectory, "codex.exe");
    if (
      !isWindowsAppsPath(directBinary) &&
      existsSync(directBinary) &&
      allow(directBinary)
    )
      return directBinary;

    const packageRoot = join(
      absoluteDirectory,
      "node_modules",
      "@openai",
      "codex",
    );
    const nativeBinary = resolveWindowsPackageBinary(packageRoot, architecture);
    if (nativeBinary && !isWindowsAppsPath(nativeBinary) && allow(nativeBinary))
      return nativeBinary;
  }
  return undefined;
}

function isWindowsAppsPath(candidate: string): boolean {
  return /(?:^|[\\/])windowsapps(?:[\\/]|$)/iu.test(candidate);
}

function resolveWindowsCachedBinary(
  localAppData: string | undefined,
  allow: (path: string) => boolean,
): string | undefined {
  const root = localAppData?.trim();
  if (!root) return undefined;

  const cacheRoot = join(root, "OpenAI", "Codex", "bin");
  let selected: { path: string; modifiedAt: number } | undefined;
  try {
    for (const entry of readdirSync(cacheRoot, { withFileTypes: true })) {
      if (!entry.isDirectory() || !/^[a-f0-9]{8,128}$/iu.test(entry.name))
        continue;
      const candidate = join(cacheRoot, entry.name, "codex.exe");
      let metadata: ReturnType<typeof statSync>;
      try {
        metadata = statSync(candidate);
      } catch {
        continue;
      }
      if (
        !allow(candidate) ||
        !metadata.isFile() ||
        metadata.size === 0 ||
        isWindowsAppsPath(candidate)
      )
        continue;
      if (
        !selected ||
        metadata.mtimeMs > selected.modifiedAt ||
        (metadata.mtimeMs === selected.modifiedAt && candidate > selected.path)
      ) {
        selected = { path: candidate, modifiedAt: metadata.mtimeMs };
      }
    }
  } catch {
    return undefined;
  }
  return selected?.path;
}

function absoluteCodexPath(
  value: string,
  platform: NodeJS.Platform,
  originalCwd: string,
): string {
  if (platform === "win32" && isNativeWindowsRootRelativePath(value)) {
    // A rooted Windows path still depends on the original drive.
    return win32.resolve(originalCwd, value);
  }
  if (isAbsolute(value) || (platform === "win32" && win32.isAbsolute(value))) {
    return value;
  }
  return platform === "win32"
    ? resolve(originalCwd, value)
    : `${originalCwd}${sep}${value}`;
}

function isNativeWindowsRootRelativePath(value: string): boolean {
  if (process.platform !== "win32") return false;
  const root = win32.parse(value).root;
  return root === "\\" || root === "/";
}

function resolveWindowsPackageBinary(
  packageRoot: string,
  architecture: NodeJS.Architecture,
): string | undefined {
  const packageJson = join(packageRoot, "package.json");
  if (!existsSync(packageJson)) return undefined;

  const targetTriple =
    architecture === "arm64"
      ? "aarch64-pc-windows-msvc"
      : architecture === "x64"
        ? "x86_64-pc-windows-msvc"
        : undefined;
  if (!targetTriple) return undefined;

  try {
    const platformPackageJson = createRequire(packageJson).resolve(
      `@openai/codex-win32-${architecture}/package.json`,
    );
    const nativeBinary = join(
      dirname(platformPackageJson),
      "vendor",
      targetTriple,
      "bin",
      "codex.exe",
    );
    return existsSync(nativeBinary) ? nativeBinary : undefined;
  } catch {
    return undefined;
  }
}
