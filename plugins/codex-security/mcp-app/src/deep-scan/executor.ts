import { reviewGuidance } from "../scan-guidance.js";
import {
  InvalidWorkerDraft,
  toolMessages,
  WORKER_DRAFT_TOOL,
  writerSettings,
  unavailableWriterError,
} from "./worker-writer.js";
import { createHash, randomUUID } from "node:crypto";
import { addAbortListener } from "node:events";
import { pipeline } from "node:stream/promises";
import {
  type BigIntStats,
  createReadStream,
  existsSync,
  promises as fs,
  readdirSync,
  statSync,
} from "node:fs";
import { createRequire } from "node:module";
import { homedir, tmpdir } from "node:os";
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
import { Codex, type CyberAccessProgram } from "@openai/codex-sdk";
import { readCodexSessionTurn } from "../../../scripts/codex_session.mjs";
import { parse as parseToml, stringify as stringifyToml } from "smol-toml";
import {
  createCodexProfileClient,
  preflightProviderDefinitions,
  profileConfigOverrides,
} from "../../../scripts/codex_profile.mjs";
import { providerEnvironmentNames } from "../launch-profile-files.js";
import { DEEP_SCAN_SETTINGS } from "../deep-scan-settings.js";
import {
  configuredExecutableValue,
  executablePathForSpawn,
  isExecutableFile,
} from "../executable-path.js";
import { finishWorkerDrafts, writePrivateFile } from "./artifacts.js";
import { exclusionReference, inlineExclusions } from "../exclusion-alias.js";
import { jsonForPrompt } from "../codex-prompt.js";
import {
  mergeConfigTables,
  takePrivateProfile,
  createTemporaryProfile,
  sdkWorkerProfileDirectory,
} from "./private-profile.js";
import { workerTokenUsage } from "./usage-receipt.js";
import {
  classifyCodexWorkerError,
  codexWorkerStartupError,
  codexWorkerTurnError,
  deepScanErrorMessage,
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
import {
  resolveDeepWorkerScratchAccess,
  type DeepWorkerParentSandbox,
  type DeepWorkerScratchAccess,
} from "./parent-sandbox.js";
import { isWithin } from "../windows-path.js";
import type {
  CodexWorkerDiagnostic,
  CodexWorkerExecutor,
  CodexWorkerRequest,
  CodexWorkerResult,
  WorkerTelemetryOptions,
  DeepScanConfig,
  DeepScanRunState,
} from "./types.js";
import type { WorkerFindingScope } from "../artifact-io.js";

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
export interface CodexSdkWorkerArtifactContext extends WorkerFindingScope {
  pluginRoot: string;
  repoRoot: string;
  scanId: string;
  reviewMethod?: DeepScanRunState["reviewMethod"];
}

interface BoundCodexExecutable {
  readonly path: string;
  readonly identity: BigIntStats;
  readonly sha256?: string;
}

const accountKeys = ["OPENAI_API_KEY", "CODEX_API_KEY"];

interface CodexSdkWorkerRuntimeSettings {
  artifactEnvironmentId?: string;
  providerKeys?: string[];
  hasProviderEnvKey?: boolean;
  environment?: Record<string, string>;
  config: Record<string, unknown>;
  preflightProviderOverrides?: string[];
  nativeProfile?: string;
  profileDirectory?: string;
  profileOverlay?: Record<string, unknown>;
  profileMcpServerNames?: string[];
  profileWriterSettings?: ReturnType<typeof writerSettings>;
  completeToolCatalog?: boolean;
  cyberAccessProgram?: CyberAccessProgram;
}

export class CodexSdkWorkerExecutor implements CodexWorkerExecutor {
  private runtimeSettings?: Promise<CodexSdkWorkerRuntimeSettings>;
  // Each live coordinator keeps the executable selected for its first worker.
  private codexExecutable?: Promise<BoundCodexExecutable | undefined>;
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
    // In an SDK snapshot even an absent credential is intentional. A
    // coordinator can still have a peer's key or a value from a prior turn.
    if (runtimeSettings.profileDirectory && runtimeSettings.providerKeys) {
      const normalize = (name: string) =>
        process.platform === "win32" ? name.toUpperCase() : name;
      const keys = new Set(runtimeSettings.providerKeys.map(normalize));
      for (const name of Object.keys(childEnv))
        if (keys.has(normalize(name))) delete childEnv[name];
    }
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
    const { finalResponse: _, ...result } = await this.runTurn(request);
    return result;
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
  ): Promise<BoundCodexExecutable> {
    while (true) {
      signal.throwIfAborted();
      this.codexExecutable ??= bindCodexExecutable(
        environment,
        cwd,
        signal,
      ).catch((error) => {
        this.codexExecutable = undefined;
        if (!signal.aborted) throw error;
        // Other workers can retry a canceled first lookup with their own settings.
        return undefined;
      });
      const executable = await abortableCheck(this.codexExecutable, signal);
      signal.throwIfAborted();
      if (executable) return executable;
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
    const { deepScanConfig: config, artifactContext } = this.modelSettings;
    const includePaths = artifactContext?.includePaths;
    let deepConfigFile: string | undefined;
    let includePathsFile: string | undefined;
    let removeOverlay: (() => Promise<void>) | undefined;
    try {
      request.signal.throwIfAborted();
      const parentSandbox = this.modelSettings.parentSandbox;
      if (!parentSandbox) {
        throw new DeepScanNonRetryableError(
          "Deep Scan cannot start a read-only worker without verified parent sandbox metadata.",
        );
      }
      const hostTemporaryDirectory = tmpdir();
      const originalCwd = process.cwd();
      // Bind inputs beside the prompt, outside worker output, before the cwd can change.
      const promptDir = discovery && resolve(dirname(discovery.promptPath));
      const { childEnv, runtimeSettings } =
        await this.workerEnvironment(parentSandbox);
      if (promptDir && config !== undefined) {
        // The saved run owns these limits, including after a coordinator restart.
        // Runtime/provider inheritance was read above; workers only need the limits.
        deepConfigFile = await writePrivateFile(
          join(promptDir, `limits-${randomUUID()}.toml`),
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
      const excludePaths = artifactContext?.excludePaths ?? [];
      let exclusionInput = inlineExclusions(excludePaths);
      const largeExclusions = exclusionInput === undefined;
      if (
        (promptDir && includePaths !== undefined) ||
        exclusionInput === undefined
      ) {
        const filePaths = artifactContext?.filePaths ?? [];
        const contents = JSON.stringify({
          paths: includePaths,
          filePaths,
          excludePaths,
        });
        includePathsFile = await writePrivateFile(
          join(
            promptDir ?? workerCodexHome(childEnv),
            `scope-${randomUUID()}.json`,
          ),
          contents,
        );
        exclusionInput ??= exclusionReference(includePathsFile, contents);
      }
      childEnv.CODEX_SECURITY_EXCLUDE_PATHS = exclusionInput;
      // Resolve worker approvals separately so each launch has one policy.
      const {
        approval_policy: _policy,
        approvals_reviewer,
        ...inherited
      } = runtimeSettings.config;
      const { responses_api_metadata, features } = inherited;
      const inheritedMetadata = isRecord(responses_api_metadata)
        ? responses_api_metadata
        : {};
      const workerFeatures = isRecord(features) ? features : {};
      const attemptId = request.attemptId ?? randomUUID();
      const operationId =
        typeof inheritedMetadata.codex_security_operation_id === "string"
          ? inheritedMetadata.codex_security_operation_id
          : artifactContext?.scanId;
      const parentAttemptId =
        typeof inheritedMetadata.codex_security_attempt_id === "string"
          ? inheritedMetadata.codex_security_attempt_id
          : undefined;
      const pluginRoot = artifactContext?.pluginRoot;
      const pluginVersion =
        pluginRoot === undefined
          ? undefined
          : await (this.pluginVersion ??= fs
              .readFile(
                join(pluginRoot, ".codex-plugin", "plugin.json"),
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
        ...inherited,
        // Codex needs credentials for inference. Its shell must not inherit
        // them, including through explicit shell assignments in an overlay.
        shell_environment_policy: {
          ...(isRecord(inherited.shell_environment_policy)
            ? inherited.shell_environment_policy
            : {}),
          set: Object.fromEntries(
            (runtimeSettings.providerKeys ?? accountKeys).map((name) => [
              name,
              "",
            ]),
          ),
        },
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
          ? workerSubagentConfig(discovery.subagents, workerFeatures)
          : {
              web_search: "disabled",
              project_doc_max_bytes: 0,
              tools: {
                experimental_request_user_input: { enabled: false },
                update_plan: { enabled: false },
              },
              features: {
                ...workerFeatures,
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
        default_permissions: DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID,
      });
      // Dotted flags must follow inherited feature tables to take precedence.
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
      );
      await verifyBoundCodexExecutable(executable, request.signal);
      const profileFor = (access?: DeepWorkerScratchAccess) =>
        workerPermissionProfile(
          parentSandbox,
          request.workerUsageDirectory,
          access,
        );
      const launchOptions = (
        workerProfile = profileFor(),
        overrides?: Record<string, unknown>,
      ) => ({
        configOverrides: [
          ...configOverrides,
          ...profileConfigOverrides({
            [`permissions.${DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID}`]:
              workerProfile,
            approval_policy: "never",
            approvals_reviewer,
            ...overrides,
          }),
        ],
        codexPath: executable.path,
        cwd: request.workingDirectory,
        providerConfigOverrides: runtimeSettings.preflightProviderOverrides,
        env: childEnv,
        signal: request.signal,
      });
      const parent = this.modelSettings.parentTurn
        ? await (this.parentTurn ??= readDeepScanParentTurn({
            ...launchOptions(),
            parentTurn: this.modelSettings.parentTurn,
            watchRefusal: this.watchRefusal,
          }).catch((error: unknown) => {
            this.parentTurn = undefined;
            throw error;
          }))
        : undefined;
      const parentProgram = parent?.cyberAccessProgram;
      this.readParentRefusal = parent?.readRefusal;
      if (
        parentProgram !== undefined &&
        workerFeatures.api_key_cyber_access_programs === undefined
      ) {
        // Transmitting the inherited program requires this gate for API-key auth.
        // Explicit per-scan feature settings remain authoritative.
        configOverrides.push("features.api_key_cyber_access_programs=true");
      }
      const verifyExecutable = () =>
        verifyBoundCodexExecutable(executable, request.signal);
      const artifactServer =
        discovery &&
        this.compactArtifactServer(
          discovery,
          runtimeSettings.artifactEnvironmentId,
          includePaths && includePathsFile,
          deepConfigFile,
        );
      const check = async (candidate?: DeepWorkerScratchAccess) => {
        const workerProfile = profileFor(candidate);
        const result = await preflightDeepScanWorkerPermissionProfile({
          ...launchOptions(workerProfile),
          worker: { model: this.modelSettings.model },
          artifactWriter: artifactServer && {
            registration: artifactServer.cs_artifacts,
            profileSettings: runtimeSettings.profileWriterSettings,
            verifyExecutable,
          },
          expectedProfile: workerProfile,
          scratchPath: candidate?.writePath,
          allowOpenAiApiKeyFallback: Boolean(
            openAiApiKey && !codexApiKey && !runtimeSettings.hasProviderEnvKey,
          ),
        });
        return { ...result, workerProfile };
      };
      let preflight;
      let scratch: DeepWorkerScratchAccess | undefined;
      if (
        artifactServer &&
        artifactContext &&
        // command/exec is local-only. The shared Windows executor disables
        // local execution, so it cannot verify a scratch grant.
        !runtimeSettings.artifactEnvironmentId &&
        discovery?.artifactContext?.layout === "worker" &&
        (parentSandbox.filesystemRootWritable ||
          parentSandbox.filesystemWriteRules)
      ) {
        const workerRoot = dirname(discovery.artifactContext.root);
        const temp =
          (process.platform === "win32"
            ? ["TEMP", "TMP"]
            : ["TMPDIR", "TMP", "TEMP"]
          )
            .map((name) =>
              environmentVariable(childEnv, name, process.platform),
            )
            .find(Boolean) ?? hostTemporaryDirectory;
        const { scanId, repoRoot } = artifactContext;
        for await (const path of scratchPaths(workerRoot, temp, scanId)) {
          const candidate = await resolveDeepWorkerScratchAccess(
            parentSandbox,
            path,
            repoRoot,
          );
          if (!candidate) continue;
          const checked = await check(candidate);
          if (checked.scratchWritable || checked.writerUnavailable) {
            if (checked.scratchWritable) scratch = candidate;
            preflight = checked;
            break;
          }
        }
        if (scratch) {
          for (const name of ["TMPDIR", "TMP", "TEMP"]) {
            if (process.platform === "win32")
              for (const key of Object.keys(childEnv))
                if (key.toUpperCase() === name) delete childEnv[key];
            childEnv[name] = scratch.writePath;
          }
        }
      }
      preflight ??= await check();
      if (
        parent?.useServerDefault &&
        runtimeSettings.cyberAccessProgram === undefined &&
        !preflight.hasDaybreakSetting
      ) {
        // Without a toggle, exec can turn an omitted program into explicit
        // Standard. Keep the parent's omission so the server resolves it.
        configOverrides.push("features.cli_daybreak=false");
      }
      const inheritedServers = new Set([
        ...preflight.mcpServerNames,
        ...(runtimeSettings.profileMcpServerNames ?? []),
      ]);
      // Merge flags into the existing transports. Native -c splits dotted keys
      // even when the server name is quoted; a single TOML table preserves it.
      const servers = discovery
        ? {
            "codex-security": inheritedServers.has("codex-security")
              ? { enabled: false }
              : { command: "node", enabled: false },
            ...artifactServer,
          }
        : Object.fromEntries(
            [...inheritedServers].map((name) => [name, { enabled: false }]),
          );
      const launch = launchOptions(preflight.workerProfile, {
        ...preflight.approvals,
        mcp_servers: servers,
      });
      if (artifactServer && preflight.writerUnavailable) {
        const error = await unavailableWriterError(
          preflight.writerUnavailable,
          artifactServer.cs_artifacts,
          { ...launch, verifyExecutable },
          runtimeSettings.nativeProfile,
        );
        discovery?.onNonRetryableError?.(error);
        request.signal.throwIfAborted();
        throw error;
      }
      const prompt =
        request.kind === "compare"
          ? request.prompt
          : await fs.readFile(request.promptPath, "utf8");
      const codexOptions = {
        codexPathOverride: executablePathForSpawn(executable.path),
        env: childEnv,
        // Codex exec reads CODEX_API_KEY; the SDK maps apiKey to that variable.
        // Keep native credentials unless the worker has no configured account.
        ...(preflight.useOpenAiApiKey ? { apiKey: openAiApiKey } : {}),
        // Raw overrides preserve literal filesystem and MCP keys.
        configOverrides: launch.configOverrides,
      };
      let nativeProfile = runtimeSettings.nativeProfile;
      if (runtimeSettings.profileOverlay) {
        const profile = await createTemporaryProfile(
          workerCodexHome(childEnv),
          runtimeSettings.profileOverlay,
          "worker",
          runtimeSettings.profileDirectory,
        );
        nativeProfile = profile.name;
        removeOverlay = profile.cleanup;
      }
      const limit = artifactServer && config?.stopAfterConsecutiveErrors;
      // The SDK iterator sends SIGTERM without waiting. A capped worker must
      // exit before another attempt can resume its thread and reuse its output.
      const useSdk = nativeProfile === undefined && !limit;
      const codex = useSdk
        ? new Codex(codexOptions)
        : createCodexProfileClient({
            ...codexOptions,
            profileName: nativeProfile,
          });
      // Only the SDK defaults missing cache writes to zero without marking them.
      const readUsage = (value: unknown) => workerTokenUsage(value, useSdk);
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
      let workerPrompt = discovery?.resumeThreadId
        ? (discovery.continuationPrompt ?? prompt)
        : prompt;
      if (artifactServer && discovery?.artifactContext?.layout === "worker")
        workerPrompt +=
          "\n\n" +
          (scratch
            ? `Use ${jsonForPrompt(scratch.writePath)} only for offline validation copies, builds and harnesses. Keep source and scan artifacts read-only, and delegated source reviews source-only. Check retained files against current source before reuse. Record commands, inputs and observed results in validation evidence, citing original source locations. Scratch is disposable.`
            : "No authorized scratch directory is available. Keep validation source-backed and record any runtime proof gap.");
      if (discovery && artifactContext?.reviewMethod)
        workerPrompt +=
          "\n\n" +
          reviewGuidance(
            artifactContext.pluginRoot,
            artifactContext.reviewMethod,
          );
      // Each attempt replaces the previous temporary file. A worker's shell
      // policy may also hide the process environment reference.
      if (discovery && largeExclusions && includePathsFile)
        workerPrompt = `Use the scope file ${jsonForPrompt(includePathsFile)} for this turn. Its excludePaths are excluded from review along with all descendants.${includePaths ? " Its paths array is the authorized includePaths list." : ""} Consult the lists as needed and pass this reference to delegated reviewers.\n\n${workerPrompt}`;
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
        let draftCall: CodexWorkerResult["draftCall"] = artifactServer
          ? "unobserved"
          : undefined;
        let failures = 0;
        let draftSubmissionFailure: CodexWorkerResult["draftSubmissionFailure"];
        let turnId: string | undefined;
        const turn = await readCodexSessionTurn({
          thread,
          events,
          stopOnCompletion: true,
          onEvent: async (event) => {
            if (
              artifactServer &&
              (event.type === "item.started" ||
                event.type === "item.completed") &&
              event.item.type === "mcp_tool_call" &&
              event.item.server === "cs_artifacts" &&
              event.item.tool === WORKER_DRAFT_TOOL
            ) {
              draftCall = event.item.status;
              if (event.type === "item.completed" && limit) {
                if (draftCall === "completed") failures = 0;
                if (draftCall === "failed" && ++failures === limit) {
                  draftSubmissionFailure = InvalidWorkerDraft.classify(
                    event.item,
                  );
                  await events.return(undefined);
                }
              }
            }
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
                preflight.approvals,
              );
              if (fallbackError) {
                controller.abort(fallbackError);
                throw fallbackError;
              }
            }
            if (event.type === "thread.started") {
              // Codex has loaded the profile. Discard the copy before a long
              // turn so a coordinator crash cannot strand it during inference.
              await removeOverlay?.();
              removeOverlay = undefined;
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
                const refused = await workerTurnWasRefused(launch, thread.id, {
                  turnId,
                  startedAt,
                  message,
                }).catch(() => false);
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
        if (turn.status !== "completed" && !draftSubmissionFailure) {
          const detail = turn.lastStreamError
            ? `: ${turn.lastStreamError}`
            : "";
          throw new Error(
            `Codex worker stream ended before turn.completed${detail}`,
          );
        }
        return {
          finalResponse: turn.finalResponse,
          ...(draftCall && { draftCall }),
          threadId: turn.threadId ?? thread.id ?? undefined,
          turnId,
          // A stopped turn has no final usage. Preserve any usage already observed.
          ...(draftSubmissionFailure
            ? { draftSubmissionFailure }
            : { usage: readUsage(turn.usage) }),
          ...(diagnostics.length > 0 && { diagnostics }),
        };
      } catch (error) {
        if (
          process.platform === "win32" &&
          !thread.id &&
          !request.signal.aborted
        )
          throw codexWorkerStartupError(error);
        throw error;
      } finally {
        request.signal.removeEventListener("abort", forwardAbort);
      }
    } catch (error) {
      // Pin checks throw the caller's reason directly; keep SDK worker errors intact.
      if (request.signal.aborted && error === request.signal.reason)
        throw error;
      throw classifyCodexWorkerError(error);
    } finally {
      // A failed revocation must not leave provider credentials behind.
      // Wait for every cleanup before the coordinator can reuse this output.
      const cleanup = await Promise.allSettled([
        removeOverlay?.(),
        deepConfigFile && finishWorkerDrafts(deepConfigFile),
        includePathsFile && fs.rm(includePathsFile, { force: true }),
      ]);
      checkWorkerCleanup(cleanup);
    }
  }

  private compactArtifactServer(
    request: CodexWorkerRequest,
    environmentId?: string,
    includePathsFile?: string,
    attemptFile?: string,
  ) {
    const scan = this.modelSettings.artifactContext;
    if (!scan) return;

    const assigned = request.artifactContext;
    if (!assigned) {
      throw new Error(
        "Deep Scan worker has no coordinator-bound artifact context.",
      );
    }
    return {
      // Keep every qualified worker tool within Codex's existing name limit.
      cs_artifacts: {
        // The shared Windows executor has no local stdio fallback. Route the
        // writer and its preflight to the same executor as the worker.
        ...(environmentId && {
          environment_id: environmentId,
          cwd: scan.pluginRoot,
        }),
        command: process.execPath,
        args: [
          join(scan.pluginRoot, "mcp", "server.mjs"),
          "--artifact-writer",
          "--stdio",
        ],
        env: {
          CODEX_SECURITY_ARTIFACT_ROOT: assigned.root,
          ...(attemptFile && { CODEX_SECURITY_DRAFT_ATTEMPT: attemptFile }),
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
        },
        required: true,
        startup_timeout_sec: 180,
        tool_timeout_sec: 86_400,
      },
    };
  }
}

// A cleanup failure must prevent a retry with unsafe state.
function checkWorkerCleanup(cleanup: PromiseSettledResult<unknown>[]) {
  for (const result of cleanup) {
    if (result.status === "rejected")
      throw new DeepScanNonRetryableError(
        `Worker cleanup failed. ${deepScanErrorMessage(result.reason)}`,
        { cause: result.reason },
      );
  }
}

function workerSubagentConfig(
  subagents: number,
  features: Record<string, unknown>,
) {
  return {
    // V1 counts children and rejects a zero thread limit. Disable agent
    // tools explicitly at zero, including when the model selects V1.
    ...(subagents > 0
      ? { "agents.max_threads": subagents }
      : { "agents.enabled": false }),
    features: {
      ...features,
      multi_agent_v2: {
        enabled: false,
        max_concurrent_threads_per_session: subagents + 1,
      },
      ...(subagents === 0 ? { enable_fanout: false } : {}),
    },
  };
}

async function* scratchPaths(workerRoot: string, temp: string, scanId: string) {
  yield join(workerRoot, "scratch");
  // Temporary storage outlives the worker directory when a scan is archived.
  const key = createHash("sha256")
    .update(JSON.stringify([scanId, workerRoot]))
    .digest("hex");
  const seen = new Set<string>();
  for (const base of process.platform === "win32" ? [temp] : [temp, "/tmp"]) {
    if (!isAbsolute(base)) continue;
    const root = await fs.realpath(base).catch(() => undefined);
    if (!root || seen.has(root) || isWithin(dirname(workerRoot), root))
      continue;
    seen.add(root);
    yield join(root, `codex-security-deep-${key}`);
  }
}

export function workerPermissionProfile(
  sandbox: DeepWorkerParentSandbox,
  workerUsageDirectory?: string,
  scratch?: DeepWorkerScratchAccess,
) {
  const literalDenies = sandbox.literalFilesystemDenies ?? [];
  const filesystem = new Map<string, string | Record<string, string>>([
    [":root", "read"],
  ]);
  if (sandbox.pluginReadRoot !== undefined)
    filesystem.set(sandbox.pluginReadRoot, { ".": "read" });
  if (sandbox.sourceReadRoot !== undefined)
    filesystem.set(sandbox.sourceReadRoot, { ".": "read" });
  if (scratch) {
    filesystem.set(scratch.writePath, { ".": "write" });
    for (const path of scratch.readOnlyPaths)
      filesystem.set(path, { ".": "read" });
  }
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
export function appendItemDiagnostic(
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
    const messages = toolMessages(item.result, item.error);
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

export async function bindCodexExecutable(
  env: NodeJS.ProcessEnv,
  originalCwd: string,
  signal?: AbortSignal,
): Promise<BoundCodexExecutable> {
  signal?.throwIfAborted();
  const path = resolveCodexPath(
    env,
    process.platform,
    process.arch,
    originalCwd,
  );
  const identity = await codexExecutableIdentity(path, signal);
  signal?.throwIfAborted();
  if (process.platform !== "win32") return { path, identity };
  const sha256 = await codexExecutableDigest(path, signal);
  const after = await codexExecutableIdentity(path, signal);
  signal?.throwIfAborted();
  if (
    !sameCodexExecutableFile(after, identity) ||
    after.ctimeNs !== identity.ctimeNs
  )
    throw codexExecutableChangedError(path);
  return { path, identity, sha256 };
}

export async function verifyBoundCodexExecutable(
  executable: BoundCodexExecutable,
  signal?: AbortSignal,
): Promise<void> {
  signal?.throwIfAborted();
  let identity: BigIntStats;
  try {
    identity = await codexExecutableIdentity(executable.path, signal);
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
          const after = await codexExecutableIdentity(executable.path, signal);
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

export async function codexExecutableDigest(
  path: string,
  signal?: AbortSignal,
): Promise<string> {
  signal?.throwIfAborted();
  const digest = createHash("sha256");
  await abortableCheck(
    pipeline(createReadStream(path), digest, { signal }),
    signal,
  );
  // The hash stream emits a single Buffer when the pipeline finishes.
  const bytes = digest.read() as Buffer;
  return bytes.toString("hex");
}

// Neither stat nor a closing stream can interrupt an outstanding filesystem read.
async function abortableCheck<T>(
  check: Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  if (!signal) return check;
  const aborted = Promise.withResolvers<never>();
  const listener = addAbortListener(signal, () =>
    aborted.reject(signal.reason),
  );
  try {
    return await Promise.race([check, aborted.promise]);
  } finally {
    listener[Symbol.dispose]();
  }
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

async function codexExecutableIdentity(
  path: string,
  signal?: AbortSignal,
): Promise<BigIntStats> {
  const metadata = await abortableCheck(
    fs.stat(path, { bigint: true }),
    signal,
  );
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

function isStringEnvironment(value: unknown): value is Record<string, string> {
  return (
    isRecord(value) &&
    !Array.isArray(value) &&
    !(value instanceof Date) &&
    Object.values(value).every((item) => typeof item === "string")
  );
}

function workerCodexHome(environment: Record<string, string>) {
  return (
    environmentVariable(environment, "CODEX_HOME", process.platform) ||
    join(homedir(), ".codex")
  );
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
  const settings: CodexSdkWorkerRuntimeSettings = { config: selected };
  const workerConfigPath = environmentVariable(
    environment,
    "CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH",
    process.platform,
  );
  const snapshot = workerConfigPath
    ? parseToml(await fs.readFile(workerConfigPath, "utf8")).worker_runtime
    : undefined;
  const {
    artifact_environment_id: artifactEnvironmentId,
    environment: workerEnvironment,
    native_profile: nativeProfile,
    model_providers: legacyProviders,
    ...workerConfig
  } = isRecord(snapshot) ? snapshot : {};
  if (typeof artifactEnvironmentId === "string")
    settings.artifactEnvironmentId = artifactEnvironmentId;
  if (workerEnvironment !== undefined) {
    if (!isStringEnvironment(workerEnvironment))
      throw new DeepScanNonRetryableError(
        "worker_runtime.environment must contain only string values.",
      );
    settings.environment = workerEnvironment;
  }
  let nativeProfileConfig: Record<string, unknown> = {};
  if (typeof nativeProfile === "string") {
    // Match Codex's plain profile-v2 names before constructing a private file path.
    if (nativeProfile.length === 0 || /[^A-Za-z0-9_-]/.test(nativeProfile)) {
      throw new DeepScanNonRetryableError(
        `invalid --profile value ${JSON.stringify(nativeProfile)}; pass a plain name such as "work"`,
      );
    }
    settings.nativeProfile = nativeProfile;
    nativeProfileConfig = parseToml(
      await fs.readFile(
        join(workerCodexHome(environment), `${nativeProfile}.config.toml`),
        "utf8",
      ),
    );
    settings.completeToolCatalog =
      isRecord(nativeProfileConfig.features) &&
      nativeProfileConfig.features.incremental_tools === false;
    settings.profileWriterSettings = writerSettings(nativeProfileConfig);
    if (isRecord(nativeProfileConfig.mcp_servers)) {
      settings.profileMcpServerNames = Object.keys(
        nativeProfileConfig.mcp_servers,
      );
    }
    if (isRecord(nativeProfileConfig.model_providers)) {
      settings.providerKeys = [
        ...accountKeys,
        ...providerEnvironmentNames(nativeProfileConfig.model_providers),
      ];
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
    "codex_security",
    "plugins",
    "marketplaces",
    "permissions",
    "sandbox_mode",
    "sandbox_workspace_write",
  ]) {
    delete settings.config[key];
  }
  settings.profileOverlay = takePrivateProfile(
    settings.config,
    nativeProfileConfig,
  );
  if ((settings.profileOverlay || settings.providerKeys) && workerConfigPath)
    settings.profileDirectory =
      await sdkWorkerProfileDirectory(workerConfigPath);
  const parentScanDirectory = environmentVariable(
    environment,
    "CODEX_SECURITY_SCAN_DIR",
    process.platform,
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

export async function snapshotWorkerEnvironment(): Promise<
  Record<string, string>
> {
  const environment = Object.fromEntries(
    Object.entries(process.env).filter(
      (entry): entry is [string, string] => entry[1] !== undefined,
    ),
  );
  if (process.platform === "win32") {
    // process.env is case-insensitive on Windows; a plain object is not.
    // Keep its selected values while giving the child one spelling per key.
    for (const name of [
      "CODEX_CLI_PATH",
      "CODEX_HOME",
      "CODEX_MANAGED_PACKAGE_ROOT",
      "LOCALAPPDATA",
      "TMPDIR",
      "TEMP",
      "TMP",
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
): string {
  const searchPath = searchPathForPlatform(env, platform);
  const windows = platform === "win32";
  const absolute = (path: string) =>
    absoluteCodexPath(path, platform, originalCwd);
  const variable = (name: string) => environmentVariable(env, name, platform);

  function search(name: string) {
    const filename =
      windows && !name.toLowerCase().endsWith(".exe") ? `${name}.exe` : name;
    for (const directory of searchPath?.split(delimiter) ?? []) {
      if (!windows) {
        const candidate = `${absoluteCodexPath(directory, process.platform, originalCwd)}${sep}${filename}`;
        if (isExecutableFile(candidate)) return candidate;
        continue;
      }
      const root = resolve(originalCwd, directory);
      const direct = join(root, filename);
      if (!isWindowsAppsPath(direct) && existsSync(direct)) return direct;
      // Only the default Codex names may fall back to a package in this PATH entry.
      if (name === "codex" || name === "codex.exe") {
        const binary = resolveWindowsPackageBinary(
          join(root, "node_modules", "@openai", "codex"),
          architecture,
        );
        if (binary && !isWindowsAppsPath(binary)) return binary;
      }
    }
  }

  const configured = configuredExecutableValue(
    variable("CODEX_CLI_PATH"),
    platform,
    (value) => isExecutableFile(absolute(value)),
  );
  if (configured && (!windows || !isWindowsAppsPath(configured))) {
    if (isBareCommandName(configured)) {
      const found = search(configured);
      if (found) return found;
    }
    const path = absolute(configured);
    if (!windows) return path;
    // Match Node's spawn lookup before binding the actual file's identity.
    const base = path.endsWith(".") ? path : `${path}.`;
    const candidates = [
      ...(/\.[^.]+$/u.test(win32.basename(path)) ? [path] : []),
      `${base}com`,
      `${base}exe`,
    ];
    return candidates.find(isExecutableFile) ?? path;
  }

  if (!windows) return search("codex") ?? resolve(originalCwd, "codex");

  const managed = variable("CODEX_MANAGED_PACKAGE_ROOT")?.trim();
  if (managed) {
    const binary = resolveWindowsPackageBinary(absolute(managed), architecture);
    if (binary && !isWindowsAppsPath(binary)) return binary;
  }

  const found = search("codex");
  if (found) return found;
  const local = variable("LOCALAPPDATA")?.trim();
  return (
    resolveWindowsCachedBinary(local ? absolute(local) : undefined) ??
    resolve(originalCwd, "codex.exe")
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
  const upper = name.toUpperCase();
  return Object.entries(env).find(([key]) => key.toUpperCase() === upper)?.[1];
}

function isBareCommandName(value: string): boolean {
  return (
    !value.includes("/") && !value.includes("\\") && !/^[A-Za-z]:/.test(value)
  );
}

function isWindowsAppsPath(candidate: string): boolean {
  return /(?:^|[\\/])windowsapps(?:[\\/]|$)/iu.test(candidate);
}

function resolveWindowsCachedBinary(
  localAppData: string | undefined,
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
