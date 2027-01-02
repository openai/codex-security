import { hash } from "node:crypto";
import { cp, mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, relative, resolve, sep } from "node:path";
import {
  z,
  type CyberAccessProgram,
  type ThreadEvent,
  type ThreadOptions,
  type TurnCompletedEvent,
  type TurnOptions,
} from "../../sdk/typescript/scripts/eval-sdk.mjs";
import { createFixture, writeFixture } from "./fixtures.mts";
import { gradeResult } from "./grade.mts";
import {
  DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID,
  bundledCodexSdkEnvironment,
  deepScanPermissionProfileFallbackError,
  environmentEntry,
  executablePathForSpawn,
  inlineToml,
  preflightDeepScanWorkerPermissionProfile,
} from "./runtime.mts";

export type PreparedEval = Awaited<ReturnType<typeof prepareEval>>;
export interface EvalSettings {
  codexPathOverride: string;
  env: Record<string, string>;
  configOverrides: string[];
  apiKey?: string;
}
export interface StreamedEvalClient<K extends keyof TurnOptions = never> {
  startThread(settings: ThreadOptions): {
    runStreamed: (
      prompt: string,
      options: TurnOptions & Required<Pick<TurnOptions, "signal" | K>>,
    ) => Promise<{ events: AsyncIterable<ThreadEvent> }>;
  };
}
export type EvalCodex = StreamedEvalClient<"outputSchema">;

const pluginRoot = join(import.meta.dirname, "../../plugins/codex-security/");
const text = z.string();
const array = z.array;
const object = z.strictObject;
const summary = object({ summary: text });
const location = object({
  path: text,
  startLine: z.int(),
  endLine: z.int().nullable(),
  role: text,
});

// A compact projection of the production semantic draft, with no case labels.
export const semanticDraft = object({
  threatModel: object({
    summary: text,
    assets: array(text),
    trustBoundaries: array(text),
    attackerCapabilities: array(text),
    securityObjectives: array(text),
    assumptions: array(text),
  }),
  findings: array(
    object({
      ruleId: text,
      title: text,
      summary: text,
      taxonomy: object({ category: text, cwe: array(text) }),
      severity: object({
        level: z.enum(["critical", "high", "medium", "low"]),
        rationale: text,
      }),
      confidence: object({
        level: z.enum(["high", "medium", "low"]),
        rationale: text,
      }),
      locations: array(location),
      rootCause: summary,
      validation: object({ summary: text, limitations: array(text) }),
      attackPath: object({ dataflow: summary, reachability: summary }),
      codeEvidence: array(
        object({
          id: text,
          label: text,
          path: text,
          startLine: z.int(),
          code: text,
          explanation: text,
        }),
      ),
      remediation: text,
    }),
  ),
  reviewState: object({
    surfaces: array(
      object({
        label: text,
        disposition: z.enum([
          "reported",
          "no_issue_found",
          "rejected",
          "not_applicable",
          "needs_follow_up",
        ]),
        notes: text,
      }),
    ),
    explicitExclusions: array(object({ pattern: text, reason: text })),
    deferred: array(object({ reason: text, paths: array(text) })),
    openQuestions: array(text),
  }),
});

export const outputSchema = z.toJSONSchema(semanticDraft);
delete outputSchema.$schema;

export async function prepareEval(
  root: string,
  {
    corePromptPath = join(pluginRoot, "references/core-scan.md"),
    externalTokenScanner = false,
  } = {},
) {
  const repo = join(root, "repository");
  const runtime = join(root, "runtime");
  const fixture = createFixture(externalTokenScanner);
  await writeFixture(repo, fixture);
  const policyFiles = (
    await readdir(repo, { recursive: true, withFileTypes: true })
  )
    .filter((entry) => entry.isFile() && entry.name === "SECURITY.md")
    .map((entry) =>
      relative(repo, join(entry.parentPath, entry.name)).split(sep).join("/"),
    )
    .sort();
  await mkdir(join(runtime, "references"), { recursive: true });
  const core = await readFile(corePromptPath, "utf8");
  await writeFile(join(runtime, "references/core-scan.md"), core);
  const referenceSha256: Record<string, string> = {};
  const referenceDir = dirname(corePromptPath);
  const siblings = new Set(await readdir(referenceDir));
  const auditBriefs = [
    "baseline-auditor.md",
    "chain-findings.md",
    "focused-investigator.md",
    "validate-scan-findings.md",
  ].filter((name) => core.includes(name));
  for (const name of [
    ...auditBriefs,
    "default-severity-rubric.md",
    "threat-model.md",
    "finding-detail-fields.md",
    "final-report.md",
  ]) {
    const directory =
      auditBriefs.includes(name) && siblings.has(name)
        ? referenceDir
        : join(pluginRoot, "references");
    const contents = await readFile(join(directory, name));
    await writeFile(join(runtime, "references", name), contents);
    referenceSha256[name] = hash("sha256", contents);
  }
  for (const name of ["schemas", "examples/completed-scan"]) {
    await cp(join(pluginRoot, name), join(runtime, name), { recursive: true });
  }
  const prompt = [
    "Perform a static security review of the repository below.",
    `Repository and authorized scope: ${repo}, all current files.`,
    `Plugin reference directory: ${runtime}. Bare reference filenames are relative to ${join(runtime, "references")}.`,
    `For this generated read-only fixture, the caller handles policy discovery. It checked the root and every nested directory. Apply inherited policy using this complete list of repository-relative SECURITY.md files: ${JSON.stringify(policyFiles)}. The fixture has no plugin helper.`,
    "User security context: none. Supplied threat model: none. Knowledge base: none.",
    "Use default-severity-rubric.md to grade each finding.",
    "Subagent allowance: 0. Perform the core workflow sequentially, including its baseline audit and final validation.",
    "This caller has no scan tools. Return the final semantic result as JSON matching the provided output schema; do not write artifacts.",
    "Follow the production core workflow below. Inspect source with offline read-only tools; do not execute application code or contact services.",
    core,
  ].join("\n\n");
  return {
    repo,
    runtime,
    fixture,
    prompt,
    reportingPolicy: externalTokenScanner
      ? "external-token-scanner"
      : "default",
    promptSha256: hash("sha256", core),
    referenceSha256,
  };
}

export function threadSettings(
  prepared: Pick<PreparedEval, "repo" | "runtime">,
  model?: string,
): ThreadOptions {
  return {
    ...(model ? { model } : {}),
    workingDirectory: prepared.repo,
    additionalDirectories: [prepared.runtime],
    skipGitRepoCheck: true,
    approvalPolicy: "never",
    modelReasoningEffort: "xhigh",
    webSearchMode: "disabled",
    // Do not set sandboxMode: --sandbox overrides the restricted named profile.
  };
}

export function codexSettings(
  home: string,
  codexPath: string,
  environment = process.env,
): EvalSettings {
  // Keep unrelated service credentials out of the eval process entirely.
  const inherited = new Set([
    "PATH",
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "TMP",
    "TEMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "TZ",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CODEX_API_KEY",
    "OPENAI_API_KEY",
  ]);
  return {
    codexPathOverride: executablePathForSpawn(codexPath),
    env: bundledCodexSdkEnvironment(codexPath, {
      ...Object.fromEntries(
        Object.entries(environment).filter(
          ([name, value]) =>
            value !== undefined && inherited.has(name.toUpperCase()),
        ),
      ),
      CODEX_HOME: home,
      CODEX_SQLITE_HOME: home,
      CODEX_CLI_PATH: codexPath,
    }),
    // Raw TOML preserves literal filesystem keys that SDK object flattening loses.
    // Everything outside the source, references, and minimal runtime is unreadable.
    configOverrides: [
      `default_permissions=${inlineToml(DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID)}`,
      "allow_login_shell=false",
      'shell_environment_policy.inherit="core"',
      "shell_environment_policy.ignore_default_excludes=false",
      "features.memories=false",
      "features.apps=false",
      "features.plugins=false",
      "features.multi_agent=false",
      "features.shell_snapshot=false",
      'approval_policy="never"',
      'model_reasoning_effort="xhigh"',
      'web_search="disabled"',
      'windows.sandbox="elevated"',
      `permissions.${DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID}=${inlineToml(permissionProfile(home, codexPath))}`,
    ],
  };
}

export function skillEvalSettings(
  home: string,
  codexPath: string,
  environment = process.env,
) {
  // Keep the caller's ~/.agents/skills out of discovery as well as their Codex config.
  return codexSettings(home, codexPath, {
    ...environment,
    HOME: home,
    ...(process.platform === "win32" ? { USERPROFILE: home } : {}),
  });
}

function permissionProfile(home: string, codexPath: string) {
  return {
    filesystem: {
      ":minimal": "read",
      ":workspace_roots": "read",
      [dirname(dirname(codexPath))]: { ".": "read" },
      [resolve(home)]: { ".": "deny" },
    },
    network: { enabled: false },
  };
}

export async function preflightEval(
  prepared: Pick<PreparedEval, "repo">,
  settings: EvalSettings,
  signal: AbortSignal,
) {
  const openAiApiKey = environmentEntry(settings.env, "OPENAI_API_KEY")?.trim();
  const codexApiKey = environmentEntry(settings.env, "CODEX_API_KEY")?.trim();
  const { useOpenAiApiKey } = await preflightDeepScanWorkerPermissionProfile({
    codexPath: settings.codexPathOverride,
    cwd: prepared.repo,
    configOverrides: settings.configOverrides,
    env: settings.env,
    allowOpenAiApiKeyFallback: Boolean(openAiApiKey && !codexApiKey),
    expectedProfile: permissionProfile(
      settings.env.CODEX_HOME,
      settings.env.CODEX_CLI_PATH,
    ),
    signal,
  });
  return {
    ...settings,
    // Native exec reads CODEX_API_KEY; preserve native accounts before mapping the fallback.
    ...(useOpenAiApiKey ? { apiKey: openAiApiKey } : {}),
  };
}

export function abortOnProfileFallback(
  event: ThreadEvent,
  controller: AbortController,
) {
  const item = event.type === "item.completed" ? event.item : event;
  if (item.type !== "error") return;
  const error = deepScanPermissionProfileFallbackError(item.message);
  if (error) controller.abort(error);
  return error;
}

export async function runStructuredTurn(
  prepared: Pick<PreparedEval, "repo" | "runtime">,
  codex: EvalCodex,
  prompt: string,
  schema: unknown,
  {
    model,
    signal,
    cyberAccessProgram,
  }: {
    model?: string;
    signal?: AbortSignal;
    cyberAccessProgram?: CyberAccessProgram;
  } = {},
) {
  const thread = codex.startThread(threadSettings(prepared, model));
  const controller = new AbortController();
  const combinedSignal = signal
    ? AbortSignal.any([signal, controller.signal])
    : controller.signal;
  const { events } = await thread.runStreamed(prompt, {
    outputSchema: schema,
    signal: combinedSignal,
    ...(cyberAccessProgram && { cyberAccessProgram }),
  });
  let finalResponse = "";
  let completed: TurnCompletedEvent | undefined;
  let failure;
  let streamError;
  try {
    for await (const event of events) {
      failure ??= abortOnProfileFallback(event, controller);
      // Drain the aborted SDK stream so its child exits before state cleanup.
      if (failure) continue;
      if (
        event.type === "item.completed" &&
        event.item.type === "agent_message"
      ) {
        finalResponse = event.item.text;
      } else if (event.type === "turn.completed") {
        completed = event;
      } else if (event.type === "turn.failed") {
        failure = new Error(event.error.message);
      } else if (event.type === "error") {
        // Transport retries also emit errors. Retain the diagnostic if the turn never completes.
        streamError = new Error(event.message);
      }
    }
  } catch (error) {
    throw failure ?? error;
  }
  if (failure) throw failure;
  combinedSignal.throwIfAborted();
  if (!completed)
    throw streamError ?? new Error("Eval stream ended before turn.completed");
  if (!finalResponse) throw new Error("Eval turn completed without an answer");
  return { finalResponse, usage: completed.usage };
}

export function gradeAnswer(answer: unknown, fixture: PreparedEval["fixture"]) {
  const checked = semanticDraft.safeParse(answer);
  if (checked.success) return gradeResult(checked.data, fixture);
  return {
    ...gradeResult(undefined, fixture),
    errors: [checked.error.message],
  };
}

export async function runPreparedEval(
  prepared: PreparedEval,
  codex: EvalCodex,
  { model, signal }: { model?: string; signal?: AbortSignal } = {},
) {
  const { finalResponse, usage } = await runStructuredTurn(
    prepared,
    codex,
    prepared.prompt,
    outputSchema,
    { model, signal },
  );
  const semanticResult: unknown = JSON.parse(finalResponse);
  const report = {
    reportingPolicy: prepared.reportingPolicy,
    requestedModel: model ?? null,
    modelSelection: model
      ? "explicit"
      : "Codex default; SDK does not expose resolved model",
    promptSha256: prepared.promptSha256,
    referenceSha256: prepared.referenceSha256,
    ...gradeAnswer(semanticResult, prepared.fixture),
    usage,
  };
  return { report, semanticResult };
}
