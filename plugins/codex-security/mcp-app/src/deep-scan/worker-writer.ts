import type { McpToolCallItem } from "@openai/codex-sdk";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { executablePathForSpawn } from "../executable-path.js";
import { asRecord as record, isRecord } from "../record.js";
import type { JsonObject as JsonRecord } from "../types.js";
import type { DraftSubmissionFailure } from "./types.js";
import { ConfirmedWriterUnavailableError } from "./errors.js";
import type { DeepScanPermissionProfilePreflightOptions } from "./permission-profile-preflight.js";

export const WORKER_DRAFT_TOOL = "record_codex_security_scan_draft";
// A failed MCP call can have an incomplete result.
export function toolMessages(result: unknown, error?: unknown): string[] {
  const messages = [record(error)?.message];
  const content = record(result)?.content;
  if (Array.isArray(content))
    for (const block of content)
      if (isRecord(block) && block.type === "text") messages.push(block.text);
  return messages.filter(
    (text): text is string => typeof text === "string" && text.length > 0,
  );
}

export class InvalidWorkerDraft extends Error {
  static readonly code = "invalid_worker_draft";

  static classify({ result, error }: McpToolCallItem): DraftSubmissionFailure {
    // MCP rejects schema errors before our handler can attach its error code.
    const source = result == null ? "Mcp error:" : "MCP error";
    const prefix = `${source} -32602: Input validation error: Invalid arguments for tool ${WORKER_DRAFT_TOOL}:`;
    return record(result?.structured_content)?.code === this.code ||
      toolMessages(result, result == null ? error : undefined).some((text) =>
        text.startsWith(prefix),
      )
      ? "rejected"
      : "transport";
  }
}

export type WriterUnavailable = "missing" | { detail: string };

// Extract only visibility settings. In particular, transport and provider
// credentials from a private native profile must stay off argv.
export function writerSettings(value: unknown): JsonRecord {
  const config = record(value) ?? {};
  const server = record(record(config.mcp_servers)?.cs_artifacts);
  const settings: JsonRecord = {};
  for (const key of [
    "enabled",
    "enabled_tools",
    "disabled_tools",
    "omit_tools_from",
  ]) {
    if (server?.[key] != null) settings[key] = server[key];
  }
  const features = record(config.features);
  for (const key of [
    "code_mode",
    "code_mode_only",
    "code_mode_only_strict_3p_tools",
  ]) {
    if (features?.[key] != null) settings[key] = features[key];
  }
  return settings;
}

export async function effectiveWriterSettings(
  response: JsonRecord,
  profile: JsonRecord | undefined,
  readModel: () => Promise<JsonRecord | undefined>,
): Promise<{ filters: JsonRecord; unavailable?: WriterUnavailable }> {
  // Codex orders layers highest first. A native profile sits above user
  // settings but below trusted projects, flags and managed overrides.
  const overrides: JsonRecord = {};
  for (const entry of Array.isArray(response.layers) ? response.layers : []) {
    const layer = record(entry);
    if (record(layer?.name)?.type === "user") break;
    if (layer?.disabledReason != null) continue;
    for (const [key, value] of Object.entries(writerSettings(layer?.config)))
      overrides[key] ??= value;
  }
  const base = writerSettings(response.config);
  const {
    code_mode = base.code_mode,
    code_mode_only = base.code_mode_only,
    code_mode_only_strict_3p_tools:
      strict = base.code_mode_only_strict_3p_tools,
    omit_tools_from: omitted = base.omit_tools_from,
    ...filters
  } = { ...profile, ...overrides };
  // Codex can supply a policy reason for a disabled server. An explicit
  // tool filter already explains the block, even if discovery now expires.
  const server = { ...base, ...filters };
  if (server.enabled === false) return { filters, unavailable: "missing" };
  const detail = filterExplanation(server);
  if (detail) return { filters, unavailable: { detail } };

  if (!Array.isArray(omitted) || !omitted.includes("direct"))
    return { filters };

  // The server catalog still lists tools hidden from the model. A model can
  // override the configured tool mode or support deferred tools via search.
  const deferred = !omitted.includes("deferred");
  const code = !omitted.includes("code_mode");
  if (deferred || code || strict === true) {
    const model = await readModel();
    if (!model) return { filters };
    const mode =
      model.tool_mode ??
      (code_mode_only ? "code_mode_only" : code_mode ? "code_mode" : "direct");
    if (mode === "code_mode_only" && strict === true) return { filters };
    if (code && mode !== "direct") return { filters };
    if (deferred && model.supports_search_tool && mode !== "code_mode_only")
      return { filters };
  }
  return {
    filters,
    unavailable: {
      detail:
        "cs_artifacts.omit_tools_from leaves this worker no way to call the draft tool.",
    },
  };
}

type WorkerLaunch = Pick<
  DeepScanPermissionProfilePreflightOptions,
  "codexPath" | "configOverrides" | "cwd" | "env" | "signal"
> & { verifyExecutable: () => Promise<void> };

export async function unavailableWriterError(
  failure: WriterUnavailable,
  { command, args }: { command: string; args: string[] },
  launch: WorkerLaunch,
  profile: string | undefined,
): Promise<ConfirmedWriterUnavailableError> {
  const detail =
    failure === "missing"
      ? await readWriterDisableReason(launch, profile)
      : failure.detail;
  return new ConfirmedWriterUnavailableError(
    `Deep Scan cannot save worker results because cs_artifacts.${WORKER_DRAFT_TOOL} is unavailable. ` +
      (detail ? `${detail} ` : "") +
      "Check the MCP allowlist and tool filters for cs_artifacts, which runs separately from codex-security. " +
      `The worker launches ${JSON.stringify([command, ...args])}.`,
  );
}

async function readCodexJson(
  options: WorkerLaunch,
  args: string[],
  profile?: string,
) {
  try {
    await options.verifyExecutable();
    options.signal.throwIfAborted();
    const { stdout } = await promisify(execFile)(
      executablePathForSpawn(options.codexPath),
      [
        ...(profile ? ["--profile", profile] : []),
        ...options.configOverrides.flatMap((value) => ["--config", value]),
        ...args,
      ],
      {
        cwd: options.cwd,
        env: options.env,
        signal: options.signal,
        // The model catalog includes instructions and can exceed 1 MiB.
        maxBuffer: Infinity,
        timeout: 5_000,
        killSignal: "SIGKILL",
        windowsHide: true,
      },
    );
    return record(JSON.parse(stdout));
  } catch {
    // An unavailable catalog or diagnostic cannot establish a policy denial.
  }
}

export async function readWriterModel(
  options: DeepScanPermissionProfilePreflightOptions,
  model: unknown,
) {
  const writer = options.artifactWriter;
  if (!writer || typeof model !== "string") return;
  const catalog = await readCodexJson(
    {
      ...options,
      verifyExecutable: writer.verifyExecutable,
      configOverrides: [
        ...options.configOverrides,
        ...(options.providerConfigOverrides ?? []),
      ],
    },
    ["debug", "models"],
  );
  options.signal.throwIfAborted();
  if (!Array.isArray(catalog?.models) || !catalog.models.length) return;
  const models = catalog.models.map(record);
  const exact = models.find((entry) => entry?.slug === model);
  if (exact) return exact;
  // Leave ambiguous aliases to Codex. Unlisted models use configured tool
  // mode without tool search.
  if (
    model.includes("/") ||
    models.some(
      (entry) =>
        typeof entry?.slug === "string" && model.startsWith(entry.slug),
    )
  )
    return;
  return {};
}

// An empty catalog alone cannot distinguish a disabled server from filtered tools.
async function readWriterDisableReason(
  options: WorkerLaunch,
  profile: string | undefined,
) {
  const server = await readCodexJson(
    options,
    ["mcp", "get", "cs_artifacts", "--json"],
    profile,
  );
  if (!server) return;
  if (server.enabled === false)
    return typeof server.disabled_reason === "string" && server.disabled_reason
      ? `Codex disabled cs_artifacts under ${server.disabled_reason}.`
      : "Codex reports cs_artifacts is disabled.";
  return filterExplanation(server);
}

function filterExplanation(server: JsonRecord): string | undefined {
  if (
    Array.isArray(server.disabled_tools) &&
    server.disabled_tools.includes(WORKER_DRAFT_TOOL)
  )
    return "cs_artifacts.disabled_tools excludes the draft tool.";
  if (
    Array.isArray(server.enabled_tools) &&
    !server.enabled_tools.includes(WORKER_DRAFT_TOOL)
  )
    return "cs_artifacts.enabled_tools does not include the draft tool.";
}
