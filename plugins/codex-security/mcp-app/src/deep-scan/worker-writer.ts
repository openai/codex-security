import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { executablePathForSpawn } from "../executable-path.js";
import { asRecord as record } from "../record.js";
import type { JsonObject as JsonRecord } from "../types.js";
import { ConfirmedWriterUnavailableError } from "./errors.js";
import type { DeepScanPermissionProfilePreflightOptions } from "./permission-profile-preflight.js";

export const WORKER_DRAFT_TOOL = "record_codex_security_scan_draft";
export type WriterUnavailable = "missing" | "omitted";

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
  const strict = record(config.features)?.code_mode_only_strict_3p_tools;
  if (strict != null) settings.strict = strict;
  return settings;
}

export function effectiveWriterSettings(
  response: JsonRecord,
  profile?: JsonRecord,
): { filters: JsonRecord; unavailable?: WriterUnavailable } {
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
    strict = base.strict,
    omit_tools_from: omitted = base.omit_tools_from,
    ...filters
  } = { ...profile, ...overrides };
  // Avoid starting the writer at all if a filter already rules it out.
  if (filterExplanation({ ...base, ...filters }))
    return { filters, unavailable: "missing" };

  // Strict third-party code mode can ignore even complete omissions.
  if (
    strict !== true &&
    Array.isArray(omitted) &&
    ["direct", "deferred", "code_mode"].every((surface) =>
      omitted.includes(surface),
    )
  )
    return { filters, unavailable: "omitted" };
  return { filters };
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
    failure === "omitted"
      ? "cs_artifacts.omit_tools_from hides the tool from direct, deferred and code_mode calls."
      : await readWriterDisableReason(launch, profile);
  return new ConfirmedWriterUnavailableError(
    `Deep Scan cannot save worker results because cs_artifacts.${WORKER_DRAFT_TOOL} is unavailable. ` +
      (detail ? `${detail} ` : "") +
      "Check the MCP allowlist and tool filters for cs_artifacts, which runs separately from codex-security. " +
      `The worker launches ${JSON.stringify([command, ...args])}.`,
  );
}

// An empty catalog alone cannot distinguish a disabled server from filtered tools.
// Ask Codex for the reason only on failure, using the final worker registration.
async function readWriterDisableReason(
  options: WorkerLaunch,
  profile: string | undefined,
): Promise<string | undefined> {
  try {
    await options.verifyExecutable();
    options.signal.throwIfAborted();
    const { stdout } = await promisify(execFile)(
      executablePathForSpawn(options.codexPath),
      [
        ...(profile ? ["--profile", profile] : []),
        ...options.configOverrides.flatMap((value) => ["--config", value]),
        "mcp",
        "get",
        "cs_artifacts",
        "--json",
      ],
      {
        cwd: options.cwd,
        env: options.env,
        signal: options.signal,
        // Optional detail must never hold a confirmed failure open.
        timeout: 5_000,
        killSignal: "SIGKILL",
        windowsHide: true,
      },
    );
    return filterExplanation(record(JSON.parse(stdout)) ?? {});
  } catch {
    // A failed diagnostic must not obscure the missing tool.
  }
}

function filterExplanation(server: JsonRecord): string | undefined {
  if (server.enabled === false)
    return typeof server.disabled_reason === "string" && server.disabled_reason
      ? `Codex disabled cs_artifacts under ${server.disabled_reason}.`
      : "Codex reports cs_artifacts is disabled.";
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
