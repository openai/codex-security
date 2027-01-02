import type { CodexSecuritySurface } from "./api.js";
import { inlineToml, resolveCodexProfile, type JsonObject } from "./config.js";
import { isRecord } from "./record.js";
import type { ScanMode } from "./scan-modes.js";
import { VERSION } from "./version.js";

interface RequestContextOptions {
  surface: CodexSecuritySurface;
  command: string;
  pluginVersion?: string;
  operationId?: string;
  attemptId?: string;
  parentAttemptId?: string;
  mode?: ScanMode;
  patchMode?: "standard" | "multi-pass";
  /** False when this caller leaves provider selection to native config layers. */
  providerResolved?: boolean;
}

/** Per-operation attribution, independent of native analytics and OTel settings.
 * Provider family reflects wrapper configuration; native managed settings can override it. */
export function codexSecurityRequestContext(
  config: Readonly<JsonObject>,
  context: RequestContextOptions,
) {
  const resolved = resolveCodexProfile(config);
  const configured = resolved["responses_api_metadata"];
  const attribution = Object.freeze({
    codex_security_surface: context.surface,
    codex_security_command: context.command,
    codex_security_package_version: VERSION,
    ...(context.operationId === undefined
      ? {}
      : { codex_security_operation_id: context.operationId }),
    ...(context.attemptId === undefined
      ? {}
      : { codex_security_attempt_id: context.attemptId }),
    ...(context.parentAttemptId === undefined
      ? {}
      : { codex_security_parent_attempt_id: context.parentAttemptId }),
    ...(context.pluginVersion === undefined
      ? {}
      : { codex_security_plugin_version: context.pluginVersion }),
    ...(context.providerResolved === false
      ? {}
      : {
          codex_security_provider: providerFamily(resolved["model_provider"]),
        }),
    ...(context.mode === undefined
      ? {}
      : { codex_security_scan_mode: context.mode }),
    ...(context.command === "patch"
      ? { codex_security_patch_mode: context.patchMode ?? "standard" }
      : {}),
  });
  const metadata: Readonly<JsonObject> = Object.freeze({
    ...(isRecord(configured) ? configured : {}),
    ...attribution,
  });
  return Object.freeze({
    attribution,
    metadata,
    // The SDK's structured config flattens literal dotted keys into nested tables.
    configOverride: `responses_api_metadata=${inlineToml(metadata)}`,
  });
}

function providerFamily(provider: unknown): string {
  if (typeof provider !== "string")
    return provider === undefined ? "openai" : "custom";
  switch (provider) {
    case "amazon-bedrock-runtime":
      return "amazon-bedrock";
    case "openai":
    case "amazon-bedrock":
    case "gcp":
    case "openrouter":
    case "fireworks":
    case "ollama":
    case "lmstudio":
      return provider;
    default:
      return "custom";
  }
}
