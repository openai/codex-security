import type { CodexSecuritySurface } from "./api.js";
import {
  inlineToml,
  isBedrockProvider,
  isExternalModelProvider,
  resolveCodexProfile,
  type JsonObject,
} from "./config.js";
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
  // Inherited request tags are not evidence of the runtime selected by the wrapper.
  const runtime = Object.freeze({
    pluginVersion: context.pluginVersion,
    providerFamily:
      context.providerResolved === false
        ? undefined
        : providerFamily(resolved["model_provider"]),
  });
  const metadata = Object.freeze({
    ...(isRecord(configured) ? configured : {}),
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
    ...(runtime.pluginVersion === undefined
      ? {}
      : { codex_security_plugin_version: runtime.pluginVersion }),
    ...(runtime.providerFamily === undefined
      ? {}
      : { codex_security_provider: runtime.providerFamily }),
    ...(context.mode === undefined
      ? {}
      : { codex_security_scan_mode: context.mode }),
  }) as Readonly<Record<string, string>>;
  return Object.freeze({
    metadata,
    runtime,
    // The SDK's structured config flattens literal dotted keys into nested tables.
    configOverride: `responses_api_metadata=${inlineToml(metadata)}`,
  });
}

function providerFamily(provider: unknown): string {
  if (typeof provider !== "string")
    return provider === undefined ? "openai" : "custom";
  if (isBedrockProvider(provider)) return "amazon-bedrock";
  return isExternalModelProvider(provider) ||
    ["openai", "gcp", "ollama", "lmstudio"].includes(provider)
    ? provider
    : "custom";
}
