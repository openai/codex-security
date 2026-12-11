// Source-only builds resolve this module. Full builds bundle the SDK
// implementation through build_mcp_app.mjs.
import { homedir } from "node:os";
import { join, resolve } from "node:path";

export function codexSecurityStateDirectory() {
  const expand = (value: string) => {
    if (value === "~") return homedir();
    if (value.startsWith("~/")) return join(homedir(), value.slice(2));
    if (value.startsWith("~\\"))
      return join(homedir(), ...value.slice(2).split("\\"));
    return value;
  };
  const override = process.env.CODEX_SECURITY_STATE_DIR;
  if (override?.trim())
    return resolve(
      expand(process.platform === "win32" ? override.trim() : override),
    );
  const home = process.env.CODEX_HOME;
  return resolve(
    expand(home?.trim() ? home : "~/.codex"),
    "state",
    "plugins",
    "codex-security",
  );
}

export type ValidationProviderConfiguration = {
  provider: string;
  [key: string]: unknown;
};

function unavailable(): never {
  throw new Error(
    "For host-side validation, install the packaged plugin or build it from a checkout including sdk/typescript. For a completed scan use codex-security validate --scan with the project file.",
  );
}

export const tenzaiDestination: () => { origin: string; orgId?: string } =
  unavailable;
export const sameTenzaiDestination: (
  left: Record<string, unknown>,
  right: Record<string, unknown>,
) => boolean = unavailable;
export const validationProviderFromConfiguration: (
  configuration: ValidationProviderConfiguration,
  tenzaiToken?: string,
) => unknown = unavailable;
export const assessPluginFindings: (...args: unknown[]) => never = unavailable;
// Source-only builds can read the protected cache written by the packaged SDK.
// Require explicit refresh for versions before the combined scoring and migration fixes.
export const continuumAssessmentVersion = 7;

export async function savedContinuumAssessments(
  _environment: Record<string, string | undefined>,
  _scanId: string,
  _repositoryPath: string,
  _occurrenceIds: readonly string[],
): Promise<Map<string, unknown>> {
  return new Map();
}

// Only the SDK can run the provider or update the saved assessment.
export function withPublicationLock<T>(
  _state: string,
  _key: string,
  _signal: AbortSignal | undefined,
  operation: () => Promise<T>,
) {
  return operation();
}
