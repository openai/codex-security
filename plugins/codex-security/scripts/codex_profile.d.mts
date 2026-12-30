export function preflightProviderDefinitions(
  providers: Record<string, unknown>,
): Record<string, unknown>;

export function isPermissionProfileFallbackWarning(
  message: unknown,
  profileId: string,
): boolean;

/** Read newline-delimited JSON without splitting records inside their strings. */
export function jsonLineStream(
  input: import("node:stream").Readable,
): import("node:stream").Readable;

export function jsonLines(
  input: import("node:stream").Readable,
): AsyncIterable<string> & { destroy(error?: Error): void };

export function profileConfigOverrides(
  config: Record<string, unknown>,
): string[];

// Resolve Codex SDK types from the MCP app that depends on the SDK.
export * from "../mcp-app/src/codex-profile.js";
