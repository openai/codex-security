export function preflightProviderDefinitions(
  providers: Record<string, unknown>,
): Record<string, unknown>;

export function isPermissionProfileFallbackWarning(
  message: unknown,
  profileId: string,
): boolean;

export function profileConfigOverrides(
  config: Record<string, unknown>,
): string[];

// Resolve Codex SDK types from the MCP app that depends on the SDK.
export * from "../mcp-app/src/codex-profile.js";
